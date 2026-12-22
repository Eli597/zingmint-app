const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const nodemailer = require('nodemailer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');

const PORT = Number(process.env.PORT) || 3000;
const OWNER_EMAIL = normalizeEmail(process.env.OWNER_EMAIL || 'shahjahanb919@gmail.com');
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || '';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '';

// Real Email OTP config (Brevo Free 300/day, Resend Free 3000/mo, or Gmail App Password)
const BREVO_API_KEY = process.env.BREVO_API_KEY || '';
const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
const EMAIL_FROM = process.env.EMAIL_FROM || 'ZingMint <no-reply@zingmint.app>';
const SMTP_HOST = process.env.SMTP_HOST || '';
const SMTP_PORT = Number(process.env.SMTP_PORT) || 587;
const SMTP_USER = process.env.SMTP_USER || '';
const SMTP_PASS = process.env.SMTP_PASS || '';

// Real Global Phone SMS OTP config (Twilio Verify or Programmable SMS)
const TWILIO_ACCOUNT_SID = process.env.TWILIO_ACCOUNT_SID || '';
const TWILIO_AUTH_TOKEN = process.env.TWILIO_AUTH_TOKEN || '';
const TWILIO_VERIFY_SERVICE_SID = process.env.TWILIO_VERIFY_SERVICE_SID || '';
const TWILIO_FROM_NUMBER = process.env.TWILIO_FROM_NUMBER || '';

// Never leak OTP codes to clients. DEV_LOG_OTP=true prints to server terminal only.
const DEV_LOG_OTP = process.env.DEV_LOG_OTP === 'true';

const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const OTP_TTL_MS = 5 * 60 * 1000;          // 5 minutes
const OTP_RESEND_MS = 60 * 1000;           // 60 sec cooldown
const VERIFY_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 min to finish signup after OTP check
const MAX_SOCKETS_PER_USER = 5;
const MIN_PASSWORD_LENGTH = 8;
const STORY_TTL_MS = 24 * 60 * 60 * 1000;  // Real 24h stories!

const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const UPLOAD_DIR = path.join(__dirname, 'uploads');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// ============================================================================
// STATUS HELPERS FOR REAL OTP PROVIDERS
// ============================================================================
  return !!(BREVO_API_KEY || RESEND_API_KEY || (SMTP_HOST && SMTP_USER && SMTP_PASS) || DEV_LOG_OTP);
  return !!(RESEND_API_KEY || (SMTP_HOST && SMTP_USER && SMTP_PASS) || DEV_LOG_OTP);
}
function isSmsOtpConfigured() {
  return !!(
    (TWILIO_ACCOUNT_SID && TWILIO_AUTH_TOKEN && (TWILIO_VERIFY_SERVICE_SID || TWILIO_FROM_NUMBER)) ||
    DEV_LOG_OTP
  );
}

let smtpTransport = null;
if (SMTP_HOST && SMTP_USER && SMTP_PASS) {
  smtpTransport = nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_PORT === 465,
    auth: { user: SMTP_USER, pass: SMTP_PASS }
  });
}

// ============================================================================
// VALIDATION, CRYPTO & SANITIZATION
// ============================================================================
function normalizeEmail(raw) {
  return String(raw || '').trim().replace(/^@+/, '').toLowerCase();
}
function normalizePhone(raw) {
  const cleaned = String(raw || '').trim().replace(/[\s\-().]/g, '');
  if (!cleaned) return '';
  return cleaned.startsWith('+') ? cleaned : '+' + cleaned;
}
function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 120;
}
function isValidE164(phone) {
  return /^\+[1-9]\d{6,14}$/.test(phone);
}
function sha256(val) {
  return crypto.createHash('sha256').update(String(val)).digest('hex');
}
function timingSafeEqualHex(a, b) {
  try {
    const ba = Buffer.from(String(a), 'hex');
    const bb = Buffer.from(String(b), 'hex');
    if (ba.length !== bb.length || ba.length === 0) return false;
    return crypto.timingSafeEqual(ba, bb);
  } catch {
    return false;
  }
}
function hashPassword(pw, saltHex) {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(pw), salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(pw, stored) {
  try {
    if (!stored || !stored.includes(':')) return false;
    const [salt, keyHex] = stored.split(':');
    const derived = crypto.scryptSync(String(pw), salt, 64, { N: 16384, r: 8, p: 1 });
    const storedBuf = Buffer.from(keyHex, 'hex');
    if (derived.length !== storedBuf.length) return false;
    return crypto.timingSafeEqual(derived, storedBuf);
  } catch {
    return false;
  }
}
function makeId(prefix = 'id') {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
}
function nowTime() {
  return new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' });
}
function getClientIp(req) {
  return req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
}
function safeMediaUrl(url) {
  if (!url) return null;
  const s = String(url).trim();
  if (s.startsWith('/uploads/') && !s.includes('..') && !s.includes('\\')) return s;
  if (/^https:\/\//i.test(s)) return s.slice(0, 300);
  return null;
}
function stripDangerousKeys(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(stripDangerousKeys);
  const out = {};
  for (const key of Object.keys(obj)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    out[key] = stripDangerousKeys(obj[key]);
  }
  return out;
}
function hasValidMediaSignature(filePath, ext) {
  try {
    const fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(16);
    fs.readSync(fd, buf, 0, 16, 0);
    fs.closeSync(fd);
    const hex = buf.toString('hex');
    if (ext === '.jpg' || ext === '.jpeg') return hex.startsWith('ffd8ff');
    if (ext === '.png') return hex.startsWith('89504e470d0a1a0a');
    if (ext === '.gif') return hex.startsWith('474946383761') || hex.startsWith('474946383961');
    if (ext === '.webp') return buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP';
    if (ext === '.mp4') return buf.slice(4, 8).toString('ascii') === 'ftyp';
    if (ext === '.webm') return hex.startsWith('1a45dfa3');
    return false;
  } catch {
    return false;
  }
}

// ============================================================================
// REAL OTP DELIVERY PROVIDERS (Resend / SMTP / Twilio Verify / Twilio SMS)
// ============================================================================
async function sendEmailOtp(email, code, purpose) {
  const subject = `Your ZingMint verification code: ${code}`;
  const html = `<div style="font-family:system-ui,sans-serif;max-width:440px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:16px;">
    <h2 style="margin:0 0 8px;color:#059669;">ZingMint Verification</h2>
    <p style="margin:0 0 16px;color:#334155;font-size:14px;">Use this 6-digit code to ${purpose === 'reset' ? 'reset your password' : 'verify your account'}:</p>
    <div style="font-size:32px;font-weight:800;letter-spacing:8px;padding:16px;background:#f1f5f9;border-radius:12px;text-align:center;color:#0f172a;">${code}</div>
    <p style="margin:16px 0 0;color:#64748b;font-size:12px;">Expires in 5 minutes. Never share this code with anyone.</p>
  </div>`;
  const text = `Your ZingMint verification code is ${code}. Expires in 5 minutes.`;
  if (BREVO_API_KEY) {
    const match = String(EMAIL_FROM).match(/^(.*?)<([^>]+)>$/);
    const senderName = (match ? match[1].trim() : 'ZingMint') || 'ZingMint';
    const senderEmail = (match ? match[2].trim() : String(EMAIL_FROM).trim());
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'api-key': BREVO_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        sender: { name: senderName, email: senderEmail },
        to: [{ email }],
        subject,
        htmlContent: html,
        textContent: text
      })
    });
    if (!r.ok) {
      const detail = await r.text().catch(() => '');
      throw new Error(`Brevo email error (${r.status}): ${detail.slice(0, 120)}`);
    }
    return 'brevo';
  }
  if (RESEND_API_KEY) {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: EMAIL_FROM, to: [email], subject, html, text })
    });
    if (!r.ok) throw new Error(`Email provider error (${r.status})`);
    return 'resend';
  }
  if (smtpTransport) {
    await smtpTransport.sendMail({ from: EMAIL_FROM, to: email, subject, text, html });
    return 'smtp';
  }
  if (DEV_LOG_OTP) {
    console.log(`[DEV_LOG_OTP] EMAIL -> ${email} | CODE: ${code} | PURPOSE: ${purpose}`);
    return 'dev-console';
  }
  throw new Error('EMAIL_NOT_CONFIGURED');
}

async function sendSmsOtp(phone, code) {
  const authHeader = 'Basic ' + Buffer.from(`${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}`).toString('base64');
  if (TWILIO_VERIFY_SERVICE_SID) {
    const body = new URLSearchParams({ To: phone, Channel: 'sms' });
    const r = await fetch(`https://verify.twilio.com/v2/Services/${TWILIO_VERIFY_SERVICE_SID}/Verifications`, {
      method: 'POST',
      headers: { Authorization: authHeader, 'Content-Type': 'application/x-www-form-urlencoded' },
      body
    });
    if (!r.ok) throw new Error(`SMS provider error (${r.status})`);
    return 'twilio-verify';
  }
  if (TWILIO_ACCOUNT_SID && TWILIO_AUTH_TOKEN && TWILIO_FROM_NUMBER) {
    const body = new URLSearchParams({
      To: phone,
      From: TWILIO_FROM_NUMBER,
      Body: `Your ZingMint verification code is ${code}. Expires in 5 minutes.`
    });
    const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${TWILIO_ACCOUNT_SID}/Messages.json`, {
      method: 'POST',
      headers: { Authorization: authHeader, 'Content-Type': 'application/x-www-form-urlencoded' },
      body
    });
    if (!r.ok) throw new Error(`SMS provider error (${r.status})`);
    return 'twilio-sms';
  }
  if (DEV_LOG_OTP) {
    console.log(`[DEV_LOG_OTP] SMS -> ${phone} | CODE: ${code}`);
    return 'dev-console';
  }
  throw new Error('SMS_NOT_CONFIGURED');
}

async function checkTwilioVerify(phone, code) {
  const authHeader = 'Basic ' + Buffer.from(`${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}`).toString('base64');
  const body = new URLSearchParams({ To: phone, Code: code });
  const r = await fetch(`https://verify.twilio.com/v2/Services/${TWILIO_VERIFY_SERVICE_SID}/VerificationCheck`, {
    method: 'POST',
    headers: { Authorization: authHeader, 'Content-Type': 'application/x-www-form-urlencoded' },
    body
  });
  if (!r.ok) return false;
  const data = await r.json().catch(() => ({}));
  return data.status === 'approved';
}

// ============================================================================
// FRESH DAY-1 DATABASE — ZERO FAKE USERS, POSTS, STORIES, LIKES, OR MONEY!
// ============================================================================
function createFreshDb() {
  const now = new Date();
  const months = ['January','February','March','April','May','June','July','August','September','October','November','December'];
  const curMonth = `${months[now.getMonth()]} ${now.getFullYear()}`;
  const payM = (now.getMonth() + 1) % 12;
  const payY = now.getMonth() === 11 ? now.getFullYear() + 1 : now.getFullYear();

  return {
    sessions: {},          // token -> { userId, expiresAt }
    securityLogs: [],      // capped 200
    processedWebhookIds: [],
    payoutConfig: {
      cycleMonth: curMonth,
      payoutDay: 21,
      nextPayoutDate: `21 ${months[payM].slice(0, 3)} ${payY}`,
      minThreshold: 1000
    },
    rates: {
      subscriptionOwnerPct: 20,
      giftOwnerPct: 30,
      adOwnerPct: 45,
      shopOwnerPct: 5,
      brandDealOwnerPct: 15
    },
    ownerTotals: {
      subscriptions: 0,
      gifts: 0,
      ads: 0,
      shop: 0,
      brandDeals: 0,
      gmv: 0
    },
    users: [],        // FRESH: 0 fake users!
    stories: [],      // FRESH: 0 fake stories!
    posts: [],        // FRESH: 0 fake posts!
    products: [],     // FRESH: 0 fake products!
    brandDeals: [],   // FRESH: 0 fake deals!
    payouts: [],      // FRESH: 0 fake payouts!
    messages: [],     // FRESH: 0 fake DMs!
    ledger: [],       // FRESH: 0 fake transactions!
    notifications: {} // FRESH: empty!
  };
}

function loadDb() {
  try {
    if (fs.existsSync(DB_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
      if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.posts)) {
        parsed.securityLogs = parsed.securityLogs || [];
        parsed.processedWebhookIds = parsed.processedWebhookIds || [];
        return parsed;
      }
    }
  } catch (e) {
    console.error('Failed reading db.json:', e.message);
  }
  const fresh = createFreshDb();
  fs.writeFileSync(DB_PATH, JSON.stringify(fresh, null, 2));
  return fresh;
}

let db = loadDb();
let saveTimer = null;
function saveDb() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      const tmp = DB_PATH + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
      fs.renameSync(tmp, DB_PATH);
    } catch (e) { console.error('DB save error:', e.message); }
  }, 80);
}
function saveDbNow() {
  if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
  try {
    const tmp = DB_PATH + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, DB_PATH);
  } catch (e) { console.error('DB flush error:', e.message); }
}

function defaultPrefs() {
  return {
    activityStatus: true, hideAllLikes: false, allowComments: 'everyone',
    notifLikes: true, notifComments: true, notifFollows: true, notifMessages: true, notifEarnings: true
  };
}

function isOwnerUser(u) {
  return !!(u && u.email && u.emailVerified && normalizeEmail(u.email) === OWNER_EMAIL);
}

function publicUser(u) {
  return {
    id: u.id,
    name: u.name,
    username: u.username,
    initials: u.initials,
    color: u.color,
    avatarUrl: safeMediaUrl(u.avatarUrl),
    bio: u.bio || '',
    website: u.website || '',
    pronouns: u.pronouns || '',
    followersCount: (u.followers || []).length, // 100% REAL count!
    followingCount: (u.following || []).length, // 100% REAL count!
    verified: !!u.verified,
    emailVerified: !!u.emailVerified,
    phoneVerified: !!u.phoneVerified,
    accountType: u.accountType || 'personal',
    isPrivate: !!u.isPrivate,
    creatorCategory: u.creatorCategory || 'Lifestyle',
    subPrice: Number(u.subPrice) || 99,
    dmNote: u.dmNote || '',
    highlights: u.highlights || [],
    isOwnerAccount: isOwnerUser(u)
  };
}

function privateUser(u) {
  return {
    ...publicUser(u),
    email: u.email || '',
    phone: u.phone || '',
    wallet: Number(u.wallet) || 0,
    upi: u.upi || '',
    followers: u.followers || [],
    following: u.following || [],
    savedPosts: u.savedPosts || [],
    subscriptions: u.subscriptions || [],
    closeFriends: u.closeFriends || [],
    blocked: u.blocked || [],
    muted: u.muted || [],
    followRequests: (u.followRequests || []).map(fid => {
      const f = db.users.find(x => x.id === fid);
      return f ? { id: f.id, name: f.name, username: f.username, initials: f.initials, color: f.color, avatarUrl: safeMediaUrl(f.avatarUrl) } : null;
    }).filter(Boolean),
    creatorBalance: Number(u.creatorBalance) || 0,
    creatorPending: Number(u.creatorPending) || 0,
    creatorLifetime: Number(u.creatorLifetime) || 0,
    currentMonthEarned: Number(u.currentMonthEarned) || 0,
    creatorEarningsByStream: u.creatorEarningsByStream || { subscriptions: 0, gifts: 0, ads: 0, affiliate: 0, brandDeals: 0, bonuses: 0 },
    monthlyStatements: u.monthlyStatements || [],
    prefs: { ...defaultPrefs(), ...(u.prefs || {}) }
  };
}

// In-memory OTP & verification token stores (auto-pruned)
const otpStore = new Map();          // key(channel|target|purpose) -> { codeHash, provider, expiresAt, attempts, lastSentAt }
const verifiedTokens = new Map();    // token -> { channel, target, purpose, expiresAt }
const loginAttempts = new Map();     // ip|identifier -> { count, lockedUntil }

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of otpStore.entries()) if (now > v.expiresAt) otpStore.delete(k);
  for (const [k, v] of verifiedTokens.entries()) if (now > v.expiresAt) verifiedTokens.delete(k);
  for (const [k, v] of loginAttempts.entries()) if (now > v.lockedUntil && v.count < 5) loginAttempts.delete(k);
  let removed = 0;
  for (const [tok, rec] of Object.entries(db.sessions)) {
    if (!rec.expiresAt || now > rec.expiresAt) { delete db.sessions[tok]; removed++; }
  }
  if (removed > 0) saveDb();
}, 10 * 60 * 1000).unref();

function auditSecurity(event, detail, ip = '') {
  db.securityLogs.unshift({ id: makeId('sec'), time: new Date().toISOString(), event, detail: String(detail).slice(0, 180), ip });
  if (db.securityLogs.length > 200) db.securityLogs.length = 200;
  saveDb();
}
function addNotif(userId, text) {
  if (!db.notifications[userId]) db.notifications[userId] = [];
  const n = { id: makeId('n'), text: String(text).slice(0, 200), time: nowTime(), unread: true };
  db.notifications[userId].unshift(n);
  if (db.notifications[userId].length > 40) db.notifications[userId].length = 40;
  io.to(`user:${userId}`).emit('notif:new', n);
}
function pushLedger(type, desc, gross, ownerCut, creatorCut, sellerCut = 0) {
  db.ledger.unshift({
    id: makeId('l'), time: nowTime(), type, desc: String(desc).slice(0, 140),
    gross: Math.round(gross), ownerCut: Math.round(ownerCut),
    creatorCut: Math.round(creatorCut), sellerCut: Math.round(sellerCut)
  });
  if (db.ledger.length > 500) db.ledger.length = 500;
  db.ownerTotals.gmv += Math.round(gross);
  io.to('owner').emit('owner:update', getOwnerSnapshot());
}
function getOwnerSnapshot() {
  return {
    ownerTotals: db.ownerTotals,
    rates: db.rates,
    payoutConfig: db.payoutConfig,
    otpProviders: { email: isEmailOtpConfigured(), sms: isSmsOtpConfigured(), devLog: DEV_LOG_OTP },
    ledger: db.ledger.slice(0, 80),
    payouts: db.payouts.slice(0, 100),
    brandDeals: db.brandDeals,
    securityLogs: db.securityLogs.slice(0, 50),
    accounts: db.users.map(u => ({
      ...publicUser(u),
      email: u.email || '',
      phone: u.phone || '',
      currentMonthEarned: Number(u.currentMonthEarned) || 0,
      creatorBalance: Number(u.creatorBalance) || 0,
      creatorLifetime: Number(u.creatorLifetime) || 0
    }))
  };
}
function canViewAuthor(author, viewer) {
  if (!author) return false;
  if (!viewer) return !author.isPrivate;
  if (author.id === viewer.id) return true;
  if (isOwnerUser(viewer)) return true;
  if ((viewer.blocked || []).includes(author.id)) return false;
  if (author.isPrivate && !(viewer.following || []).includes(author.id)) return false;
  return true;
}
function formatPost(p, viewer) {
  const author = db.users.find(u => u.id === p.authorId);
  if (!author) return null;
  const viewerId = viewer ? viewer.id : null;
  const isOwn = isOwnerUser(viewer);
  const isMine = viewerId === p.authorId;
  const subscribed = viewer ? (viewer.subscriptions || []).includes(p.authorId) : false;
  return {
    ...p,
    mediaUrl: safeMediaUrl(p.mediaUrl),
    author: publicUser(author),
    likes: (p.likedBy || []).length, // 100% REAL likes count!
    liked: viewerId ? (p.likedBy || []).includes(viewerId) : false,
    saved: viewer ? (viewer.savedPosts || []).includes(p.id) : false,
    locked: !!(p.exclusive && !isMine && !isOwn && !subscribed),
    mine: isMine || isOwn
  };
}

// ============================================================================
// EXPRESS + SECURITY MIDDLEWARE
// ============================================================================
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({
  crossOriginEmbedderPolicy: false,
  hsts: process.env.NODE_ENV === 'production',
  frameguard: { action: 'deny' },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.tailwindcss.com"],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "blob:", "https:"],
      mediaSrc: ["'self'", "blob:", "https:"],
      connectSrc: ["'self'", "ws:", "wss:", "https:"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: null
    }
  }
}));

const server = http.createServer(app);
const io = new Server(server, {
  maxHttpBufferSize: 64 * 1024,
  pingTimeout: 20000,
  pingInterval: 25000,
  cors: ALLOWED_ORIGIN
    ? { origin: ALLOWED_ORIGIN.split(',').map(s => s.trim()), methods: ['GET', 'POST', 'PATCH', 'DELETE'] }
    : { origin: true, methods: ['GET', 'POST', 'PATCH', 'DELETE'] }
});

app.use(express.json({
  limit: '200kb',
  verify: (req, _res, buf) => { if (req.originalUrl === '/api/payments/razorpay-webhook') req.rawBody = buf; }
}));
app.use((req, _res, next) => {
  if (req.body && typeof req.body === 'object') req.body = stripDangerousKeys(req.body);
  next();
});

const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 240, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many requests.' } });
const otpLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 12, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many OTP requests. Please wait 15 minutes.' } });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 25, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many auth attempts.' } });
const uploadLimiter = rateLimit({ windowMs: 10 * 60 * 1000, max: 20, standardHeaders: true, legacyHeaders: false, message: { error: 'Upload limit reached.' } });
const dmLimiter = rateLimit({ windowMs: 60 * 1000, max: 35, standardHeaders: true, legacyHeaders: false, message: { error: 'Sending messages too fast.' } });

app.use('/api/', apiLimiter);
app.use('/uploads', express.static(UPLOAD_DIR, {
  index: false, dotfiles: 'deny',
  setHeaders: (res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'none'; sandbox");
  }
}));
app.use(express.static(path.join(__dirname, 'public'), { dotfiles: 'deny' }));

const ALLOWED_EXTS = new Set(['.jpg', '.jpeg', '.png', '.gif', '.webp', '.mp4', '.webm']);
const ALLOWED_MIMES = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'video/mp4', 'video/webm']);
const upload = multer({
  storage: multer.diskStorage({
    destination: (_, __, cb) => cb(null, UPLOAD_DIR),
    filename: (_, file, cb) => {
      const ext = path.extname(file.originalname || '').toLowerCase();
      cb(null, `${Date.now()}_${crypto.randomBytes(8).toString('hex')}${ALLOWED_EXTS.has(ext) ? ext : '.bin'}`);
    }
  }),
  limits: { fileSize: 20 * 1024 * 1024, files: 1 },
  fileFilter: (_, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    if (ALLOWED_EXTS.has(ext) && ALLOWED_MIMES.has(file.mimetype)) cb(null, true);
    else cb(new Error('Only JPG, PNG, GIF, WEBP, MP4, or WEBM files are allowed.'));
  }
});

// Sessions
function extractToken(req) {
  const a = req.headers.authorization || '';
  return a.startsWith('Bearer ') ? a.slice(7).trim() : (req.headers['x-session-token'] || null);
}
function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[token] = { userId, expiresAt: Date.now() + SESSION_TTL_MS };
  return token;
}
function getUserByToken(token) {
  if (!token) return null;
  const rec = db.sessions[token];
  if (!rec || Date.now() > rec.expiresAt) { if (rec) delete db.sessions[token]; return null; }
  return db.users.find(u => u.id === rec.userId) || null;
}
function revokeAllUserSessions(userId, exceptToken = null) {
  for (const [t, rec] of Object.entries(db.sessions)) {
    if (rec.userId === userId && t !== exceptToken) delete db.sessions[t];
  }
}
function requireAuth(req, res, next) {
  const token = extractToken(req);
  const user = getUserByToken(token);
  if (!user) return res.status(401).json({ error: 'Authentication required' });
  req.user = user; req.token = token; next();
}
function requireOwner(req, res, next) {
  const user = getUserByToken(extractToken(req));
  if (!user) return res.status(401).json({ error: 'Authentication required' });
  if (!isOwnerUser(user)) {
    auditSecurity('UNAUTHORIZED_OWNER_ATTEMPT', `@${user.username} tried ${req.method} ${req.path}`, getClientIp(req));
    return res.status(403).json({ error: 'Forbidden: Owner access only' });
  }
  req.user = user; next();
}

// ============================================================================
// REAL-TIME SOCKET.IO
// ============================================================================
const onlineCounts = new Map();
function getOnlineUserIds() {
  return [...onlineCounts.entries()].filter(([, c]) => c > 0).map(([id]) => id);
}
io.on('connection', (socket) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  const user = getUserByToken(token);
  if (!user) { socket.emit('auth:error', { error: 'Invalid session' }); socket.disconnect(true); return; }
  const c = onlineCounts.get(user.id) || 0;
  if (c >= MAX_SOCKETS_PER_USER) { socket.disconnect(true); return; }
  socket.userId = user.id;
  socket.join(`user:${user.id}`);
  if (isOwnerUser(user)) socket.join('owner');
  onlineCounts.set(user.id, c + 1);
  io.emit('presence', { onlineIds: getOnlineUserIds() });

  socket.on('typing', (p) => {
    if (p && typeof p.toId === 'string') io.to(`user:${p.toId.slice(0, 60)}`).emit('typing', { fromId: user.id, isTyping: !!p.isTyping });
  });
  socket.on('disconnect', () => {
    const next = Math.max(0, (onlineCounts.get(user.id) || 1) - 1);
    if (next === 0) onlineCounts.delete(user.id); else onlineCounts.set(user.id, next);
    io.emit('presence', { onlineIds: getOnlineUserIds() });
  });
});

// ============================================================================
// HEALTH & OTP PROVIDER STATUS
// ============================================================================
app.get('/api/health', (_, res) => res.json({
  ok: true,
  users: db.users.length,
  posts: db.posts.length,
  online: getOnlineUserIds().length,
  otp: { emailConfigured: isEmailOtpConfigured(), smsConfigured: isSmsOtpConfigured() }
}));

// ============================================================================
// STRICT OTP VERIFICATION FLOW (NO ACCOUNT CAN BE CREATED WITHOUT REAL CODE!)
// ============================================================================
app.post('/api/auth/request-otp', otpLimiter, async (req, res) => {
  try {
    const channel = req.body.channel === 'phone' ? 'phone' : 'email';
    const purpose = req.body.purpose === 'reset' ? 'reset' : 'signup';
    const target = channel === 'phone' ? normalizePhone(req.body.target) : normalizeEmail(req.body.target);

    if (channel === 'email' && !isValidEmail(target)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (channel === 'phone' && !isValidE164(target)) {
      return res.status(400).json({ error: 'Please enter a valid global phone number with country code (e.g. +919876543210).' });
    }

    const exists = db.users.some(u => (channel === 'email' ? normalizeEmail(u.email) === target : u.phone === target));
    if (purpose === 'signup' && exists) {
      return res.status(409).json({ error: `This ${channel} is already registered. Please Sign In.` });
    }
    if (purpose === 'reset' && !exists) {
      return res.status(404).json({ error: `No account found with this ${channel}.` });
    }

    if (channel === 'email' && !isEmailOtpConfigured()) {
      return res.status(503).json({
        error: 'Email verification is not configured on this server yet. Add RESEND_API_KEY or SMTP_HOST/SMTP_USER/SMTP_PASS to send real 6-digit codes.'
      });
    }
    if (channel === 'phone' && !isSmsOtpConfigured()) {
      return res.status(503).json({
        error: 'Global SMS OTP is not configured on this server yet. Add TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_VERIFY_SERVICE_SID (or TWILIO_FROM_NUMBER).'
      });
    }

    const key = `${channel}|${target}|${purpose}`;
    const prev = otpStore.get(key);
    if (prev && Date.now() - prev.lastSentAt < OTP_RESEND_MS) {
      const waitSec = Math.ceil((OTP_RESEND_MS - (Date.now() - prev.lastSentAt)) / 1000);
      return res.status(429).json({ error: `Please wait ${waitSec}s before requesting another code.` });
    }

    const code = String(crypto.randomInt(100000, 1000000));
    const provider = channel === 'email'
      ? await sendEmailOtp(target, code, purpose)
      : await sendSmsOtp(target, code);

    otpStore.set(key, {
      codeHash: sha256(`${target}:${code}`),
      provider,
      expiresAt: Date.now() + OTP_TTL_MS,
      attempts: 0,
      lastSentAt: Date.now()
    });
    auditSecurity('OTP_SENT', `${channel.toUpperCase()} (${purpose}) via ${provider}`, getClientIp(req));
    res.json({ ok: true, channel, target, expiresInSec: 300, resendInSec: 60 });
  } catch (err) {
    console.error('OTP send error:', err.message);
    res.status(502).json({ error: 'Could not deliver verification code. Check provider settings and try again.' });
  }
});

app.post('/api/auth/verify-otp', otpLimiter, async (req, res) => {
  const channel = req.body.channel === 'phone' ? 'phone' : 'email';
  const purpose = req.body.purpose === 'reset' ? 'reset' : 'signup';
  const target = channel === 'phone' ? normalizePhone(req.body.target) : normalizeEmail(req.body.target);
  const code = String(req.body.code || '').replace(/\D/g, '').slice(0, 6);

  if (code.length !== 6) return res.status(400).json({ error: 'Enter the 6-digit verification code.' });

  const key = `${channel}|${target}|${purpose}`;
  const rec = otpStore.get(key);
  if (!rec || Date.now() > rec.expiresAt) {
    otpStore.delete(key);
    return res.status(400).json({ error: 'Verification code expired or not requested. Request a new code.' });
  }
  if (rec.attempts >= 5) {
    otpStore.delete(key);
    return res.status(429).json({ error: 'Too many wrong attempts. Request a new code.' });
  }

  let valid = false;
  if (rec.provider === 'twilio-verify') {
    valid = await checkTwilioVerify(target, code);
  } else {
    valid = timingSafeEqualHex(rec.codeHash, sha256(`${target}:${code}`));
  }

  if (!valid) {
    rec.attempts += 1;
    auditSecurity('OTP_FAILED', `${channel.toUpperCase()} wrong code (${rec.attempts}/5) for ${target}`, getClientIp(req));
    return res.status(400).json({ error: `Invalid code (${5 - rec.attempts} attempts left).` });
  }

  otpStore.delete(key);
  const verificationToken = crypto.randomBytes(32).toString('hex');
  verifiedTokens.set(verificationToken, { channel, target, purpose, expiresAt: Date.now() + VERIFY_TOKEN_TTL_MS });
  res.json({ ok: true, verificationToken });
});

app.post('/api/auth/signup', authLimiter, (req, res) => {
  const verificationToken = String(req.body.verificationToken || '').trim();
  const vt = verifiedTokens.get(verificationToken);
  if (!vt || vt.purpose !== 'signup' || Date.now() > vt.expiresAt) {
    return res.status(403).json({ error: 'Verification required. Please verify your email or phone with the 6-digit code first.' });
  }

  const name = String(req.body.name || '').trim().slice(0, 60);
  const username = String(req.body.username || '').trim().toLowerCase().replace(/[^a-z0-9._]/g, '').slice(0, 30);
  const password = String(req.body.password || '');

  if (name.length < 2) return res.status(400).json({ error: 'Name must be at least 2 characters.' });
  if (username.length < 3) return res.status(400).json({ error: 'Username must be at least 3 characters.' });
  if (password.length < MIN_PASSWORD_LENGTH) return res.status(400).json({ error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters.` });
  if (db.users.some(u => u.username === username)) return res.status(409).json({ error: 'Username already taken.' });

  const email = vt.channel === 'email' ? vt.target : '';
  const phone = vt.channel === 'phone' ? vt.target : '';
  if (email && db.users.some(u => normalizeEmail(u.email) === email)) return res.status(409).json({ error: 'Email already registered.' });
  if (phone && db.users.some(u => u.phone === phone)) return res.status(409).json({ error: 'Phone number already registered.' });

  verifiedTokens.delete(verificationToken); // Single-use token!

  const palette = ['#059669', '#0891b2', '#d97706', '#e11d48', '#2563eb'];
  const isOwn = email && email === OWNER_EMAIL;
  const user = {
    id: makeId('u'),
    email,
    phone,
    emailVerified: !!email,
    phoneVerified: !!phone,
    passwordHash: hashPassword(password),
    name,
    username,
    initials: name.split(/\s+/).map(w => w[0]).join('').slice(0, 2).toUpperCase() || 'ZM',
    color: palette[db.users.length % palette.length],
    avatarUrl: null,
    bio: '',
    website: '',
    pronouns: '',
    wallet: 0, // FRESH: ₹0 real balance!
    followers: [], // FRESH: 0 followers!
    following: [], // FRESH: 0 following!
    savedPosts: [],
    subscriptions: [],
    verified: isOwn,
    accountType: 'personal',
    isPrivate: false,
    creatorCategory: 'Lifestyle',
    subPrice: 99,
    upi: '',
    creatorBalance: 0, creatorPending: 0, creatorLifetime: 0, currentMonthEarned: 0,
    creatorEarningsByStream: { subscriptions: 0, gifts: 0, ads: 0, affiliate: 0, brandDeals: 0, bonuses: 0 },
    monthlyStatements: [],
    closeFriends: [], blocked: [], muted: [], followRequests: [], highlights: [], dmNote: '',
    prefs: defaultPrefs(),
    createdAt: Date.now()
  };

  db.users.unshift(user);
  const token = createSession(user.id);
  saveDbNow();
  auditSecurity('VERIFIED_SIGNUP', `@${username} via ${vt.channel} ${isOwn ? '(OWNER)' : ''}`, getClientIp(req));
  io.emit('directory:update', { ts: Date.now() });
  res.status(201).json({ token, user: privateUser(user) });
});

app.post('/api/auth/signin', authLimiter, (req, res) => {
  const ip = getClientIp(req);
  const raw = String(req.body.identifier || '').trim();
  const isPhoneLook = /^\+?\d[\d\s\-().]{6,}$/.test(raw);
  const id = isPhoneLook ? normalizePhone(raw) : normalizeEmail(raw);
  const password = String(req.body.password || '');
  const lockKey = `${ip}|${id}`;
  const attempt = loginAttempts.get(lockKey);

  if (attempt && attempt.lockedUntil > Date.now()) {
    return res.status(429).json({ error: `Too many failed attempts. Try again in ${Math.ceil((attempt.lockedUntil - Date.now()) / 60000)} min.` });
  }

  const user = db.users.find(u =>
    (u.email && normalizeEmail(u.email) === id) ||
    (u.phone && u.phone === id) ||
    u.username.toLowerCase() === id
  );
  if (!user || !verifyPassword(password, user.passwordHash)) {
    const count = (attempt ? attempt.count : 0) + 1;
    loginAttempts.set(lockKey, { count, lockedUntil: count >= 5 ? Date.now() + 5 * 60 * 1000 : 0 });
    auditSecurity('FAILED_LOGIN', `Attempt ${count} for "${id}"`, ip);
    return res.status(401).json({ error: 'Invalid email/phone/username or password.' });
  }

  loginAttempts.delete(lockKey);
  const token = createSession(user.id);
  saveDbNow();
  res.json({ token, user: privateUser(user) });
});

app.post('/api/auth/reset-password', authLimiter, (req, res) => {
  const verificationToken = String(req.body.verificationToken || '').trim();
  const vt = verifiedTokens.get(verificationToken);
  if (!vt || vt.purpose !== 'reset' || Date.now() > vt.expiresAt) {
    return res.status(403).json({ error: 'Verification code required to reset password.' });
  }
  const newPassword = String(req.body.newPassword || '');
  if (newPassword.length < MIN_PASSWORD_LENGTH) return res.status(400).json({ error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters.` });
  const user = db.users.find(u => (vt.channel === 'email' ? normalizeEmail(u.email) === vt.target : u.phone === vt.target));
  if (!user) return res.status(404).json({ error: 'Account not found.' });
  verifiedTokens.delete(verificationToken);
  user.passwordHash = hashPassword(newPassword);
  revokeAllUserSessions(user.id);
  saveDbNow();
  auditSecurity('PASSWORD_RESET', `@${user.username} via ${vt.channel}`, getClientIp(req));
  res.json({ ok: true });
});

app.post('/api/auth/signout', requireAuth, (req, res) => {
  delete db.sessions[req.token];
  saveDb();
  res.json({ ok: true });
});

// ============================================================================
// BOOTSTRAP (100% REAL DATA ONLY)
// ============================================================================
app.get('/api/bootstrap', requireAuth, (req, res) => {
  const me = req.user;
  const now = Date.now();
  const posts = db.posts
    .filter(p => {
      const author = db.users.find(u => u.id === p.authorId);
      if (!author) return false;
      if (p.archived) return p.authorId === me.id || isOwnerUser(me);
      if ((me.blocked || []).includes(p.authorId)) return false;
      return canViewAuthor(author, me);
    })
    .slice(0, 80)
    .map(p => formatPost(p, me))
    .filter(Boolean);

  // Real 24-hour Stories expiry!
  const stories = db.stories
    .filter(s => now - s.createdAt < STORY_TTL_MS)
    .filter(s => {
      const author = db.users.find(u => u.id === s.authorId);
      if (!canViewAuthor(author, me)) return false;
      if (s.closeFriendsOnly && s.authorId !== me.id && !(author.closeFriends || []).includes(me.id)) return false;
      return true;
    })
    .map(s => {
      const author = db.users.find(u => u.id === s.authorId);
      return { ...s, mediaUrl: safeMediaUrl(s.mediaUrl), author: publicUser(author), seen: (s.viewedBy || []).includes(me.id) };
    });

  const directory = db.users.map(u => ({
    ...publicUser(u),
    isFollowing: (me.following || []).includes(u.id),
    isRequested: (u.followRequests || []).includes(me.id),
    isSubscribed: (me.subscriptions || []).includes(u.id),
    online: getOnlineUserIds().includes(u.id)
  }));

  const payload = {
    user: privateUser(me),
    directory,
    onlineIds: getOnlineUserIds(),
    posts,
    stories,
    products: db.products.map(pr => ({ ...pr, mediaUrl: safeMediaUrl(pr.mediaUrl), author: publicUser(db.users.find(u => u.id === pr.authorId) || me) })),
    brandDeals: db.brandDeals,
    payoutConfig: db.payoutConfig,
    notifications: (db.notifications[me.id] || []).slice(0, 30)
  };
  if (isOwnerUser(me)) payload.owner = getOwnerSnapshot();
  res.json(payload);
});

// ============================================================================
// PROFILE, SETTINGS, UPLOAD, POSTS, STORIES, REELS, DMs
// ============================================================================
app.patch('/api/profile', requireAuth, (req, res) => {
  const me = req.user;
  if (req.body.name !== undefined) me.name = String(req.body.name).trim().slice(0, 60) || me.name;
  if (req.body.username !== undefined) {
    const u = String(req.body.username).trim().toLowerCase().replace(/[^a-z0-9._]/g, '').slice(0, 30);
    if (u.length >= 3 && u !== me.username) {
      if (db.users.some(x => x.username === u && x.id !== me.id)) return res.status(409).json({ error: 'Username taken.' });
      me.username = u;
    }
  }
  if (req.body.bio !== undefined) me.bio = String(req.body.bio).slice(0, 220);
  if (req.body.website !== undefined) me.website = String(req.body.website).slice(0, 120);
  if (req.body.pronouns !== undefined) me.pronouns = String(req.body.pronouns).slice(0, 30);
  if (req.body.dmNote !== undefined) me.dmNote = String(req.body.dmNote).slice(0, 48);
  if (req.body.avatarUrl !== undefined) me.avatarUrl = safeMediaUrl(req.body.avatarUrl);
  me.initials = me.name.split(/\s+/).map(w => w[0]).join('').slice(0, 2).toUpperCase() || 'ZM';
  saveDb();
  io.emit('directory:update', { ts: Date.now() });
  res.json({ user: privateUser(me) });
});

app.patch('/api/settings', requireAuth, (req, res) => {
  const me = req.user;
  if (['personal', 'creator', 'business'].includes(req.body.accountType)) me.accountType = req.body.accountType;
  if (typeof req.body.isPrivate === 'boolean') me.isPrivate = req.body.isPrivate;
  if (req.body.upi !== undefined) me.upi = String(req.body.upi).trim().slice(0, 60);
  if (req.body.subPrice !== undefined) me.subPrice = Math.max(49, Math.min(9999, Number(req.body.subPrice) || 99));
  if (req.body.creatorCategory !== undefined) me.creatorCategory = String(req.body.creatorCategory).slice(0, 30);
  if (req.body.prefs && typeof req.body.prefs === 'object') {
    const allowed = ['activityStatus', 'hideAllLikes', 'allowComments', 'notifLikes', 'notifComments', 'notifFollows', 'notifMessages', 'notifEarnings'];
    const clean = {};
    for (const k of allowed) if (req.body.prefs[k] !== undefined) clean[k] = req.body.prefs[k];
    me.prefs = { ...defaultPrefs(), ...(me.prefs || {}), ...clean };
  }
  saveDb();
  io.emit('directory:update', { ts: Date.now() });
  if (!isOwnerUser(me)) io.to('owner').emit('owner:update', getOwnerSnapshot());
  res.json({ user: privateUser(me) });
});

app.post('/api/settings/password', requireAuth, (req, res) => {
  const me = req.user;
  if (!verifyPassword(req.body.currentPassword || '', me.passwordHash)) return res.status(400).json({ error: 'Current password is incorrect.' });
  if (!req.body.newPassword || String(req.body.newPassword).length < MIN_PASSWORD_LENGTH) return res.status(400).json({ error: `New password must be at least ${MIN_PASSWORD_LENGTH} characters.` });
  me.passwordHash = hashPassword(req.body.newPassword);
  revokeAllUserSessions(me.id, req.token);
  saveDbNow();
  res.json({ ok: true });
});

app.post('/api/upload', requireAuth, uploadLimiter, upload.single('media'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Please choose an image or video file.' });
  const ext = path.extname(req.file.filename).toLowerCase();
  if (!hasValidMediaSignature(req.file.path, ext)) {
    try { fs.unlinkSync(req.file.path); } catch {}
    auditSecurity('BLOCKED_SPOOFED_UPLOAD', `@${req.user.username} invalid ${ext}`, getClientIp(req));
    return res.status(400).json({ error: 'Invalid or corrupted image/video file.' });
  }
  res.json({ url: `/uploads/${req.file.filename}`, mediaType: req.file.mimetype.startsWith('video/') ? 'video' : 'image' });
});

app.post('/api/posts', requireAuth, (req, res) => {
  const me = req.user;
  const type = ['post', 'reel', 'story'].includes(req.body.type) ? req.body.type : 'post';
  const mediaUrl = safeMediaUrl(req.body.mediaUrl);
  if (!mediaUrl) return res.status(400).json({ error: 'Please upload a real photo or video.' });
  const isPro = me.accountType !== 'personal';

  if (type === 'story') {
    const story = {
      id: makeId('s'), authorId: me.id, mediaUrl, mediaType: req.body.mediaType === 'video' ? 'video' : 'image',
      caption: String(req.body.caption || '').slice(0, 180), createdAt: Date.now(), viewedBy: [], closeFriendsOnly: !!req.body.closeFriendsOnly
    };
    db.stories.unshift(story);
    saveDb(); io.emit('feed:update', { ts: Date.now() });
    return res.status(201).json({ story });
  }

  const post = {
    id: makeId('post'), type, authorId: me.id, mediaUrl,
    mediaType: req.body.mediaType === 'video' ? 'video' : 'image',
    location: String(req.body.location || '').slice(0, 60),
    createdAt: Date.now(), caption: String(req.body.caption || '').slice(0, 600),
    likedBy: [], shares: 0,
    exclusive: isPro ? !!req.body.exclusive : false,
    paidPartnership: isPro ? (String(req.body.paidPartnership || '').trim().slice(0, 60) || null) : null,
    sponsored: false, productId: isPro ? (req.body.productId || null) : null,
    views: 0, adEarned: 0, pinned: !!req.body.pinned, archived: false,
    hideLikes: !!req.body.hideLikes, commentsOff: !!req.body.commentsOff, comments: []
  };
  db.posts.unshift(post);
  saveDb(); io.emit('feed:update', { ts: Date.now() });
  res.status(201).json({ post: formatPost(post, me) });
});

app.patch('/api/posts/:id', requireAuth, (req, res) => {
  const p = db.posts.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Post not found.' });
  if (p.authorId !== req.user.id && !isOwnerUser(req.user)) return res.status(403).json({ error: 'Not allowed.' });
  if (typeof req.body.pinned === 'boolean') p.pinned = req.body.pinned;
  if (typeof req.body.archived === 'boolean') { p.archived = req.body.archived; if (p.archived) p.pinned = false; }
  if (typeof req.body.hideLikes === 'boolean') p.hideLikes = req.body.hideLikes;
  if (typeof req.body.commentsOff === 'boolean') p.commentsOff = req.body.commentsOff;
  if (req.body.caption !== undefined) p.caption = String(req.body.caption).slice(0, 600);
  if (req.body.location !== undefined) p.location = String(req.body.location).slice(0, 60);
  saveDb(); io.emit('feed:update', { ts: Date.now() });
  res.json({ post: formatPost(p, req.user) });
});

app.delete('/api/posts/:id', requireAuth, (req, res) => {
  const p = db.posts.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Post not found.' });
  if (p.authorId !== req.user.id && !isOwnerUser(req.user)) return res.status(403).json({ error: 'Not allowed.' });
  db.posts = db.posts.filter(x => x.id !== p.id);
  saveDb(); io.emit('feed:update', { ts: Date.now() });
  res.json({ ok: true });
});

app.post('/api/posts/:id/like', requireAuth, (req, res) => {
  const p = db.posts.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Post not found.' });
  const idx = p.likedBy.indexOf(req.user.id);
  if (idx >= 0) p.likedBy.splice(idx, 1);
  else {
    p.likedBy.push(req.user.id);
    if (p.authorId !== req.user.id) addNotif(p.authorId, `@${req.user.username} liked your post.`);
  }
  saveDb(); io.emit('feed:update', { ts: Date.now() });
  res.json({ likes: p.likedBy.length, liked: idx < 0 });
});

app.post('/api/posts/:id/save', requireAuth, (req, res) => {
  const me = req.user;
  const i = me.savedPosts.indexOf(req.params.id);
  if (i >= 0) me.savedPosts.splice(i, 1); else me.savedPosts.push(req.params.id);
  saveDb(); res.json({ saved: i < 0 });
});

app.post('/api/posts/:id/comment', requireAuth, (req, res) => {
  const p = db.posts.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Post not found.' });
  if (p.commentsOff) return res.status(400).json({ error: 'Commenting is turned off.' });
  const text = String(req.body.text || '').trim().slice(0, 300);
  if (!text) return res.status(400).json({ error: 'Comment cannot be empty.' });
  const cm = { id: makeId('cm'), authorId: req.user.id, username: req.user.username, text, createdAt: Date.now() };
  p.comments.push(cm);
  if (p.authorId !== req.user.id) addNotif(p.authorId, `@${req.user.username} commented on your post.`);
  saveDb(); io.emit('feed:update', { ts: Date.now() });
  res.status(201).json({ comment: cm });
});

app.post('/api/posts/:id/view', requireAuth, (req, res) => {
  const p = db.posts.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Not found' });
  p.views += 1;
  saveDb(); res.json({ views: p.views });
});

app.post('/api/stories/:id/view', requireAuth, (req, res) => {
  const s = db.stories.find(x => x.id === req.params.id);
  if (s && !s.viewedBy.includes(req.user.id)) { s.viewedBy.push(req.user.id); saveDb(); }
  res.json({ ok: true });
});

app.post('/api/users/:id/follow', requireAuth, (req, res) => {
  const me = req.user;
  const target = db.users.find(u => u.id === req.params.id);
  if (!target || target.id === me.id) return res.status(404).json({ error: 'User not found.' });
  if (me.following.includes(target.id)) {
    me.following = me.following.filter(x => x !== target.id);
    target.followers = target.followers.filter(x => x !== me.id);
    saveDb(); io.emit('directory:update', { ts: Date.now() });
    return res.json({ status: 'unfollowed' });
  }
  if (target.isPrivate) {
    if (!target.followRequests.includes(me.id)) {
      target.followRequests.push(me.id);
      addNotif(target.id, `@${me.username} requested to follow you.`);
    }
    saveDb(); io.to(`user:${target.id}`).emit('user:refresh');
    return res.json({ status: 'requested' });
  }
  me.following.push(target.id); target.followers.push(me.id);
  addNotif(target.id, `@${me.username} started following you.`);
  saveDb(); io.emit('directory:update', { ts: Date.now() });
  res.json({ status: 'following' });
});

app.post('/api/follow-requests/:fromId', requireAuth, (req, res) => {
  const me = req.user;
  const fromUser = db.users.find(u => u.id === req.params.fromId);
  me.followRequests = me.followRequests.filter(id => id !== req.params.fromId);
  if (req.body.accept && fromUser) {
    if (!me.followers.includes(fromUser.id)) me.followers.push(fromUser.id);
    if (!fromUser.following.includes(me.id)) fromUser.following.push(me.id);
    addNotif(fromUser.id, `@${me.username} accepted your follow request.`);
  }
  saveDb(); io.emit('directory:update', { ts: Date.now() }); io.emit('feed:update', { ts: Date.now() });
  res.json({ user: privateUser(me) });
});

app.post('/api/users/:id/toggle-list', requireAuth, (req, res) => {
  const me = req.user;
  const field = ['blocked', 'muted', 'closeFriends'].includes(req.body.list) ? req.body.list : null;
  if (!field) return res.status(400).json({ error: 'Invalid list' });
  const i = me[field].indexOf(req.params.id);
  if (i >= 0) me[field].splice(i, 1); else me[field].push(req.params.id);
  saveDb(); res.json({ user: privateUser(me), added: i < 0 });
});

app.get('/api/messages/:peerId', requireAuth, (req, res) => {
  const me = req.user.id; const peer = req.params.peerId;
  res.json({ messages: db.messages.filter(m => (m.fromId === me && m.toId === peer) || (m.fromId === peer && m.toId === me)).slice(-150) });
});

app.post('/api/messages', requireAuth, dmLimiter, (req, res) => {
  const toId = req.body.toId;
  const text = String(req.body.text || '').trim().slice(0, 600);
  const peer = db.users.find(u => u.id === toId);
  if (!peer || !text) return res.status(400).json({ error: 'Valid recipient & message required.' });
  if ((peer.blocked || []).includes(req.user.id)) return res.status(403).json({ error: 'Cannot message this user.' });
  const msg = { id: makeId('m'), fromId: req.user.id, toId, text, createdAt: Date.now(), time: nowTime() };
  db.messages.push(msg);
  addNotif(toId, `New message from @${req.user.username}`);
  saveDb();
  io.to(`user:${toId}`).emit('dm:new', msg);
  io.to(`user:${req.user.id}`).emit('dm:new', msg);
  res.status(201).json({ message: msg });
});

// ============================================================================
// REAL PAYMENTS & MONETIZATION (NO FAKE MONEY)
// ============================================================================
app.post('/api/payments/razorpay-webhook', (req, res) => {
  if (!RAZORPAY_WEBHOOK_SECRET) return res.status(503).json({ error: 'Payment webhook not configured.' });
  const sig = req.headers['x-razorpay-signature'] || '';
  const expected = crypto.createHmac('sha256', RAZORPAY_WEBHOOK_SECRET).update(req.rawBody || '').digest('hex');
  if (!timingSafeEqualHex(sig, expected)) {
    auditSecurity('INVALID_WEBHOOK_SIG', 'Forged webhook blocked', getClientIp(req));
    return res.status(400).json({ error: 'Invalid signature.' });
  }
  const payment = req.body?.payload?.payment?.entity;
  if (req.body?.event === 'payment.captured' && payment?.id) {
    if (db.processedWebhookIds.includes(payment.id)) return res.json({ ok: true, duplicate: true });
    db.processedWebhookIds.push(payment.id);
    const user = db.users.find(u => u.id === payment.notes?.userId);
    const inr = Math.round((Number(payment.amount) || 0) / 100);
    if (user && inr > 0) {
      user.wallet += inr;
      pushLedger('Wallet Top-Up', `Razorpay #${payment.id} → @${user.username}`, inr, 0, 0);
      addNotif(user.id, `Payment verified! ₹${inr} added to your wallet.`);
      saveDbNow(); io.to(`user:${user.id}`).emit('user:refresh');
    }
  }
  res.json({ ok: true });
});

app.post('/api/users/:id/gift', requireAuth, (req, res) => {
  const target = db.users.find(u => u.id === req.params.id);
  const amount = Math.round(Number(req.body.amount) || 0);
  if (!target || !new Set([20, 50, 100, 250, 500, 1000]).has(amount)) return res.status(400).json({ error: 'Invalid gift.' });
  if (req.user.wallet < amount) return res.status(400).json({ error: 'Insufficient wallet balance.' });
  req.user.wallet -= amount;
  const oCut = amount * (db.rates.giftOwnerPct / 100), cCut = amount - oCut;
  db.ownerTotals.gifts += Math.round(oCut);
  if (target.accountType !== 'personal') {
    target.creatorBalance += Math.round(cCut); target.creatorLifetime += Math.round(cCut);
    target.currentMonthEarned += Math.round(cCut); target.creatorEarningsByStream.gifts += Math.round(cCut);
  }
  pushLedger('Gift / Tip', `@${req.user.username} → @${target.username}`, amount, oCut, cCut);
  addNotif(target.id, `@${req.user.username} sent you a ₹${amount} gift!`);
  saveDb(); io.to(`user:${target.id}`).emit('user:refresh');
  res.json({ user: privateUser(req.user) });
});

app.post('/api/users/:id/subscribe', requireAuth, (req, res) => {
  const target = db.users.find(u => u.id === req.params.id);
  if (!target || target.accountType === 'personal') return res.status(400).json({ error: 'Subscriptions not enabled for this user.' });
  if (req.user.subscriptions.includes(target.id)) return res.json({ user: privateUser(req.user) });
  const price = Math.max(49, Number(target.subPrice) || 99);
  if (req.user.wallet < price) return res.status(400).json({ error: 'Insufficient wallet balance.' });
  req.user.wallet -= price; req.user.subscriptions.push(target.id);
  const oCut = price * (db.rates.subscriptionOwnerPct / 100), cCut = price - oCut;
  db.ownerTotals.subscriptions += Math.round(oCut);
  target.creatorBalance += Math.round(cCut); target.creatorLifetime += Math.round(cCut);
  target.currentMonthEarned += Math.round(cCut); target.creatorEarningsByStream.subscriptions += Math.round(cCut);
  pushLedger('Subscription', `@${req.user.username} → @${target.username}`, price, oCut, cCut);
  saveDb(); io.to(`user:${target.id}`).emit('user:refresh'); io.emit('feed:update', { ts: Date.now() });
  res.json({ user: privateUser(req.user) });
});

app.post('/api/products', requireAuth, (req, res) => {
  if (req.user.accountType === 'personal') return res.status(403).json({ error: 'Professional account required.' });
  const mediaUrl = safeMediaUrl(req.body.mediaUrl);
  const pr = {
    id: makeId('p'), name: String(req.body.name || '').trim().slice(0, 80),
    seller: req.user.name, authorId: req.user.id, mediaUrl,
    price: Math.max(50, Math.min(500000, Number(req.body.price) || 499)),
    affiliatePct: Math.max(1, Math.min(50, Number(req.body.affiliatePct) || 10)),
    category: String(req.body.category || 'General').slice(0, 24), sales: 0
  };
  if (!pr.name) return res.status(400).json({ error: 'Product name required.' });
  db.products.unshift(pr); saveDb(); io.emit('feed:update', { ts: Date.now() });
  res.status(201).json({ product: pr });
});

app.post('/api/products/:id/buy', requireAuth, (req, res) => {
  const pr = db.products.find(x => x.id === req.params.id);
  if (!pr) return res.status(404).json({ error: 'Product not found.' });
  if (req.user.wallet < pr.price) return res.status(400).json({ error: 'Insufficient wallet balance.' });
  req.user.wallet -= pr.price; pr.sales += 1;
  const oCut = pr.price * (db.rates.shopOwnerPct / 100), aCut = pr.price * (pr.affiliatePct / 100);
  db.ownerTotals.shop += Math.round(oCut);
  const author = db.users.find(u => u.id === pr.authorId);
  if (author && author.accountType !== 'personal') {
    author.creatorBalance += Math.round(aCut); author.creatorLifetime += Math.round(aCut);
    author.currentMonthEarned += Math.round(aCut); author.creatorEarningsByStream.affiliate += Math.round(aCut);
    io.to(`user:${author.id}`).emit('user:refresh');
  }
  pushLedger('Shop Sale', pr.name, pr.price, oCut, aCut, pr.price - oCut - aCut);
  saveDb(); res.json({ user: privateUser(req.user) });
});

// ============================================================================
// OWNER-ONLY ADMIN (STRICTLY shahjahanb919@gmail.com + EMAIL VERIFIED!)
// ============================================================================
app.patch('/api/owner/rates', requireOwner, (req, res) => {
  ['subscriptionOwnerPct', 'giftOwnerPct', 'adOwnerPct', 'shopOwnerPct', 'brandDealOwnerPct'].forEach(k => {
    if (req.body[k] !== undefined) db.rates[k] = Math.max(1, Math.min(70, Number(req.body[k])));
  });
  auditSecurity('RATES_UPDATED', JSON.stringify(db.rates), getClientIp(req));
  saveDb(); io.to('owner').emit('owner:update', getOwnerSnapshot());
  res.json({ owner: getOwnerSnapshot() });
});
app.patch('/api/owner/payout-config', requireOwner, (req, res) => {
  if (req.body.payoutDay !== undefined) db.payoutConfig.payoutDay = Math.max(1, Math.min(28, Number(req.body.payoutDay)));
  if (req.body.minThreshold !== undefined) db.payoutConfig.minThreshold = Math.max(100, Number(req.body.minThreshold));
  saveDb(); io.to('owner').emit('owner:update', getOwnerSnapshot());
  res.json({ owner: getOwnerSnapshot() });
});
app.post('/api/owner/settle-month', requireOwner, (req, res) => {
  const cfg = db.payoutConfig; let count = 0, total = 0;
  db.users.forEach(u => {
    if (u.accountType !== 'personal' && u.currentMonthEarned >= cfg.minThreshold) {
      const s = u.currentMonthEarned; const es = u.creatorEarningsByStream;
      u.monthlyStatements.unshift({ month: cfg.cycleMonth, total: s, ads: es.ads, subs: es.subscriptions, gifts: es.gifts, shop: es.affiliate, deals: es.brandDeals, status: 'paid', paidOn: cfg.nextPayoutDate });
      db.payouts.unshift({ id: makeId('po'), userId: u.id, creator: u.username, upi: u.upi || '', amount: s, status: 'paid', time: cfg.nextPayoutDate, type: 'Monthly Cycle' });
      total += s; count++; u.currentMonthEarned = 0; u.creatorBalance = Math.max(0, u.creatorBalance - s);
      u.creatorEarningsByStream = { subscriptions: 0, gifts: 0, ads: 0, affiliate: 0, brandDeals: 0, bonuses: 0 };
      io.to(`user:${u.id}`).emit('user:refresh');
    }
  });
  if (!count) return res.status(400).json({ error: `No creators reached ₹${cfg.minThreshold} yet.` });
  saveDbNow(); io.to('owner').emit('owner:update', getOwnerSnapshot());
  res.json({ settledCount: count, total, owner: getOwnerSnapshot() });
});
app.post('/api/owner/users/:id/verify', requireOwner, (req, res) => {
  const u = db.users.find(x => x.id === req.params.id);
  if (!u) return res.status(404).json({ error: 'User not found.' });
  u.verified = !u.verified; saveDb(); io.emit('directory:update', { ts: Date.now() });
  res.json({ owner: getOwnerSnapshot() });
});
app.post('/api/owner/wallet', requireOwner, (req, res) => {
  const target = db.users.find(u => u.id === req.body.userId || u.username === req.body.username);
  if (!target) return res.status(404).json({ error: 'User not found.' });
  const amt = Math.max(1, Math.min(100000, Math.round(Number(req.body.amount) || 0)));
  target.wallet += amt; saveDb(); io.to(`user:${target.id}`).emit('user:refresh');
  auditSecurity('OWNER_WALLET_CREDIT', `₹${amt} → @${target.username}`, getClientIp(req));
  res.json({ owner: getOwnerSnapshot() });
});

app.post('/api/owner/deals', requireOwner, (req, res) => {
  const deal = {
    id: makeId('deal'),
    brand: String(req.body.brand || '').trim().slice(0, 60),
    title: String(req.body.title || '').trim().slice(0, 80),
    payout: Math.max(500, Math.min(500000, Number(req.body.payout) || 5000)),
    category: String(req.body.category || 'General').slice(0, 24),
    status: 'open', applicantId: null, applicant: null
  };
  if (!deal.brand || !deal.title) return res.status(400).json({ error: 'Brand and title required.' });
  db.brandDeals.unshift(deal);
  saveDb(); io.emit('feed:update', { ts: Date.now() }); io.to('owner').emit('owner:update', getOwnerSnapshot());
  res.status(201).json({ deal, owner: getOwnerSnapshot() });
});

app.post('/api/owner/payouts/:id', requireOwner, (req, res) => {
  const po = db.payouts.find(x => x.id === req.params.id);
  if (!po) return res.status(404).json({ error: 'Payout not found.' });
  po.status = req.body.status === 'paid' ? 'paid' : 'rejected';
  saveDb(); io.to('owner').emit('owner:update', getOwnerSnapshot());
  res.json({ owner: getOwnerSnapshot() });
});

app.delete('/api/account', requireAuth, (req, res) => {
  const me = req.user;
  if (isOwnerUser(me)) return res.status(400).json({ error: 'Owner account cannot be deleted from here.' });
  const uid = me.id;
  db.users = db.users.filter(u => u.id !== uid);
  db.posts = db.posts.filter(p => p.authorId !== uid);
  db.stories = db.stories.filter(s => s.authorId !== uid);
  db.products = db.products.filter(pr => pr.authorId !== uid);
  db.messages = db.messages.filter(m => m.fromId !== uid && m.toId !== uid);
  delete db.notifications[uid];
  revokeAllUserSessions(uid);
  saveDbNow();
  auditSecurity('ACCOUNT_DELETED', `@${me.username}`, getClientIp(req));
  io.emit('directory:update', { ts: Date.now() });
  io.emit('feed:update', { ts: Date.now() });
  res.json({ ok: true });
});

app.get('/api/export', requireAuth, (req, res) => {
  const me = req.user;
  res.json({
    exportedAt: new Date().toISOString(),
    account: privateUser(me),
    posts: db.posts.filter(p => p.authorId === me.id),
    stories: db.stories.filter(s => s.authorId === me.id)
  });
});

app.get('/', (_, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((req, res, next) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/uploads/')) return next();
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});
app.use((err, req, res, _next) => {
  const status = err.status || (err.type === 'entity.too.large' ? 413 : 400);
  if (req.path.startsWith('/api/')) return res.status(status).json({ error: err.message || 'Request failed.' });
  res.status(status).send('Bad Request');
});

process.on('uncaughtException', (e) => { console.error('Uncaught:', e.message); });
process.on('unhandledRejection', (r) => { console.error('Unhandled:', r); });
const shutdown = () => { saveDbNow(); server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 2500).unref(); };
process.on('SIGTERM', shutdown); process.on('SIGINT', shutdown);

server.listen(PORT, '0.0.0.0', () => {
  console.log(`ZingMint Fresh Real-Time Server on http://localhost:${PORT} | Email OTP: ${isEmailOtpConfigured()?'ON':'NOT CONFIGURED'} | SMS OTP: ${isSmsOtpConfigured()?'ON':'NOT CONFIGURED'}`);
});
