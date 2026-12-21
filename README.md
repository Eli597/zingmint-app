# ZingMint — Fresh Day-1 Real-Time Social App (Verified OTP Only)

- **100% Fresh Start:** 0 fake users, 0 fake posts, 0 fake stories, 0 fake followers, 0 fake likes, 0 fake wallet balance.
- **Mandatory 6-Digit OTP Verification:**
  - **Email OTP (FREE):** Use **Brevo Free** (300 emails/day, $0) OR **Resend Free** (3,000 emails/month, 100/day, $0) OR **Gmail App Password** via SMTP.
  - **Global Phone SMS OTP (E.164, all countries):** Wired for **Twilio Verify** or **Twilio Programmable SMS**. *(Note: Global SMS OTP is not unlimited free anywhere — telecom carriers charge per SMS; e.g. Firebase Phone Auth requires Blaze billing with only 10 free SMS/day.)*
  - No account can be created or password reset without entering a real verified 6-digit code.
- **Real Media Only:** Photo/Video upload posts, Reels, and 24-hour Stories (magic-byte verified!).
- **Instagram Features:** Pin to Top, Hide Likes, Turn Off Comments, Archive/Restore, Close Friends green-ring Stories, Mute/Block, Private/Public + Follow Requests, DM Notes, Live Socket.IO DMs + Typing Indicator + Online Dots, Personal/Creator/Business accounts, Monthly Income & Payout Cycle.
- **Security Hardened:** Helmet headers, CSP, rate limits, 5-attempt lockout, salted `scrypt` passwords (8+ chars), session expiry & revocation, Razorpay HMAC-SHA256 webhook, server-verified Owner Admin (`shahjahanb919@gmail.com`), and live Security Audit Log.

See `.env.example` for environment variable setup on Render / Railway / Koyeb.
