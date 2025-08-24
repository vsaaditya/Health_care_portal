
require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const nodemailer = require('nodemailer');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// --- basic middleware ---
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// --- sessions ---
app.use(
  session({
    secret: process.env.SESSION_SECRET || 'dev_secret_change_me',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
    },
  })
);

// Serve static assets (login, signup, otp pages, css, images)
app.use(express.static(path.join(__dirname, 'public')));

// --- simple file-based user store ---
const USERS_FILE = path.join(__dirname, 'data', 'users.json');
if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, '[]', 'utf8');

function readUsers() {
  const raw = fs.readFileSync(USERS_FILE, 'utf8');
  try { return JSON.parse(raw); } catch { return []; }
}
function writeUsers(users) {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), 'utf8');
}
function findUserByEmail(email) {
  return readUsers().find(u => u.email.toLowerCase() === email.toLowerCase());
}

// --- OTP store (in-memory). For production, use Redis/DB. ---
const pendingOTPs = new Map(); // email -> { otpHash, expiresAt, userDraft }

// --- Mailer setup ---
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: false, // true for 465, false for other ports
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

async function sendOTPEmail(to, otp) {
  const from = process.env.FROM_EMAIL || 'no-reply@example.com';
  const info = await transporter.sendMail({
    from,
    to,
    subject: 'Your OTP Code',
    text: `Your OTP is: ${otp}. It will expire in 10 minutes.`,
    html: `<p>Your OTP is: <b>${otp}</b></p><p>It will expire in 10 minutes.</p>`,
  });
  return info;
}

// --- helpers ---
function generateOTP() {
  // 6-digit numeric
  return String(Math.floor(100000 + Math.random() * 900000));
}
function hash(value) {
  return bcrypt.hashSync(value, 10);
}
function compare(value, hashed) {
  return bcrypt.compareSync(value, hashed);
}

// --- auth middleware ---
function requireAuth(req, res, next) {
  if (req.session && req.session.user) return next();
  return res.redirect('/?msg=login_required');
}

// --- routes ---
app.get('/', (req, res) => {
  // Serve the login/signup UI
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/otp', (req, res) => {
  // OTP page
  res.sendFile(path.join(__dirname, 'public', 'otp.html'));
});

app.get('/dashboard', requireAuth, (req, res) => {
  // Serve the protected dashboard (your uploaded file)
  res.sendFile(path.join(__dirname, 'dashboard.html'));
});

app.get('/api/me', (req, res) => {
  res.json({
    authenticated: Boolean(req.session.user),
    user: req.session.user || null,
  });
});

// --- Sign Up (Step 1): collect details and send OTP ---
app.post('/api/signup/start', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ ok: false, error: 'Missing fields' });
    }

    // check if already registered
    const existing = findUserByEmail(email);
    if (existing) {
      return res.status(409).json({ ok: false, error: 'Email already registered. Please sign in.' });
    }

    // prepare user draft
    const userDraft = {
      name,
      email,
      passwordHash: hash(password),
      verified: false,
      createdAt: new Date().toISOString(),
    };

    // generate + hash otp, save to pending map with expiry
    const otp = generateOTP();
    const otpHash = hash(otp);
    const expiresAt = Date.now() + 10 * 60 * 1000; // 10 minutes

    pendingOTPs.set(email.toLowerCase(), { otpHash, expiresAt, userDraft });

    // send email
    try {
      await sendOTPEmail(email, otp);
    } catch (e) {
      console.error('Failed to send email via transporter. OTP is shown in server logs for testing.');
      console.log('DEV OTP for', email, 'is:', otp);
    }

    return res.json({ ok: true, email });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ ok: false, error: 'Server error' });
  }
});

// --- Sign Up (Step 2): verify OTP ---
app.post('/api/signup/verify', (req, res) => {
  const { email, otp } = req.body;
  if (!email || !otp) {
    return res.status(400).json({ ok: false, error: 'Missing fields' });
  }
  const record = pendingOTPs.get(email.toLowerCase());
  if (!record) {
    return res.status(400).json({ ok: false, error: 'No OTP pending for this email' });
  }
  if (Date.now() > record.expiresAt) {
    pendingOTPs.delete(email.toLowerCase());
    return res.status(400).json({ ok: false, error: 'OTP expired' });
  }
  const isMatch = compare(String(otp), record.otpHash);
  if (!isMatch) {
    return res.status(401).json({ ok: false, error: 'Invalid OTP' });
  }

  // create user
  const users = readUsers();
  users.push({
    ...record.userDraft,
    verified: true,
    verifiedAt: new Date().toISOString(),
  });
  writeUsers(users);

  // clear pending
  pendingOTPs.delete(email.toLowerCase());

  // create session
  req.session.user = { email, name: record.userDraft.name };
  return res.json({ ok: true });
});

// --- Sign In ---
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ ok: false, error: 'Missing fields' });
  }
  const user = findUserByEmail(email);
  if (!user) {
    return res.status(401).json({ ok: false, error: 'Invalid credentials' });
  }
  if (!user.verified) {
    return res.status(403).json({ ok: false, error: 'Account not verified. Please complete OTP.' });
  }
  const isMatch = compare(password, user.passwordHash);
  if (!isMatch) {
    return res.status(401).json({ ok: false, error: 'Invalid credentials' });
  }
  req.session.user = { email: user.email, name: user.name };
  return res.json({ ok: true });
});

// --- Sign Out ---
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
