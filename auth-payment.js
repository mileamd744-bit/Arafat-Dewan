// auth-payment.js
// লগইন + অটো পেমেন্ট (UddoktaPay) মডিউল। Node.js 18+ লাগবে।
//
// ব্যবহার (আপনার server.js এ):
//   const mongoose = require('mongoose');
//   await mongoose.connect(process.env.MONGODB_URI);
//   app.use(express.json());
//   app.use(require('./auth-payment'));

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');

const {
  JWT_SECRET,
  UDDOKTAPAY_API_KEY,
  UDDOKTAPAY_BASE_URL, // যেমন https://pay.your-domain.com (টেস্টে https://sandbox.uddoktapay.com)
  SITE_URL,            // যেমন https://cudytopup1.onrender.com
} = process.env;

if (!JWT_SECRET || !UDDOKTAPAY_API_KEY || !UDDOKTAPAY_BASE_URL || !SITE_URL) {
  throw new Error('JWT_SECRET, UDDOKTAPAY_API_KEY, UDDOKTAPAY_BASE_URL, SITE_URL এনভায়রনমেন্টে সেট করুন');
}

/* ---------- মডেল ---------- */
const User = mongoose.model('User', new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 60 },
  phone: { type: String, required: true, unique: true },
  passwordHash: { type: String, required: true },
  balance: { type: Number, default: 0, min: 0 },
}, { timestamps: true }));

const Payment = mongoose.model('Payment', new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  amount: { type: Number, required: true },
  invoiceId: { type: String, unique: true, sparse: true },
  trxId: { type: String, unique: true, sparse: true }, // একই TrxID দুইবার ব্যবহার ঠেকায়
  status: { type: String, enum: ['pending', 'completed', 'failed'], default: 'pending' },
}, { timestamps: true }));

/* ---------- হেল্পার ---------- */
const router = express.Router();
const isPhone = (p) => /^01[3-9]\d{8}$/.test(p); // বাংলাদেশি নম্বর

const sign = (user) =>
  jwt.sign({ uid: user._id.toString() }, JWT_SECRET, { expiresIn: '7d' });

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'লগইন করুন' });
  try {
    req.uid = jwt.verify(token, JWT_SECRET).uid;
    next();
  } catch {
    res.status(401).json({ error: 'সেশন শেষ, আবার লগইন করুন' });
  }
}

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20, standardHeaders: true });

/* ---------- লগইন / রেজিস্ট্রেশন ---------- */
router.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const { name, phone, password } = req.body || {};
    if (!name || !isPhone(phone)) return res.status(400).json({ error: 'নাম আর সঠিক ফোন নম্বর দিন' });
    if (typeof password !== 'string' || password.length < 6)
      return res.status(400).json({ error: 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষর' });

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({ name, phone, passwordHash });
    res.json({ token: sign(user), user: { name: user.name, phone: user.phone, balance: user.balance } });
  } catch (e) {
    if (e.code === 11000) return res.status(409).json({ error: 'এই নম্বর আগে থেকেই আছে' });
    console.error(e);
    res.status(500).json({ error: 'সার্ভারে সমস্যা' });
  }
});

router.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { phone, password } = req.body || {};
    const user = await User.findOne({ phone: String(phone || '') });
    const ok = user && (await bcrypt.compare(String(password || ''), user.passwordHash));
    if (!ok) return res.status(401).json({ error: 'নম্বর বা পাসওয়ার্ড ভুল' });
    res.json({ token: sign(user), user: { name: user.name, phone: user.phone, balance: user.balance } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'সার্ভারে সমস্যা' });
  }
});

router.get('/api/me', auth, async (req, res) => {
  const user = await User.findById(req.uid).select('name phone balance');
  if (!user) return res.status(401).json({ error: 'ইউজার পাওয়া যায়নি' });
  res.json(user);
});

/* ---------- অটো পেমেন্ট (Add Money) ---------- */
const upFetch = (path, body) =>
  fetch(`${UDDOKTAPAY_BASE_URL.replace(/\/$/, '')}${path}`, {
    method: 'POST',
    headers: {
      'RT-UDDOKTAPAY-API-KEY': UDDOKTAPAY_API_KEY,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(body),
  }).then((r) => r.json());

// ১) ইউজার টাকা যোগ করতে চায় -> পেমেন্ট লিংক তৈরি
router.post('/api/wallet/add', auth, async (req, res) => {
  try {
    const amount = Number(req.body?.amount);
    if (!Number.isFinite(amount) || amount < 10 || amount > 50000)
      return res.status(400).json({ error: 'পরিমাণ ১০ থেকে ৫০,০০০ টাকার মধ্যে দিন' });

    const user = await User.findById(req.uid);
    if (!user) return res.status(401).json({ error: 'লগইন করুন' });

    const payment = await Payment.create({ userId: user._id, amount });

    const data = await upFetch('/api/checkout-v2', {
      full_name: user.name,
      email: `${user.phone}@users.local`,
      amount: String(amount),
      metadata: { payment_id: payment._id.toString() },
      redirect_url: `${SITE_URL}/api/wallet/verify`,
      cancel_url: `${SITE_URL}/#add-money`,
      webhook_url: `${SITE_URL}/api/wallet/webhook`,
    });

    if (!data.payment_url) {
      await Payment.findByIdAndUpdate(payment._id, { status: 'failed' });
      return res.status(502).json({ error: 'পেমেন্ট গেটওয়ে চালু করা যায়নি' });
    }
    res.json({ payment_url: data.payment_url });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'সার্ভারে সমস্যা' });
  }
});

// ২) গেটওয়ের কাছে জিজ্ঞেস করে পেমেন্ট সত্যি হয়েছে কিনা দেখে ব্যালেন্সে যোগ করে
async function verifyAndCredit(invoiceId) {
  if (!invoiceId || typeof invoiceId !== 'string') return { ok: false };

  const v = await upFetch('/api/verify-payment', { invoice_id: invoiceId });
  if (!v || String(v.status).toUpperCase() !== 'COMPLETED') return { ok: false };

  const paymentId = v.metadata?.payment_id;
  if (!mongoose.isValidObjectId(paymentId)) return { ok: false };

  // একবারই ক্রেডিট হবে: pending -> completed (atomic)
  const payment = await Payment.findOneAndUpdate(
    { _id: paymentId, status: 'pending', amount: Number(v.amount) },
    { status: 'completed', invoiceId, trxId: v.transaction_id || undefined },
    { new: true }
  );
  if (!payment) return { ok: true, already: true }; // আগেই হয়ে গেছে বা অমিল

  await User.updateOne({ _id: payment.userId }, { $inc: { balance: payment.amount } });
  return { ok: true };
}

// পেমেন্ট শেষে ইউজার এখানে ফিরে আসে
router.get('/api/wallet/verify', async (req, res) => {
  try {
    const r = await verifyAndCredit(req.query.invoice_id);
    res.redirect(`${SITE_URL}/#add-money?status=${r.ok ? 'success' : 'failed'}`);
  } catch (e) {
    console.error(e);
    res.redirect(`${SITE_URL}/#add-money?status=failed`);
  }
});

// গেটওয়ে সরাসরি সার্ভারে খবর পাঠায় (ইউজার ব্রাউজার বন্ধ করে দিলেও টাকা যোগ হবে)
router.post('/api/wallet/webhook', async (req, res) => {
  try {
    if (req.headers['rt-uddoktapay-api-key'] !== UDDOKTAPAY_API_KEY) return res.sendStatus(401);
    await verifyAndCredit(req.body?.invoice_id);
    res.sendStatus(200);
  } catch (e) {
    console.error(e);
    res.sendStatus(500);
  }
});

module.exports = router;
