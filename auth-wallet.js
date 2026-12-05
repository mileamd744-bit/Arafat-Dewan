// auth-wallet.js
// ফ্রি ভার্সন: ইমেইল-পাসওয়ার্ড + Google লগইন + ওয়ালেট + ম্যানুয়াল ডিপোজিট (ইউজার TrxID দেয়, অ্যাডমিন Approve করে)
// কোনো পেমেন্ট গেটওয়ে লাগে না।
//
// ব্যবহার (আপনার server.js এ):
//   require('mongoose').connect(process.env.MONGODB_URI);
//   app.use(express.json());
//   app.use(require('./auth-wallet'));

const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');

const { JWT_SECRET, ADMIN_KEY, SMS_SECRET = '', BKASH_NUMBER = '', NAGAD_NUMBER = '' } = process.env;

// Google Client ID: Render-এ নাম GOOGLE_CLIENT_ID বা GOOGLE-ID যেটাই দিন, চলবে
// আসল ID না থাকলে (যেমন শুধু 'FF' লেখা) Google বাটন নিজে থেকেই লুকানো থাকবে
const RAW_GID = (process.env.GOOGLE_CLIENT_ID || process.env['GOOGLE-ID'] || '').trim();
const GOOGLE_CLIENT_ID = RAW_GID.endsWith('.apps.googleusercontent.com') ? RAW_GID : '';
const gClient = GOOGLE_CLIENT_ID ? new OAuth2Client(GOOGLE_CLIENT_ID) : null;

if (!JWT_SECRET || !ADMIN_KEY) {
  throw new Error('JWT_SECRET আর ADMIN_KEY এনভায়রনমেন্টে সেট করুন');
}

/* ---------- মডেল ---------- */
const User = mongoose.model('User', new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  name: { type: String, default: '', trim: true, maxlength: 60 },
  passwordHash: { type: String, default: '' },   // শুধু Google দিয়ে ঢুকলে ফাঁকা থাকে
  googleId: { type: String, unique: true, sparse: true },
  balance: { type: Number, default: 0, min: 0 },
}, { timestamps: true }));

const Deposit = mongoose.model('Deposit', new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  amount: { type: Number, required: true },
  method: { type: String, enum: ['bkash', 'nagad', 'rocket'], required: true },
  trxId: { type: String, required: true, unique: true }, // একই TrxID দুইবার নয়
  status: { type: String, enum: ['pending', 'approved', 'rejected'], default: 'pending', index: true },
}, { timestamps: true }));

// ফোনে আসা "টাকা পেয়েছেন" SMS (SMS Forwarder থেকে আসে)
const SmsPayment = mongoose.model('SmsPayment', new mongoose.Schema({
  trxId: { type: String, required: true, unique: true },
  amount: { type: Number, required: true },
  method: { type: String, default: '' },
  sender: { type: String, default: '' },
  raw: { type: String, default: '' },
  claimed: { type: Boolean, default: false },
}, { timestamps: true }));

/* ---------- হেল্পার ---------- */
const router = express.Router();
const sign = (u) => jwt.sign({ uid: u._id.toString() }, JWT_SECRET, { expiresIn: '7d' });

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

function adminOnly(req, res, next) {
  const given = Buffer.from(String(req.headers['x-admin-key'] || ''));
  const real = Buffer.from(ADMIN_KEY);
  if (given.length !== real.length || !crypto.timingSafeEqual(given, real))
    return res.status(401).json({ error: 'অ্যাডমিন কী ভুল' });
  next();
}

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20, standardHeaders: true });

/* ---------- ইমেইল + পাসওয়ার্ড লগইন ---------- */
const isEmail = (e) => typeof e === 'string' && e.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const publicUser = (u) => ({ name: u.name, email: u.email, balance: u.balance });

router.post('/api/auth/register', limiter, async (req, res) => {
  try {
    const { name, email, password } = req.body || {};
    const mail = String(email || '').trim().toLowerCase();
    if (!isEmail(mail)) return res.status(400).json({ error: 'সঠিক ইমেইল দিন' });
    if (!name || String(name).trim().length < 2) return res.status(400).json({ error: 'আপনার নাম দিন' });
    if (typeof password !== 'string' || password.length < 6 || password.length > 72)
      return res.status(400).json({ error: 'পাসওয়ার্ড ৬ থেকে ৭২ অক্ষরের মধ্যে দিন' });

    const user = await User.create({
      email: mail,
      name: String(name).trim().slice(0, 60),
      passwordHash: await bcrypt.hash(password, 10),
    });
    res.json({ token: sign(user), user: publicUser(user) });
  } catch (e) {
    if (e.code === 11000) return res.status(409).json({ error: 'এই ইমেইল আগে থেকেই আছে, লগইন করুন' });
    console.error(e);
    res.status(500).json({ error: 'সার্ভারে সমস্যা' });
  }
});

router.post('/api/auth/login', limiter, async (req, res) => {
  try {
    const { email, password } = req.body || {};
    const user = await User.findOne({ email: String(email || '').trim().toLowerCase() });
    if (user && !user.passwordHash)
      return res.status(400).json({ error: 'এই অ্যাকাউন্ট Google দিয়ে খোলা, Google বাটন দিয়ে লগইন করুন' });
    const ok = user && (await bcrypt.compare(String(password || ''), user.passwordHash));
    if (!ok) return res.status(401).json({ error: 'ইমেইল বা পাসওয়ার্ড ভুল' });
    res.json({ token: sign(user), user: publicUser(user) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'সার্ভারে সমস্যা' });
  }
});

// Google বাটনের জন্য Client ID (ফাঁকা হলে বাটন দেখানো হবে না)
router.get('/api/auth/config', (req, res) => {
  res.json({ googleClientId: GOOGLE_CLIENT_ID });
});

router.post('/api/auth/google', limiter, async (req, res) => {
  try {
    if (!gClient) return res.status(400).json({ error: 'Google লগইন এখনো চালু করা হয়নি' });
    const idToken = String(req.body?.credential || '');
    if (!idToken) return res.status(400).json({ error: 'ভুল অনুরোধ' });

    // Google-কে জিজ্ঞেস করে যাচাই: টোকেন আসল কিনা আর আমাদের সাইটের জন্য কিনা
    const ticket = await gClient.verifyIdToken({ idToken, audience: GOOGLE_CLIENT_ID });
    const p = ticket.getPayload();
    if (!p || !p.sub || !p.email || !p.email_verified)
      return res.status(401).json({ error: 'Google অ্যাকাউন্ট যাচাই হয়নি' });

    const mail = p.email.toLowerCase();
    let user = await User.findOne({ googleId: p.sub });
    if (!user) {
      // একই ইমেইলে আগে পাসওয়ার্ড অ্যাকাউন্ট থাকলে সেটার সাথেই জুড়ে দেওয়া হয় (ব্যালেন্স আলাদা হয় না)
      user = await User.findOne({ email: mail });
      if (user) { user.googleId = p.sub; if (!user.name) user.name = p.name || ''; await user.save(); }
      else user = await User.create({ email: mail, name: (p.name || '').slice(0, 60), googleId: p.sub });
    }
    res.json({ token: sign(user), user: publicUser(user) });
  } catch (e) {
    console.error('google login error:', e.message);
    res.status(401).json({ error: 'Google লগইন ব্যর্থ হয়েছে, আবার চেষ্টা করুন' });
  }
});

router.get('/api/me', auth, async (req, res) => {
  const user = await User.findById(req.uid);
  if (!user) return res.status(401).json({ error: 'ইউজার পাওয়া যায়নি' });
  res.json(publicUser(user));
});

/* ---------- SMS থেকে অটো যাচাই ---------- */
// SMS পড়ে মাধ্যম, টাকার অংক আর TrxID বের করে। চেনা না গেলে null দেয় (ইগনোর)।
function parseSms(from, text) {
  const f = String(from || '').toLowerCase();
  const t = String(text || '').replace(/\s+/g, ' ').trim();

  let method = '';
  if (/bkash/.test(f)) method = 'bkash';
  else if (/nagad/.test(f)) method = 'nagad';
  else if (/rocket|16216/.test(f)) method = 'rocket';
  if (!method) return null;                                   // অচেনা প্রেরক

  if (!/received|cash\s?in|পেয়েছেন/i.test(t)) return null;      // "টাকা এসেছে" ধরনের SMS নয়
  if (/you have sent|sent tk|payment to|cash\s?out|send money to|পাঠিয়েছেন/i.test(t)) return null;

  const a = t.match(/(?:Tk\.?|BDT|৳)\s*([\d,]+(?:\.\d{1,2})?)/i);
  const x = t.match(/(?:TrxID|TxnID|Trx\s?ID|Txn\s?ID|Transaction\s?ID)\s*[:\-]?\s*([A-Z0-9]{6,20})/i);
  if (!a || !x) return null;

  const amount = Number(a[1].replace(/,/g, ''));
  if (!Number.isFinite(amount) || amount <= 0) return null;
  return { method, amount, trxId: x[1].toUpperCase() };
}

// ডিপোজিটের TrxID+টাকা SMS-এর সাথে মিললে নিজে Approve করে ব্যালেন্স বাড়ায়। একবারই হয়।
async function tryMatch(trxId) {
  const sms = await SmsPayment.findOne({ trxId, claimed: false });
  const dep = await Deposit.findOne({ trxId, status: 'pending' });
  if (!sms || !dep) return false;
  if (Math.abs(sms.amount - dep.amount) > 0.001) return false; // টাকার অংক না মিললে অ্যাডমিন দেখবে

  const claimedSms = await SmsPayment.findOneAndUpdate({ _id: sms._id, claimed: false }, { claimed: true });
  if (!claimedSms) return false;
  const approved = await Deposit.findOneAndUpdate({ _id: dep._id, status: 'pending' }, { status: 'approved' });
  if (!approved) { await SmsPayment.updateOne({ _id: sms._id }, { claimed: false }); return false; }

  await User.updateOne({ _id: dep.userId }, { $inc: { balance: dep.amount } });
  return true;
}

/* ---------- ইউজার: টাকা যোগ করার অনুরোধ ---------- */
// কোন নম্বরে টাকা পাঠাতে হবে (Add Money পেজে দেখানোর জন্য)
router.get('/api/wallet/info', (req, res) => {
  res.json({ bkash: BKASH_NUMBER, nagad: NAGAD_NUMBER });
});

router.post('/api/wallet/deposit', auth, limiter, async (req, res) => {
  try {
    const amount = Number(req.body?.amount);
    const method = String(req.body?.method || '').toLowerCase();
    const trxId = String(req.body?.trxId || '').trim().toUpperCase();

    if (!Number.isFinite(amount) || amount < 10 || amount > 50000)
      return res.status(400).json({ error: 'পরিমাণ ১০ থেকে ৫০,০০০ টাকার মধ্যে দিন' });
    if (!['bkash', 'nagad', 'rocket'].includes(method))
      return res.status(400).json({ error: 'পেমেন্ট মাধ্যম বেছে নিন' });
    if (!/^[A-Z0-9]{6,20}$/.test(trxId))
      return res.status(400).json({ error: 'সঠিক Transaction ID দিন' });

    const pending = await Deposit.countDocuments({ userId: req.uid, status: 'pending' });
    if (pending >= 5) return res.status(429).json({ error: 'আগের অনুরোধগুলো Approve হওয়া পর্যন্ত অপেক্ষা করুন' });

    await Deposit.create({ userId: req.uid, amount, method, trxId });
    const approved = await tryMatch(trxId); // SMS আগেই এসে থাকলে এখনই যোগ হয়ে যাবে
    res.json({
      ok: true,
      approved,
      message: approved ? 'টাকা ব্যালেন্সে যোগ হয়েছে' : 'অনুরোধ জমা হয়েছে, যাচাই শেষে ব্যালেন্সে যোগ হবে',
    });
  } catch (e) {
    if (e.code === 11000) return res.status(409).json({ error: 'এই Transaction ID আগেই জমা দেওয়া হয়েছে' });
    console.error(e);
    res.status(500).json({ error: 'সার্ভারে সমস্যা' });
  }
});

router.get('/api/wallet/deposits', auth, async (req, res) => {
  const list = await Deposit.find({ userId: req.uid }).sort({ createdAt: -1 }).limit(30)
    .select('amount method trxId status createdAt');
  res.json(list);
});

// SMS Forwarder অ্যাপ এই ঠিকানায় প্রতিটা SMS পাঠায়
const smsLimiter = rateLimit({ windowMs: 60 * 1000, max: 60 });

router.post('/api/sms/webhook', smsLimiter, async (req, res) => {
  try {
    if (!SMS_SECRET) return res.status(503).json({ error: 'SMS_SECRET সেট করা নেই' });
    const given = Buffer.from(String(req.headers['x-sms-secret'] || req.query.key || ''));
    const real = Buffer.from(SMS_SECRET);
    if (given.length !== real.length || !crypto.timingSafeEqual(given, real))
      return res.status(401).json({ error: 'ভুল কী' });

    const b = req.body || {};
    const from = String(b.from || b.sender || b.address || '');
    const text = String(b.text || b.message || b.body || b.content || '');
    const p = parseSms(from, text);
    if (!p) {
      console.log('sms ignored (চেনা যায়নি). from=%s', from);
      return res.json({ ok: true, ignored: true }); // 200 দিই যাতে অ্যাপ বারবার পাঠাতে না থাকে
    }

    try {
      await SmsPayment.create({ ...p, sender: from.slice(0, 40), raw: text.slice(0, 500) });
    } catch (e) {
      if (e.code === 11000) return res.json({ ok: true, duplicate: true });
      throw e;
    }
    const matched = await tryMatch(p.trxId); // ইউজার আগেই TrxID জমা দিয়ে থাকলে এখনই যোগ হবে
    res.json({ ok: true, matched });
  } catch (e) {
    console.error('sms webhook error:', e.message);
    res.status(500).json({ error: 'সার্ভারে সমস্যা' }); // 500 হলে অ্যাপ আবার চেষ্টা করবে
  }
});

/* ---------- অ্যাডমিন: Approve / Reject ---------- */
router.get('/api/wallet-admin/pending', adminOnly, async (req, res) => {
  const list = await Deposit.find({ status: 'pending' }).sort({ createdAt: 1 }).limit(100)
    .populate('userId', 'name email');
  res.json(list);
});

router.post('/api/wallet-admin/approve', adminOnly, async (req, res) => {
  try {
    const id = req.body?.id;
    if (!mongoose.isValidObjectId(id)) return res.status(400).json({ error: 'ভুল আইডি' });

    // একবারই Approve হবে (pending -> approved), তাই টাকা দুইবার যোগ হবে না
    const dep = await Deposit.findOneAndUpdate(
      { _id: id, status: 'pending' }, { status: 'approved' }, { new: true });
    if (!dep) return res.status(409).json({ error: 'এটা আগেই প্রসেস হয়েছে' });

    await User.updateOne({ _id: dep.userId }, { $inc: { balance: dep.amount } });
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'সার্ভারে সমস্যা' });
  }
});

router.post('/api/wallet-admin/reject', adminOnly, async (req, res) => {
  const id = req.body?.id;
  if (!mongoose.isValidObjectId(id)) return res.status(400).json({ error: 'ভুল আইডি' });
  const dep = await Deposit.findOneAndUpdate({ _id: id, status: 'pending' }, { status: 'rejected' });
  if (!dep) return res.status(409).json({ error: 'এটা আগেই প্রসেস হয়েছে' });
  res.json({ ok: true });
});

module.exports = router;
