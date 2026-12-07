// auth-wallet.js
// আপনার server.js (সাধারণ Node http সার্ভার) এর সাথে চলে। Express লাগে না।
// লগইন (ইমেইল-পাসওয়ার্ড + Google) + ওয়ালেট + ডিপোজিট + SMS অটো যাচাই।
//
// server.js এ শুধু এই এক লাইন যোগ করতে হবে (const http = require('http'); এর ঠিক নিচে):
//   try { require('./auth-wallet'); } catch (e) { console.log('wallet:', e.message); }
//
// কিছু ভুল থাকলে এটা শুধু নিজে বন্ধ থাকে, আপনার সাইট চালু থাকে।

'use strict';
const http = require('http');
const crypto = require('crypto');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);

let mongoose = null;
try { mongoose = require('mongoose'); }
catch (e) { console.log('[wallet] mongoose ইনস্টল নেই। package.json এ "mongoose" যোগ করুন'); }

const env = process.env;
const MONGODB_URI = env.MONGODB_URI || '';
const JWT_SECRET = env.JWT_SECRET || '';
const ADMIN_KEY = env.ADMIN_KEY || '';
// SMS_WEBHOOK_KEY (LEGEND TOPUP-এর নাম) বা SMS_SECRET — যেকোনো একটা সেট করলেই অটো যাচাই চালু
if (!(env.SMS_WEBHOOK_KEY || '').trim() && (env.SMS_SECRET || '').trim()) env.SMS_WEBHOOK_KEY = env.SMS_SECRET.trim();
const SMS_ON = !!(env.SMS_WEBHOOK_KEY || '').trim();
const BKASH_NUMBER = env.BKASH_NUMBER || '';
const NAGAD_NUMBER = env.NAGAD_NUMBER || '';
const ROCKET_NUMBER = env.ROCKET_NUMBER || '';
const UPAY_NUMBER = env.UPAY_NUMBER || '';

// Google Client ID (আসল ID না থাকলে Google বাটন নিজে থেকেই বন্ধ থাকবে)
const RAW_GID = (env.GOOGLE_CLIENT_ID || env['GOOGLE-ID'] || '').trim();
const GOOGLE_CLIENT_ID = RAW_GID.endsWith('.apps.googleusercontent.com') ? RAW_GID : '';
let gClient = null;
if (GOOGLE_CLIENT_ID) {
  try { gClient = new (require('google-auth-library').OAuth2Client)(GOOGLE_CLIENT_ID); }
  catch (e) { console.log('[wallet] google-auth-library নেই, Google বাটন বন্ধ থাকবে'); }
}

const ENABLED = !!(mongoose && MONGODB_URI && JWT_SECRET.length >= 16);
if (!ENABLED) console.log('[wallet] বন্ধ আছে (mongoose, MONGODB_URI আর ১৬+ অক্ষরের JWT_SECRET লাগবে)');

/* ---------- ডাটাবেস মডেল ---------- */
let User, Deposit, SmsPayment;
if (ENABLED) {
  mongoose.connect(MONGODB_URI, { serverSelectionTimeoutMS: 15000 })
    .then(() => console.log('[wallet] MongoDB যুক্ত হয়েছে'))
    .catch((e) => console.log('[wallet] MongoDB যুক্ত হয়নি:', e.message));

  ({ User, Deposit, SmsPayment } = require('./models'));   // মডেলগুলো models.js-এ
}

/* ---------- ছোট ছোট সাহায্যকারী ---------- */
function sendJson(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

function readJson(req, limit) {
  limit = limit || 16 * 1024;
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('too_large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch (e) { reject(new Error('bad_json')); }
    });
    req.on('error', reject);
  });
}

function clientIp(req) {
  return ((req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || 'unknown';
}

// খুব সরল রেট লিমিট (মেমরিতে): একই আইপি থেকে অনেক অনুরোধ ঠেকায়
const hits = new Map();
function allow(req, bucket, max, windowMs) {
  const key = bucket + '|' + clientIp(req);
  const now = Date.now();
  const h = hits.get(key);
  if (!h || now - h.first > windowMs) { hits.set(key, { n: 1, first: now }); return true; }
  h.n++;
  return h.n <= max;
}
setInterval(() => {
  const now = Date.now();
  hits.forEach((v, k) => { if (now - v.first > 60 * 60 * 1000) hits.delete(k); });
}, 10 * 60 * 1000).unref();

function sha(s) { return crypto.createHash('sha256').update(String(s)).digest(); }
function safeEq(a, b) { return crypto.timingSafeEqual(sha(a), sha(b)); }

/* ---------- পাসওয়ার্ড হ্যাশ আর লগইন টোকেন ---------- */
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = await scrypt(pw, salt, 64);
  return salt.toString('hex') + ':' + h.toString('hex');
}
async function checkPassword(pw, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const want = Buffer.from(parts[1], 'hex');
  const got = await scrypt(pw, Buffer.from(parts[0], 'hex'), 64);
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}

function sig(payload) { return crypto.createHmac('sha256', JWT_SECRET).update(payload).digest('hex'); }
function signToken(uid) {
  const p = String(uid) + '.' + (Date.now() + 7 * 24 * 60 * 60 * 1000);
  return p + '.' + sig(p);
}
function userIdFrom(req) {
  const h = req.headers['authorization'] || '';
  const t = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  const parts = t.split('.');
  if (parts.length !== 3) return null;
  if (!/^[a-f0-9]{24}$/.test(parts[0]) || !/^\d+$/.test(parts[1]) || Number(parts[1]) < Date.now()) return null;
  return safeEq(parts[2], sig(parts[0] + '.' + parts[1])) ? parts[0] : null;
}

const isEmail = (e) => typeof e === 'string' && e.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const publicUser = (u) => ({ name: u.name, email: u.email, balance: u.balance });
const tooMany = (res) => sendJson(res, 429, { error: 'অনেকবার চেষ্টা হয়েছে, কিছুক্ষণ পরে আবার করুন' });

function adminOnly(req, res) {
  if (!ADMIN_KEY) { sendJson(res, 503, { error: 'ADMIN_KEY সেট করা নেই' }); return false; }
  if (!allow(req, 'admin', 60, 15 * 60 * 1000)) { tooMany(res); return false; }
  if (!safeEq(req.headers['x-admin-key'] || '', ADMIN_KEY)) { sendJson(res, 401, { error: 'অ্যাডমিন কী ভুল' }); return false; }
  return true;
}

/* ---------- SMS থেকে অটো যাচাই (আলাদা ফাইলে) ---------- */
const { check: checkTrxFormat, RULES: TRX_RULES } = require('./trxFormat');
const { verifyTrx } = require('./paymentVerify');
const smsHook = require('./smsHook');
const walletSvc = require('./wallet');

/* ---------- রাউট ---------- */
const routes = {};

routes['GET /api/auth/config'] = async (req, res) => {
  sendJson(res, 200, { googleClientId: gClient ? GOOGLE_CLIENT_ID : '' });
};

routes['POST /api/auth/register'] = async (req, res) => {
  if (!allow(req, 'auth', 20, 15 * 60 * 1000)) return tooMany(res);
  const b = await readJson(req);
  const email = String(b.email || '').trim().toLowerCase();
  const name = String(b.name || '').trim().slice(0, 60);
  const pw = b.password;
  if (!isEmail(email)) return sendJson(res, 400, { error: 'সঠিক ইমেইল দিন' });
  if (name.length < 2) return sendJson(res, 400, { error: 'আপনার নাম দিন' });
  if (typeof pw !== 'string' || pw.length < 6 || pw.length > 72)
    return sendJson(res, 400, { error: 'পাসওয়ার্ড ৬ থেকে ৭২ অক্ষরের মধ্যে দিন' });
  try {
    const user = await User.create({ email, name, passwordHash: await hashPassword(pw) });
    sendJson(res, 200, { token: signToken(user._id), user: publicUser(user) });
  } catch (e) {
    if (e.code === 11000) return sendJson(res, 409, { error: 'এই ইমেইল আগে থেকেই আছে, লগইন করুন' });
    throw e;
  }
};

routes['POST /api/auth/login'] = async (req, res) => {
  if (!allow(req, 'auth', 20, 15 * 60 * 1000)) return tooMany(res);
  const b = await readJson(req);
  const user = await User.findOne({ email: String(b.email || '').trim().toLowerCase() });
  if (user && !user.passwordHash)
    return sendJson(res, 400, { error: 'এই অ্যাকাউন্ট Google দিয়ে খোলা, Google বাটন দিয়ে লগইন করুন' });
  const ok = user && (await checkPassword(String(b.password || ''), user.passwordHash));
  if (!ok) return sendJson(res, 401, { error: 'ইমেইল বা পাসওয়ার্ড ভুল' });
  sendJson(res, 200, { token: signToken(user._id), user: publicUser(user) });
};

routes['POST /api/auth/google'] = async (req, res) => {
  if (!allow(req, 'auth', 20, 15 * 60 * 1000)) return tooMany(res);
  if (!gClient) return sendJson(res, 400, { error: 'Google লগইন এখনো চালু করা হয়নি' });
  const b = await readJson(req);
  const idToken = String(b.credential || '');
  if (!idToken) return sendJson(res, 400, { error: 'ভুল অনুরোধ' });
  try {
    // Google-কে জিজ্ঞেস করে যাচাই: টোকেন আসল কিনা আর আমাদের সাইটের জন্য কিনা
    const ticket = await gClient.verifyIdToken({ idToken, audience: GOOGLE_CLIENT_ID });
    const p = ticket.getPayload();
    if (!p || !p.sub || !p.email || !p.email_verified)
      return sendJson(res, 401, { error: 'Google অ্যাকাউন্ট যাচাই হয়নি' });

    const mail = p.email.toLowerCase();
    let user = await User.findOne({ googleId: p.sub });
    if (!user) {
      // একই ইমেইলে আগে পাসওয়ার্ড অ্যাকাউন্ট থাকলে সেটার সাথেই জুড়ে দেওয়া হয় (ব্যালেন্স আলাদা হয় না)
      user = await User.findOne({ email: mail });
      if (user) { user.googleId = p.sub; if (!user.name) user.name = (p.name || '').slice(0, 60); await user.save(); }
      else user = await User.create({ email: mail, name: (p.name || '').slice(0, 60), googleId: p.sub });
    }
    sendJson(res, 200, { token: signToken(user._id), user: publicUser(user) });
  } catch (e) {
    console.log('[wallet] google login error:', e.message);
    sendJson(res, 401, { error: 'Google লগইন ব্যর্থ হয়েছে, আবার চেষ্টা করুন' });
  }
};

routes['GET /api/me'] = async (req, res) => {
  const uid = userIdFrom(req);
  const user = uid && (await User.findById(uid));
  if (!user) return sendJson(res, 401, { error: 'লগইন করুন' });
  sendJson(res, 200, publicUser(user));
};

routes['GET /api/wallet/info'] = async (req, res) => {
  sendJson(res, 200, { bkash: BKASH_NUMBER, nagad: NAGAD_NUMBER, rocket: ROCKET_NUMBER, upay: UPAY_NUMBER, autoVerify: SMS_ON });
};

routes['POST /api/wallet/deposit'] = async (req, res) => {
  const uid = userIdFrom(req);
  if (!uid) return sendJson(res, 401, { error: 'লগইন করুন' });
  if (!allow(req, 'dep', 20, 15 * 60 * 1000)) return tooMany(res);

  const b = await readJson(req);
  const amount = Math.round(Number(b.amount) * 100) / 100;
  const method = String(b.method || '').toLowerCase();
  const trxId = String(b.trxId || '').trim().toUpperCase();
  const senderNumber = String(b.senderNumber || '').trim();
  if (!Number.isFinite(amount) || amount < 10 || amount > 50000)
    return sendJson(res, 400, { error: 'পরিমাণ ১০ থেকে ৫০,০০০ টাকার মধ্যে দিন' });
  if (!TRX_RULES[method])
    return sendJson(res, 400, { error: 'পেমেন্ট মাধ্যম বেছে নিন' });
  if (senderNumber && !/^01\d{9}$/.test(senderNumber))                // ঐচ্ছিক, দিলে ১১ ডিজিটের হতে হবে
    return sendJson(res, 400, { error: 'সঠিক ১১ ডিজিটের সেন্ডার নম্বর দিন' });
  const trxErr = checkTrxFormat(method, trxId);
  if (trxErr) return sendJson(res, 400, { error: trxErr });

  const pending = await Deposit.countDocuments({ userId: uid, status: 'pending' });
  if (pending >= 5) return sendJson(res, 429, { error: 'আগের অনুরোধগুলো Approve হওয়া পর্যন্ত অপেক্ষা করুন' });

  let dep;
  try {
    dep = await Deposit.create({ userId: uid, amount, method, trxId, senderNumber });
  } catch (e) {
    if (e.code === 11000) return sendJson(res, 409, { error: 'এই Transaction ID আগেই ব্যবহার করা হয়েছে' });
    throw e;
  }

  // অটো যাচাই (SMS ফরওয়ার্ডিং): মিললে সঙ্গে সঙ্গে ব্যালেন্স যোগ। SMS_WEBHOOK_KEY সেট না থাকলে verifyTrx সঙ্গে সঙ্গে false দেয়।
  let verified = false;
  try { verified = !!(await verifyTrx({ trxId, amount, method, senderNumber })); } catch (e) { console.error('[wallet] verifyTrx', e && e.message); }
  if (verified) {
    const done = await Deposit.findOneAndUpdate({ _id: dep._id, status: 'pending' }, { status: 'approved', autoVerified: true });
    if (done) {
      await walletSvc.credit(uid, amount);
      return sendJson(res, 200, { ok: true, approved: true, message: 'পেমেন্ট যাচাই হয়েছে। টাকা ব্যালেন্সে যোগ হয়েছে।' });
    }
    await SmsPayment.updateOne({ trxId }, { used: false });   // অনুরোধ আর pending নেই → SMS নষ্ট না করে ছেড়ে দিই
  }

  // SMS ফরওয়ার্ডার চালু থাকলে: SMS না মিললে "PAYMENT VERIFY FAILED" — অনুরোধ মুছে TrxID ছাড়া হয়।
  // SMS পরে এলেও জমা থাকে, তাই কিছুক্ষণ পর একই TrxID দিয়ে আবার ভেরিফাই করলে সঙ্গে সঙ্গে মিলবে।
  if (SMS_ON) {
    const del = await Deposit.deleteOne({ _id: dep._id, status: 'pending' });
    if (!del.deletedCount) {   // ঠিক এই মুহূর্তে ওয়েবহুক নিজেই Approve করে ফেলেছে কিনা দেখি
      const cur = await Deposit.findById(dep._id).select('status');
      if (cur && cur.status === 'approved')
        return sendJson(res, 200, { ok: true, approved: true, message: 'পেমেন্ট যাচাই হয়েছে। টাকা ব্যালেন্সে যোগ হয়েছে।' });
    }
    return sendJson(res, 200, { ok: true, approved: false, failed: true, message: 'PAYMENT VERIFY FAILED' });
  }
  sendJson(res, 200, { ok: true, approved: false, message: 'অনুরোধ জমা হয়েছে, অ্যাডমিন যাচাই করে ব্যালেন্সে যোগ করবেন।' });
};

routes['GET /api/wallet/deposits'] = async (req, res) => {
  const uid = userIdFrom(req);
  if (!uid) return sendJson(res, 401, { error: 'লগইন করুন' });
  const list = await Deposit.find({ userId: uid }).sort({ createdAt: -1 }).limit(30)
    .select('amount method trxId status createdAt');
  sendJson(res, 200, list);
};

// SMS Forwarder অ্যাপ এই ঠিকানায় প্রতিটা SMS পাঠায় (লজিক: smsHook.js)
// JSON, form-encoded, সাধারণ টেক্সট বা ?key=…&message=… সবই চলে। চাবি: x-sms-key / x-sms-secret হেডার, Bearer টোকেন, বা ?key=
routes['POST /api/sms/webhook'] = async (req, res) => {
  if (!allow(req, 'sms', 60, 60 * 1000)) return tooMany(res);
  await smsHook.handle({ req, res, sendJson, models: { User, Deposit, SmsPayment } });
};
routes['POST /api/sms-webhook'] = routes['POST /api/sms/webhook'];   // LEGEND TOPUP-এর পুরনো ঠিকানাও চলবে

/* ---------- অ্যাডমিন: Approve / Reject ---------- */
routes['GET /api/wallet-admin/pending'] = async (req, res) => {
  if (!adminOnly(req, res)) return;
  const list = await Deposit.find({ status: 'pending' }).sort({ createdAt: 1 }).limit(100)
    .populate('userId', 'name email');
  sendJson(res, 200, list);
};

routes['POST /api/wallet-admin/approve'] = async (req, res) => {
  if (!adminOnly(req, res)) return;
  const b = await readJson(req);
  if (!mongoose.isValidObjectId(b.id)) return sendJson(res, 400, { error: 'ভুল আইডি' });
  // একবারই Approve হবে (pending -> approved), তাই টাকা দুইবার যোগ হবে না
  const dep = await Deposit.findOneAndUpdate({ _id: b.id, status: 'pending' }, { status: 'approved' }, { new: true });
  if (!dep) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' });
  await User.updateOne({ _id: dep.userId }, { $inc: { balance: dep.amount } });
  sendJson(res, 200, { ok: true });
};

routes['POST /api/wallet-admin/reject'] = async (req, res) => {
  if (!adminOnly(req, res)) return;
  const b = await readJson(req);
  if (!mongoose.isValidObjectId(b.id)) return sendJson(res, 400, { error: 'ভুল আইডি' });
  const dep = await Deposit.findOneAndUpdate({ _id: b.id, status: 'pending' }, { status: 'rejected' });
  if (!dep) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' });
  sendJson(res, 200, { ok: true });
};

/* ---------- server.js এর সাথে জোড়া ---------- */
const OURS = ['/api/auth/', '/api/me', '/api/wallet/', '/api/wallet-admin/', '/api/sms/', '/api/sms-webhook'];

// এই ফাইলগুলো ব্রাউজার থেকে খোলা যাবে না (404)
const PRIVATE_FILES = new Set(['/auth-wallet.js', '/smsParse.js', '/smsHook.js', '/paymentVerify.js', '/trxFormat.js', '/wallet.js', '/models.js']);

// true দিলে অনুরোধটা এই ফাইল সামলে নিয়েছে
function handle(req, res, pathname) {
  if (PRIVATE_FILES.has(pathname)) {   // সোর্স ফাইল বাইরে থেকে খোলা যাবে না
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
    return true;
  }
  if (!OURS.some((p) => pathname === p || pathname.startsWith(p))) return false;

  const fn = routes[req.method + ' ' + pathname];
  if (!fn) { sendJson(res, 404, { error: 'Not found' }); return true; }
  if (!ENABLED) { sendJson(res, 503, { error: 'ওয়ালেট সিস্টেম এখনো চালু হয়নি' }); return true; }

  fn(req, res).catch((e) => {
    if (res.headersSent) return;
    if (e && e.message === 'too_large') return sendJson(res, 413, { error: 'ডাটা অনেক বড়' });
    if (e && e.message === 'bad_json') return sendJson(res, 400, { error: 'ভুল ডাটা' });
    console.log('[wallet] error:', e && e.message);
    sendJson(res, 500, { error: 'সার্ভারে সমস্যা' });
  });
  return true;
}

// server.js এ http.createServer(...) চলার আগেই এটা বসে যায়, তাই server.js এর বাকি কোড বদলাতে হয় না
const originalCreate = http.createServer;
http.createServer = function () {
  const args = Array.prototype.slice.call(arguments);
  const i = typeof args[0] === 'function' ? 0 : (typeof args[1] === 'function' ? 1 : -1);
  if (i >= 0) {
    const inner = args[i];
    args[i] = function (req, res) {
      try {
        let pathname = '';
        try { pathname = decodeURI(String(req.url).split('?')[0]); } catch (e) { pathname = ''; }
        if (pathname && handle(req, res, pathname)) return;
      } catch (e) {
        console.log('[wallet] hook error:', e && e.message);
      }
      return inner.apply(this, arguments);
    };
  }
  return originalCreate.apply(this, args);
};

module.exports = { handle, _test: { parseSms: require('./smsParse').parseSms, checkTrxFormat, hashPassword, checkPassword, signToken, userIdFrom } };
