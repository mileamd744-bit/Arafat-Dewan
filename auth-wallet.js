// auth-wallet.js
// আপনার server.js (সাধারণ Node http সার্ভার) এর সাথে চলে। Express লাগে না।
// লগইন (ইমেইল-পাসওয়ার্ড + Google) + ওয়ালেট + ডিপোজিট + SMS অটো যাচাই + অর্ডার (Wallet Pay) + অ্যাডমিন পেজ (/ffx-admin)।
//
// server.js এ শুধু এই এক লাইন যোগ করতে হবে (const http = require('http'); এর ঠিক নিচে):
//   try { require('./auth-wallet'); } catch (e) { console.log('wallet:', e.message); }
//
// কিছু ভুল থাকলে এটা শুধু নিজে বন্ধ থাকে, আপনার সাইট চালু থাকে।

'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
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
const SMS_SECRET = env.SMS_SECRET || env.SMS_WEBHOOK_KEY || '';
const BKASH_NUMBER = env.BKASH_NUMBER || '';
const NAGAD_NUMBER = env.NAGAD_NUMBER || '';
const ROCKET_NUMBER = env.ROCKET_NUMBER || '';
const UPAY_NUMBER = env.UPAY_NUMBER || '';
const VERIFY_WAIT_MS = Number(env.VERIFY_WAIT_MS) || 3000;   // ভেরিফাই চাপলে সার্ভার এত মিলিসেকেন্ড অপেক্ষা করে (বাকি সময় ফ্রন্টএন্ড নিজে দেখে)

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
let User, Deposit, SmsPayment, Order, Counter, Setting, RedeemCode;
if (ENABLED) {
  mongoose.connect(MONGODB_URI, { serverSelectionTimeoutMS: 15000 })
    .then(() => console.log('[wallet] MongoDB যুক্ত হয়েছে'))
    .catch((e) => console.log('[wallet] MongoDB যুক্ত হয়নি:', e.message));

  User = mongoose.model('User', new mongoose.Schema({
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    name: { type: String, default: '', trim: true, maxlength: 60 },
    passwordHash: { type: String, default: '' },          // শুধু Google দিয়ে ঢুকলে ফাঁকা
    googleId: { type: String, unique: true, sparse: true },
    balance: { type: Number, default: 0, min: 0 },
  }, { timestamps: true }));

  Deposit = mongoose.model('Deposit', new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    amount: { type: Number, required: true },
    method: { type: String, enum: ['bkash', 'nagad', 'rocket', 'upay'], required: true },
    trxId: { type: String, required: true, unique: true },  // একই TrxID দুইবার নয়
    status: { type: String, enum: ['pending', 'approved', 'rejected'], default: 'pending', index: true },
    intent: { type: Object },                                // Instant Pay: এই টাকা ঢুকলে যে অর্ডার করতে হবে
    intentDone: { type: Boolean, default: false },
  }, { timestamps: true }));

  SmsPayment = mongoose.model('SmsPayment', new mongoose.Schema({
    trxId: { type: String, required: true, unique: true },
    amount: { type: Number, required: true },
    method: { type: String, default: '' },
    sender: { type: String, default: '' },
    raw: { type: String, default: '' },
    claimed: { type: Boolean, default: false },
  }, { timestamps: true }));

  Counter = mongoose.model('Counter', new mongoose.Schema({
    _id: { type: String },
    seq: { type: Number, default: 0 },
  }));

  const orderSchema = new mongoose.Schema({
    orderNo: { type: String, required: true, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    product: { type: String, required: true },
    packageName: { type: String, required: true },
    price: { type: Number, required: true },                 // দাম সবসময় সার্ভার ঠিক করে, ব্রাউজার থেকে নেয় না
    playerId: { type: String, required: true },
    status: { type: String, enum: ['pending', 'completed', 'cancelled'], default: 'pending', index: true },
    key: { type: String },                                    // একই অর্ডার দুইবার না কাটার চাবি
    note: { type: String, default: '' },
    refunded: { type: Boolean, default: false },
  }, { timestamps: true });
  orderSchema.index({ userId: 1, key: 1 }, { unique: true, partialFilterExpression: { key: { $type: 'string' } } });
  Order = mongoose.model('Order', orderSchema);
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

// SMS অ্যাপ JSON, ফর্ম বা সাধারণ লেখা, যেভাবেই পাঠাক সেটা পড়ে নেয়
function readAnyBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 32 * 1024) { reject(new Error('too_large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      try { const j = JSON.parse(raw || '{}'); resolve(j && typeof j === 'object' ? j : { text: String(j) }); return; } catch (e) {}
      // JSON ভেঙে গেলে (SMS-এর ভেতরে নতুন লাইন বা " থাকলে অ্যাপ এমন পাঠাতে পারে) হাতে বের করি
      const sm = raw.match(/"(?:sender|from|address)"\s*:\s*"([^"]*)"/);
      const mm = raw.match(/"(?:message|text|msg|body)"\s*:\s*"([\s\S]*?)"\s*(?:,\s*"[A-Za-z_-]+"\s*:|\}\s*$)/);
      if (sm || mm) { resolve({ sender: sm ? sm[1] : '', message: mm ? mm[1] : raw }); return; }
      if (/^[^=\s&]+=/.test(raw)) { resolve(Object.fromEntries(new URLSearchParams(raw))); return; }
      resolve({ text: raw });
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
// শুধু ভুল চেষ্টা গোনার জন্য: আগে দেখে ব্লক কিনা, ভুল হলে একটা যোগ করে
function isBlocked(req, bucket, max, windowMs) {
  const h = hits.get(bucket + '|' + clientIp(req));
  return !!h && Date.now() - h.first <= windowMs && h.n >= max;
}
function addFail(req, bucket, windowMs) {
  const key = bucket + '|' + clientIp(req), now = Date.now(), h = hits.get(key);
  if (!h || now - h.first > windowMs) hits.set(key, { n: 1, first: now }); else h.n++;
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


// মেথডের লোগো ছবি (bkash.png ইত্যাদি) রিপোতে আছে কিনা দেখে। না থাকলে ফাঁকা দেয়।
const logoCache = {};
function logoUrl(id) {
  const c = logoCache[id];
  if (c && Date.now() - c.t < 60 * 1000) return c.v;
  let v = '';
  for (const ext of ['png', 'jpg', 'jpeg', 'webp', 'svg']) {
    if (fs.existsSync(path.join(__dirname, id + '.' + ext))) { v = '/' + id + '.' + ext; break; }
  }
  logoCache[id] = { v, t: Date.now() };
  return v;
}

const isEmail = (e) => typeof e === 'string' && e.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const publicUser = (u) => ({ name: u.name, email: u.email, balance: u.balance });
const tooMany = (res) => sendJson(res, 429, { error: 'অনেকবার চেষ্টা হয়েছে, কিছুক্ষণ পরে আবার করুন' });

function adminOnly(req, res) {
  if (!ADMIN_KEY) { sendJson(res, 503, { error: 'ADMIN_KEY সেট করা নেই' }); return false; }
  // অ্যাডমিন পেজ নিজে নিজে রিফ্রেশ হয়, তাই ঠিক কী দিলে সীমা নেই; শুধু বারবার ভুল কী দিলে আটকায়
  if (isBlocked(req, 'adminfail', 20, 15 * 60 * 1000)) { tooMany(res); return false; }
  if (!safeEq(req.headers['x-admin-key'] || '', ADMIN_KEY)) {
    addFail(req, 'adminfail', 15 * 60 * 1000);
    sendJson(res, 401, { error: 'অ্যাডমিন কী ভুল' });
    return false;
  }
  return true;
}

/* ---------- SMS থেকে অটো যাচাই ---------- */
// SMS পড়ে মাধ্যম, টাকার অংক আর TrxID বের করে। চেনা না গেলে null দেয় (ইগনোর)।
function parseSms(from, text) {
  const f = String(from || '').toLowerCase();
  const t = String(text || '').replace(/\s+/g, ' ').trim();

  let method = '';
  if (/bkash/.test(f)) method = 'bkash';
  else if (/nagad/.test(f)) method = 'nagad';
  else if (/rocket|16216/.test(f)) method = 'rocket';
  else if (/upay/.test(f)) method = 'upay';
  if (!method) return null;                                    // অচেনা প্রেরক

  if (!/received|cash\s?in|পেয়েছেন/i.test(t)) return null;       // "টাকা এসেছে" ধরনের SMS নয়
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
  if (Math.abs(sms.amount - dep.amount) > 0.001) return false;   // অংক না মিললে অ্যাডমিন দেখবে

  const c = await SmsPayment.findOneAndUpdate({ _id: sms._id, claimed: false }, { claimed: true });
  if (!c) return false;
  const ok = await Deposit.findOneAndUpdate({ _id: dep._id, status: 'pending' }, { status: 'approved' });
  if (!ok) { await SmsPayment.updateOne({ _id: sms._id }, { claimed: false }); return false; }

  await User.updateOne({ _id: dep.userId }, { $inc: { balance: dep.amount } });
  await fulfillIntent(dep);
  return true;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// ভেরিফাই চাপলে কয়েক সেকেন্ড ধরে বারবার মিলিয়ে দেখে (SMS একটু পরে এলেও ধরা পড়ে)
async function waitForMatch(trxId) {
  const end = Date.now() + VERIFY_WAIT_MS;
  for (;;) {
    if (await tryMatch(trxId)) return true;
    // অপেক্ষার মধ্যে SMS এসে গিয়ে অন্য দিক থেকে (webhook) আগেই Approve হয়ে গেলেও সেটা ধরি
    const dep = await Deposit.findOne({ trxId });
    if (dep && dep.status === 'approved') return true;
    if (Date.now() + 1500 > end) return false;
    await sleep(1500);
  }
}

// SMS-এর অবস্থা: waiting (এখনো আসেনি) | mismatch (টাকা মেলেনি) | used (আগেই ব্যবহার হয়েছে)
async function smsState(trxId, amount) {
  const sms = await SmsPayment.findOne({ trxId });
  if (!sms) return { state: 'waiting' };
  if (sms.claimed) return { state: 'used' };
  if (Math.abs(sms.amount - amount) > 0.001) return { state: 'mismatch', smsAmount: sms.amount };
  return { state: 'waiting' };
}

// ভেরিফাই ব্যর্থ হলে কারণটা বের করে (Logs দেখে সমস্যা ধরার জন্য)
async function whyNot(trxId, amount) {
  const sms = await SmsPayment.findOne({ trxId });
  if (!sms) return 'এই TrxID-র কোনো SMS সার্ভারে আসেনি (অ্যাপ পাঠায়নি, ইগনোর হয়েছে, বা TrxID ভুল লেখা)';
  if (sms.claimed) return 'এই TrxID-র SMS আগেই ব্যবহার হয়ে গেছে';
  if (Math.abs(sms.amount - amount) > 0.001) return 'SMS-এর টাকা ' + sms.amount + ', কিন্তু অনুরোধের টাকা ' + amount;
  return 'SMS আছে, টাকাও মেলে, তবু মেলেনি (অজানা কারণ)';
}

/* ---------- প্যাকেজ আর দাম (সাইটের HTML থেকেই পড়ে, তাই আলাদা করে মেলাতে হয় না) ---------- */
const GRID_PRODUCTS = {
  pkGrid: 'ff-likes', uidPkGrid: 'uid-topup', wmPkGrid: 'weekly-monthly',
  wlPkGrid: 'weekly-lite', luPkGrid: 'level-up-pass', inPkGrid: 'indonesia-server',
};
const SITE_FILES = [env.SITE_FILE, 'index.html', 'FFX.html'].filter(Boolean);
let catalogCache = { file: '', mtime: 0, data: null };
const decodeEnt = (t) => String(t).replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');

function parseCatalog(html) {
  const out = {};
  let found = 0;
  Object.keys(GRID_PRODUCTS).forEach((gid) => {
    const st = html.indexOf('id="' + gid + '"');
    if (st < 0) return;
    let en = html.indexOf('</section>', st); if (en < 0) en = html.length;
    const seg = html.slice(st, en);
    const items = {};
    const re = /<button[^>]*class="pk[^"]*"[^>]*>/g;
    let m;
    while ((m = re.exec(seg))) {
      const n = /data-name="([^"]*)"/.exec(m[0]), pr = /data-price="([^"]*)"/.exec(m[0]);
      if (n && pr && Number(pr[1]) > 0) items[decodeEnt(n[1])] = Number(pr[1]);
    }
    if (Object.keys(items).length) { out[GRID_PRODUCTS[gid]] = items; found++; }
  });
  return found ? out : null;
}
// সাইট যে HTML দেখাচ্ছে (অ্যাডমিন প্যানেলের বদলানো দামসহ), অর্ডারের দামও সেখান থেকেই নেওয়া হয়
let htmlProvider = null;
function setHtmlProvider(fn) { htmlProvider = fn; }
function loadCatalog() {
  if (htmlProvider) {
    try { const h = htmlProvider(); const d = h ? parseCatalog(h) : null; if (d) return d; } catch (e) { /* ফাইল থেকে নেবে */ }
  }
  for (const f of SITE_FILES) {
    const fp = path.join(__dirname, f);
    let st; try { st = fs.statSync(fp); } catch (e) { continue; }
    if (catalogCache.file === fp && catalogCache.mtime === st.mtimeMs && catalogCache.data) return catalogCache.data;
    const data = parseCatalog(fs.readFileSync(fp, 'utf8'));
    if (data) { catalogCache = { file: fp, mtime: st.mtimeMs, data }; return data; }
  }
  return null;
}
const pubOrder = (o) => ({
  id: o.orderNo, status: o.status, package: o.packageName, price: o.price,
  playerId: o.playerId, product: o.product, createdAt: o.createdAt, updatedAt: o.updatedAt,
});

const priceOf = (product, pkg) => {
  const cat = loadCatalog();
  return cat && cat[product] && Object.prototype.hasOwnProperty.call(cat[product], pkg) ? cat[product][pkg] : 0;
};

// অর্ডার তৈরি: ব্যালেন্স থেকে টাকা কাটে (কম থাকলে কাটে না), অর্ডার সেভ করে, সেভ না হলে টাকা ফেরত দেয়।
// Wallet Pay আর Instant Pay দুটোই এটা দিয়ে চলে। ফেরত দেয় { code, body }।
async function placeOrder(uid, product, pkg, playerId, key) {
  if (!/^\d{6,15}$/.test(playerId)) return { code: 400, body: { error: 'সঠিক প্লেয়ার আইডি দিন' } };
  if (!loadCatalog()) { console.log('[wallet] প্যাকেজের তালিকা পাওয়া যায়নি (index.html বা FFX.html লাগবে)'); return { code: 503, body: { error: 'অর্ডার সিস্টেম এখনো চালু হয়নি' } }; }
  const price = priceOf(product, pkg);
  if (!price) return { code: 400, body: { error: 'প্যাকেজটি পাওয়া যায়নি, পেজ রিফ্রেশ করে আবার চেষ্টা করুন' } };

  // একই চাবি দিয়ে আগেই অর্ডার হয়ে থাকলে (নেট কেটে আবার চাপলে) নতুন করে টাকা কাটে না
  if (key) {
    const dup = await Order.findOne({ userId: uid, key });
    if (dup) {
      const cur = await User.findById(uid);
      return { code: 200, body: { ok: true, duplicate: true, order: pubOrder(dup), balance: cur ? cur.balance : 0 } };
    }
  }

  const u = await User.findOneAndUpdate({ _id: uid, balance: { $gte: price } }, { $inc: { balance: -price } }, { new: true });
  if (!u) {
    const cur = await User.findById(uid);
    return { code: 402, body: { error: 'ব্যালেন্স কম। আগে টাকা যোগ করুন', balance: cur ? cur.balance : 0, need: price } };
  }

  let order;
  try {
    const c = await Counter.findOneAndUpdate({ _id: 'order' }, { $inc: { seq: 1 } }, { new: true, upsert: true });
    order = await Order.create({
      orderNo: String(100000 + c.seq), userId: uid, product, packageName: pkg, price, playerId,
      key: key || undefined,
    });
  } catch (e) {
    await User.updateOne({ _id: uid }, { $inc: { balance: price } });   // অর্ডার হয়নি, টাকা ফেরত
    if (e && e.code === 11000 && key) {                                  // একই সময়ে দুইবার চাপা পড়েছে
      const dup = await Order.findOne({ userId: uid, key });
      const cur = await User.findById(uid);
      if (dup) return { code: 200, body: { ok: true, duplicate: true, order: pubOrder(dup), balance: cur ? cur.balance : 0 } };
    }
    throw e;
  }
  console.log('[wallet] নতুন অর্ডার #%s: %s | %s | ৳%s | UID %s', order.orderNo, product, pkg, price, playerId);
  return { code: 200, body: { ok: true, order: pubOrder(order), balance: u.balance } };
}

// Instant Pay: টাকা ব্যালেন্সে ঢোকার পরপরই অর্ডার করে দেয়। একবারই হয়। অর্ডার না হলে টাকা ব্যালেন্সেই থাকে।
async function fulfillIntent(dep) {
  try {
    if (!dep || !dep.intent || !dep.intent.product) return;
    const claim = await Deposit.findOneAndUpdate({ _id: dep._id, intentDone: false }, { intentDone: true });
    if (!claim) return;
    const i = dep.intent;
    const r = await placeOrder(String(dep.userId), i.product, i.package, i.playerId, 'dep-' + dep._id);
    if (r.code !== 200) console.log('[wallet] Instant Pay অর্ডার হয়নি (টাকা ব্যালেন্সে আছে): trx=%s, কারণ: %s', dep.trxId, r.body && r.body.error);
  } catch (e) { console.log('[wallet] Instant Pay অর্ডারে সমস্যা:', e && e.message); }
}
async function orderFor(dep) {
  if (!dep || !dep.intent) return null;
  const o = await Order.findOne({ userId: dep.userId, key: 'dep-' + dep._id });
  return o ? pubOrder(o) : null;
}
// টাকা যোগ হয়ে গেলে ফ্রন্টএন্ডকে যা জানাই (Instant Pay হলে অর্ডারের তথ্য সহ)
async function approvedBody(trxId, message) {
  const order = await orderFor(await Deposit.findOne({ trxId }));
  return Object.assign({ ok: true, approved: true, state: 'approved', message: message || 'টাকা ব্যালেন্সে যোগ হয়েছে' }, order ? { order } : {});
}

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
  const orders = await Order.countDocuments({ userId: user._id });
  sendJson(res, 200, Object.assign(publicUser(user), { orders }));
};

routes['GET /api/wallet/info'] = async (req, res) => {
  const logos = {};
  ['bkash', 'nagad', 'rocket', 'upay'].forEach((id) => { logos[id] = logoUrl(id); });
  res.setHeader('Cache-Control', 'no-store');
  let p = {};
  try { const s = Setting && await Setting.findById('payment'); if (s && s.data) p = s.data; } catch (e) { /* env এর নম্বর ব্যবহার হবে */ }
  const pick = (k, envVal) => (typeof p[k] === 'string' ? p[k] : envVal);
  sendJson(res, 200, { bkash: pick('bkash', BKASH_NUMBER), nagad: pick('nagad', NAGAD_NUMBER), rocket: pick('rocket', ROCKET_NUMBER), upay: pick('upay', UPAY_NUMBER), logos });
};

// রিডিম কোড: কোড দিলে ওয়ালেটে টাকা যোগ হয় (একটা কোড একবারই চলে)
routes['POST /api/wallet/redeem'] = async (req, res) => {
  const uid = userIdFrom(req);
  if (!uid) return sendJson(res, 401, { error: 'লগইন করুন' });
  if (!allow(req, 'redeem', 10, 15 * 60 * 1000)) return tooMany(res);
  const b = await readJson(req);
  const code = String(b.code || '').trim().toUpperCase();
  if (!/^[A-Z0-9-]{6,40}$/.test(code)) return sendJson(res, 400, { error: 'সঠিক কোড দিন' });
  const c = await RedeemCode.findOneAndUpdate({ code: code, usedBy: null }, { usedBy: uid, usedAt: new Date() }, { new: true });
  if (!c) return sendJson(res, 400, { error: 'কোডটি ভুল অথবা আগেই ব্যবহার হয়েছে' });
  const u = await User.findOneAndUpdate({ _id: uid }, { $inc: { balance: c.amount } }, { new: true });
  if (!u) { await RedeemCode.updateOne({ _id: c._id }, { usedBy: null, usedAt: null }); return sendJson(res, 404, { error: 'অ্যাকাউন্ট পাওয়া যায়নি' }); }
  sendJson(res, 200, { ok: true, added: c.amount, balance: u.balance });
};

routes['POST /api/wallet/deposit'] = async (req, res) => {
  const uid = userIdFrom(req);
  if (!uid) return sendJson(res, 401, { error: 'লগইন করুন' });
  if (!allow(req, 'dep', 20, 15 * 60 * 1000)) return tooMany(res);

  const b = await readJson(req);
  const amount = Number(b.amount);
  const method = String(b.method || '').toLowerCase();
  const trxId = String(b.trxId || '').trim().toUpperCase();
  if (!Number.isFinite(amount) || amount < 10 || amount > 50000)
    return sendJson(res, 400, { error: 'পরিমাণ ১০ থেকে ৫০,০০০ টাকার মধ্যে দিন' });
  if (!['bkash', 'nagad', 'rocket', 'upay'].includes(method))
    return sendJson(res, 400, { error: 'পেমেন্ট মাধ্যম বেছে নিন' });
  if (!/^[A-Z0-9]{6,20}$/.test(trxId))
    return sendJson(res, 400, { error: 'সঠিক Transaction ID দিন' });

  // একই ইউজার একই TrxID দিয়ে আবার "ভেরিফাই" চাপলে নতুন করে যাচাই হয় (নতুন অনুরোধ তৈরি হয় না)
  const existing = await Deposit.findOne({ trxId });
  if (existing) {
    if (String(existing.userId) !== uid) return sendJson(res, 409, { error: 'এই Transaction ID আগেই জমা দেওয়া হয়েছে' });
    if (existing.status === 'approved') return sendJson(res, 200, await approvedBody(trxId, 'টাকা আগেই যোগ হয়ে গেছে'));
    if (existing.status === 'rejected') return sendJson(res, 200, { ok: true, approved: false, state: 'rejected' });
    const again = await waitForMatch(trxId);
    console.log('[wallet] verify trx=%s amount=%s → %s', trxId, existing.amount, again ? 'সফল' : 'ব্যর্থ: ' + (await whyNot(trxId, existing.amount)));
    if (again) return sendJson(res, 200, await approvedBody(trxId));
    return sendJson(res, 200, Object.assign({ ok: true, approved: false }, await smsState(trxId, existing.amount)));
  }

  // pending অনুরোধের সংখ্যায় সীমা নেই। বেশি অনুরোধ ঠেকায় উপরের রেট লিমিট (১৫ মিনিটে ২০টা)।

  // Instant Pay: টাকা এলে কোন অর্ডার করতে হবে সেটা সাথে রাখি। দাম সার্ভার নিজে ঠিক করে, টাকার অংক দামের সমান হতে হবে
  let intent;
  if (b.order && typeof b.order === 'object') {
    const it = { product: String(b.order.product || ''), package: String(b.order.package || ''), playerId: String(b.order.playerId || '').trim() };
    const price = priceOf(it.product, it.package);
    if (!price || !/^\d{6,15}$/.test(it.playerId)) return sendJson(res, 400, { error: 'অর্ডারের তথ্য ঠিক নেই, পেজ রিফ্রেশ করে আবার চেষ্টা করুন' });
    if (Math.abs(amount - price) > 0.001) return sendJson(res, 400, { error: 'টাকার অংক প্যাকেজের দামের (৳' + price + ') সমান হতে হবে' });
    intent = it;
  }

  try {
    await Deposit.create({ userId: uid, amount, method, trxId, intent });
  } catch (e) {
    if (e.code === 11000) return sendJson(res, 409, { error: 'এই Transaction ID আগেই জমা দেওয়া হয়েছে' });
    throw e;
  }
  const approved = await waitForMatch(trxId);   // SMS আগেই বা কয়েক সেকেন্ডের মধ্যে এলে যোগ হয়ে যাবে
  console.log('[wallet] verify trx=%s amount=%s method=%s → %s', trxId, amount, method, approved ? 'সফল' : 'ব্যর্থ: ' + (await whyNot(trxId, amount)));
  if (approved) return sendJson(res, 200, await approvedBody(trxId));
  sendJson(res, 200, Object.assign({
    ok: true,
    approved,
    state: 'waiting',
    message: 'অনুরোধ জমা হয়েছে, যাচাই শেষে ব্যালেন্সে যোগ হবে',
  }, await smsState(trxId, amount)));
};

// ফ্রন্টএন্ড কয়েক সেকেন্ড পর পর এটা ডেকে দেখে: এখনো প্রসেসিং, না সফল, না ভুল
routes['GET /api/wallet/status'] = async (req, res) => {
  const uid = userIdFrom(req);
  if (!uid) return sendJson(res, 401, { error: 'লগইন করুন' });
  if (!allow(req, 'status', 400, 15 * 60 * 1000)) return tooMany(res);
  const trxId = String(new URL(req.url, 'http://x').searchParams.get('trxId') || '').trim().toUpperCase();
  const dep = await Deposit.findOne({ trxId, userId: uid });
  if (!dep) return sendJson(res, 200, { state: 'none' });
  if (dep.status === 'approved') return sendJson(res, 200, await approvedBody(trxId));
  if (dep.status === 'rejected') return sendJson(res, 200, { approved: false, state: 'rejected' });
  if (await tryMatch(trxId)) return sendJson(res, 200, await approvedBody(trxId));
  const again = await Deposit.findOne({ trxId, userId: uid });          // মাঝখানে webhook Approve করে ফেললে
  if (again && again.status === 'approved') return sendJson(res, 200, await approvedBody(trxId));
  sendJson(res, 200, Object.assign({ approved: false }, await smsState(trxId, dep.amount)));
};

routes['GET /api/wallet/deposits'] = async (req, res) => {
  const uid = userIdFrom(req);
  if (!uid) return sendJson(res, 401, { error: 'লগইন করুন' });
  const list = await Deposit.find({ userId: uid }).sort({ createdAt: -1 }).limit(30)
    .select('amount method trxId status createdAt');
  sendJson(res, 200, list);
};

// SMS Forwarder অ্যাপ এই ঠিকানায় প্রতিটা SMS পাঠায়
routes['POST /api/sms/webhook'] = async (req, res) => {
  if (!SMS_SECRET) return sendJson(res, 503, { error: 'SMS_SECRET সেট করা নেই' });
  if (!allow(req, 'sms', 60, 60 * 1000)) return tooMany(res);

  const q = new URL(req.url, 'http://x').searchParams;
  const bearer = String(req.headers['authorization'] || '').replace(/^Bearer\s+/i, '');
  const given = req.headers['x-sms-secret'] || req.headers['x-sms-key'] || req.headers['x-api-key'] || bearer || q.get('key') || '';
  if (!safeEq(given, SMS_SECRET)) return sendJson(res, 401, { error: 'ভুল কী' });

  const b = await readAnyBody(req);
  const pick = (...keys) => {
    for (const k of keys) if (b[k] != null && b[k] !== '') return String(b[k]);
    for (const k of keys) if (q.get(k)) return q.get(k);
    return '';
  };
  const from = pick('from', 'sender', 'address', 'number', 'phone', 'originatingAddress');
  const text = pick('text', 'message', 'body', 'content', 'sms', 'msg');
  const p = parseSms(from, text);
  if (!p) {
    console.log('[wallet] sms ইগনোর (চেনা যায়নি). from=%s text=%s', from, JSON.stringify(text.slice(0, 160)));
    return sendJson(res, 200, { ok: true, ignored: true });   // 200 দিই যাতে অ্যাপ বারবার পাঠাতে না থাকে
  }
  try {
    await SmsPayment.create({ ...p, sender: from.slice(0, 40), raw: text.slice(0, 500) });
  } catch (e) {
    if (e.code === 11000) return sendJson(res, 200, { ok: true, duplicate: true });
    throw e;
  }
  const matched = await tryMatch(p.trxId);   // ইউজার আগেই TrxID জমা দিয়ে থাকলে এখনই যোগ হবে
  console.log('[wallet] sms ঢুকেছে: %s Tk %s TrxID %s, মিলেছে=%s', p.method, p.amount, p.trxId, matched ? 'হ্যাঁ' : 'না (এখনো কেউ দাবি করেনি)');
  sendJson(res, 200, { ok: true, trxId: p.trxId, amount: p.amount, method: p.method, matched: matched ? p.trxId : null });
};

// অ্যাপে আগে থেকে বসানো ঠিকানা (/api/sms-webhook) দিয়েও চলবে
routes['POST /api/sms-webhook'] = routes['POST /api/sms/webhook'];

/* ---------- অর্ডার (Wallet Pay) ---------- */
// ব্যালেন্স থেকে টাকা কাটে (ব্যালেন্স কম হলে কাটে না) আর অর্ডার সেভ করে। অর্ডার তৈরি না হলে টাকা ফেরত দেয়।
routes['POST /api/orders'] = async (req, res) => {
  const uid = userIdFrom(req);
  if (!uid) return sendJson(res, 401, { error: 'লগইন করুন' });
  if (!allow(req, 'order', 30, 15 * 60 * 1000)) return tooMany(res);
  const b = await readJson(req);
  const r = await placeOrder(uid, String(b.product || ''), String(b.package || ''), String(b.playerId || '').trim(), String(b.key || '').slice(0, 64));
  sendJson(res, r.code, r.body);
};

routes['GET /api/orders'] = async (req, res) => {
  const uid = userIdFrom(req);
  if (!uid) return sendJson(res, 401, { error: 'লগইন করুন' });
  if (!allow(req, 'orderlist', 200, 15 * 60 * 1000)) return tooMany(res);
  const list = await Order.find({ userId: uid }).sort({ createdAt: -1 }).limit(100);
  sendJson(res, 200, list.map(pubOrder));
};

/* ---------- অ্যাডমিন: Approve / Reject ---------- */
routes['GET /api/wallet-admin/pending'] = async (req, res) => {
  if (!adminOnly(req, res)) return;
  const list = await Deposit.find({ status: 'pending' }).sort({ createdAt: 1 }).limit(100)
    .populate('userId', 'name email');
  // SMS এসে থাকলে তার টাকার অংকও দেখাই, যাতে অংক না মিললে অ্যাডমিন বুঝতে পারে
  const sms = await SmsPayment.find({ trxId: { $in: list.map((d) => d.trxId) } });
  const smsBy = {}; sms.forEach((x) => { smsBy[x.trxId] = x; });
  sendJson(res, 200, list.map((d) => {
    const o = d.toObject ? d.toObject() : d;
    o.smsAmount = smsBy[d.trxId] ? smsBy[d.trxId].amount : null;
    return o;
  }));
};

routes['POST /api/wallet-admin/approve'] = async (req, res) => {
  if (!adminOnly(req, res)) return;
  const b = await readJson(req);
  if (!mongoose.isValidObjectId(b.id)) return sendJson(res, 400, { error: 'ভুল আইডি' });
  // একবারই Approve হবে (pending -> approved), তাই টাকা দুইবার যোগ হবে না
  const dep = await Deposit.findOneAndUpdate({ _id: b.id, status: 'pending' }, { status: 'approved' }, { new: true });
  if (!dep) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' });
  await User.updateOne({ _id: dep.userId }, { $inc: { balance: dep.amount } });
  await fulfillIntent(dep);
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

routes['GET /api/wallet-admin/orders'] = async (req, res) => {
  if (!adminOnly(req, res)) return;
  const all = new URL(req.url, 'http://x').searchParams.get('status') === 'all';
  const q = all ? {} : { status: 'pending' };
  const list = await Order.find(q).sort({ createdAt: all ? -1 : 1 }).limit(all ? 100 : 200).populate('userId', 'name email');
  sendJson(res, 200, list.map((o) => Object.assign(pubOrder(o), {
    _id: o._id, note: o.note, refunded: o.refunded,
    user: o.userId ? { name: o.userId.name, email: o.userId.email } : null,
  })));
};

// অর্ডার শেষ (completed) বা বাতিল (cancelled, টাকা ব্যালেন্সে ফেরত)। শুধু pending অর্ডারেই কাজ করে, তাই দুইবার ফেরত হয় না।
routes['POST /api/wallet-admin/order-status'] = async (req, res) => {
  if (!adminOnly(req, res)) return;
  const b = await readJson(req);
  if (!mongoose.isValidObjectId(b.id)) return sendJson(res, 400, { error: 'ভুল আইডি' });
  const st = String(b.status || '');
  if (st === 'completed') {
    const o = await Order.findOneAndUpdate({ _id: b.id, status: 'pending' }, { status: 'completed' }, { new: true });
    if (!o) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' });
    return sendJson(res, 200, { ok: true });
  }
  if (st === 'cancelled') {
    const note = String(b.note || '').slice(0, 200);
    // আগের বাতিল অর্ডারের ফেরত বাকি থাকলে (মাঝপথে সার্ভার বন্ধ হলে) সেটাও এখান থেকে মেটানো যায়
    let o = await Order.findOneAndUpdate({ _id: b.id, status: 'pending' }, { status: 'cancelled', note }, { new: true });
    if (!o) o = await Order.findOne({ _id: b.id, status: 'cancelled', refunded: false });
    if (!o) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' });
    const claim = await Order.findOneAndUpdate({ _id: o._id, refunded: false }, { refunded: true });
    if (claim) await User.updateOne({ _id: o.userId }, { $inc: { balance: o.price } });
    return sendJson(res, 200, { ok: true, refunded: o.price });
  }
  sendJson(res, 400, { error: 'ভুল স্ট্যাটাস' });
};

/* ---------- server.js এর সাথে জোড়া ---------- */
const OURS = ['/api/auth/', '/api/me', '/api/wallet/', '/api/wallet-admin/', '/api/sms/', '/api/sms-webhook', '/api/orders'];

// true দিলে অনুরোধটা এই ফাইল সামলে নিয়েছে
function handle(req, res, pathname) {
  if (pathname === '/auth-wallet.js') {            // সোর্স ফাইল বাইরে থেকে খোলা যাবে না
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
    return true;
  }
  if (pathname === '/ffx-admin' || pathname === '/ffx-admin/') {   // অ্যাডমিন পেজ (ভেতরে ঢুকতে ADMIN_KEY লাগে)
    fs.readFile(path.join(__dirname, 'orders-admin.html'), (err, buf) => {
      if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('orders-admin.html পাওয়া যায়নি'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' });
      res.end(buf);
    });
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

/* ---------- নতুন অ্যাডমিন প্যানেলের রুট (admin.html): Orders, Add Money, Users ---------- */
if (ENABLED) {
  Setting = mongoose.models.Setting || mongoose.model('Setting', new mongoose.Schema({ _id: String, data: mongoose.Schema.Types.Mixed }, { minimize: false }));
  RedeemCode = mongoose.models.RedeemCode || mongoose.model('RedeemCode', new mongoose.Schema({
    code: { type: String, required: true, unique: true },
    amount: { type: Number, required: true },
    usedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    usedAt: Date,
  }, { timestamps: true }));
}
const PAY_KEYS = ['bkash', 'nagad', 'rocket', 'upay', 'binance', 'binanceNetwork'];
function newCode() {
  const al = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', rb = require('crypto').randomBytes(12);
  let s = ''; for (let i = 0; i < 12; i++) s += al[rb[i] % al.length];
  return 'GX-' + s.slice(0, 4) + '-' + s.slice(4, 8) + '-' + s.slice(8, 12);
}
const UI_ST = { pending: 'Pending', completed: 'Completed', cancelled: 'Cancelled' };
const esc_re = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

async function cancelOrder(id, note) {
  let o = await Order.findOneAndUpdate({ _id: id, status: 'pending' }, { status: 'cancelled', note: note }, { new: true });
  if (!o) o = await Order.findOne({ _id: id, status: 'cancelled', refunded: false });
  if (!o) return null;
  const claim = await Order.findOneAndUpdate({ _id: o._id, refunded: false }, { refunded: true });
  if (claim) await User.updateOne({ _id: o.userId }, { $inc: { balance: o.price } });   // টাকা একবারই ফেরত যায়
  return o;
}

async function adminApi(req, res, pathname) {
  const m = req.method;
  const url = new URL(req.url, 'http://x');
  const NOT_YET = /^\/api\/admin\/(codes|payment|autotopup|custom)$/;
  const NEW_OK = /^\/api\/admin\/(codes|payment)$/;
  if (!(pathname === '/api/admin/orders' || pathname === '/api/admin/addmoney' || pathname === '/api/admin/users' ||
        /^\/api\/admin\/(orders|addmoney|users)\/[a-f0-9]{24}\//.test(pathname) || NOT_YET.test(pathname))) return false;
  if (!ENABLED) { sendJson(res, 503, { error: 'ওয়ালেট সিস্টেম এখনো চালু হয়নি' }); return true; }

  if (m === 'GET' && pathname === '/api/admin/orders') {
    const s = url.searchParams.get('status') || '';
    const q = s === 'Pending' ? { status: 'pending' } : s === 'Completed' ? { status: 'completed' }
      : (s === 'Cancelled' || s === 'Rejected') ? { status: 'cancelled' } : {};
    const list = await Order.find(q).sort({ createdAt: -1 }).limit(200).populate('userId', 'name email');
    sendJson(res, 200, { orders: list.map((o) => ({
      _id: o._id, packageName: o.packageName, product: o.product, price: o.price, uid: o.playerId,
      customer: o.userId ? { name: o.userId.name, email: o.userId.email } : {},
      payMethod: 'wallet', status: UI_ST[o.status] || o.status, adminNote: o.note || '',
      createdAt: o.createdAt, delivery: 'none',
    })) });
    return true;
  }

  let x = /^\/api\/admin\/orders\/([a-f0-9]{24})\/(complete|reject|retry)$/.exec(pathname);
  if (m === 'POST' && x) {
    const b = await readJson(req);
    if (x[2] === 'complete') {
      const o = await Order.findOneAndUpdate({ _id: x[1], status: 'pending' },
        { status: 'completed', note: String(b.code || b.note || '').slice(0, 200) }, { new: true });
      if (!o) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' }), true;
      return sendJson(res, 200, { ok: true }), true;
    }
    if (x[2] === 'reject') {
      const o = await cancelOrder(x[1], String(b.note || '').slice(0, 200));
      if (!o) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' }), true;
      return sendJson(res, 200, { ok: true, refunded: o.price }), true;
    }
    return sendJson(res, 400, { error: 'Auto topup এখনো চালু নেই' }), true;
  }

  if (m === 'GET' && pathname === '/api/admin/addmoney') {
    const s = url.searchParams.get('status') || '';
    const q = s === '' ? {} : (['pending', 'approved', 'rejected'].indexOf(s) >= 0 ? { status: s } : { status: '__none__' });
    const list = await Deposit.find(q).sort({ createdAt: -1 }).limit(100).populate('userId', 'name email');
    const sms = await SmsPayment.find({ trxId: { $in: list.map((d) => d.trxId) } });
    const smsBy = {}; sms.forEach((p) => { smsBy[p.trxId] = p; });
    sendJson(res, 200, { requests: list.map((d) => ({
      _id: d._id, amount: d.amount, method: d.method, status: d.status, trxId: d.trxId, senderNumber: '',
      customer: d.userId ? { name: d.userId.name, email: d.userId.email } : {},
      autoVerified: !!(smsBy[d.trxId] && Number(smsBy[d.trxId].amount) === Number(d.amount)),
      createdAt: d.createdAt,
    })) });
    return true;
  }

  x = /^\/api\/admin\/addmoney\/([a-f0-9]{24})\/(approve|reject)$/.exec(pathname);
  if (m === 'POST' && x) {
    if (x[2] === 'approve') {
      const dep = await Deposit.findOneAndUpdate({ _id: x[1], status: 'pending' }, { status: 'approved' }, { new: true });
      if (!dep) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' }), true;
      await User.updateOne({ _id: dep.userId }, { $inc: { balance: dep.amount } });
      await fulfillIntent(dep);
      return sendJson(res, 200, { ok: true }), true;
    }
    const dep = await Deposit.findOneAndUpdate({ _id: x[1], status: 'pending' }, { status: 'rejected' });
    if (!dep) return sendJson(res, 409, { error: 'এটা আগেই প্রসেস হয়েছে' }), true;
    return sendJson(res, 200, { ok: true }), true;
  }

  if (m === 'GET' && pathname === '/api/admin/users') {
    const term = String(url.searchParams.get('q') || '').trim().slice(0, 60);
    const f = term ? { $or: [{ name: new RegExp(esc_re(term), 'i') }, { email: new RegExp(esc_re(term), 'i') }] } : {};
    const total = await User.countDocuments(f);
    const list = await User.find(f).sort({ createdAt: -1 }).limit(100);
    sendJson(res, 200, { total: total, users: list.map((u) => ({ id: u._id, name: u.name, email: u.email, balance: u.balance, createdAt: u.createdAt })) });
    return true;
  }

  x = /^\/api\/admin\/users\/([a-f0-9]{24})\/balance$/.exec(pathname);
  if (m === 'POST' && x) {
    const b = await readJson(req);
    const amt = Math.round(Number(b.amount) * 100) / 100;
    if (!isFinite(amt) || amt <= 0 || amt > 1000000) return sendJson(res, 400, { error: 'টাকার অংক ঠিক নেই' }), true;
    let u;
    if (b.action === 'subtract') {
      u = await User.findOneAndUpdate({ _id: x[1], balance: { $gte: amt } }, { $inc: { balance: -amt } }, { new: true });
      if (!u) return sendJson(res, 400, { error: 'ব্যালেন্স কম বা ইউজার নেই' }), true;
    } else if (b.action === 'add') {
      u = await User.findOneAndUpdate({ _id: x[1] }, { $inc: { balance: amt } }, { new: true });
      if (!u) return sendJson(res, 404, { error: 'ইউজার পাওয়া যায়নি' }), true;
    } else return sendJson(res, 400, { error: 'ভুল অ্যাকশন' }), true;
    return sendJson(res, 200, { ok: true, balance: u.balance }), true;
  }

  if (pathname === '/api/admin/payment') {
    if (m === 'GET') {
      const s = await Setting.findById('payment');
      const d = (s && s.data) || {};
      const cur = { bkash: BKASH_NUMBER, nagad: NAGAD_NUMBER, rocket: ROCKET_NUMBER, upay: UPAY_NUMBER, binance: '', binanceNetwork: '' };
      const out = {}; PAY_KEYS.forEach((k) => { out[k] = typeof d[k] === 'string' ? d[k] : cur[k]; });
      return sendJson(res, 200, { payment: out }), true;
    }
    if (m === 'POST') {
      const b = await readJson(req), data = {};
      PAY_KEYS.forEach((k) => { data[k] = String(b[k] == null ? '' : b[k]).replace(/[<>"'`]/g, '').trim().slice(0, 200); });
      await Setting.findOneAndUpdate({ _id: 'payment' }, { data: data }, { upsert: true, new: true });
      return sendJson(res, 200, { ok: true }), true;
    }
  }

  if (pathname === '/api/admin/codes') {
    if (m === 'GET') {
      const list = await RedeemCode.find({}).sort({ createdAt: -1 }).limit(50);
      return sendJson(res, 200, { codes: list.map((c) => ({ code: c.code, amount: c.amount, usedBy: c.usedBy, usedAt: c.usedAt })) }), true;
    }
    if (m === 'POST') {
      const b = await readJson(req);
      const amount = Math.round(Number(b.amount) * 100) / 100, count = parseInt(b.count, 10);
      if (!isFinite(amount) || amount <= 0 || amount > 50000) return sendJson(res, 400, { error: 'টাকার অংক ১ থেকে ৫০,০০০ এর মধ্যে দিন' }), true;
      if (!(count >= 1 && count <= 100)) return sendJson(res, 400, { error: 'কোডের সংখ্যা ১ থেকে ১০০ এর মধ্যে দিন' }), true;
      const made = [];
      for (let i = 0; i < count; i++) {
        for (let t = 0; t < 5; t++) {
          const code = newCode();
          try { await RedeemCode.create({ code: code, amount: amount }); made.push(code); break; }
          catch (e) { if (!(e && e.code === 11000)) throw e; }
        }
      }
      return sendJson(res, 200, { ok: true, codes: made }), true;
    }
  }

  if (m === 'GET' && pathname === '/api/admin/autotopup') return sendJson(res, 200, { enabled: false }), true;
  sendJson(res, 501, { error: 'এই ফিচার এখনো যুক্ত হয়নি' });
  return true;
}

module.exports = { handle, adminApi, setHtmlProvider, _test: { parseSms, hashPassword, checkPassword, signToken, userIdFrom, parseCatalog } };
