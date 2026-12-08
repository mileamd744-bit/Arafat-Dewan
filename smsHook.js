// smsHook.js — SMS Forwarder-এর ওয়েবহুক নেয় এবং অপেক্ষমাণ ডিপোজিটের সাথে মেলায়।
const crypto = require('crypto');
const { parseSms, sameNumber } = require('./smsParse');

function keyOk(given) {
  const want = (process.env.SMS_WEBHOOK_KEY || '').trim();
  if (!want || !given) return false;
  const a = Buffer.from(String(given).trim());
  const b = Buffer.from(want);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function readRaw(req, limit) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on('data', (c) => {
      n += c.length;
      if (n > limit) { reject(new Error('too_large')); req.destroy(); }
      else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function extract(raw, query) {
  let text = '', from = '';
  const pick = (o) => {
    if (!o || typeof o !== 'object') return;
    // SMS Forwarder টেমপ্লেট এবং প্রচলিত wrapper ফরম্যাট
    text = o.message || o.text || o.body || o.sms || o.content || o.msg || o.messageBody || text;
    from = o.from || o.sender || o.address || o.number || o.phone || o.origin || from;
    if (o.data && typeof o.data === 'object') pick(o.data);
    if (o.payload && typeof o.payload === 'object') pick(o.payload);
  };
  let parsed = null;
  try { parsed = JSON.parse(raw); } catch (_) {}
  if (parsed && typeof parsed === 'object') pick(parsed);
  else if (/^[\w.\-\[\]]+=/.test(raw)) {
    try { pick(Object.fromEntries(new URLSearchParams(raw))); } catch (_) {}
  } else {
    // JSON ভেঙে গেলে (SMS-এর ভেতরে নতুন লাইন বা " থাকলে অ্যাপ এমন JSON পাঠাতে পারে) হাতে বের করি,
    // নইলে প্রেরকের নাম হারিয়ে গিয়ে আসল SMS ইগনোর হয়ে যেত।
    const sm = raw.match(/"(?:sender|from|address)"\s*:\s*"([^"]*)"/);
    const mm = raw.match(/"(?:message|text|msg|body)"\s*:\s*"([\s\S]*?)"\s*(?:,\s*"[A-Za-z_-]+"\s*:|\}\s*$)/);
    if (sm) from = sm[1];
    text = mm ? mm[1] : raw;
  }
  if (!text && query) pick(Object.fromEntries(query));
  return { text: String(text || ''), from: String(from || '') };
}

// SMS এসে গেলে: অপেক্ষমাণ (pending) ডিপোজিট থাকলে TrxID + টাকা + মাধ্যম (+ নম্বর) মিলিয়ে নিজে Approve করে ব্যালেন্স যোগ করে।
async function reconcile(sms, models, wallet) {
  const { SmsPayment, Deposit } = models;
  const claim = () => SmsPayment.findOneAndUpdate({ trxId: sms.trxId, used: false }, { used: true });
  const fits = (amt, method, sender) =>
    sms.amount + 0.001 >= Number(amt)
    && (!sms.method || !method || sms.method === String(method).toLowerCase())
    && (!sms.sender || !sender || sameNumber(sms.sender, sender));

  const dep = await Deposit.findOne({ trxId: sms.trxId, status: 'pending' });
  if (dep && fits(dep.amount, dep.method, dep.senderNumber)) {
    const claimed = await claim();
    if (!claimed) return null;
    const done = await Deposit.findOneAndUpdate(
      { _id: dep._id, status: 'pending' },
      { status: 'approved', autoVerified: true },
      { new: true }
    );
    if (done) {
      await wallet.credit(done.userId, done.amount);
      return 'addmoney';
    }
    // ইতিমধ্যে অন্য কিছু ঘটে গেলে SMS নষ্ট না করে ছেড়ে দিই
    await SmsPayment.updateOne({ trxId: sms.trxId }, { used: false });
  }
  return null;
}

// deps: { req, res, sendJson, models }। রেট-লিমিট ও এরর হ্যান্ডলিং auth-wallet.js করে।
async function handle({ req, res, sendJson, models }) {
  const url = new URL(req.url, 'http://x');
  const given = req.headers['x-sms-key'] || req.headers['x-sms-secret']
    || (req.headers.authorization || '').replace(/^Bearer\s+/i, '') || url.searchParams.get('key');
  if (!(process.env.SMS_WEBHOOK_KEY || '').trim()) {
    console.warn('[sms-webhook] rejected: SMS_WEBHOOK_KEY (বা SMS_SECRET) সেট করা নেই');
    return sendJson(res, 503, { error: 'SMS_WEBHOOK_KEY not set' });
  }
  if (!keyOk(given)) {
    console.warn('[sms-webhook] rejected: invalid/missing key');
    return sendJson(res, 401, { error: 'bad key' });
  }

  const raw = await readRaw(req, 16 * 1024);
  const { text, from } = extract(raw, url.searchParams);
  const sms = parseSms(text, from);
  if (!sms) {
    console.log('[sms-webhook] received but ignored: not a recognized incoming-payment SMS; sender=' + String(from).slice(0, 40));
    return sendJson(res, 200, { ok: true, ignored: true, reason: 'unrecognized_incoming_sms' });
  }

  const wallet = require('./wallet');
  try {
    await models.SmsPayment.create({ trxId: sms.trxId, amount: sms.amount, method: sms.method, sender: sms.sender, used: false });
  } catch (e) {
    if (!(e && e.code === 11000)) throw e;
  }
  const matched = await reconcile(sms, models, wallet);
  console.log('[sms-webhook] parsed: method=' + (sms.method || 'unknown') + ' amount=' + sms.amount + ' trxId=' + sms.trxId + ' matched=' + (matched || 'none'));
  return sendJson(res, 200, { ok: true, trxId: sms.trxId, amount: sms.amount, method: sms.method || null, matched: matched || null });
}

module.exports = { handle, extract, reconcile };
