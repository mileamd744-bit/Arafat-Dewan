// smsParse.js — parse incoming credit SMS from bKash, Nagad, Rocket and Upay.
function digitsToEnglish(value) {
  const bn = '০১২৩৪৫৬৭৮৯';
  return String(value || '').replace(/[০-৯]/g, (d) => String(bn.indexOf(d)));
}

function normalizePhone(value) {
  let n = digitsToEnglish(value).replace(/[^0-9]/g, '');
  if (n.startsWith('8801') && n.length >= 13) n = '0' + n.slice(3);
  return n;
}

function detectMethod(from) {
  // নিরাপত্তা: মাধ্যম ঠিক হয় শুধু SMS-এর প্রেরক-নাম (from) দিয়ে, মেসেজের লেখা দিয়ে নয়।
  // নাহলে সাধারণ নম্বর থেকে পাঠানো নকল "received… TrxID…" মেসেজ দিয়ে কেউ ব্যালেন্স নিতে পারত।
  const f = String(from || '').toLowerCase();
  if (/bkash|বিকাশ/.test(f)) return 'bkash';
  if (/nagad|নগদ/.test(f)) return 'nagad';
  if (/rocket|dbbl|16216|রকেট/.test(f)) return 'rocket';
  if (/upay|উপায়/.test(f)) return 'upay';
  return '';
}

function parseSms(text, from) {
  const msg = digitsToEnglish(text).replace(/\s+/g, ' ').trim();
  if (!msg) return null;
  const method = detectMethod(from);
  if (!method) return null; // অচেনা প্রেরক (bKash/Nagad/Rocket/Upay নয়) → ইগনোর

  // Only accept incoming-credit messages. Never treat sent/payment-out SMS as a deposit.
  const incoming = /\b(receiv(?:e|ed)|cash\s*in|money\s+received|payment\s+received|credited\s+to|has\s+been\s+credited)\b/i.test(msg);
  const outgoing = /\b(you\s+have\s+(?:sent|paid)|cash\s*out|sent\s+money|payment\s+to|you\s+paid|debited)\b/i.test(msg);
  if (!incoming || outgoing) return null;

  const amountMatch = msg.match(/(?:Tk\.?|BDT|৳)\s*([\d,]+(?:\.\d{1,2})?)/i)
    || msg.match(/\bAmount\s*:?\s*([\d,]+(?:\.\d{1,2})?)/i);
  const trxMatch = msg.match(/\b(?:Trx\s*ID|Txn\s*ID|Transaction\s*ID|TrxId|TxnId)\s*[:#\-]?\s*([A-Z0-9]{6,24})\b/i);
  if (!amountMatch || !trxMatch) return null;

  const amount = Number(amountMatch[1].replace(/,/g, ''));
  if (!Number.isFinite(amount) || amount <= 0) return null;

  const senderMatch = msg.match(/\bfrom\s*[:\-]?\s*((?:\+?88)?0?1[0-9০-৯]{9})\b/i)
    || msg.match(/\bSender\s*:?\s*((?:\+?88)?0?1[0-9০-৯]{9})\b/i);
  const sender = senderMatch ? normalizePhone(senderMatch[1]) : '';

  return {
    trxId: trxMatch[1].toUpperCase(),
    amount,
    sender,
    method
  };
}

function sameNumber(a, b) {
  const x = normalizePhone(a).slice(0, 11);
  const y = normalizePhone(b).slice(0, 11);
  return !!x && !!y && x === y;
}

module.exports = { parseSms, sameNumber, detectMethod, normalizePhone };
