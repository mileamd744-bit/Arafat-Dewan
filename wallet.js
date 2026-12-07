// wallet.js — ব্যালেন্স যোগ (atomic)।
const { User } = require('./models');
const round = (n) => Math.round(Number(n) * 100) / 100;

async function credit(userId, amount) {
  amount = round(amount);
  if (!(amount > 0)) throw new Error('bad amount');
  return User.updateOne({ _id: userId }, { $inc: { balance: amount } });
}

module.exports = { credit };
