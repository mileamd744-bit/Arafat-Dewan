// models/index.js — MongoDB (mongoose) models: ইউজার, ডিপোজিট, SMS পেমেন্ট।
// একাধিকবার require করলেও নিরাপদ (আগের মডেল থাকলে সেটাই ফেরত দেয়)।
const mongoose = require('mongoose');
const { Schema } = mongoose;
const def = (name, schema) => mongoose.models[name] || mongoose.model(name, schema);

const User = def('User', new Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  name: { type: String, default: '', trim: true, maxlength: 60 },
  passwordHash: { type: String, default: '' },          // শুধু Google দিয়ে ঢুকলে ফাঁকা
  googleId: { type: String, unique: true, sparse: true },
  balance: { type: Number, default: 0, min: 0 },
}, { timestamps: true }));

// টাকা-যোগের অনুরোধ (Add Money)
const Deposit = def('Deposit', new Schema({
  userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  amount: { type: Number, required: true },
  method: { type: String, enum: ['bkash', 'nagad', 'rocket', 'upay'], required: true },
  senderNumber: { type: String, default: '' },             // ঐচ্ছিক: যে নম্বর থেকে টাকা পাঠানো হয়েছে
  trxId: { type: String, required: true, unique: true },  // একই TrxID দুইবার নয়
  status: { type: String, enum: ['pending', 'approved', 'rejected'], default: 'pending', index: true },
  autoVerified: { type: Boolean, default: false },         // SMS মিলিয়ে অটো Approve হলে true
}, { timestamps: true }));

// ফোন থেকে ফরওয়ার্ড হওয়া পেমেন্ট SMS (অটো যাচাইয়ের জন্য)
const SmsPayment = def('SmsPayment', new Schema({
  trxId: { type: String, unique: true, required: true },
  amount: { type: Number, required: true },
  method: String,
  sender: String,
  used: { type: Boolean, default: false, index: true },
  createdAt: { type: Date, default: Date.now, expires: 60 * 60 * 24 * 30 },
}));

module.exports = { User, Deposit, SmsPayment };
