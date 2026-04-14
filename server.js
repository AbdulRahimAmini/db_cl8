require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'orphan_welfare_secret_2024';
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/orphan_mgmt';

// ── Middleware ─────────────────────────────────────────────────────────────
app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ── MongoDB Connection ────────────────────────────────────────────────────
mongoose.connect(MONGODB_URI)
  .then(() => console.log('✅ MongoDB connected'))
  .catch(err => console.error('❌ MongoDB error:', err));

// ── Schemas ───────────────────────────────────────────────────────────────
const UserSchema = new mongoose.Schema({
  uid: String,
  username: { type: String, unique: true },
  password: String,
  fullName: String,
  role: { type: String, enum: ['admin', 'editor', 'viewer'], default: 'viewer' }
}, { timestamps: true });

const OrphanSchema = new mongoose.Schema({
  id: { type: String, unique: true },
  name: String, age: Number, father: String, grandfather: String,
  mother: String, guardian: String, guardianFather: String,
  mobile: String, address: String, notes: String,
  status: { type: String, default: 'Healthy' },
  school: String, edutype: String, grade: String,
  photo: String, attachments: Array,
  studentType: { type: String, default: 'orphan' },
  createdAt: String, updatedAt: String
}, { strict: false });

const SchoolSchema = new mongoose.Schema({
  id: { type: String, unique: true },
  name: String, address: String, phone: String, notes: String,
  createdAt: String
}, { strict: false });

const ScoreSchema = new mongoose.Schema({
  id: String,
  orphanId: String, month: String, season: String,
  subject: String, score: Number
}, { strict: false });

const GraduateSchema = new mongoose.Schema({
  id: { type: String, unique: true }
}, { strict: false });

const BookSchema = new mongoose.Schema({
  id: { type: String, unique: true }
}, { strict: false });

const BookTxSchema = new mongoose.Schema({
  id: { type: String, unique: true }
}, { strict: false });

// Single-document collections (config)
const ConfigSchema = new mongoose.Schema({
  key: { type: String, unique: true },
  value: mongoose.Schema.Types.Mixed
});

// ── Models ────────────────────────────────────────────────────────────────
const User      = mongoose.model('User', UserSchema);
const Orphan    = mongoose.model('Orphan', OrphanSchema);
const School    = mongoose.model('School', SchoolSchema);
const Score     = mongoose.model('Score', ScoreSchema);
const Graduate  = mongoose.model('Graduate', GraduateSchema);
const Book      = mongoose.model('Book', BookSchema);
const BookTx    = mongoose.model('BookTx', BookTxSchema);
const Config    = mongoose.model('Config', ConfigSchema);

// ── Ping (no auth) ──────────────────────────────────────────────────────
app.get('/api/config/ping', (req, res) => res.json({ ok: true, time: new Date() }));

// ── Auth Middleware ───────────────────────────────────────────────────────
function auth(req, res, next) {
  const token = req.headers['authorization']?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

function adminOnly(req, res, next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

// ── Seed default users on first run ──────────────────────────────────────
async function seedUsers() {
  const count = await User.countDocuments();
  if (count === 0) {
    const defaults = [
      { uid: 'u1', username: 'admin',  password: await bcrypt.hash('admin123', 10), fullName: 'System Administrator', role: 'admin' },
      { uid: 'u2', username: 'editor', password: await bcrypt.hash('edit123',  10), fullName: 'Data Editor',          role: 'editor' },
      { uid: 'u3', username: 'viewer', password: await bcrypt.hash('view123',  10), fullName: 'Read-Only Viewer',      role: 'viewer' },
    ];
    await User.insertMany(defaults);
    console.log('✅ Default users seeded');
  }
}
mongoose.connection.once('open', seedUsers);

// ══════════════════════════════════════════════════════════════════════════
// AUTH ROUTES
// ══════════════════════════════════════════════════════════════════════════
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (!user) return res.status(401).json({ error: 'نام کاربری یا رمز عبور اشتباه است' });
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: 'نام کاربری یا رمز عبور اشتباه است' });
    const token = jwt.sign(
      { id: user._id, uid: user.uid, username: user.username, fullName: user.fullName, role: user.role },
      JWT_SECRET, { expiresIn: '24h' }
    );
    res.json({ token, user: { id: user.uid || user._id.toString(), username: user.username, fullName: user.fullName, role: user.role } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════
// USERS ROUTES (admin only)
// ══════════════════════════════════════════════════════════════════════════
app.get('/api/users', auth, adminOnly, async (req, res) => {
  const users = await User.find({}, '-password');
  res.json(users.map(u => ({ id: u.uid || u._id.toString(), username: u.username, fullName: u.fullName, role: u.role })));
});

app.post('/api/users', auth, adminOnly, async (req, res) => {
  try {
    const { id, username, password, fullName, role } = req.body;
    const hashed = await bcrypt.hash(password, 10);
    const u = new User({ uid: id || 'u'+Date.now(), username, password: hashed, fullName, role });
    await u.save();
    res.json({ id: u.uid, username: u.username, fullName: u.fullName, role: u.role });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

app.put('/api/users/:uid', auth, adminOnly, async (req, res) => {
  try {
    const { username, password, fullName, role } = req.body;
    const update = { username, fullName, role };
    if (password) update.password = await bcrypt.hash(password, 10);
    await User.findOneAndUpdate({ uid: req.params.uid }, update);
    res.json({ ok: true });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/users/:uid', auth, adminOnly, async (req, res) => {
  await User.findOneAndDelete({ uid: req.params.uid });
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════════
// ORPHANS ROUTES
// ══════════════════════════════════════════════════════════════════════════
app.get('/api/orphans', auth, async (req, res) => {
  const list = await Orphan.find({}, '-__v -_id').lean();
  res.json(list);
});

app.post('/api/orphans', auth, async (req, res) => {
  try {
    const o = new Orphan(req.body);
    await o.save();
    res.json({ ok: true });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

// Bulk replace (save all orphans)
app.put('/api/orphans', auth, async (req, res) => {
  try {
    const list = req.body; // array
    await Orphan.deleteMany({});
    if (list.length) await Orphan.insertMany(list, { ordered: false }).catch(()=>{});
    res.json({ ok: true, count: list.length });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

app.put('/api/orphans/:id', auth, async (req, res) => {
  try {
    await Orphan.findOneAndUpdate({ id: req.params.id }, req.body, { upsert: true });
    res.json({ ok: true });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/orphans/:id', auth, async (req, res) => {
  await Orphan.findOneAndDelete({ id: req.params.id });
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════════
// SCHOOLS ROUTES
// ══════════════════════════════════════════════════════════════════════════
app.get('/api/schools', auth, async (req, res) => {
  const list = await School.find({}, '-__v -_id').lean();
  res.json(list);
});

app.put('/api/schools', auth, async (req, res) => {
  try {
    const list = req.body;
    await School.deleteMany({});
    if (list.length) await School.insertMany(list, { ordered: false }).catch(()=>{});
    res.json({ ok: true });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

app.put('/api/schools/:id', auth, async (req, res) => {
  await School.findOneAndUpdate({ id: req.params.id }, req.body, { upsert: true });
  res.json({ ok: true });
});

app.delete('/api/schools/:id', auth, async (req, res) => {
  await School.findOneAndDelete({ id: req.params.id });
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════════
// SCORES ROUTES
// ══════════════════════════════════════════════════════════════════════════
app.get('/api/scores', auth, async (req, res) => {
  const list = await Score.find({}, '-__v -_id').lean();
  res.json(list);
});

app.put('/api/scores', auth, async (req, res) => {
  try {
    const list = req.body;
    await Score.deleteMany({});
    if (list.length) await Score.insertMany(list, { ordered: false }).catch(()=>{});
    res.json({ ok: true });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════
// CONFIG (subjects, season_days, backups) – key-value store
// ══════════════════════════════════════════════════════════════════════════
app.get('/api/config/:key', auth, async (req, res) => {
  const doc = await Config.findOne({ key: req.params.key }).lean();
  res.json(doc ? doc.value : null);
});

app.put('/api/config/:key', auth, async (req, res) => {
  await Config.findOneAndUpdate({ key: req.params.key }, { value: req.body }, { upsert: true });
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════════
// GRADUATES ROUTES
// ══════════════════════════════════════════════════════════════════════════
app.get('/api/graduates', auth, async (req, res) => {
  const list = await Graduate.find({}, '-__v -_id').lean();
  res.json(list);
});

app.put('/api/graduates', auth, async (req, res) => {
  try {
    const list = req.body;
    await Graduate.deleteMany({});
    if (list.length) await Graduate.insertMany(list, { ordered: false }).catch(()=>{});
    res.json({ ok: true });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════
// BOOKS ROUTES
// ══════════════════════════════════════════════════════════════════════════
app.get('/api/books', auth, async (req, res) => {
  const list = await Book.find({}, '-__v -_id').lean();
  res.json(list);
});

app.put('/api/books', auth, async (req, res) => {
  try {
    const list = req.body;
    await Book.deleteMany({});
    if (list.length) await Book.insertMany(list, { ordered: false }).catch(()=>{});
    res.json({ ok: true });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

// ══════════════════════════════════════════════════════════════════════════
// BOOK TRANSACTIONS ROUTES
// ══════════════════════════════════════════════════════════════════════════
app.get('/api/book-tx', auth, async (req, res) => {
  const list = await BookTx.find({}, '-__v -_id').lean();
  res.json(list);
});

app.put('/api/book-tx', auth, async (req, res) => {
  try {
    const list = req.body;
    await BookTx.deleteMany({});
    if (list.length) await BookTx.insertMany(list, { ordered: false }).catch(()=>{});
    res.json({ ok: true });
  } catch(e) { res.status(400).json({ error: e.message }); }
});

// ── Catch-all → serve frontend ─────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── Start ─────────────────────────────────────────────────────────────────
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
