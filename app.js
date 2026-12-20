/* MediTrack AI — the whole MERN app in three files: index.html · style.css · app.js
   -----------------------------------------------------------------------------------------------
   This one file holds BOTH halves of the stack and picks the right one automatically:
     • `node app.js`        → the Node + Express + MongoDB/Mongoose server (API, auth, sync, static files)
     • loaded by index.html → the browser app (vanilla JS, local-first) with the React account/sync panel

   Run (VS Code terminal, Node 18+):
     npm init -y
     npm i express mongoose bcryptjs jsonwebtoken cookie-parser helmet express-rate-limit dotenv
     node app.js              → open http://localhost:3000
   MongoDB: local (mongodb://127.0.0.1:27017/meditrack) or set MONGODB_URI (e.g. Atlas). Optional env: JWT_SECRET, PORT.
   No server? Opening index.html with VS Code "Live Server" still works fully in local-only mode.
   Client sections: 1 helpers · 2 storage · 3 domain rules · 4 label text parsing · 5 reminder engine · 6 assistant · 7 UI · 8 cloud sync · 9 init */
'use strict';

if (typeof window === 'undefined') {
  /* ============================ SERVER (Node + Express + MongoDB/Mongoose) ============================
     Runs when this file is started with `node app.js`. Serves index.html / style.css / app.js and the JSON API under /api. */
  const path = require('path');
  let express, mongoose, bcrypt, jwt, helmet, rateLimit, cookieParser;
  try {
    express = require('express'); mongoose = require('mongoose'); bcrypt = require('bcryptjs'); jwt = require('jsonwebtoken');
    helmet = require('helmet'); rateLimit = require('express-rate-limit'); cookieParser = require('cookie-parser');
  } catch (e) {
    if (e.code !== 'MODULE_NOT_FOUND') throw e;
    console.error('\nMissing packages. In this folder run:\n\n  npm init -y\n  npm i express mongoose bcryptjs jsonwebtoken cookie-parser helmet express-rate-limit dotenv\n\nthen start again with:  node app.js\n');
    process.exit(1);
  }
  try { require('dotenv').config(); } catch { /* dotenv is optional */ }

  const PORT = Number(process.env.PORT) || 3000;
  const PROD = process.env.NODE_ENV === 'production';
  const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/meditrack';
  let SECRET = process.env.JWT_SECRET;
  if (!SECRET || SECRET.length < 32) {
    if (PROD) { console.error('Set JWT_SECRET (32+ random characters) when NODE_ENV=production.'); process.exit(1); }
    SECRET = require('crypto').randomBytes(48).toString('hex');
    console.warn('No JWT_SECRET set: using a temporary one (sign-ins reset whenever the server restarts).');
  }
  const ROUNDS = 12;

  /* ---- models ---- */
  const { Schema } = mongoose;
  const User = mongoose.model('User', new Schema({
    name: { type: String, required: true, trim: true, maxlength: 80 },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true, maxlength: 254 },
    passwordHash: { type: String, required: true },
  }, { timestamps: true }));
  // The whole client database as one document per user, with a version number for conflict detection.
  const Doc = mongoose.model('Doc', new Schema({
    user: { type: Schema.Types.ObjectId, ref: 'User', required: true, unique: true },
    data: { type: Schema.Types.Mixed, required: true },
    version: { type: Number, default: 1 },
  }, { timestamps: true, minimize: false }));
  const imgSchema = new Schema({ user: { type: Schema.Types.ObjectId, ref: 'User', required: true }, imageId: { type: String, required: true }, data: { type: String, required: true } }, { timestamps: true });
  imgSchema.index({ user: 1, imageId: 1 }, { unique: true });
  const Img = mongoose.model('Img', imgSchema);

  /* ---- helpers ---- */
  const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
  const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
  const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const COOKIE = { httpOnly: true, sameSite: 'strict', secure: PROD, path: '/' };
  const sign = (u) => jwt.sign({ sub: String(u._id) }, SECRET, { expiresIn: '7d', algorithm: 'HS256' });
  const setSession = (res, u) => res.cookie('mt_token', sign(u), { ...COOKIE, maxAge: 7 * 864e5 });
  const pub = (u) => ({ id: String(u._id), name: u.name, email: u.email });
  const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', ROUNDS);

  const LISTS = ['members', 'medicines', 'schedules', 'logs', 'history', 'notifications'];
  function validData(d) {
    if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
    if (!d.settings || typeof d.settings !== 'object' || Array.isArray(d.settings)) return false;
    if (!LISTS.every((k) => Array.isArray(d[k]))) return false;
    return d.members.length <= 100 && d.medicines.length <= 5000 && d.schedules.length <= 5000 && d.logs.length <= 20000 && d.history.length <= 5000 && d.notifications.length <= 1000;
  }
  const IMG_ID = /^[a-z0-9]{6,40}$/;
  const IMG_DATA = /^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;

  async function auth(req, res, next) {
    const token = req.cookies && req.cookies.mt_token;
    if (!token) return res.status(401).json({ error: 'Please sign in.' });
    try {
      const { sub } = jwt.verify(token, SECRET, { algorithms: ['HS256'] });
      const user = await User.findById(sub);
      if (!user) throw new Error('no such user');
      req.user = user;
      return next();
    } catch {
      res.clearCookie('mt_token', COOKIE);
      return res.status(401).json({ error: 'Your session expired. Please sign in again.' });
    }
  }
  async function conflict(res, user) {
    const cur = await Doc.findOne({ user: user._id }).lean();
    return res.status(409).json({ error: 'Your data changed on another device.', version: cur ? cur.version : 0, data: cur ? cur.data : null, updatedAt: cur ? cur.updatedAt : null });
  }

  /* ---- express app ---- */
  const server = express();
  if (process.env.TRUST_PROXY) server.set('trust proxy', Number(process.env.TRUST_PROXY) || 1);
  server.disable('x-powered-by');
  server.use(helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        'default-src': ["'self'"],
        // jsdelivr serves React and the Tesseract OCR engine; blob: + wasm are needed by the OCR worker
        'script-src': ["'self'", 'https://cdn.jsdelivr.net', "'wasm-unsafe-eval'", 'blob:'],
        'worker-src': ["'self'", 'blob:'],
        'style-src': ["'self'", "'unsafe-inline'"],
        'img-src': ["'self'", 'data:', 'blob:'],
        'connect-src': ["'self'", 'https://generativelanguage.googleapis.com', 'https://cdn.jsdelivr.net', 'https://tessdata.projectnaptha.com', 'blob:', 'data:'],
        'upgrade-insecure-requests': PROD ? [] : null,
      },
    },
  }));
  server.use(express.json({ limit: '5mb' }));
  server.use(cookieParser());

  // Only the three client files are public (so .env and node_modules can never be fetched).
  const sendFile = (name) => (req, res) => res.sendFile(path.join(__dirname, name));
  server.get(['/', '/index.html'], sendFile('index.html'));
  server.get('/style.css', sendFile('style.css'));
  server.get('/app.js', sendFile('app.js'));

  server.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 600, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many requests. Please slow down.' } }));
  server.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many attempts. Try again in a few minutes.' } }));
  server.use('/api', (req, res, next) => {                      // CSRF defence in depth (cookies are also SameSite=Strict)
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.get('x-meditrack') !== '1') return res.status(403).json({ error: 'Forbidden.' });
    return next();
  });
  server.use('/api', (req, res, next) => {                      // MongoDB down? The app keeps working locally.
    if (mongoose.connection.readyState !== 1) return res.status(503).json({ error: 'The database is not connected. Your data stays on this device.' });
    return next();
  });

  /* auth */
  server.post('/api/auth/register', wrap(async (req, res) => {
    const b = req.body || {}, name = str(b.name, 80), email = str(b.email, 254).toLowerCase(), pw = typeof b.password === 'string' ? b.password : '';
    if (!name) return res.status(400).json({ error: 'Enter your name.' });
    if (!EMAIL.test(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
    if (pw.length < 8) return res.status(400).json({ error: 'Use a password of at least 8 characters.' });
    if (Buffer.byteLength(pw) > 72) return res.status(400).json({ error: 'That password is too long (72 bytes max).' });
    if (await User.findOne({ email })) return res.status(409).json({ error: 'An account with that email already exists. Try signing in.' });
    let user;
    try { user = await User.create({ name, email, passwordHash: await bcrypt.hash(pw, ROUNDS) }); }
    catch (e) { if (e.code === 11000) return res.status(409).json({ error: 'An account with that email already exists. Try signing in.' }); throw e; }
    setSession(res, user);
    return res.status(201).json({ user: pub(user) });
  }));
  server.post('/api/auth/login', wrap(async (req, res) => {
    const b = req.body || {}, email = str(b.email, 254).toLowerCase(), pw = typeof b.password === 'string' ? b.password : '';
    const user = email ? await User.findOne({ email }) : null;
    const ok = await bcrypt.compare(pw, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) return res.status(401).json({ error: 'Incorrect email or password.' });
    setSession(res, user);
    return res.json({ user: pub(user) });
  }));
  server.post('/api/auth/logout', (req, res) => { res.clearCookie('mt_token', COOKIE); res.json({ ok: true }); });
  server.get('/api/auth/me', auth, (req, res) => res.json({ user: pub(req.user) }));
  server.delete('/api/auth/account', auth, wrap(async (req, res) => {
    const pw = typeof (req.body || {}).password === 'string' ? req.body.password : '';
    if (!(await bcrypt.compare(pw, req.user.passwordHash))) return res.status(401).json({ error: 'That password is incorrect.' });
    await Promise.all([Doc.deleteMany({ user: req.user._id }), Img.deleteMany({ user: req.user._id }), User.deleteOne({ _id: req.user._id })]);
    res.clearCookie('mt_token', COOKIE);
    return res.json({ ok: true });
  }));

  /* data snapshot */
  server.get('/api/data', auth, wrap(async (req, res) => {
    const doc = await Doc.findOne({ user: req.user._id }).lean();
    res.json({ version: doc ? doc.version : 0, data: doc ? doc.data : null, updatedAt: doc ? doc.updatedAt : null });
  }));
  server.put('/api/data', auth, wrap(async (req, res) => {
    const { data, baseVersion } = req.body || {};
    if (!validData(data) || !Number.isInteger(baseVersion) || baseVersion < 0) return res.status(400).json({ error: 'That data isn’t in the expected format.' });
    data.settings.geminiKey = '';                               // an API key must never be stored server-side
    let doc;
    if (baseVersion === 0) {
      try { doc = await Doc.create({ user: req.user._id, data, version: 1 }); }
      catch (e) { if (e.code === 11000) return conflict(res, req.user); throw e; }
    } else {
      doc = await Doc.findOneAndUpdate({ user: req.user._id, version: baseVersion }, { $set: { data }, $inc: { version: 1 } }, { returnDocument: 'after' });
      if (!doc) return conflict(res, req.user);
    }
    return res.json({ version: doc.version });
  }));
  server.delete('/api/data', auth, wrap(async (req, res) => {
    await Promise.all([Doc.deleteMany({ user: req.user._id }), Img.deleteMany({ user: req.user._id })]);
    res.json({ ok: true });
  }));

  /* pack photos */
  server.get('/api/images', auth, wrap(async (req, res) => {
    const rows = await Img.find({ user: req.user._id }).lean();
    if (req.query.full) return res.json({ images: Object.fromEntries(rows.map((r) => [r.imageId, r.data])) });
    return res.json({ ids: rows.map((r) => r.imageId) });
  }));
  server.put('/api/images/:id', auth, wrap(async (req, res) => {
    const data = (req.body || {}).data;
    if (!IMG_ID.test(req.params.id) || typeof data !== 'string' || data.length > 700000 || !IMG_DATA.test(data)) return res.status(400).json({ error: 'That isn’t a valid image.' });
    if ((await Img.countDocuments({ user: req.user._id })) >= 2000) return res.status(400).json({ error: 'Photo limit reached.' });
    await Img.findOneAndUpdate({ user: req.user._id, imageId: req.params.id }, { $set: { data } }, { upsert: true });
    return res.json({ ok: true });
  }));
  server.delete('/api/images/:id', auth, wrap(async (req, res) => {
    if (!IMG_ID.test(req.params.id)) return res.status(400).json({ error: 'Bad image id.' });
    await Img.deleteOne({ user: req.user._id, imageId: req.params.id });
    return res.json({ ok: true });
  }));

  server.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));
  server.use((err, req, res, next) => {                         // eslint-disable-line no-unused-vars
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'That request is too large.' });
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON.' });
    console.error(err);
    return res.status(500).json({ error: 'Something went wrong on the server.' });
  });

  /* ---- start: the web server comes up first; MongoDB connects in the background and retries ---- */
  function connectDb() {
    mongoose.connect(MONGODB_URI, { serverSelectionTimeoutMS: 5000 })
      .then(() => console.log('MongoDB connected.'))
      .catch((e) => { console.warn(`MongoDB not reachable (${e.message}). Running local-only; retrying in 10 s…`); setTimeout(connectDb, 10000); });
  }
  server.listen(PORT, () => { console.log(`MediTrack AI running at http://localhost:${PORT}`); connectDb(); });
} else {
(() => {
'use strict';

/* ================================================================ 1. helpers */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let clock = () => new Date();                       // replaceable, so the reminder engine can be tested with a fake time
const now = () => clock();
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
const pad = (n) => String(n).padStart(2, '0');
const dstr = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const today = () => dstr(now());
const parseD = (s) => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); };
const daysBetween = (a, b) => Math.round((parseD(b) - parseD(a)) / 864e5);
const addDays = (s, n) => { const d = parseD(s); d.setDate(d.getDate() + n); return dstr(d); };
const validDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s) && dstr(parseD(s)) === s;
const fmtDate = (s) => (s ? parseD(s).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }) : '—');
const fmtTime = (ms) => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const fmtDT = (ms) => new Date(ms).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
const num = (v) => (v === '' || v == null ? null : Number(v));
const round3 = (n) => Math.round(n * 1000) / 1000;
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const clean = (s, max = 200) => String(s ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').trim().slice(0, max);

/* ================================================================ 2. storage */
const KEY = 'meditrack.v1', UI_KEY = 'meditrack.ui', IMG = 'meditrack.img.';
const NOTIF_TYPES = { dose: 'Dose reminders', expiry: 'Upcoming expiry', expired: 'Expired medicines', lowstock: 'Low stock', missed: 'Missed doses', refill: 'Refill reminders' };
const EVENT_LABELS = { medicine_added: 'Medicine added', medicine_updated: 'Medicine updated', medicine_removed: 'Medicine removed', restocked: 'Restocked', reordered: 'Reordered',
  schedule_created: 'Schedule created', schedule_updated: 'Schedule changed', schedule_deleted: 'Schedule removed', dose_taken: 'Dose taken', dose_skipped: 'Dose skipped',
  dose_missed: 'Dose missed', dose_snoozed: 'Dose snoozed', medicine_expired: 'Medicine expired' };
const freshDb = () => ({ v: 1, settings: { thresholds: [30, 15, 7, 0], grace: 60, snooze: 10, notif: {}, geminiKey: '' },
  members: [], medicines: [], schedules: [], logs: [], history: [], notifications: [] });
let db, ui = { memberId: null }, startupWarning = '';

const store = {
  get: (k) => { try { return localStorage.getItem(k); } catch { return null; } },
  set: (k, v) => { try { localStorage.setItem(k, v); return true; } catch { return false; } },
  del: (k) => { try { localStorage.removeItem(k); } catch { /* storage blocked */ } },
  keys: () => { try { return Object.keys(localStorage).filter((k) => k.startsWith('meditrack.')); } catch { return []; } },
};

function normalise(d) {
  const base = freshDb();
  const out = { ...base, ...d, settings: { ...base.settings, ...(d.settings || {}) } };
  for (const k of ['members', 'medicines', 'schedules', 'logs', 'history', 'notifications']) if (!Array.isArray(out[k])) out[k] = [];
  return out;
}
function load() {
  const raw = store.get(KEY);
  if (!raw) return freshDb();
  try {
    const d = JSON.parse(raw);
    if (!d || typeof d !== 'object' || Array.isArray(d)) throw new Error('bad shape');
    return normalise(d);
  } catch {
    store.set(KEY + '.corrupt', raw);       // never destroy what we couldn't read
    startupWarning = 'Your saved data could not be read, so MediTrack started fresh. A copy of the unreadable data was kept in this browser.';
    return freshDb();
  }
}
function save(auto = false) {           // auto = called by the reminder engine rather than by a user action
  if (store.set(KEY, JSON.stringify(db))) { cloudAfterSave(auto); return true; }
  toast('Could not save: this browser’s storage is full or blocked. Export a backup in Settings and free some space.', 'error');
  return false;
}
const saveUi = () => store.set(UI_KEY, JSON.stringify(ui));
const getImg = (id) => (id ? store.get(IMG + id) : null);

/* ================================================================ 3. domain rules */
const self = () => db.members.find((m) => m.isSelf);
const member = (id) => db.members.find((m) => m.id === id);
const med = (id) => db.medicines.find((m) => m.id === id);
const activeMeds = () => db.medicines.filter((m) => !m.removedAt);
const inScope = (memberId) => !ui.memberId || memberId === ui.memberId;
const scopedMeds = () => activeMeds().filter((m) => inScope(m.memberId));
const liveSchedules = () => db.schedules.filter((s) => !s.deletedAt && med(s.medicineId) && !med(s.medicineId).removedAt);

function addHistory(memberId, medicineId, type, msg) {
  db.history.push({ id: uid(), memberId, medicineId, type, msg, at: now().getTime() });
}

/* expiry: a medicine is usable through its expiry date; green >30d, yellow ≤30, orange ≤7 (incl. today), red = past */
function expiryInfo(exp) {
  if (!exp) return { status: 'unknown', color: 'gray', days: null, label: 'No expiry date' };
  const days = daysBetween(today(), exp);
  if (days < 0) return { status: 'expired', color: 'red', days, label: `Expired ${plural(-days, 'day')} ago` };
  if (days === 0) return { status: 'critical', color: 'orange', days, label: 'Expires today' };
  if (days <= 7) return { status: 'critical', color: 'orange', days, label: `Expires in ${plural(days, 'day')}` };
  if (days <= 30) return { status: 'warning', color: 'yellow', days, label: `Expires in ${days} days` };
  return { status: 'safe', color: 'green', days, label: `Expires in ${days} days` };
}
function scheduleUnitsPerDay(medId) {
  const t = today();
  return liveSchedules().filter((s) => s.medicineId === medId && s.active && s.start <= t && (!s.end || s.end >= t))
    .reduce((sum, s) => sum + s.units * s.times.length, 0) || null;
}
function stockInfo(m) {
  const c = m.perDay > 0 ? m.perDay : scheduleUnitsPerDay(m.id);
  const days = c ? Math.floor(m.qty / c + 1e-9) : null;
  const exp = expiryInfo(m.expiry);
  const needs = exp.status !== 'expired' && (m.qty <= 0 || (days != null && days <= m.lowDays));
  return { consumption: c, days, runout: days == null ? null : addDays(today(), days), needsRefill: needs };
}
const needsAttention = (m) => ['warning', 'critical', 'expired'].includes(expiryInfo(m.expiry).status) || stockInfo(m).needsRefill;

/* ================================================================ 4. label text parsing (port of the tested backend parser) */
const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, sept: 9, oct: 10, nov: 11, dec: 12,
  january: 1, february: 2, march: 3, april: 4, june: 6, july: 7, august: 8, september: 9, october: 10, november: 11, december: 12 };
const yr = (s) => { const y = Number(s); return y < 100 ? 2000 + y : y; };
function mkDate(y, mo, d, precision) {
  if (mo < 1 || mo > 12 || y < 2000 || y > 2100) return null;
  const last = new Date(y, mo, 0).getDate();
  if (d == null) d = last;                  // month-only dates resolve to the month's last day (usual convention)
  if (d < 1 || d > last) return null;
  return { date: `${y}-${pad(mo)}-${pad(d)}`, precision };
}
function parseDateToken(tok) {
  tok = String(tok).trim().replace(/[.,]+$/, '');
  let m;
  if ((m = tok.match(/^(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{2,4})$/))) return mkDate(yr(m[3]), +m[2], +m[1], 'day');
  if ((m = tok.match(/^(\d{4})[/\-.](\d{1,2})(?:[/\-.](\d{1,2}))?$/))) return m[3] ? mkDate(+m[1], +m[2], +m[3], 'day') : mkDate(+m[1], +m[2], null, 'month');
  if ((m = tok.match(/^(\d{1,2})[/\-.](\d{2,4})$/))) return mkDate(yr(m[2]), +m[1], null, 'month');
  if ((m = tok.match(/^([A-Za-z]{3,9})\.?[\s,/\-.]*(\d{2,4})$/)) && MONTHS[m[1].toLowerCase()]) return mkDate(yr(m[2]), MONTHS[m[1].toLowerCase()], null, 'month');
  return null;
}
const DATE_SRC = String.raw`(\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4}|\d{4}[/\-.]\d{1,2}(?:[/\-.]\d{1,2})?|[A-Za-z]{3,9}\.?[\s,/\-.]*\d{2,4}|\d{1,2}[/\-.]\d{2,4})`;
const SEP = String.raw`\s*(?:DATE)?\s*[:\-.]?\s*`;
const mk = (label) => new RegExp(label + SEP + DATE_SRC, 'gi');
const EXP_SRC = String.raw`(?:EXPIRY|EXPIRES|EXP|USE\s*BEFORE|BEST\s*BEFORE)\.?`;
const MFG_SRC = String.raw`(?:MANUFACTURING|MANUFACTURED|MANUF|MFG|MFD)\.?`;
const LABEL_WORDS = /\b(exp|mfg|mfd|batch|b\.?\s*no|lot|price|mrp|store|keep|each|contains|manufactured|marketed|rx|schedule|warning)\b/i;
function extractFields(text) {
  const out = { expiry: null, mfg: null, batch: null, strength: null, manufacturer: null }, precision = {};
  for (const [key, src] of [['expiry', EXP_SRC], ['mfg', MFG_SRC]]) {
    for (const m of text.matchAll(mk(src))) {
      const p = parseDateToken(m[1]);
      if (p) { out[key] = p.date; precision[key] = p.precision; break; }
    }
  }
  let m = text.match(/(?:B\.?\s*NO|BATCH\s*(?:NO|NUMBER|#)?|LOT\s*(?:NO)?)\.?\s*[:\-.#]?\s*([A-Z0-9][A-Z0-9\-/]{2,19})/i);
  if (m && !/^(MFG|MFD|EXP|DATE)$/i.test(m[1])) out.batch = m[1].toUpperCase();
  m = text.match(/\b(\d+(?:\.\d+)?)\s*(mg|mcg|µg|ug|g|ml|iu|%)(?![a-z])/i);
  if (m) out.strength = `${m[1]} ${m[2].toLowerCase().replace('ug', 'mcg')}`;
  m = text.match(/(?:MANUFACTURED\s*BY|MFD\.?\s*BY|MKTD\.?\s*BY|MARKETED\s*BY)\s*[:\-]?\s*([^\n]{3,60})/i);
  if (m) out.manufacturer = m[1].trim().replace(/^[ .,:-]+|[ .,:-]+$/g, '');
  return { fields: out, precision };
}
function candidateNames(text, limit = 5) {
  const seen = new Set(), out = [];
  for (let line of text.split('\n')) {
    line = line.replace(/[^A-Za-z0-9 \-+&]/g, '').trim();
    const letters = (line.match(/[A-Za-z]/g) || []).length;
    if (line.length >= 4 && line.length <= 40 && letters >= 4 && letters / line.length > 0.7 && !LABEL_WORDS.test(line) && !seen.has(line.toLowerCase())) { seen.add(line.toLowerCase()); out.push(line); }
  }
  return out.slice(0, limit);
}

/* ================================================================ 5. reminder engine (runs while this page is open) */
function notify(type, title, body, key) {
  if (db.settings.notif[type] === false) return false;
  if (db.notifications.some((n) => n.key === key)) return false;      // never duplicate
  db.notifications.push({ id: uid(), type, title, body, key, read: false, at: now().getTime() });
  try {
    if (!clock.fake && 'Notification' in window && Notification.permission === 'granted') new Notification(title, { body, tag: key, icon: undefined });
  } catch { /* some browsers only allow notifications from a service worker */ }
  if (type === 'dose' || type === 'missed') toast(`${title}: ${body}`);
  return true;
}
function slotMs(dateStr, hhmm) { const [h, mi] = hhmm.split(':').map(Number); const d = parseD(dateStr); d.setHours(h, mi, 0, 0); return d.getTime(); }
function ensureTodayLogs() {
  const t = today(), have = new Set(db.logs.map((l) => l.id));
  for (const s of liveSchedules()) {
    if (!s.active || s.start > t || (s.end && s.end < t)) continue;
    for (const time of s.times) {
      const id = `${s.id}|${t}|${time}`;
      if (have.has(id)) continue;
      const at = slotMs(t, time);
      if (at < Math.floor(s.effectiveFrom / 60000) * 60000) continue;   // a new schedule never back-fills earlier slots
      db.logs.push({ id, scheduleId: s.id, medicineId: s.medicineId, memberId: s.memberId, date: t, at, action: 'pending', actedAt: null, snoozedUntil: null, reminded: false });
    }
  }
}
function doseTexts(l) {
  const s = db.schedules.find((x) => x.id === l.scheduleId), m = med(l.medicineId), p = member(l.memberId);
  return { s, m, p, name: m ? m.name : 'Medicine', who: p ? p.name : '', dose: s ? s.dose : '' };
}
function markMissed(l, ms, note) {
  const { name, who, dose } = doseTexts(l);
  l.action = 'missed'; l.actedAt = ms;
  addHistory(l.memberId, l.medicineId, 'dose_missed', `Missed ${name} ${dose}${note || ''}`);
  notify('missed', `Missed dose: ${name}`, `${who} hasn’t logged the ${dose} dose of ${name}. You can still mark it as taken if it was.`, `missed:${l.id}`);
}
function tick() {
  const ms = now().getTime(), grace = db.settings.grace * 60000;
  ensureTodayLogs();
  for (const l of db.logs) {
    const { name, who, dose, s } = doseTexts(l);
    if (l.action === 'pending' && !l.reminded && l.at <= ms) {
      if (l.at + grace <= ms) { l.reminded = true; markMissed(l, ms, ' (MediTrack wasn’t open at the time)'); continue; }
      const food = s && s.food !== 'none' ? ` ${FOOD[s.food]}.` : '';
      notify('dose', `Time for ${name}`, `Take ${dose} of ${name} for ${who}.${food}`, `dose:${l.id}`);
      l.reminded = true;
    } else if (l.action === 'snoozed' && l.snoozedUntil <= ms) {
      l.action = 'pending'; l.reminded = true;
      notify('dose', `Reminder: ${name}`, `Snooze ended. Take ${dose} of ${name} for ${who}.`, `dose:${l.id}:snz:${l.snoozedUntil}`);
    }
    if (l.action === 'pending' && l.reminded && (l.snoozedUntil || l.at) + grace <= ms) markMissed(l, ms);
  }
  const t = today(), thresholds = db.settings.thresholds;
  for (const m of activeMeds()) {
    const mem = member(m.memberId), memName = mem ? mem.name : '';
    if (m.expiry) {
      const days = daysBetween(t, m.expiry);
      if (days < 0) {
        if (notify('expired', `${m.name} has expired`, `${m.name} expired on ${m.expiry}. Please dispose of it safely and don’t use it.`, `expired:${m.id}:${m.expiry}`))
          addHistory(m.memberId, m.id, 'medicine_expired', `${m.name} expired on ${m.expiry}`);
      } else {
        const crossed = thresholds.filter((x) => days <= x);
        if (crossed.length) {
          const th = Math.min(...crossed), when = days === 0 ? 'today' : `in ${plural(days, 'day')}`;
          notify('expiry', `${m.name} expires ${when}`, `${m.name} (${memName}) expires on ${m.expiry}.`, `expiry:${m.id}:${m.expiry}:${th}`);
        }
      }
    }
    const si = stockInfo(m);
    if (expiryInfo(m.expiry).status === 'expired') continue;
    if (m.qty <= 0) { notify('lowstock', `${m.name} is out of stock`, `${m.name} for ${memName} has run out. Consider arranging a refill.`, `out:${m.id}:${m.restockCount}`); continue; }
    if (si.days != null && si.days <= m.lowDays && !m.reorderedAt)
      notify('refill', `Refill ${m.name}?`, `Your ${m.name} supply may run out in approximately ${plural(si.days, 'day')}. Consider arranging a refill. A new supply may need a valid prescription from your doctor.`, `refill:${m.id}:${m.restockCount}`);
  }
  prune(); save(true); refreshChrome();
}
function prune() {
  const cutoff = now().getTime() - 90 * 864e5;
  db.logs = db.logs.filter((l) => l.at >= cutoff);
  if (db.history.length > 3000) db.history = db.history.slice(-3000);
  if (db.notifications.length > 400) db.notifications = db.notifications.slice(-400);
}
function actOnDose(logId, action) {
  const l = db.logs.find((x) => x.id === logId);
  if (!l) return false;
  if (l.action === 'taken' || l.action === 'skipped') { toast(`This dose was already marked ${l.action}.`, 'error'); return false; }
  const { name, dose, s } = doseTexts(l), ms = now().getTime();
  if (action === 'snooze') {
    if (l.action === 'missed') { toast('A missed dose can’t be snoozed.', 'error'); return false; }
    l.action = 'snoozed'; l.snoozedUntil = ms + db.settings.snooze * 60000; l.actedAt = ms;
    addHistory(l.memberId, l.medicineId, 'dose_snoozed', `${name} snoozed for ${db.settings.snooze} min`);
  } else if (action === 'taken' || action === 'skipped') {
    l.action = action; l.actedAt = ms; l.snoozedUntil = null;
    if (action === 'taken') { const m = med(l.medicineId); if (m && s) m.qty = Math.max(0, round3(m.qty - s.units)); }
    addHistory(l.memberId, l.medicineId, action === 'taken' ? 'dose_taken' : 'dose_skipped', `${name} ${dose} marked ${action}`);
  } else return false;
  save(); refreshChrome();
  return true;
}
const FOOD = { none: 'No food instruction', before: 'Before food', after: 'After food', with: 'With food' };
const FREQ = { once: 'Once daily', twice: 'Twice daily', thrice: 'Three times daily', custom: 'Custom times' };
const FREQ_N = { once: 1, twice: 2, thrice: 3 };

/* adherence over the last N days (only doses that were acted on or missed count) */
function adherence(days, memberId) {
  const t = today(), series = [], tot = { taken: 0, skipped: 0, missed: 0 };
  for (let i = days - 1; i >= 0; i--) {
    const d = addDays(t, -i), row = { date: d, taken: 0, skipped: 0, missed: 0 };
    for (const l of db.logs) if (l.date === d && (!memberId || l.memberId === memberId) && row[l.action] !== undefined) row[l.action]++;
    for (const k of Object.keys(tot)) tot[k] += row[k];
    series.push(row);
  }
  const n = tot.taken + tot.skipped + tot.missed;
  return { series, tot, rate: n ? Math.round((100 * tot.taken) / n) : null };
}

/* ================================================================ 6. inventory assistant (rules only; answers always come from your data) */
const REFUSE = /\b(dos(e|es|age|ing)|diagnos\w*|treat\w*|cure\w*|symptom\w*|prescrib\w*|interact\w*|overdos\w*|side[- ]effects?|contraindicat\w*|pregnan\w*|recommend\w*|how (much|many) .{0,40}(take|give)|safe to (take|mix|use|give)|can i (take|mix|give)|should i (take|give|use)|what (should|can|do) i (take|use|give)|(medicine|tablet|pill|drug)s? (for|to treat))\b/i;
const SYN = { father: ['father', 'dad', 'papa'], mother: ['mother', 'mom', 'mum', 'mama'], son: ['son'], daughter: ['daughter'], brother: ['brother'], sister: ['sister'],
  grandfather: ['grandfather', 'grandpa'], grandmother: ['grandmother', 'grandma'], husband: ['husband'], wife: ['wife'], spouse: ['spouse', 'partner'] };
function windowDays(q) {
  const ql = q.toLowerCase(), t = now();
  if (/today/.test(ql)) return 0;
  if (/next month/.test(ql)) return daysBetween(today(), dstr(new Date(t.getFullYear(), t.getMonth() + 2, 0)));
  if (/this month/.test(ql)) return daysBetween(today(), dstr(new Date(t.getFullYear(), t.getMonth() + 1, 0)));
  const m = ql.match(/(\d+)\s*days?/);
  if (m) return Math.min(+m[1], 365);
  if (/week/.test(ql)) return 7;
  return null;
}
function ask(q) {
  q = clean(q, 300);
  const ql = q.toLowerCase();
  if (REFUSE.test(ql)) return { intent: 'refusal', answer: 'I can only answer questions about what’s in your medicine inventory (expiry, stock, who a medicine belongs to). I can’t give medical advice, diagnoses or dosage guidance. Please ask a doctor or pharmacist.', results: [] };
  const win = windowDays(q);
  let intent = 'list', within = null;
  if (/(already expired|expired|out of date)/.test(ql) && !/expir(e|ing)\s+(this|next|in|within|soon)/.test(ql)) intent = 'expired';
  else if (/expir|going bad|best before/.test(ql)) { intent = 'expiring'; within = win ?? 30; }
  else if (/restock|refill|reorder|low|buy/.test(ql)) intent = 'restock';
  else if (/run(ning)? out|last|supply/.test(ql)) { intent = 'runout'; within = win ?? 7; }
  let mid = null;
  for (const m of db.members) {
    const names = new Set([m.name.toLowerCase(), m.relationship.toLowerCase()]);
    for (const [rel, syns] of Object.entries(SYN)) if (m.relationship.toLowerCase() === rel) syns.forEach((x) => names.add(x));
    if ([...names].some((n) => n && !['other', 'self'].includes(n) && new RegExp(`\\b${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}('s)?\\b`).test(ql))) { mid = m.id; break; }
  }
  let out = activeMeds().filter((m) => !mid || m.memberId === mid);
  if (intent === 'expired') out = out.filter((m) => expiryInfo(m.expiry).status === 'expired');
  if (intent === 'expiring') out = out.filter((m) => { const d = expiryInfo(m.expiry).days; return d != null && d >= 0 && d <= within; }).sort((a, b) => expiryInfo(a.expiry).days - expiryInfo(b.expiry).days);
  if (intent === 'runout') out = out.filter((m) => expiryInfo(m.expiry).status !== 'expired' && stockInfo(m).days != null && stockInfo(m).days <= within).sort((a, b) => stockInfo(a).days - stockInfo(b).days);
  if (intent === 'restock') out = out.filter((m) => stockInfo(m).needsRefill);
  const none = { expired: 'No expired medicines found.', expiring: 'Nothing is expiring in that period.', runout: 'No medicines are predicted to run out in that period.', restock: 'Nothing needs restocking right now.', list: 'No medicines match.' }[intent];
  const lead = { expired: 'expired', expiring: 'expiring soon', runout: 'likely to run out', restock: 'to consider restocking', list: 'found' }[intent];
  const names = out.slice(0, 6).map((m) => m.name).join(', ') + (out.length > 6 ? ` and ${out.length - 6} more` : '');
  return { intent, answer: out.length ? `${out.length} medicine${out.length === 1 ? '' : 's'} ${lead}: ${names}.` : none, results: out };
}

/* ================================================================ 7. UI */
const main = () => $('#main');
let pendingImg = null, scanState = null, invF = { q: '', status: '', sort: 'name' }, expF = { q: '', status: '', from: '', to: '' };
let histF = { type: '', from: '', to: '', limit: 50 }, notifF = 'all', assistantOut = null;
const PAL = ['#0f766e', '#0ea5e9', '#f59e0b', '#8b5cf6', '#ef4444', '#14b8a6', '#64748b'];

function toast(msg, type) {
  const box = $('#toasts'), el = document.createElement('div');
  el.className = `toast ${type || ''}`; el.textContent = msg; box.appendChild(el);
  setTimeout(() => el.remove(), type === 'error' ? 7000 : 4500);
}
const badge = (tone, text) => `<span class="badge ${tone}">${esc(text)}</span>`;
const expBadge = (m) => { const e = expiryInfo(m.expiry); return badge(e.color === 'gray' ? '' : e.color, `${{ green: '●', yellow: '●', orange: '▲', red: '✕', gray: '○' }[e.color]} ${e.label}`); };
const empty = (title, sub, action) => `<div class="empty"><strong>${esc(title)}</strong>${sub ? `<span>${esc(sub)}</span>` : ''}${action ? `<div class="mt-s">${action}</div>` : ''}</div>`;
const head = (title, sub, actions) => `<div class="page-head"><div><h1>${esc(title)}</h1>${sub ? `<p>${esc(sub)}</p>` : ''}</div>${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;
const stat = (k, v, tone, hint) => `<div class="card stat"><div class="k">${k}</div><div class="v ${tone ? 't-' + tone : ''}">${v}</div>${hint ? `<div class="h">${hint}</div>` : ''}</div>`;
const memberName = (id) => (member(id) ? member(id).name : '—');

/* ---- dialog helpers ---- */
const dlg = () => $('#dlg');
function openDlg(html) { if (dlgUnmount) { dlgUnmount(); dlgUnmount = null; } dlg().innerHTML = html; if (!dlg().open) dlg().showModal(); const f = dlg().querySelector('input,select,textarea,button'); if (f) f.focus(); }
function closeDlg() { if (dlg().open) dlg().close(); }
function confirmDlg(title, msg, okLabel = 'Confirm', danger = false, typed = '') {
  return new Promise((resolve) => {
    openDlg(`<h2>${esc(title)}</h2><p>${esc(msg)}</p>${typed ? `<div class="field mt-s"><label for="typed">Type <b>${esc(typed)}</b> to confirm</label><input id="typed" autocomplete="off"></div>` : ''}
      <div class="dlg-actions"><button class="btn sec" data-act="close">Cancel</button><button class="btn ${danger ? 'danger' : ''}" id="dlgOk" ${typed ? 'disabled' : ''}>${esc(okLabel)}</button></div>`);
    let result = false;
    const typedEl = $('#typed', dlg());
    if (typedEl) typedEl.addEventListener('input', () => { $('#dlgOk', dlg()).disabled = typedEl.value !== typed; });
    $('#dlgOk', dlg()).addEventListener('click', () => { result = true; closeDlg(); });
    dlg().addEventListener('close', () => resolve(result), { once: true });
  });
}

/* ---- form helpers ---- */
const fld = (label, name, control, hint) => `<div class="field"><label for="f-${name}">${label}</label>${control}<div class="err" data-err="${name}" role="alert"></div>${hint ? `<div class="hint">${hint}</div>` : ''}</div>`;
const inp = (name, val = '', attrs = '') => `<input id="f-${name}" name="${name}" value="${esc(val)}" ${attrs}>`;
const sel = (name, opts, val, attrs = '') => `<select id="f-${name}" name="${name}" ${attrs}>${opts.map(([v, l]) => `<option value="${esc(v)}" ${String(v) === String(val) ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
function showErrors(form, errs) {
  $$('[data-err]', form).forEach((e) => { e.textContent = errs[e.dataset.err] || ''; });
  $$('input,select', form).forEach((i) => i.toggleAttribute('aria-invalid', !!errs[i.name]));
  const first = Object.keys(errs)[0];
  if (first) { const el = form.querySelector(`[name="${first}"]`); if (el) el.focus(); }
  return !Object.keys(errs).length;
}
const fdata = (form) => Object.fromEntries([...new FormData(form)].filter(([, v]) => typeof v === 'string').map(([k, v]) => [k, v.trim()]));
const memberOptions = () => [...db.members.filter((m) => !m.isSelf), ...db.members.filter((m) => m.isSelf)].map((m) => [m.id, `${m.name} (${m.isSelf ? 'Self' : m.relationship})`]);

/* ---- charts (plain SVG) ---- */
function donut(data) {
  const total = data.reduce((a, d) => a + d.value, 0);
  if (!total) return empty('No data yet');
  let off = 0;
  const arcs = data.map((d, i) => { const p = (100 * d.value) / total; const s = `<circle r="15.9155" cx="21" cy="21" fill="none" stroke="${PAL[i % PAL.length]}" stroke-width="6" stroke-dasharray="${p} ${100 - p}" stroke-dashoffset="${25 - off}"/>`; off += p; return s; }).join('');
  return `<svg class="chart" viewBox="0 0 42 42" style="max-width:180px;margin:auto" role="img" aria-label="${esc(data.map((d) => d.name + ' ' + d.value).join(', '))}">${arcs}<text x="21" y="22.5" text-anchor="middle" style="font-size:7px;fill:#0f172a;font-weight:700">${total}</text></svg>
    <div class="legend">${data.map((d, i) => `<span><i style="background:${PAL[i % PAL.length]}"></i>${esc(d.name)} (${d.value})</span>`).join('')}</div>`;
}
function barChart(data) {
  const W = 320, H = 170, pb = 26, pt = 18, max = Math.max(1, ...data.map((d) => d.value)), bw = W / data.length;
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(data.map((d) => d.label + ': ' + d.value).join(', '))}">` + data.map((d, i) => {
    const h = ((H - pb - pt) * d.value) / max, x = i * bw + bw * 0.18, cx = x + bw * 0.32;
    return `<rect x="${x}" y="${H - pb - h}" width="${bw * 0.64}" height="${h}" rx="4" fill="${d.color}"/><text x="${cx}" y="${H - pb - h - 4}" text-anchor="middle">${d.value}</text><text x="${cx}" y="${H - 8}" text-anchor="middle">${esc(d.label)}</text>`;
  }).join('') + '</svg>';
}
function adherenceChart(a) {
  const W = 320, H = 170, pb = 26, pt = 10, bw = W / a.series.length, max = Math.max(1, ...a.series.map((r) => r.taken + r.skipped + r.missed));
  const C = { taken: '#10b981', skipped: '#94a3b8', missed: '#ef4444' };
  const bars = a.series.map((r, i) => {
    let y = H - pb; const x = i * bw + bw * 0.2;
    const segs = ['taken', 'skipped', 'missed'].map((k) => { const h = ((H - pb - pt) * r[k]) / max; y -= h; return h ? `<rect x="${x}" y="${y}" width="${bw * 0.6}" height="${h}" fill="${C[k]}"/>` : ''; }).join('');
    return `${segs}<text x="${x + bw * 0.3}" y="${H - 8}" text-anchor="middle">${parseD(r.date).toLocaleDateString(undefined, { weekday: 'short' })}</text>`;
  }).join('');
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Doses per day, last 7 days">${bars}</svg>
    <div class="legend"><span><i style="background:#10b981"></i>Taken</span><span><i style="background:#94a3b8"></i>Skipped</span><span><i style="background:#ef4444"></i>Missed</span></div>`;
}

/* ---- shared fragments ---- */
function doseRow(l) {
  const { name, who, dose, s } = doseTexts(l), open = l.action === 'pending' || l.action === 'snoozed';
  const tone = { pending: 'blue', taken: 'green', skipped: '', missed: 'red', snoozed: 'yellow' }[l.action];
  const btn = (d, label, cls = '') => `<button class="btn sm ${cls}" data-act="dose" data-do="${d}" data-id="${esc(l.id)}">${label}</button>`;
  return `<li data-testid="dose-row"><div><div class="t">${esc(name)} <span class="muted" style="font-weight:400">· ${esc(dose)}</span></div>
    <div class="s">${fmtTime(l.at)} · ${esc(who)}${s && s.food !== 'none' ? ' · ' + FOOD[s.food] : ''}</div></div>
    <div class="row-actions">${badge(tone, l.action === 'snoozed' ? `Snoozed until ${fmtTime(l.snoozedUntil)}` : l.action)}
    ${open || l.action === 'missed' ? btn('taken', 'Taken') : ''}${open ? btn('skipped', 'Skip', 'sec') + btn('snooze', 'Snooze', 'ghost') : ''}</div></li>`;
}
function medCard(m) {
  const si = stockInfo(m);
  return `<article class="card med"><a class="name" href="#/medicine/${m.id}">${esc(m.name)}</a>
    <div class="meta"><span>${esc(m.strength || '—')} · ${esc(memberName(m.memberId))}</span>${expBadge(m)}</div>
    <div class="meta"><span>Qty <b style="color:var(--ink)">${m.qty}</b>${si.days != null ? ` · ~${plural(si.days, 'day')} left` : ''}</span>
    <span class="row-actions">${si.needsRefill ? badge('orange', 'Refill soon') : ''}<button class="btn ghost sm" data-act="remove-med" data-id="${m.id}" aria-label="Remove ${esc(m.name)}">Remove</button></span></div></article>`;
}

/* ---- Dashboard ---- */
function pageDashboard() {
  const meds = scopedMeds(), t = today(), ms = now().getTime(), me = self();
  const by = (s) => meds.filter((m) => s.includes(expiryInfo(m.expiry).status)).length;
  const todays = db.logs.filter((l) => l.date === t && inScope(l.memberId)).sort((a, b) => a.at - b.at);
  const missed = db.logs.filter((l) => l.action === 'missed' && l.at >= ms - 7 * 864e5 && inScope(l.memberId)).sort((a, b) => b.at - a.at);
  const low = meds.filter((m) => stockInfo(m).needsRefill);
  const watch = meds.filter((m) => ['warning', 'critical', 'expired'].includes(expiryInfo(m.expiry).status)).sort((a, b) => expiryInfo(a.expiry).days - expiryInfo(b.expiry).days);
  const unread = db.notifications.filter((n) => !n.read).slice(-5).reverse();
  const cats = {}; meds.forEach((m) => { const k = m.category || 'Uncategorized'; cats[k] = (cats[k] || 0) + 1; });
  const dist = [['Expired', (m) => m < 0, '#ef4444'], ['0-7d', (m) => m >= 0 && m <= 7, '#f97316'], ['8-30d', (m) => m >= 8 && m <= 30, '#eab308'], ['31-90d', (m) => m >= 31 && m <= 90, '#10b981'], ['90d+', (m) => m > 90, '#0f766e']]
    .map(([label, f, color]) => ({ label, color, value: meds.filter((m) => { const d = expiryInfo(m.expiry).days; return d != null && f(d); }).length }));
  const hr = new Date(now()).getHours(), greet = hr < 12 ? 'Good morning' : hr < 18 ? 'Good afternoon' : 'Good evening';
  const adh = adherence(7, ui.memberId);
  const fam = db.members.map((m) => {
    const mm = activeMeds().filter((x) => x.memberId === m.id), mine = db.logs.filter((l) => l.date === t && l.memberId === m.id);
    return `<div class="card"><div class="row-actions" style="justify-content:space-between"><b>${esc(m.name)}</b>${badge('teal', m.isSelf ? 'You' : m.relationship)}</div>
      <dl class="kv mt-s"><dt>Medicines</dt><dd>${mm.length}</dd><dt>Upcoming doses today</dt><dd>${mine.filter((l) => ['pending', 'snoozed'].includes(l.action) && l.at >= ms).length}</dd>
      <dt>Missed (7 days)</dt><dd>${missed.length && !ui.memberId ? db.logs.filter((l) => l.memberId === m.id && l.action === 'missed' && l.at >= ms - 7 * 864e5).length : db.logs.filter((l) => l.memberId === m.id && l.action === 'missed' && l.at >= ms - 7 * 864e5).length}</dd>
      <dt>Expiring / expired</dt><dd>${mm.filter((x) => ['warning', 'critical'].includes(expiryInfo(x.expiry).status)).length} / ${mm.filter((x) => expiryInfo(x.expiry).status === 'expired').length}</dd>
      <dt>Need refill</dt><dd>${mm.filter((x) => stockInfo(x).needsRefill).length}</dd></dl>
      <button class="btn sec sm mt-s" data-act="view-member" data-id="${m.id}">View ${esc(m.name)}</button></div>`;
  }).join('');
  return `${head(`${greet}, ${me.name.split(' ')[0]}`, ui.memberId ? `Showing ${memberName(ui.memberId)}` : 'Showing everyone in your family',
    '<a class="btn" href="#/scanner">Scan a medicine</a><a class="btn sec" href="#/add">Add manually</a>')}
    <div class="stats" aria-label="Summary">${stat('Total medicines', meds.length, 'teal')}${stat('Expiring soon', by(['warning', 'critical']), by(['warning', 'critical']) ? 'orange' : '', 'within 30 days')}
      ${stat('Expired', by(['expired']), by(['expired']) ? 'red' : '')}${stat('Low stock', low.length, low.length ? 'orange' : '')}${stat('Missed (7 days)', missed.length, missed.length ? 'red' : '')}</div>
    <div class="cols wide"><section class="card"><div class="row-actions" style="justify-content:space-between"><h2>Today’s medication</h2><a href="#/schedules">Manage schedules</a></div>
      ${todays.length ? `<ul class="list">${todays.map(doseRow).join('')}</ul>` : empty('No doses scheduled today', 'Add a schedule to get reminders.', '<a class="btn sm" href="#/schedules">Add a schedule</a>')}</section>
      <section class="card"><h2>Missed doses</h2>${missed.length ? `<ul class="list">${missed.slice(0, 5).map(doseRow).join('')}</ul>` : '<p class="muted">Nothing missed in the last 7 days. 🎉</p>'}</section></div>
    <div class="cols"><section class="card"><h2>Needs a refill</h2>${low.length ? `<ul class="list">${low.slice(0, 5).map((m) => `<li><a href="#/medicine/${m.id}">${esc(m.name)}</a><span class="s">${stockInfo(m).days != null ? `~${plural(stockInfo(m).days, 'day')} left` : `${m.qty} left`}</span></li>`).join('')}</ul>` : '<p class="muted">Stock looks fine.</p>'}</section>
      <section class="card"><h2>Expiry watch</h2>${watch.length ? `<ul class="list">${watch.slice(0, 5).map((m) => `<li><a href="#/medicine/${m.id}">${esc(m.name)}</a>${expBadge(m)}</li>`).join('')}</ul>` : '<p class="muted">Nothing is close to expiry.</p>'}</section>
      <section class="card"><div class="row-actions" style="justify-content:space-between"><h2>Upcoming notifications</h2><a href="#/notifications">View all</a></div>${unread.length ? `<ul class="list">${unread.map((n) => `<li><span class="t">${esc(n.title)}</span></li>`).join('')}</ul>` : '<p class="muted">You’re all caught up.</p>'}</section></div>
    <h2 class="section-title">Family overview</h2><div class="cols">${fam}</div>
    <h2 class="section-title">Insights</h2><div class="cols">
      <section class="card" data-chart="categories"><h2>Inventory by category</h2>${donut(Object.entries(cats).map(([name, value]) => ({ name, value })))}</section>
      <section class="card" data-chart="expiry"><h2>Expiry distribution</h2>${barChart(dist)}</section>
      <section class="card" data-chart="adherence"><h2>Adherence, last 7 days${adh.rate != null ? ` · ${adh.rate}%` : ''}</h2>${adherenceChart(adh)}</section></div>`;
}

/* ---- Inventory (+ assistant) ---- */
function invListHtml() {
  const q = invF.q.toLowerCase();
  let items = scopedMeds().filter((m) => !q || m.name.toLowerCase().includes(q) || (m.brand || '').toLowerCase().includes(q));
  if (invF.status === 'attention') items = items.filter(needsAttention);
  else if (invF.status === 'low_stock') items = items.filter((m) => stockInfo(m).needsRefill);
  else if (invF.status) items = items.filter((m) => expiryInfo(m.expiry).status === invF.status);
  items.sort(invF.sort === 'expiry' ? (a, b) => (a.expiry || '9999').localeCompare(b.expiry || '9999') : invF.sort === 'recent' ? (a, b) => b.createdAt - a.createdAt : (a, b) => a.name.localeCompare(b.name));
  return items.length ? `<div class="med-grid" aria-label="Medicines">${items.map(medCard).join('')}</div>` : empty(scopedMeds().length ? 'Nothing matches' : 'No medicines yet', scopedMeds().length ? 'Try a different search or filter.' : 'Scan a pack or add one manually.', scopedMeds().length ? '' : '<a class="btn sm" href="#/scanner">Scan your first medicine</a>');
}
function assistantHtml() {
  if (!assistantOut) return '';
  const r = assistantOut;
  return `<div class="callout mt-s ${r.intent === 'refusal' ? 'warn' : ''}" role="status" data-testid="assistant-answer">${esc(r.answer)}${r.results.length && r.intent !== 'refusal' ? `<ul class="list mt-s">${r.results.slice(0, 8).map((m) => `<li><a href="#/medicine/${m.id}">${esc(m.name)}</a><span class="s">${esc(memberName(m.memberId))} · ${esc(expiryInfo(m.expiry).label)}</span></li>`).join('')}</ul>` : ''}</div>`;
}
function pageInventory() {
  return `${head('Medicine inventory', 'Everything in your home cabinet, with live expiry and stock status.', '<a class="btn" href="#/scanner">Scan a medicine</a><a class="btn sec" href="#/add">Add manually</a>')}
    <section class="card mb"><h2>Ask about your inventory</h2><p class="muted small">Answers come from your saved medicines. For medical questions, ask a doctor or pharmacist.</p>
      <form data-form="ask" class="row-actions mt-s" style="flex-wrap:nowrap"><label class="sr" for="assistant-q" style="position:absolute;left:-999px">Your question</label>
      <input id="assistant-q" name="q" placeholder="e.g. Which medicines will run out next week?" autocomplete="off"><button class="btn">Ask</button></form>
      <div class="row-actions mt-s">${['Which medicines are expiring this month?', 'Do we have any medicines that have already expired?', 'What medicines should I restock?'].map((s) => `<button class="btn sec sm" data-act="ask-example" data-q="${esc(s)}">${esc(s)}</button>`).join('')}</div>
      <div id="assistantOut">${assistantHtml()}</div></section>
    <div class="filters"><div class="field"><label for="f-q">Search by name</label><input id="f-q" name="q" data-live="inv" value="${esc(invF.q)}" placeholder="Paracetamol…"></div>
      <div class="field"><label for="f-status">Status</label>${sel('status', [['', 'All'], ['attention', 'Needs attention'], ['safe', 'Safe (more than 30 days)'], ['warning', 'Expiring within 30 days'], ['critical', 'Expiring within 7 days'], ['expired', 'Expired'], ['low_stock', 'Low stock']], invF.status, 'data-live="inv"')}</div>
      <div class="field"><label for="f-sort">Sort by</label>${sel('sort', [['name', 'Name'], ['expiry', 'Expiry date'], ['recent', 'Recently added']], invF.sort, 'data-live="inv"')}</div></div>
    <div id="invList">${invListHtml()}</div>`;
}

/* ---- Medicine form (add / edit / scanner) ---- */
function medForm(v = {}, { label = 'Add to inventory', highlight = {}, suggestions = [] } = {}) {
  const hl = (k) => (highlight[k] ? 'class="hl"' : '');
  const dflt = v.memberId || ui.memberId || (self() && self().id);
  return `<form data-form="med" data-id="${esc(v.id || '')}" novalidate>
    <div class="form-grid">
      <div>${fld('Medicine name *', 'name', inp('name', v.name, `required maxlength="120" ${hl('name')}`))}
        ${suggestions.length && !v.name ? `<p class="small muted">Text seen on the pack: ${suggestions.map((n) => `<button type="button" class="btn sec sm" data-act="use-name" data-name="${esc(n)}">${esc(n)}</button>`).join(' ')}</p>` : ''}</div>
      ${fld('Family member', 'memberId', sel('memberId', memberOptions(), dflt))}
      ${fld('Strength', 'strength', inp('strength', v.strength, `maxlength="60" ${hl('strength')}`), 'e.g. 500 mg')}
      ${fld('Brand', 'brand', inp('brand', v.brand, 'maxlength="120"'))}
      ${fld('Manufacturer', 'manufacturer', inp('manufacturer', v.manufacturer, `maxlength="160" ${hl('manufacturer')}`))}
      ${fld('Category', 'category', inp('category', v.category, 'maxlength="60" list="cats"') + `<datalist id="cats">${['Pain relief', 'Antibiotic', 'Allergy', 'Blood pressure', 'Diabetes', 'Supplement', 'Cold & flu', 'First aid'].map((c) => `<option value="${c}">`).join('')}</datalist>`)}
      ${fld('Expiry date', 'expiry', inp('expiry', v.expiry, `type="date" ${hl('expiry')}`), 'Leave empty if you can’t read it. It is never guessed.')}
      ${fld('Manufacturing date', 'mfg', inp('mfg', v.mfg, `type="date" ${hl('mfg')}`))}
      ${fld('Purchase date', 'purchase', inp('purchase', v.purchase, 'type="date"'))}
      ${fld('Batch number', 'batch', inp('batch', v.batch, `maxlength="60" ${hl('batch')}`))}
    </div>
    <fieldset><legend>Stock</legend><div class="form-grid">
      ${fld('Quantity available', 'qty', inp('qty', v.qty ?? '', 'type="number" min="0" step="any"'), 'Tablets, ml, doses…')}
      ${fld('Used per day', 'perDay', inp('perDay', v.perDay ?? '', 'type="number" min="0" step="any"'), 'Optional. Used to predict run-out.')}
      ${fld('Remind me this many days before it runs out', 'lowDays', inp('lowDays', v.lowDays ?? 7, 'type="number" min="0" max="365"'))}</div></fieldset>
    ${fld('Storage instructions', 'storage', `<textarea id="f-storage" name="storage" rows="2" maxlength="300">${esc(v.storage)}</textarea>`)}
    ${fld('Photo of the pack (optional)', 'image', '<input id="f-image" name="image" type="file" accept="image/*" data-act-change="img">', 'Shrunk to save space. Kept in this browser, and in your account if you sign in.')}
    <div id="imgPrev">${pendingImg ? `<img class="thumb" src="${pendingImg}" alt="Selected pack photo">` : ''}</div>
    <button class="btn mt" type="submit">${esc(label)}</button></form>`;
}
function validateMed(d) {
  const e = {};
  if (!d.name) e.name = 'Enter the medicine name.';
  for (const k of ['expiry', 'mfg', 'purchase']) if (d[k] && !validDate(d[k])) e[k] = 'Use a valid date.';
  if (d.mfg && d.expiry && !e.mfg && !e.expiry && d.mfg > d.expiry) e.expiry = 'Expiry is before the manufacturing date.';
  if (d.qty !== '' && (isNaN(d.qty) || Number(d.qty) < 0)) e.qty = 'Quantity can’t be negative.';
  if (d.perDay !== '' && (isNaN(d.perDay) || Number(d.perDay) <= 0)) e.perDay = 'Must be more than 0.';
  if (d.lowDays !== '' && (isNaN(d.lowDays) || Number(d.lowDays) < 0 || Number(d.lowDays) > 365)) e.lowDays = 'Between 0 and 365.';
  return e;
}
const pageAdd = () => `${head('Add medicine', 'Enter what’s printed on the pack.')}<section class="card">${medForm({ perDay: '' })}</section>`;
function pageEdit(id) {
  const m = med(id);
  if (!m || m.removedAt) return empty('Medicine not found', '', '<a class="btn sm" href="#/inventory">Back to inventory</a>');
  return `${head(`Edit ${m.name}`)}<section class="card">${medForm(m, { label: 'Save changes' })}${m.imageId && getImg(m.imageId) ? `<p class="small muted mt-s">Current photo:</p><img class="thumb" src="${getImg(m.imageId)}" alt="Current pack photo">` : ''}</section>`;
}

/* ---- Medicine detail ---- */
function pageMedicine(id) {
  const m = med(id);
  if (!m || m.removedAt) return empty('Medicine not found', 'It may have been removed.', '<a class="btn sm" href="#/inventory">Back to inventory</a>');
  const si = stockInfo(m), scheds = liveSchedules().filter((s) => s.medicineId === m.id), img = getImg(m.imageId);
  const events = db.history.filter((h) => h.medicineId === m.id).sort((a, b) => b.at - a.at).slice(0, 8);
  return `${head(m.name, `${m.strength || ''} ${m.strength ? '·' : ''} ${memberName(m.memberId)}`.trim(), `<a class="btn sec" href="#/edit/${m.id}">Edit</a>
      <button class="btn sec" data-act="restock" data-id="${m.id}">Restock</button>
      <button class="btn sec" data-act="reorder" data-id="${m.id}" ${m.reorderedAt ? 'disabled' : ''}>${m.reorderedAt ? 'Reordered ✓' : 'Mark reordered'}</button>
      <button class="btn danger" data-act="remove-med" data-id="${m.id}" data-back="1">Remove</button>`)}
    <div class="cols"><section class="card"><h2>Details</h2><p>${expBadge(m)}</p><dl class="kv mt-s">
      <dt>Brand</dt><dd>${esc(m.brand || '—')}</dd><dt>Manufacturer</dt><dd>${esc(m.manufacturer || '—')}</dd><dt>Category</dt><dd>${esc(m.category || '—')}</dd>
      <dt>Expiry date</dt><dd>${fmtDate(m.expiry)}</dd><dt>Manufactured</dt><dd>${fmtDate(m.mfg)}</dd><dt>Purchased</dt><dd>${fmtDate(m.purchase)}</dd>
      <dt>Batch</dt><dd>${esc(m.batch || '—')}</dd><dt>Storage</dt><dd>${esc(m.storage || '—')}</dd></dl>
      ${m.aiExtracted ? `<p class="small muted mt-s">Details were read from a photo and confirmed by you.</p>` : ''}</section>
      <section class="card"><h2>Stock</h2><dl class="kv"><dt>Quantity</dt><dd>${m.qty}</dd>
      <dt>Used per day</dt><dd>${si.consumption != null ? `${si.consumption} (${m.perDay > 0 ? 'you entered' : 'from schedules'})` : '—'}</dd>
      <dt>Lasts about</dt><dd>${si.days != null ? plural(si.days, 'day') : '—'}</dd><dt>Runs out around</dt><dd>${si.runout ? fmtDate(si.runout) : '—'}</dd>
      <dt>Remind me</dt><dd>${m.lowDays} days before</dd></dl>
      ${si.needsRefill ? `<p class="callout warn mt-s">${m.qty <= 0 ? 'Out of stock.' : `This may run out in about ${plural(si.days, 'day')}.`} Consider arranging a refill. A new supply may need a valid prescription.</p>` : ''}</section>
      ${img ? `<section class="card"><h2>Photo</h2><img class="thumb" src="${img}" alt="Photo of ${esc(m.name)} pack"></section>` : ''}</div>
    <section class="card mb"><div class="row-actions" style="justify-content:space-between"><h2>Dose schedules</h2><button class="btn sm" data-act="new-schedule" data-id="${m.id}">Add schedule</button></div>
      ${scheds.length ? `<ul class="list">${scheds.map((s) => `<li><div><div class="t">${esc(s.dose)} · ${FREQ[s.freq]}</div><div class="s">${s.times.join(', ')} ${s.active ? '' : '· paused'}</div></div><a href="#/schedules">Manage</a></li>`).join('')}</ul>` : '<p class="muted">No schedule yet.</p>'}</section>
    <section class="card"><h2>Recent activity</h2>${events.length ? `<ul class="list">${events.map((h) => `<li><span>${esc(h.msg)}</span><span class="s">${fmtDT(h.at)}</span></li>`).join('')}</ul>` : '<p class="muted">No activity yet.</p>'}</section>`;
}

/* ---- Scanner ---- */
const TESS_URL = 'https://cdn.jsdelivr.net/npm/tesseract.js@5.1.1/dist/tesseract.min.js';
function loadScript(src) {
  if (window.Tesseract) return Promise.resolve();
  return new Promise((res, rej) => {
    const s = document.createElement('script'); s.src = src; s.async = true;
    const t = setTimeout(() => rej(new Error('timeout')), 25000);
    s.onload = () => { clearTimeout(t); res(); }; s.onerror = () => { clearTimeout(t); rej(new Error('load failed')); };
    document.head.appendChild(s);
  });
}
async function prepImage(file) {
  if (!/^image\//.test(file.type)) throw new Error('Choose an image file (JPEG, PNG or WEBP).');
  if (file.size > 15 * 1024 * 1024) throw new Error('That image is too large (max 15 MB).');
  let bmp;
  try { bmp = await createImageBitmap(file); } catch { throw new Error('That file could not be read as an image.'); }
  const draw = (max) => { const k = Math.min(1, max / Math.max(bmp.width, bmp.height)), c = document.createElement('canvas'); c.width = Math.round(bmp.width * k); c.height = Math.round(bmp.height * k); c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height); return c; };
  const thumb = draw(640).toDataURL('image/jpeg', 0.72), big = draw(1600);
  bmp.close && bmp.close();
  return { thumb, big };
}
async function geminiExtract(canvas, ocrText) {
  const key = db.settings.geminiKey;
  if (!key) return null;
  const body = { contents: [{ parts: [{ text: 'You read photos of medicine packaging. Return ONLY a JSON object with keys: name, brand, manufacturer, strength, expiry_date, mfg_date, batch_no. Use null for anything not clearly legible; never guess. Dates must be YYYY-MM-DD (if only month and year are printed use the last day of that month). No medical advice. No text outside the JSON.' + (ocrText ? `\nOCR text (may contain errors):\n${ocrText.slice(0, 1500)}` : '') },
    { inline_data: { mime_type: 'image/jpeg', data: canvas.toDataURL('image/jpeg', 0.8).split(',')[1] } }] }], generationConfig: { responseMimeType: 'application/json', temperature: 0 } };
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const r = await fetch('https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent', { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key }, body: JSON.stringify(body) });
      if ([429, 500, 502, 503, 504].includes(r.status) && attempt < 2) { await new Promise((ok) => setTimeout(ok, 1000 * 2 ** attempt)); continue; }
      if (!r.ok) return null;
      const j = await r.json(), raw = j.candidates[0].content.parts[0].text.trim().replace(/^```(?:json)?|```$/gm, '').trim(), d = JSON.parse(raw);
      if (!d || typeof d !== 'object' || Array.isArray(d)) return null;
      const out = {};
      for (const k of ['name', 'brand', 'manufacturer', 'strength', 'expiry_date', 'mfg_date', 'batch_no']) out[k] = d[k] != null && String(d[k]).trim() ? String(d[k]).trim().slice(0, 120) : null;
      for (const k of ['expiry_date', 'mfg_date']) if (out[k]) { const p = parseDateToken(out[k]); out[k] = p ? p.date : null; }
      return out;
    } catch { if (attempt === 2) return null; }
  }
  return null;
}
function mergeScan(text, ocrOk, conf, ai) {
  const { fields: o, precision } = extractFields(text), notes = [], f = {};
  const map = { name: 'name', brand: 'brand', manufacturer: 'manufacturer', strength: 'strength', expiry: 'expiry_date', mfg: 'mfg_date', batch: 'batch_no' };
  for (const [k, ak] of Object.entries(map)) {
    const ov = o[k] || null, av = ai ? ai[ak] : null;
    if (ov && av && (k === 'expiry' || k === 'mfg') && ov !== av) { f[k] = { value: ov, source: 'ocr', alt: av }; notes.push(`Text recognition and the AI model disagree on the ${k === 'expiry' ? 'expiry' : 'manufacturing'} date (${ov} vs ${av}). Please check the pack.`); }
    else if (ov) f[k] = { value: ov, source: 'ocr' };
    else if (av) f[k] = { value: av, source: 'ai' };
    else f[k] = { value: null, source: null };
    if (precision[k] && f[k].value === ov) f[k].precision = precision[k];
  }
  const found = ['name', 'expiry'].filter((k) => f[k].value).length;
  if (!ocrOk && !ai) notes.push('Text recognition isn’t available (it needs an internet connection the first time). Please enter the details manually.');
  if (found === 0 && (ocrOk || ai)) notes.push('Couldn’t read the key details. Try a sharper, well-lit photo or enter them manually.');
  else if (found && !f.expiry.value) notes.push('No expiry date was clearly visible. Please enter it from the pack.');
  if (f.expiry.precision === 'month') notes.push('Only a month and year were printed; the last day of that month was used as the expiry date.');
  return { fields: f, names: f.name.value ? [] : candidateNames(text), notes, found, confidence: found === 2 && (conf >= 60 || ai) ? 'high' : found ? 'medium' : 'low', aiUsed: !!ai, ocrOk, manual: found === 0 };
}
function scanResultHtml(s) {
  const L = { name: 'Name', brand: 'Brand', manufacturer: 'Manufacturer', strength: 'Strength', expiry: 'Expiry date', mfg: 'Manufacturing date', batch: 'Batch number' };
  const C = { high: ['green', 'High confidence'], medium: ['yellow', 'Partial: please check carefully'], low: ['red', 'Low confidence'] }[s.confidence];
  const v = {}; Object.entries(s.fields).forEach(([k, x]) => { if (x.value) v[k] = x.value; });
  const hl = {}; Object.entries(s.fields).forEach(([k, x]) => { if (x.value) hl[k] = true; });
  return `<section class="card mt"><div class="row-actions" style="justify-content:space-between"><h2>What we found</h2>${badge(C[0], C[1])}</div>
    <p class="small muted">Extracted automatically and <b>unverified</b>. Check every field against the pack before saving.</p>
    ${s.notes.length ? `<ul class="small">${s.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
    ${s.manual ? '<p class="callout warn" role="alert">We couldn’t read the key details from this photo. You can still fill them in below.</p>' : ''}
    <dl class="kv mt-s">${Object.entries(L).map(([k, l]) => `<dt>${l}</dt><dd>${s.fields[k].value ? `${esc(fmtIf(k, s.fields[k].value))} ${badge('teal', s.fields[k].source === 'ai' ? 'AI' : 'OCR')}` : '<span class="muted">Not found</span>'}</dd>`).join('')}</dl></section>
    <section class="card mt"><h2>Confirm and save</h2><p class="small muted mb">Highlighted fields were read from the image. Correct anything that’s wrong and add what’s missing, such as the quantity.</p>
    ${medForm({ ...v, memberId: ui.memberId || (self() && self().id) }, { label: 'Save to inventory', highlight: hl, suggestions: s.names })}</section>`;
}
const fmtIf = (k, val) => (k === 'expiry' || k === 'mfg' ? fmtDate(val) : val);
function pageScanner() {
  return `${head('AI medicine scanner', 'Photograph a tablet strip, box or label. We’ll read what’s printed; you confirm before anything is saved.')}
    <section class="card"><div class="field"><label for="scanFile">Photo of the medicine</label><input id="scanFile" type="file" accept="image/*" capture="environment">
      <div class="hint">Good light, flat surface, text in focus. Text is read in this browser. A pack photo you save is kept here, and in your account if you sign in. The optional AI step is explained in Settings.</div></div>
      <div id="scanPrev"></div><div class="mt-s"><button class="btn" data-act="analyze" id="analyzeBtn">Analyze image</button> <span id="scanStatus" class="small muted" role="status"></span></div></section>
    <div id="scanOut">${scanState ? scanResultHtml(scanState) : ''}</div>`;
}
async function analyze() {
  const file = $('#scanFile').files[0], status = $('#scanStatus'), btn = $('#analyzeBtn');
  if (!file) { status.textContent = 'Choose a photo first.'; return; }
  btn.disabled = true;
  try {
    status.textContent = 'Preparing image…';
    const { thumb, big } = await prepImage(file);
    pendingImg = thumb; $('#scanPrev').innerHTML = `<img class="thumb mt-s" src="${thumb}" alt="Selected pack photo">`;
    let text = '', conf = 0, ocrOk = false;
    try { status.textContent = 'Reading text… (the first run downloads the OCR engine, about 10 MB)'; await loadScript(TESS_URL); const r = await window.Tesseract.recognize(big, 'eng'); text = r.data.text || ''; conf = r.data.confidence || 0; ocrOk = true; } catch { /* handled by notes */ }
    let ai = null;
    if (db.settings.geminiKey) { status.textContent = 'Asking the vision model…'; ai = await geminiExtract(big, text); }
    scanState = mergeScan(text, ocrOk, conf, ai);
    status.textContent = '';
    $('#scanOut').innerHTML = scanResultHtml(scanState);
    $('#scanOut').scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (e) { status.textContent = e.message || 'Something went wrong reading that image.'; }
  finally { btn.disabled = false; }
}

/* ---- Schedules ---- */
const timesHtml = (freq, times) => {
  const n = FREQ_N[freq] || times.length || 1, arr = Array.from({ length: n }, (_, i) => times[i] || ['08:00', '14:00', '20:00'][i] || '12:00');
  return arr.map((t, i) => `<label class="sr" for="time-${i}" style="position:absolute;left:-999px">Reminder time ${i + 1}</label><input id="time-${i}" type="time" name="time" value="${esc(t)}" required>`).join('') +
    (freq === 'custom' && arr.length < 12 ? '<button type="button" class="btn sec sm" data-act="add-time">Add time</button>' : '');
};
function scheduleForm(s, medId) {
  const editing = !!s.id;
  return `<h2>${editing ? 'Edit schedule' : 'New dose schedule'}</h2><form data-form="schedule" data-id="${esc(s.id || '')}" novalidate>
    <div class="form-grid">${editing ? '' : fld('Medicine', 'medicineId', sel('medicineId', [['', 'Choose a medicine…'], ...activeMeds().map((m) => [m.id, `${m.name} (${memberName(m.memberId)})`])], medId || ''))}
      ${fld('Prescribed dose', 'dose', inp('dose', s.dose, 'required maxlength="60"'), 'Exactly as your doctor or the label says.')}
      ${fld('Units used per dose', 'units', inp('units', s.units ?? 1, 'type="number" min="0" step="any"'), 'Reduces your stock when you tap Taken.')}
      ${fld('Frequency', 'freq', sel('freq', Object.entries(FREQ), s.freq || 'once', 'data-act-change="freq"'))}
      ${fld('With food?', 'food', sel('food', Object.entries(FOOD), s.food || 'none'))}</div>
    <fieldset><legend>Reminder times</legend><div class="times" id="times">${timesHtml(s.freq || 'once', s.times || [])}</div><div class="err" data-err="times" role="alert"></div></fieldset>
    <div class="form-grid">${fld('Start date', 'start', inp('start', s.start || today(), 'type="date" required'))}${fld('End date (optional)', 'end', inp('end', s.end || '', 'type="date"'))}</div>
    <p class="small muted mt-s">Reminders follow the schedule you enter, exactly. MediTrack never suggests or changes a dose.</p>
    <div class="dlg-actions"><button type="button" class="btn sec" data-act="close">Cancel</button><button class="btn" type="submit">${editing ? 'Save changes' : 'Create schedule'}</button></div></form>`;
}
function pageSchedules() {
  const list = liveSchedules().filter((s) => inScope(s.memberId));
  return `${head('Dose schedules', 'Reminders follow the schedule you enter, exactly. MediTrack never suggests or changes a dose.', `<button class="btn" data-act="new-schedule">New schedule</button>`)}
    <div class="callout mb">Reminders are shown while MediTrack is open in a browser tab. Doses that fall due while it is closed are marked as missed when you next open it.</div>
    ${list.length ? `<div class="med-grid">${list.map((s) => { const m = med(s.medicineId); return `<article class="card"><div class="row-actions" style="justify-content:space-between"><b>${esc(m.name)}</b>${badge(s.active ? 'green' : '', s.active ? 'Active' : 'Paused')}</div>
      <p class="small muted">${esc(memberName(s.memberId))} · ${esc(s.dose)} · ${FREQ[s.freq]}</p><p class="mt-s">${s.times.map((t) => badge('blue', t)).join(' ')}</p>
      <p class="small muted mt-s">${FOOD[s.food]} · from ${fmtDate(s.start)}${s.end ? ' to ' + fmtDate(s.end) : ''}</p>
      <div class="row-actions mt-s"><button class="btn sec sm" data-act="edit-schedule" data-id="${s.id}">Edit</button><button class="btn ghost sm" data-act="toggle-schedule" data-id="${s.id}">${s.active ? 'Pause' : 'Resume'}</button><button class="btn ghost sm" data-act="del-schedule" data-id="${s.id}">Delete</button></div></article>`; }).join('')}</div>`
      : empty('No schedules yet', 'Add a medicine first, then set when to take it.', '<button class="btn sm" data-act="new-schedule">New schedule</button>')}`;
}

/* ---- Expiry tracker ---- */
function expListHtml() {
  const q = expF.q.toLowerCase();
  let items = scopedMeds().filter((m) => (!q || m.name.toLowerCase().includes(q)) && (!expF.status || expiryInfo(m.expiry).status === expF.status));
  if (expF.from) items = items.filter((m) => m.expiry && m.expiry >= expF.from);
  if (expF.to) items = items.filter((m) => m.expiry && m.expiry <= expF.to);
  items.sort((a, b) => (a.expiry || '9999').localeCompare(b.expiry || '9999'));
  return items.length ? `<section class="card"><ul class="list">${items.map((m) => `<li><div><a class="t" href="#/medicine/${m.id}">${esc(m.name)}</a><div class="s">${esc(memberName(m.memberId))} · ${m.expiry ? fmtDate(m.expiry) : 'no date'}</div></div>${expBadge(m)}</li>`).join('')}</ul></section>` : empty('Nothing matches');
}
function pageExpiry() {
  const meds = scopedMeds(), c = (s) => meds.filter((m) => expiryInfo(m.expiry).status === s).length;
  return `${head('Expiry tracker', 'Colour and text show how much shelf life is left. Never use expired medicines.')}
    <div class="stats" aria-label="Expiry summary">${stat('Safe', c('safe'), 'green')}${stat('Within 30 days', c('warning'), 'yellow')}${stat('Within 7 days', c('critical'), 'orange')}${stat('Expired', c('expired'), 'red')}</div>
    <div class="filters"><div class="field"><label for="f-q">Name</label><input id="f-q" name="q" data-live="exp" value="${esc(expF.q)}"></div>
      <div class="field"><label for="f-status">Status</label>${sel('status', [['', 'All'], ['safe', 'Safe'], ['warning', 'Within 30 days'], ['critical', 'Within 7 days'], ['expired', 'Expired'], ['unknown', 'No date']], expF.status, 'data-live="exp"')}</div>
      <div class="field"><label for="f-from">Expires from</label><input id="f-from" type="date" name="from" data-live="exp" value="${esc(expF.from)}"></div>
      <div class="field"><label for="f-to">Expires until</label><input id="f-to" type="date" name="to" data-live="exp" value="${esc(expF.to)}"></div></div>
    <div id="expList">${expListHtml()}</div>`;
}

/* ---- History ---- */
function histEvents() {
  return db.history.filter((h) => inScope(h.memberId) && (!histF.type || h.type === histF.type) && (!histF.from || dstr(new Date(h.at)) >= histF.from) && (!histF.to || dstr(new Date(h.at)) <= histF.to)).sort((a, b) => b.at - a.at);
}
function histListHtml() {
  const ev = histEvents();
  return ev.length ? `<section class="card" aria-label="History timeline"><ul class="list">${ev.slice(0, histF.limit).map((h) => `<li><div><div class="t">${esc(h.msg)}</div><div class="s">${esc(EVENT_LABELS[h.type] || h.type)} · ${esc(memberName(h.memberId))}</div></div><span class="s">${fmtDT(h.at)}</span></li>`).join('')}</ul>
    ${ev.length > histF.limit ? `<button class="btn sec sm mt-s" data-act="more-history">Load more</button>` : ''}</section>` : empty('No history yet', 'Actions you take will appear here.');
}
function pageHistory() {
  const a7 = adherence(7, ui.memberId), a30 = adherence(30, ui.memberId), pct = (a) => (a.rate == null ? '—' : a.rate + '%');
  return `${head('Medicine history', ui.memberId ? `${memberName(ui.memberId)}’s record` : 'Everyone in your family', '<button class="btn sec" data-act="export-csv">Export CSV</button><button class="btn sec" data-act="print">Print / Save as PDF</button>')}
    <div class="stats">${stat('Adherence, 7 days', pct(a7), a7.rate >= 80 ? 'green' : a7.rate != null ? 'orange' : '', `${a7.tot.taken} taken · ${a7.tot.skipped} skipped · ${a7.tot.missed} missed`)}${stat('Adherence, 30 days', pct(a30), '', `${a30.tot.taken} taken · ${a30.tot.skipped} skipped · ${a30.tot.missed} missed`)}</div>
    <div class="filters"><div class="field"><label for="f-type">Event type</label>${sel('type', [['', 'All events'], ...Object.entries(EVENT_LABELS)], histF.type, 'data-live="hist"')}</div>
      <div class="field"><label for="f-from">From</label><input id="f-from" type="date" name="from" data-live="hist" value="${esc(histF.from)}"></div>
      <div class="field"><label for="f-to">To</label><input id="f-to" type="date" name="to" data-live="hist" value="${esc(histF.to)}"></div></div>
    <div id="histList">${histListHtml()}</div>`;
}
const csvCell = (v) => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };   // neutralise spreadsheet formulas
function download(name, mime, content) {
  const url = URL.createObjectURL(new Blob([content], { type: mime })), a = document.createElement('a');
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ---- Family ---- */
function memberForm(m = {}) {
  return `<h2>${m.id ? 'Edit ' + esc(m.name) : 'Add family member'}</h2><form data-form="member" data-id="${esc(m.id || '')}" novalidate>
    ${fld('Name', 'name', inp('name', m.name, 'required maxlength="80"'))}
    ${m.isSelf ? '' : fld('Relationship', 'relationship', sel('relationship', ['Father', 'Mother', 'Spouse', 'Son', 'Daughter', 'Brother', 'Sister', 'Grandfather', 'Grandmother', 'Friend', 'Other'].map((r) => [r, r]), m.relationship || 'Other'))}
    ${fld('Date of birth', 'dob', inp('dob', m.dob || '', 'type="date"'))}
    <div class="dlg-actions"><button type="button" class="btn sec" data-act="close">Cancel</button><button class="btn" type="submit">Save</button></div></form>`;
}
function pageFamily() {
  return `${head('Family', 'Each person has their own medicines, schedules and history.', '<button class="btn" data-act="new-member">Add family member</button>')}
    <div class="med-grid">${db.members.map((m) => `<article class="card"><div class="member-head"><div class="avatar" aria-hidden="true">${esc(m.name.charAt(0).toUpperCase())}</div>
      <div><h2>${esc(m.name)}</h2>${badge('teal', m.isSelf ? 'You' : m.relationship)}<p class="small muted">${activeMeds().filter((x) => x.memberId === m.id).length} medicines · ${liveSchedules().filter((s) => s.memberId === m.id && s.active).length} active schedules${m.dob ? ' · born ' + fmtDate(m.dob) : ''}</p></div></div>
      <div class="row-actions"><button class="btn sec sm" data-act="member-meds" data-id="${m.id}">View medicines</button><button class="btn sec sm" data-act="member-hist" data-id="${m.id}">View history</button>
      <button class="btn ghost sm" data-act="edit-member" data-id="${m.id}">Edit</button><button class="btn ghost sm" data-act="notes" data-id="${m.id}">Notes (${(m.notes || []).length})</button>
      ${m.isSelf ? '' : `<button class="btn ghost sm" data-act="del-member" data-id="${m.id}">Delete</button>`}</div></article>`).join('')}</div>`;
}
function notesHtml(m) {
  return `<h2>Notes for ${esc(m.name)}</h2><p class="small muted">Private notes, saved with the rest of your data.</p>
    <ul class="list">${(m.notes || []).slice().reverse().map((n) => `<li><div>${esc(n.text)}<div class="s">${fmtDT(n.at)}</div></div><button class="btn ghost sm" data-act="del-note" data-id="${m.id}" data-note="${n.id}" aria-label="Delete note">Delete</button></li>`).join('') || '<li class="muted">No notes yet.</li>'}</ul>
    <form data-form="note" data-id="${m.id}" class="mt"><div class="field"><label for="f-note">Add a note</label><textarea id="f-note" name="note" rows="2" maxlength="1000" required></textarea></div>
    <div class="dlg-actions"><button type="button" class="btn sec" data-act="close">Close</button><button class="btn" type="submit">Add</button></div></form>`;
}

/* ---- Notifications ---- */
function pageNotifications() {
  const all = db.notifications.slice().sort((a, b) => b.at - a.at), unread = all.filter((n) => !n.read).length, list = notifF === 'unread' ? all.filter((n) => !n.read) : all;
  const s = db.settings, perm = 'Notification' in window ? Notification.permission : 'unsupported';
  return `${head('Notifications', 'Every alert is kept here.', `<button class="btn sec" data-act="read-all" ${unread ? '' : 'disabled'}>Mark all as read</button>`)}
    <div class="row-actions mb"><button class="btn ${notifF === 'all' ? '' : 'sec'} sm" data-act="nf" data-f="all">All</button><button class="btn ${notifF === 'unread' ? '' : 'sec'} sm" data-act="nf" data-f="unread">Unread (${unread})</button></div>
    ${list.length ? `<section class="card" aria-label="Notifications"><ul class="list">${list.slice(0, 100).map((n) => `<li><div><div class="t">${n.read ? '' : '<span class="badge teal">New</span> '}${esc(n.title)} ${badge('', NOTIF_TYPES[n.type] || n.type)}</div><div class="s">${esc(n.body)}</div><div class="s">${fmtDT(n.at)}</div></div>
      ${n.read ? '' : `<button class="btn ghost sm" data-act="read-one" data-id="${n.id}">Mark read</button>`}</li>`).join('')}</ul></section>` : empty('Nothing here', 'Alerts for doses, expiry and refills will appear here.')}
    <div class="cols mt"><section class="card"><h2>What to notify me about</h2><form data-form="prefs" novalidate><div class="checks">${Object.entries(NOTIF_TYPES).map(([k, l]) => `<label><input type="checkbox" name="n_${k}" ${s.notif[k] === false ? '' : 'checked'}> ${l}</label>`).join('')}</div>
      <div class="form-grid mt">${fld('Expiry alerts (days before)', 'thresholds', inp('thresholds', s.thresholds.join(', ')), 'Comma separated. 0 = on the day.')}${fld('Mark as missed after (min)', 'grace', inp('grace', s.grace, 'type="number" min="5" max="360"'))}${fld('Snooze length (min)', 'snooze', inp('snooze', s.snooze, 'type="number" min="1" max="120"'))}</div>
      <button class="btn mt">Save settings</button></form></section>
      <section class="card"><h2>Alerts on this device</h2><p>Browser notifications: <b>${perm}</b></p>
      ${perm === 'default' ? '<button class="btn mt-s" data-act="ask-perm">Enable browser notifications</button>' : ''}
      <p class="callout warn mt-s">Reminders and notifications only fire <b>while MediTrack is open in a tab</b>, even with cloud sync on: the server stores your data but doesn’t send push alerts. Doses that come due while it’s closed are marked missed when you reopen it.</p></section></div>`;
}

/* ---- Settings ---- */
function storageUsedKb() { let n = 0; store.keys().forEach((k) => { n += (k.length + (store.get(k) || '').length) * 2; }); return Math.round(n / 1024); }
function pageSettings() {
  const me = self(), demoOk = !db.medicines.length && db.members.length <= 1;
  return `${head('Settings')}
    <div class="cols"><section class="card"><h2>Profile</h2><form data-form="profile" novalidate>${fld('Your name', 'name', inp('name', me.name, 'required maxlength="80"'))}<button class="btn mt-s">Save profile</button></form></section>
      <section class="card"><h2>Cloud sync (optional)</h2><p class="small muted mb">Sign in to keep a copy of your medicines, schedules, family and history in your MediTrack account, so you can use them on other devices. Without an account, everything stays in this browser.</p><div id="cloudRoot"></div></section>
      <section class="card"><h2>Your data</h2><p class="small muted">Kept in this browser (about ${storageUsedKb()} KB used; browsers allow roughly 5 MB). Clearing site data deletes the local copy, so export a backup now and then, or turn on cloud sync.</p>
      <div class="row-actions mt-s"><button class="btn sec" data-act="export-backup">Export backup</button><label class="btn sec" for="importFile">Import backup</label><input id="importFile" type="file" accept="application/json,.json" style="position:absolute;left:-999px" data-act-change="import">${demoOk ? '<button class="btn sec" data-act="demo">Load demo data</button>' : ''}</div>
      <div class="mt"><button class="btn danger sm" data-act="reset">Delete all my data…</button></div></section>
      <section class="card"><h2>Optional: AI vision (Gemini)</h2><p class="small muted">Adds a vision model on top of text recognition. If you enter a key it is stored <b>unencrypted in this browser</b> and every scan sends the photo to Google. Anyone using this browser can read the key. It is never synced to your account. Use a restricted key, or leave this empty to keep everything local.</p>
      <form data-form="gemini" novalidate class="mt-s">${fld('Gemini API key', 'key', inp('key', db.settings.geminiKey, 'type="password" autocomplete="off"'))}<div class="row-actions mt-s"><button class="btn">Save key</button>${db.settings.geminiKey ? '<button type="button" class="btn sec" data-act="clear-key">Remove key</button>' : ''}</div></form></section></div>
    <p class="small muted mt">MediTrack AI is a medication organisation and reminder tool, not medical advice. It never changes or recommends doses.</p>`;
}

/* ---- Welcome / demo data ---- */
function showWelcome() {
  $('#shell').hidden = true; const w = $('#welcome'); w.hidden = false;
  w.innerHTML = `<div class="box"><div class="logo" style="margin:auto;width:52px;height:52px;font-size:2rem" aria-hidden="true">+</div><h1>Your family’s medicine cabinet, organised.</h1>
    <p class="lead">Track expiry dates, dose reminders and refills for everyone at home. Everything is saved <b>in this browser</b>, no account needed. You can optionally sign in to sync across your devices.</p>
    <div class="features"><div>📷 Scan a pack and confirm what was read</div><div>⏰ Dose reminders with Taken / Skip / Snooze</div><div>📅 Colour-coded expiry tracking</div><div>👪 Separate records per family member</div></div>
    <form data-form="welcome" novalidate>${fld('What should we call you?', 'name', inp('name', '', 'required maxlength="80" autocomplete="given-name"'))}
    <div class="row-actions mt-s"><button class="btn">Get started</button><button type="button" class="btn sec" data-act="welcome-demo">Try with demo data</button><button type="button" class="btn ghost" data-act="open-auth">I already have an account</button></div>
    <p class="small muted mt-s">MediTrack AI is a medication organisation and reminder tool. It is not a substitute for medical advice.</p></form></div>`;
}
function seedDemo(name) {
  const t = today(), mk = (o) => ({ id: uid(), createdAt: now().getTime(), lowDays: 7, perDay: null, restockCount: 0, reorderedAt: null, ...o });
  if (!self()) db.members.push({ id: uid(), name: name || 'Demo User', relationship: 'Self', isSelf: true, dob: '', notes: [] });
  const fam = {}; for (const [n, r] of [['Ramesh', 'Father'], ['Sunita', 'Mother'], ['Aarav', 'Son']]) { const m = { id: uid(), name: n, relationship: r, isSelf: false, dob: '', notes: [] }; db.members.push(m); fam[r] = m.id; }
  fam.Self = self().id;
  const defs = [['Paracetamol', 'Self', '500 mg', 'Pain relief', 200, 20, null], ['Vitamin D3', 'Self', '60000 IU', 'Supplement', 25, 10, 1], ['Metformin', 'Father', '500 mg', 'Diabetes', 90, 12, 2],
    ['Amlodipine', 'Father', '5 mg', 'Blood pressure', 6, 30, 1], ['Cetirizine', 'Mother', '10 mg', 'Allergy', -12, 8, null], ['Calcium + D3', 'Mother', '500 mg', 'Supplement', 300, 4, 1], ['Amoxicillin syrup', 'Son', '125 mg/5 ml', 'Antibiotic', 14, 1, null]];
  const ids = {};
  for (const [name2, rel, strength, category, off, qty, perDay] of defs) { const m = mk({ name: name2, memberId: fam[rel], strength, category, expiry: addDays(t, off), qty, perDay }); db.medicines.push(m); ids[name2] = m; addHistory(m.memberId, m.id, 'medicine_added', `Added ${name2}`); }
  for (const [n, freq, times, dose] of [['Vitamin D3', 'once', ['09:00'], '1 tablet'], ['Metformin', 'twice', ['08:00', '20:00'], '1 tablet'], ['Amlodipine', 'once', ['07:30'], '1 tablet']]) {
    const m = ids[n]; db.schedules.push({ id: uid(), medicineId: m.id, memberId: m.memberId, dose, units: 1, freq, times, start: addDays(t, -10), end: '', food: 'after', active: true, createdAt: now().getTime(), effectiveFrom: now().getTime() });
  }
}

/* ---- router + chrome ---- */
const ICONS = {
  dashboard: '<path d="M3 11.5 12 4l9 7.5"/><path d="M5 10v10h14V10"/>',
  inventory: '<rect x="3" y="8" width="18" height="12" rx="3"/><path d="M8 8V6a4 4 0 0 1 8 0v2M12 12v4M10 14h4"/>',
  schedules: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  family: '<circle cx="9" cy="8" r="3.2"/><path d="M3 20c0-3.4 2.7-6 6-6s6 2.6 6 6"/><circle cx="17" cy="9" r="2.4"/><path d="M17 14c2.5 0 4 1.8 4 4.5"/>',
  scanner: '<path d="M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2M4 12h16"/>',
  add: '<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>',
  expiry: '<rect x="3" y="5" width="18" height="16" rx="3"/><path d="M8 3v4M16 3v4M3 10h18"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 8v4l3 2"/>',
  notifications: '<path d="M6 17V11a6 6 0 0 1 12 0v6l1.5 2h-15L6 17zM10 21h4"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>'
};
const icon = (k) => `<svg class="ic" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[k] || ''}</svg>`;
/* Simple navigation: four everyday pages, a few tools, and settings. Every route stays reachable. */
const NAV_MAIN = [['dashboard', 'Home'], ['inventory', 'Medicines'], ['schedules', 'Schedules'], ['family', 'Family']];
const NAV_TOOLS = [['scanner', 'Scan with AI'], ['add', 'Add manually'], ['expiry', 'Expiry tracker'], ['history', 'History']];
const NAV_FOOT = [['notifications', 'Notifications'], ['settings', 'Settings']];
const TABS = [['dashboard', 'Home'], ['inventory', 'Medicines'], ['scanner', 'Scan'], ['schedules', 'Schedules'], ['family', 'Family']];
const ROUTES = { dashboard: pageDashboard, inventory: pageInventory, scanner: pageScanner, add: pageAdd, edit: pageEdit, medicine: pageMedicine, schedules: pageSchedules, expiry: pageExpiry, history: pageHistory, family: pageFamily, notifications: pageNotifications, settings: pageSettings };
function route() { const [name, arg] = location.hash.replace(/^#\//, '').split('/'); return { name: ROUTES[name] ? name : 'dashboard', arg }; }
function render() {
  if (acctUnmount) { acctUnmount(); acctUnmount = null; }
  if (!self()) { showWelcome(); return; }
  const w = $('#welcome'); if (!w.hidden || w.innerHTML) { w.hidden = true; w.innerHTML = ''; }   // no stale form ids left in the DOM
  $('#shell').hidden = false;
  const r = route();
  try { main().innerHTML = ROUTES[r.name](r.arg); }
  catch (e) { console.error(e); main().innerHTML = empty('Something went wrong showing this page', 'Your data is safe. Try another page or reload.', '<a class="btn sm" href="#/dashboard">Go to dashboard</a>'); }
  const cr = $('#cloudRoot'); if (cr) acctUnmount = mountAccount(cr);
  refreshChrome();
}
function softRender() {   // refresh live pages after a timer tick, but never while the user is typing or a dialog is open
  const r = route().name, a = document.activeElement;
  if (!['dashboard', 'notifications', 'history'].includes(r) || dlg().open || (a && main().contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName))) return;
  render();
}
function refreshChrome() {
  const unread = db.notifications.filter((n) => !n.read).length, cur = route().name, at = { edit: 'inventory', medicine: 'inventory' }[cur] || cur;
  const link = ([k, l]) => `<a href="#/${k}" ${k === at ? 'aria-current="page"' : ''}>${icon(k)}<span>${l}</span>${k === 'notifications' && unread ? `<span class="pill-count" aria-label="${unread} unread">${unread}</span>` : ''}</a>`;
  $('#nav').innerHTML = `<div class="nav-group">${NAV_MAIN.map(link).join('')}</div><p class="nav-label">Tools</p><div class="nav-group">${NAV_TOOLS.map(link).join('')}</div><p class="nav-label">Account</p><div class="nav-group">${NAV_FOOT.map(link).join('')}</div>`;
  const tb = $('#tabbar'); if (tb) tb.innerHTML = TABS.map(([k, l]) => `<a href="#/${k}" class="${k === 'scanner' ? 'tab-main' : ''}" ${k === at ? 'aria-current="page"' : ''}>${icon(k)}<span>${l}</span></a>`).join('');
  const bb = $('#backBtn'); if (bb) bb.hidden = cur === 'dashboard';
  $('#bellDot').hidden = !unread; $('#bell').setAttribute('aria-label', `Notifications${unread ? `, ${unread} unread` : ''}`);
  const s = $('#memberSel'); s.innerHTML = `<option value="">Everyone</option>` + db.members.map((m) => `<option value="${esc(m.id)}">${esc(m.name)}${m.isSelf ? ' (you)' : ' (' + esc(m.relationship) + ')'}</option>`).join('');
  s.value = ui.memberId || '';
}

/* ---- actions (buttons) ---- */
function removeImage(m) { if (m.imageId) { store.del(IMG + m.imageId); cloudDeleteImage(m.imageId); m.imageId = null; } }
function applyImage(m) {
  if (!pendingImg) return;
  const id = uid();
  if (store.set(IMG + id, pendingImg)) { if (m.imageId) { store.del(IMG + m.imageId); cloudDeleteImage(m.imageId); } m.imageId = id; cloudPushImage(id, pendingImg); }
  else toast('The photo was too big to store, so the medicine was saved without it.', 'error');
}
const ACTS = {
  close: () => closeDlg(),
  dose: (el) => { actOnDose(el.dataset.id, el.dataset.do); render(); },
  async 'remove-med'(el) {
    const m = med(el.dataset.id);
    if (!m || !(await confirmDlg(`Remove ${m.name}?`, 'It leaves your inventory and its schedules stop. Its history is kept.', 'Remove', true))) return;
    m.removedAt = now().getTime(); removeImage(m);
    db.schedules.filter((s) => s.medicineId === m.id && !s.deletedAt).forEach((s) => { s.deletedAt = m.removedAt; s.active = false; });
    db.logs = db.logs.filter((l) => !(l.medicineId === m.id && ['pending', 'snoozed'].includes(l.action) && !l.reminded));
    addHistory(m.memberId, m.id, 'medicine_removed', `Removed ${m.name}`); save();
    if (el.dataset.back) location.hash = '#/inventory'; else render();
    toast(`${m.name} removed.`);
  },
  restock(el) {
    const m = med(el.dataset.id);
    openDlg(`<h2>Restock ${esc(m.name)}</h2><form data-form="restock" data-id="${m.id}" novalidate>${fld('Quantity added', 'added', inp('added', '', 'type="number" min="0" step="any" required'))}
      ${fld('New expiry date (optional)', 'expiry', inp('expiry', '', 'type="date"'), 'If the new pack has a different date.')}
      <div class="dlg-actions"><button type="button" class="btn sec" data-act="close">Cancel</button><button class="btn" type="submit">Restock</button></div></form>`);
  },
  reorder(el) { const m = med(el.dataset.id); m.reorderedAt = now().getTime(); addHistory(m.memberId, m.id, 'reordered', `Marked ${m.name} as reordered`); save(); render(); toast('Marked as reordered. Refill reminders are paused until you restock.'); },
  'use-name'(el) { const i = $('#f-name'); if (i) { i.value = el.dataset.name; i.focus(); } },
  analyze: () => analyze(),
  'new-schedule'(el) { if (!activeMeds().length) { toast('Add a medicine first.', 'error'); return; } openDlg(scheduleForm({}, el.dataset.id)); },
  'edit-schedule'(el) { openDlg(scheduleForm(db.schedules.find((s) => s.id === el.dataset.id))); },
  'toggle-schedule'(el) {
    const s = db.schedules.find((x) => x.id === el.dataset.id); s.active = !s.active; s.effectiveFrom = now().getTime();
    if (!s.active) db.logs = db.logs.filter((l) => !(l.scheduleId === s.id && l.action === 'pending' && !l.reminded));
    addHistory(s.memberId, s.medicineId, 'schedule_updated', `Schedule for ${med(s.medicineId).name} ${s.active ? 'resumed' : 'paused'}`); ensureTodayLogs(); save(); render();
  },
  async 'del-schedule'(el) {
    const s = db.schedules.find((x) => x.id === el.dataset.id);
    if (!(await confirmDlg('Delete this schedule?', 'Past dose history is kept.', 'Delete', true))) return;
    s.deletedAt = now().getTime(); s.active = false; db.logs = db.logs.filter((l) => !(l.scheduleId === s.id && l.action === 'pending' && !l.reminded));
    addHistory(s.memberId, s.medicineId, 'schedule_deleted', `Schedule for ${med(s.medicineId).name} removed`); save(); render();
  },
  'add-time'() { const box = $('#times'), n = $$('input[name=time]', box).length; if (n >= 12) return; const i = document.createElement('input'); i.type = 'time'; i.name = 'time'; i.value = '12:00'; i.required = true; i.setAttribute('aria-label', `Reminder time ${n + 1}`); box.insertBefore(i, $('[data-act=add-time]', box)); },
  'new-member': () => openDlg(memberForm()),
  'edit-member': (el) => openDlg(memberForm(member(el.dataset.id))),
  notes: (el) => openDlg(notesHtml(member(el.dataset.id))),
  'del-note'(el) { const m = member(el.dataset.id); m.notes = m.notes.filter((n) => n.id !== el.dataset.note); save(); openDlg(notesHtml(m)); },
  async 'del-member'(el) {
    const m = member(el.dataset.id);
    if (!(await confirmDlg(`Delete ${m.name}?`, 'Their medicines, schedules and history will be permanently deleted.', 'Delete', true))) return;
    db.medicines.filter((x) => x.memberId === m.id).forEach(removeImage);
    db.medicines = db.medicines.filter((x) => x.memberId !== m.id); db.schedules = db.schedules.filter((x) => x.memberId !== m.id);
    db.logs = db.logs.filter((x) => x.memberId !== m.id); db.history = db.history.filter((x) => x.memberId !== m.id); db.members = db.members.filter((x) => x.id !== m.id);
    if (ui.memberId === m.id) { ui.memberId = null; saveUi(); }
    save(); render(); toast(`${m.name} and their records were deleted.`);
  },
  'member-meds'(el) { ui.memberId = el.dataset.id; saveUi(); location.hash = '#/inventory'; render(); },
  'member-hist'(el) { ui.memberId = el.dataset.id; saveUi(); location.hash = '#/history'; render(); },
  'view-member'(el) { ui.memberId = el.dataset.id; saveUi(); render(); },
  'read-one'(el) { const n = db.notifications.find((x) => x.id === el.dataset.id); if (n) n.read = true; save(); render(); },
  'read-all'() { db.notifications.forEach((n) => { n.read = true; }); save(); render(); toast('All marked as read.'); },
  nf(el) { notifF = el.dataset.f; render(); },
  async 'ask-perm'() { try { await Notification.requestPermission(); } catch { /* unsupported */ } render(); },
  'more-history'() { histF.limit += 50; $('#histList').innerHTML = histListHtml(); },
  'export-csv'() {
    const rows = [['When', 'Person', 'Event', 'Details'], ...histEvents().map((h) => [new Date(h.at).toISOString(), memberName(h.memberId), EVENT_LABELS[h.type] || h.type, h.msg])];
    download(`meditrack-history-${today()}.csv`, 'text/csv;charset=utf-8', '\ufeff' + rows.map((r) => r.map(csvCell).join(',')).join('\r\n'));
  },
  print: () => window.print(),
  'export-backup'() {
    const images = {}; db.medicines.forEach((m) => { const d = getImg(m.imageId); if (d) images[m.imageId] = d; });
    download(`meditrack-backup-${today()}.json`, 'application/json', JSON.stringify({ app: 'meditrack', version: 1, exportedAt: new Date().toISOString(), data: db, images }));
    toast('Backup downloaded. Keep it somewhere safe.', 'ok');
  },
  demo() { seedDemo(); save(); tick(); render(); toast('Demo data loaded. You can delete it in Settings.'); },
  'welcome-demo'() { seedDemo(($('#f-name') || {}).value || ''); save(); tick(); location.hash = '#/dashboard'; render(); },
  async reset() {
    const signed = !!cloud.user;
    if (!(await confirmDlg('Delete all data?', `This permanently erases every medicine, schedule, note and record stored in this browser${signed ? ' and in your cloud account' : ''}. Export a backup first if you might want it back.`, 'Delete everything', true, 'DELETE'))) return;
    if (signed) {
      try { await api('/data', { method: 'DELETE' }); }
      catch { toast('The server couldn’t be reached, so nothing was deleted. Try again when you’re online.', 'error'); return; }
    }
    clearTimeout(pushTimer);
    cloudSet({ version: 0, lastHash: '', userDirty: false, userId: signed ? cloud.user.id : null });
    wipeLocal(); location.hash = ''; render();
  },
  'clear-key'() { db.settings.geminiKey = ''; save(); render(); toast('Key removed.'); },
  'open-auth': () => openAuthDialog(),
  'cloud-use-server'() { closeDlg(); if (conflictSv) adoptServer(conflictSv); },
  'cloud-keep-local'() { closeDlg(); if (!conflictSv) return; cloudSet({ version: conflictSv.version, userId: cloud.user ? cloud.user.id : cloud.userId, status: 'syncing' }); pushNow(true); },
  'ask-example'(el) { assistantOut = ask(el.dataset.q); $('#assistant-q').value = el.dataset.q; $('#assistantOut').innerHTML = assistantHtml(); },
};
const CHANGES = {
  async img(el) {
    const f = el.files[0]; if (!f) return;
    try { const { thumb } = await prepImage(f); pendingImg = thumb; $('#imgPrev').innerHTML = `<img class="thumb" src="${thumb}" alt="Selected pack photo">`; }
    catch (e) { toast(e.message, 'error'); el.value = ''; }
  },
  freq(el) { $('#times').innerHTML = timesHtml(el.value, []); },
  import(el) {
    const f = el.files[0]; if (!f) return;
    f.text().then(async (txt) => {
      let o; try { o = JSON.parse(txt); } catch { toast('That file isn’t valid JSON.', 'error'); return; }
      if (!o || o.app !== 'meditrack' || !o.data || !Array.isArray(o.data.medicines) || !Array.isArray(o.data.members)) { toast('That doesn’t look like a MediTrack backup.', 'error'); return; }
      if (!(await confirmDlg('Replace your data with this backup?', `This backup has ${o.data.members.length} people and ${o.data.medicines.length} medicines. Your current data will be replaced.`, 'Replace'))) return;
      store.keys().filter((k) => k.startsWith(IMG)).forEach((k) => store.del(k));
      db = normalise(o.data); Object.entries(o.images || {}).forEach(([id, d]) => { if (typeof d === 'string' && d.startsWith('data:image/')) store.set(IMG + id, d); });
      ui.memberId = null; save(); tick(); render(); syncImages(); toast('Backup restored.', 'ok');
    });
    el.value = '';
  },
};

/* ---- form handlers ---- */
const FORMS = {
  welcome(f) { const d = fdata(f); if (!showErrors(f, d.name ? {} : { name: 'Please enter a name.' })) return; db.members.push({ id: uid(), name: clean(d.name, 80), relationship: 'Self', isSelf: true, dob: '', notes: [] }); save(); location.hash = '#/dashboard'; render(); },
  med(f) {
    const d = fdata(f), errs = validateMed(d);
    if (!showErrors(f, errs)) return;
    const mid = member(d.memberId) ? d.memberId : self().id, v = {
      name: clean(d.name, 120), memberId: mid, strength: clean(d.strength, 60), brand: clean(d.brand, 120), manufacturer: clean(d.manufacturer, 160), category: clean(d.category, 60),
      expiry: d.expiry || '', mfg: d.mfg || '', purchase: d.purchase || '', batch: clean(d.batch, 60), storage: clean(d.storage, 300),
      qty: d.qty === '' ? 0 : round3(Number(d.qty)), perDay: d.perDay === '' ? null : Number(d.perDay), lowDays: d.lowDays === '' ? 7 : Math.round(Number(d.lowDays)) };
    let m = f.dataset.id && med(f.dataset.id);
    if (m) { Object.assign(m, v); addHistory(m.memberId, m.id, 'medicine_updated', `Updated ${m.name}`); }
    else {
      m = { id: uid(), createdAt: now().getTime(), restockCount: 0, reorderedAt: null, imageId: null, aiExtracted: route().name === 'scanner' && !!scanState, ...v };
      db.medicines.push(m); addHistory(m.memberId, m.id, 'medicine_added', `Added ${m.name} for ${memberName(m.memberId)}`);
    }
    applyImage(m); if (!save()) return;
    scanState = null; pendingImg = null; toast(`${m.name} saved.`, 'ok'); location.hash = `#/medicine/${m.id}`;
  },
  restock(f) {
    const d = fdata(f), errs = {};
    if (!(Number(d.added) > 0)) errs.added = 'Enter how many you added.';
    if (d.expiry && !validDate(d.expiry)) errs.expiry = 'Use a valid date.';
    if (!showErrors(f, errs)) return;
    const m = med(f.dataset.id); m.qty = round3(m.qty + Number(d.added)); m.restockCount++; m.reorderedAt = null; if (d.expiry) m.expiry = d.expiry;
    addHistory(m.memberId, m.id, 'restocked', `Restocked ${m.name} (+${Number(d.added)})`); save(); closeDlg(); render(); toast('Stock updated.', 'ok');
  },
  schedule(f) {
    const d = fdata(f), times = [...new FormData(f).getAll('time')].map(String), errs = {}, sid = f.dataset.id, existing = sid && db.schedules.find((s) => s.id === sid);
    if (!existing && !med(d.medicineId)) errs.medicineId = 'Choose a medicine.';
    if (!d.dose) errs.dose = 'Enter the prescribed dose.';
    if (!(Number(d.units) > 0)) errs.units = 'Must be more than 0.';
    const uniq = [...new Set(times)].sort();
    if (!times.length || times.some((t) => !/^([01]\d|2[0-3]):[0-5]\d$/.test(t))) errs.times = 'Enter valid times.';
    else if (uniq.length !== times.length) errs.times = 'Each time must be different.';
    else if (FREQ_N[d.freq] && uniq.length !== FREQ_N[d.freq]) errs.times = `${FREQ[d.freq]} needs exactly ${FREQ_N[d.freq]} time(s).`;
    if (!validDate(d.start)) errs.start = 'Use a valid date.';
    if (d.end && !validDate(d.end)) errs.end = 'Use a valid date.'; else if (d.end && d.end < d.start) errs.end = 'Must be on or after the start date.';
    if (!showErrors(f, errs)) return;
    const base = { dose: clean(d.dose, 60), units: Number(d.units), freq: d.freq, times: uniq, start: d.start, end: d.end || '', food: d.food };
    if (existing) {
      const changed = JSON.stringify(existing.times) !== JSON.stringify(uniq) || existing.start !== d.start;
      Object.assign(existing, base);
      if (changed) { existing.effectiveFrom = now().getTime(); db.logs = db.logs.filter((l) => !(l.scheduleId === existing.id && l.action === 'pending' && !l.reminded)); }
      addHistory(existing.memberId, existing.medicineId, 'schedule_updated', `Schedule for ${med(existing.medicineId).name} changed`);
    } else {
      const m = med(d.medicineId), s = { id: uid(), medicineId: m.id, memberId: m.memberId, ...base, active: true, createdAt: now().getTime(), effectiveFrom: now().getTime() };
      db.schedules.push(s); addHistory(m.memberId, m.id, 'schedule_created', `Schedule added for ${m.name}: ${s.dose} at ${uniq.join(', ')}`);
    }
    ensureTodayLogs(); save(); closeDlg(); render(); toast('Schedule saved.', 'ok');
  },
  member(f) {
    const d = fdata(f), errs = {};
    if (!d.name) errs.name = 'Enter a name.'; if (d.dob && !validDate(d.dob)) errs.dob = 'Use a valid date.';
    if (!showErrors(f, errs)) return;
    const m = f.dataset.id && member(f.dataset.id);
    if (m) { m.name = clean(d.name, 80); m.dob = d.dob || ''; if (!m.isSelf) m.relationship = d.relationship; }
    else db.members.push({ id: uid(), name: clean(d.name, 80), relationship: d.relationship || 'Other', isSelf: false, dob: d.dob || '', notes: [] });
    save(); closeDlg(); render(); toast('Saved.', 'ok');
  },
  note(f) { const d = fdata(f), m = member(f.dataset.id); if (!showErrors(f, d.note ? {} : { note: 'Write something first.' })) return; (m.notes = m.notes || []).push({ id: uid(), text: clean(d.note, 1000), at: now().getTime() }); save(); openDlg(notesHtml(m)); },
  prefs(f) {
    const d = fdata(f), errs = {}, th = d.thresholds.split(',').map((x) => x.trim()).filter(Boolean).map(Number);
    if (!th.length || th.length > 8 || th.some((x) => !Number.isInteger(x) || x < 0 || x > 365)) errs.thresholds = 'List 1–8 whole numbers between 0 and 365.';
    const g = Number(d.grace), sn = Number(d.snooze);
    if (!Number.isInteger(g) || g < 5 || g > 360) errs.grace = 'Between 5 and 360.';
    if (!Number.isInteger(sn) || sn < 1 || sn > 120) errs.snooze = 'Between 1 and 120.';
    if (!showErrors(f, errs)) return;
    const s = db.settings; s.thresholds = [...new Set(th)].sort((a, b) => b - a); s.grace = g; s.snooze = sn;
    Object.keys(NOTIF_TYPES).forEach((k) => { s.notif[k] = f.elements['n_' + k].checked; });
    save(); toast('Settings saved.', 'ok'); render();
  },
  profile(f) { const d = fdata(f); if (!showErrors(f, d.name ? {} : { name: 'Enter your name.' })) return; self().name = clean(d.name, 80); save(); render(); toast('Profile saved.', 'ok'); },
  gemini(f) { const d = fdata(f); db.settings.geminiKey = clean(d.key, 200); save(); render(); toast(db.settings.geminiKey ? 'Key saved in this browser.' : 'Key cleared.'); },
  ask(f) { const d = fdata(f); if (!d.q) return; assistantOut = ask(d.q); $('#assistantOut').innerHTML = assistantHtml(); },
};

/* ---- wiring ---- */
function wire() {
  document.addEventListener('click', async (e) => { const el = e.target.closest('[data-act]'); if (el && ACTS[el.dataset.act]) { if (el.tagName === 'A') e.preventDefault(); await ACTS[el.dataset.act](el, e); } });
  document.addEventListener('change', (e) => { const el = e.target.closest('[data-act-change]'); if (el && CHANGES[el.dataset.actChange]) CHANGES[el.dataset.actChange](el); });
  document.addEventListener('submit', (e) => { const f = e.target.closest('form[data-form]'); if (f && FORMS[f.dataset.form]) { e.preventDefault(); FORMS[f.dataset.form](f); } });
  const live = { inv: [invF, 'invList', invListHtml], exp: [expF, 'expList', expListHtml], hist: [histF, 'histList', histListHtml] };
  const onLive = (e) => { const el = e.target.closest('[data-live]'); if (!el) return; const [state, id, fn] = live[el.dataset.live]; state[el.name] = el.value; if (state === histF) histF.limit = 50; $('#' + id).innerHTML = fn(); };
  document.addEventListener('input', onLive); document.addEventListener('change', onLive);
  $('#memberSel').addEventListener('change', (e) => { ui.memberId = e.target.value || null; saveUi(); render(); });
  $('#menuBtn').addEventListener('click', () => toggleMenu());
  $('#scrim').addEventListener('click', () => toggleMenu(false));
  dlg().addEventListener('close', () => { dlg().innerHTML = ''; if (dlgUnmount) { dlgUnmount(); dlgUnmount = null; } });   // closed dialogs must not leave duplicate ids behind
  dlg().addEventListener('click', (e) => { const r = dlg().getBoundingClientRect(); if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) closeDlg(); });
  window.addEventListener('hashchange', () => { pendingImg = null; if (route().name !== 'scanner') scanState = null; assistantOut = null; toggleMenu(false); render(); main().focus(); window.scrollTo(0, 0); });
  document.addEventListener('visibilitychange', () => { if (!document.hidden && self()) { tick(); softRender(); cloudResume(); } });
  window.addEventListener('online', () => { if (cloud.user) { cloudSet({ status: 'syncing' }); cloudPull(); } });
  window.addEventListener('storage', (e) => { if (e.key === KEY) { db = load(); render(); } });   // another tab changed the data
}
function toggleMenu(force) { const open = force ?? !$('#side').classList.contains('open'); $('#side').classList.toggle('open', open); $('#scrim').hidden = !open; $('#menuBtn').setAttribute('aria-expanded', String(open)); }

/* ================================================================ 8. cloud account & sync (optional: Express + MongoDB server, React account panel)
   Local-first: the app works exactly as before with no account. When signed in, every save is also pushed to the server
   (debounced). A version number guards against two devices overwriting each other; real conflicts are put to the user. */
const API = window.MEDITRACK_API || '/api', CLOUD_KEY = 'meditrack.cloud';
const cloud = { user: null, status: 'local', error: '', version: 0, userId: null, lastHash: '', userDirty: false, listeners: new Set(), snap: { user: null, status: 'local', error: '' } };
let pushTimer = null, pushing = false, pulling = false, conflictSv = null, acctUnmount = null, dlgUnmount = null, AccountUi = null;

const hashStr = (s) => { let h = 5381; for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0; return `${h}:${s.length}`; };
const snapObj = () => ({ ...db, settings: { ...db.settings, geminiKey: '' } });   // the Gemini key never leaves this browser
const typing = () => { const a = document.activeElement; return dlg().open || !!(a && main().contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)); };

const cloudSave = () => store.set(CLOUD_KEY, JSON.stringify({ version: cloud.version, userId: cloud.userId, lastHash: cloud.lastHash, userDirty: cloud.userDirty }));
function cloudLoadState() {
  try { const c = JSON.parse(store.get(CLOUD_KEY) || 'null'); if (c && typeof c === 'object') Object.assign(cloud, { version: +c.version || 0, userId: c.userId || null, lastHash: c.lastHash || '', userDirty: !!c.userDirty }); } catch { /* start clean */ }
}
function paintSyncPill() {
  const el = $('#syncPill'); if (!el) return;
  const m = { local: ['', 'Local only'], syncing: ['blue', 'Syncing…'], synced: ['green', '☁ Synced'], offline: ['yellow', 'Offline · will sync'], conflict: ['orange', 'Sync paused'], error: ['red', 'Sync error'] }[cloud.status] || ['', 'Local only'];
  el.className = `badge ${m[0]}`; el.textContent = m[1]; el.title = cloud.error || '';
}
function cloudSet(patch) {
  Object.assign(cloud, patch);
  cloud.snap = { user: cloud.user, status: cloud.status, error: cloud.error };
  cloudSave(); cloud.listeners.forEach((fn) => fn()); paintSyncPill();
}
const cloudSubscribe = (fn) => { cloud.listeners.add(fn); return () => cloud.listeners.delete(fn); };

async function api(path, { method = 'GET', body } = {}) {
  let r;
  try { r = await fetch(API + path, { method, headers: { 'Content-Type': 'application/json', 'X-MediTrack': '1' }, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin' }); }
  catch { throw Object.assign(new Error('Can’t reach the MediTrack server.'), { offline: true }); }
  let j = null; try { j = await r.json(); } catch { /* not JSON */ }
  if (!r.ok) throw Object.assign(new Error((j && j.error) || `Server error (${r.status})`), { status: r.status, body: j });
  return j;
}
function cloudFail(e) {
  if (e.offline) { cloudSet({ status: 'offline', error: '' }); return; }
  if (e.status === 401) { cloudSet({ user: null, status: 'local', error: '' }); toast('Your session expired. Sign in again to resume syncing.', 'error'); return; }
  cloudSet({ status: 'error', error: e.message });
}

/* ---- called from save(): remember user edits, and push soon ---- */
function cloudAfterSave(auto) {
  if (!cloud.user && !cloud.userId) return;
  if (!auto && !cloud.userDirty) { cloud.userDirty = true; cloudSave(); }   // "auto" = the reminder engine, which isn't a user edit
  if (cloud.user) queuePush();
}
function queuePush() { clearTimeout(pushTimer); pushTimer = setTimeout(() => pushNow(), 1500); }
async function pushNow(force) {
  if (!cloud.user || pushing || cloud.status === 'conflict') return;
  const h = hashStr(JSON.stringify(snapObj()));
  if (!force && h === cloud.lastHash) { if (cloud.status !== 'synced') cloudSet({ status: 'synced', error: '' }); return; }
  pushing = true; cloudSet({ status: 'syncing', error: '' });
  try {
    const r = await api('/data', { method: 'PUT', body: { data: snapObj(), baseVersion: cloud.version } });
    const changed = hashStr(JSON.stringify(snapObj())) !== h;           // edited while the request was in flight
    cloudSet({ version: r.version, lastHash: h, userId: cloud.user ? cloud.user.id : cloud.userId, userDirty: changed ? cloud.userDirty : false, status: 'synced', error: '' });
    if (changed) queuePush();
  } catch (e) {
    if (e.status === 409 && e.body) {
      pushing = false;
      if (!e.body.data) { cloudSet({ version: 0 }); await pushNow(true); }            // the cloud copy was deleted elsewhere
      else if (cloud.userDirty) showConflict(e.body);                                  // you changed things here AND elsewhere
      else await adoptServer(e.body);                                                  // only the reminder engine ran here: take the newer cloud copy
    } else cloudFail(e);
  } finally { pushing = false; }
}
async function adoptServer(sv) {
  const d = sv.data;
  if (!d || !Array.isArray(d.members) || !Array.isArray(d.medicines)) { cloudSet({ status: 'error', error: 'The data in your account couldn’t be read.' }); return; }
  const key = db.settings.geminiKey || '';
  store.keys().filter((k) => k.startsWith(IMG)).forEach((k) => store.del(k));
  db = normalise(d); db.settings.geminiKey = key;
  try { const r = await api('/images?full=1'); for (const [id, data] of Object.entries(r.images || {})) if (typeof data === 'string' && data.startsWith('data:image/')) store.set(IMG + id, data); } catch { /* photos arrive on the next sync */ }
  store.set(KEY, JSON.stringify(db));
  cloudSet({ version: sv.version, userId: cloud.user ? cloud.user.id : cloud.userId, userDirty: false, lastHash: hashStr(JSON.stringify(snapObj())), status: 'synced', error: '' });
  ui.memberId = null; saveUi(); tick(); render();
}
async function cloudPull() {
  if (!cloud.user || pulling) return;
  pulling = true;
  try {
    const sv = await api('/data'), uid2 = cloud.user.id, same = cloud.userId === uid2;
    if (!sv.data) {                                                    // nothing in the cloud yet
      cloudSet({ version: 0, userId: uid2, lastHash: '' });
      if (self()) await pushNow(true); else cloudSet({ status: 'synced', error: '' });
    } else if (same && sv.version === cloud.version) await pushNow();  // already in step; push any local edits
    else if (!self() || (same && !cloud.userDirty)) await adoptServer(sv);   // empty device, or another device moved ahead
    else showConflict(sv);                                             // both sides hold different data
    if (cloud.status === 'synced') await syncImages();
  } catch (e) { cloudFail(e); } finally { pulling = false; }
}
async function syncImages() {                                          // upload any pack photos the server doesn't have yet
  if (!cloud.user) return;
  try {
    const { ids } = await api('/images'), have = new Set(ids);
    for (const m of activeMeds()) { const d = m.imageId && !have.has(m.imageId) ? getImg(m.imageId) : null; if (d) await api(`/images/${m.imageId}`, { method: 'PUT', body: { data: d } }); }
  } catch { /* retried on the next sync */ }
}
const cloudPushImage = (id, data) => { if (cloud.user) api(`/images/${id}`, { method: 'PUT', body: { data } }).catch(() => {}); };
const cloudDeleteImage = (id) => { if (cloud.user) api(`/images/${id}`, { method: 'DELETE' }).catch(() => {}); };
function cloudResume() { if (cloud.user && !typing() && cloud.status !== 'conflict') cloudPull(); }
async function cloudSyncNow() {
  if (!cloud.user) return;
  if (cloud.status === 'conflict') { showConflict(conflictSv); return; }
  cloudSet({ status: 'syncing', error: '' }); await cloudPull();
}

function showConflict(sv) {
  conflictSv = sv; cloudSet({ status: 'conflict', error: '' });
  const when = sv.updatedAt ? fmtDT(Date.parse(sv.updatedAt)) : 'earlier';
  openDlg(`<h2>Which data should MediTrack keep?</h2>
    <p>Your account has data saved ${esc(when)}, and this device holds different data. They can’t be merged automatically.</p>
    <p class="small muted mt-s"><b>Use cloud data</b> replaces what’s on this device. <b>Keep this device’s data</b> replaces what’s in your account. Export a backup from Settings first if you’re unsure.</p>
    <div class="dlg-actions"><button class="btn sec" data-act="close">Decide later</button><button class="btn sec" data-act="cloud-keep-local">Keep this device’s data</button><button class="btn" data-act="cloud-use-server">Use cloud data</button></div>`);
}

async function cloudAuth(mode, f) {
  const r = await api(`/auth/${mode}`, { method: 'POST', body: mode === 'register' ? f : { email: f.email, password: f.password } });
  cloudSet({ user: r.user, status: 'syncing', error: '' });
  await cloudPull();
}
function wipeLocal() { store.keys().forEach((k) => store.del(k)); db = freshDb(); ui = { memberId: null }; scanState = null; pendingImg = null; cloudSave(); }
async function cloudLogout(wipe) {
  clearTimeout(pushTimer);
  try { await api('/auth/logout', { method: 'POST' }); } catch { /* the cookie simply expires */ }
  cloudSet({ user: null, status: 'local', error: '' });
  if (wipe) { cloudSet({ userId: null, version: 0, lastHash: '', userDirty: false }); wipeLocal(); location.hash = ''; render(); toast('Signed out and removed this device’s data.'); }
  else toast('Signed out. Your data is still on this device.');
}
async function cloudDeleteAccount(password) {
  await api('/auth/account', { method: 'DELETE', body: { password } });
  clearTimeout(pushTimer);
  cloudSet({ user: null, status: 'local', error: '', userId: null, version: 0, lastHash: '', userDirty: false });
  toast('Your account and cloud data were deleted. Data on this device was kept.', 'ok');
}
async function cloudBoot() {
  try { const r = await api('/auth/me'); cloudSet({ user: r.user, status: 'syncing', error: '' }); }
  catch { cloudSet({ user: null, status: 'local', error: '' }); return; }      // signed out, offline, or no server: local mode
  await cloudPull();
}

/* ---- React account panel (React is loaded from a CDN by index.html; without it the app still works, just without sign-in) ---- */
function buildAccountUi(R) {
  const { useState, useId } = R, h = R.createElement, useCloud = () => R.useSyncExternalStore(cloudSubscribe, () => cloud.snap);
  const Field = ({ label, hint, ...p }) => { const id = useId(); return h('div', { className: 'field' }, h('label', { htmlFor: id }, label), h('input', { id, ...p }), hint ? h('div', { className: 'hint' }, hint) : null); };
  const Err = ({ msg }) => (msg ? h('p', { className: 'callout warn mt-s', role: 'alert' }, msg) : null);

  function AuthForm({ onDone }) {
    const [mode, setMode] = useState('login'), [f, setF] = useState({ name: '', email: '', password: '' }), [busy, setBusy] = useState(false), [err, setErr] = useState('');
    const on = (k) => (e) => setF((p) => ({ ...p, [k]: e.target.value })), reg = mode === 'register';
    async function submit(e) {
      e.preventDefault();
      if (reg && !f.name.trim()) return setErr('Enter your name.');
      if (!/^\S+@\S+\.\S+$/.test(f.email.trim())) return setErr('Enter a valid email address.');
      if (reg ? f.password.length < 8 : !f.password) return setErr(reg ? 'Use a password of at least 8 characters.' : 'Enter your password.');
      setErr(''); setBusy(true);
      try { await cloudAuth(mode, { name: f.name.trim(), email: f.email.trim(), password: f.password }); setF((p) => ({ ...p, password: '' })); if (onDone) onDone(); }
      catch (x) { setErr(x.message || 'Something went wrong.'); }
      finally { setBusy(false); }
    }
    return h('form', { onSubmit: submit, noValidate: true },
      h('div', { className: 'seg mb', role: 'group', 'aria-label': 'Account action' }, [['login', 'Sign in'], ['register', 'Create account']].map(([k, l]) => h('button', { key: k, type: 'button', 'aria-pressed': mode === k, onClick: () => { setMode(k); setErr(''); } }, l))),
      h('div', { className: 'form-grid' },
        reg ? h(Field, { label: 'Your name', value: f.name, onChange: on('name'), autoComplete: 'name', maxLength: 80 }) : null,
        h(Field, { label: 'Email', type: 'email', value: f.email, onChange: on('email'), autoComplete: 'email', maxLength: 254 }),
        h(Field, { label: 'Password', type: 'password', value: f.password, onChange: on('password'), autoComplete: reg ? 'new-password' : 'current-password', maxLength: 72, hint: reg ? 'At least 8 characters. Stored hashed, never in readable form.' : null })),
      h(Err, { msg: err }),
      h('button', { className: 'btn mt-s', disabled: busy }, busy ? 'Please wait…' : reg ? 'Create account & sync' : 'Sign in & sync'));
  }

  function SignedIn({ s }) {
    const [wipe, setWipe] = useState(false), [del, setDel] = useState(false), [pw, setPw] = useState(''), [err, setErr] = useState(''), [busy, setBusy] = useState(false), wipeId = useId();
    const msg = { syncing: 'Syncing…', synced: 'All changes are saved to your account.', offline: 'You’re offline. Changes stay on this device and sync automatically when you’re back.', conflict: 'Sync is paused because this device and your account hold different data.', error: s.error || 'Sync hit a problem. It will retry.', local: 'Not syncing.' }[s.status];
    async function remove(e) { e.preventDefault(); setBusy(true); setErr(''); try { await cloudDeleteAccount(pw); } catch (x) { setErr(x.message); setBusy(false); } }
    return h('div', null,
      h('p', null, 'Signed in as ', h('b', null, s.user.name), ' · ', s.user.email),
      h('p', { className: 'small muted mt-s', role: 'status' }, msg),
      h('div', { className: 'row-actions mt-s' },
        h('button', { type: 'button', className: 'btn sm', onClick: cloudSyncNow, disabled: s.status === 'syncing' }, 'Sync now'),
        s.status === 'conflict' ? h('button', { type: 'button', className: 'btn sec sm', onClick: () => showConflict(conflictSv) }, 'Resolve…') : null,
        h('button', { type: 'button', className: 'btn sec sm', onClick: () => cloudLogout(wipe) }, 'Sign out')),
      h('div', { className: 'checks mt-s' }, h('label', { htmlFor: wipeId }, h('input', { id: wipeId, type: 'checkbox', checked: wipe, onChange: (e) => setWipe(e.target.checked) }), 'Also remove my data from this device when I sign out')),
      !del ? h('div', { className: 'mt' }, h('button', { type: 'button', className: 'btn danger sm', onClick: () => setDel(true) }, 'Delete my cloud account…'))
        : h('form', { onSubmit: remove, className: 'mt', noValidate: true },
          h('p', { className: 'small' }, 'This permanently deletes your account and everything stored in it on the server. Data on this device is kept.'),
          h(Field, { label: 'Confirm with your password', type: 'password', value: pw, onChange: (e) => setPw(e.target.value), autoComplete: 'current-password' }),
          h(Err, { msg: err }),
          h('div', { className: 'row-actions mt-s' }, h('button', { className: 'btn danger sm', disabled: busy || !pw }, 'Delete account'), h('button', { type: 'button', className: 'btn sec sm', onClick: () => { setDel(false); setPw(''); setErr(''); } }, 'Cancel'))));
  }
  return function Account({ onDone }) { const s = useCloud(); return s.user ? h(SignedIn, { s }) : h(AuthForm, { onDone }); };
}
function mountAccount(el, props) {
  const R = window.React, D = window.ReactDOM;
  if (!R || !D || !D.createRoot) { el.innerHTML = '<p class="callout warn">Cloud sign-in isn’t available because the MediTrack server isn’t reachable (start it with: node app.js). Your data is still saved in this browser.</p>'; return null; }
  if (!AccountUi) AccountUi = buildAccountUi(R);
  const root = D.createRoot(el); root.render(R.createElement(AccountUi, props || {}));
  return () => root.unmount();
}
function openAuthDialog() {
  openDlg('<h2>Sign in to sync</h2><p class="small muted mb">Use the account you created on another device to load your data here.</p><div id="authRoot"></div><div class="dlg-actions"><button class="btn sec" data-act="close">Close</button></div>');
  dlgUnmount = mountAccount($('#authRoot', dlg()), { onDone: () => { if (cloud.status !== 'conflict') closeDlg(); } });
}

/* ================================================================ 9. init */
function init() {
  cloudLoadState();
  db = load();
  try { const u = JSON.parse(store.get(UI_KEY) || 'null'); if (u && typeof u === 'object') ui = { memberId: u.memberId || null }; } catch { /* ignore */ }
  if (ui.memberId && !member(ui.memberId)) ui.memberId = null;
  wire();
  if (startupWarning) toast(startupWarning, 'error');
  if (self()) tick();
  render();
  paintSyncPill(); cloudBoot();
  setInterval(() => { if (self()) { tick(); softRender(); } }, 30000);
}
window.MediTrack = { cloud, cloudPull, pushNow, tick, render, ask, actOnDose, expiryInfo, stockInfo, parseDateToken, extractFields, candidateNames, adherence, mergeScan, seedDemo,
  get db() { return db; }, setClock(fn) { clock = fn; clock.fake = true; }, resetClock() { clock = () => new Date(); } };
init();
})();
}
