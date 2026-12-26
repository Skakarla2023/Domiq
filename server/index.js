import 'dotenv/config';
import express from 'express';
import session from 'express-session';
import FileStoreFactory from 'session-file-store';
import bcrypt from 'bcryptjs';
import multer from 'multer';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(__dirname, 'data');
const DATA = path.join(DATA_DIR, 'db.json');
const FILES = path.join(__dirname, 'uploads');
const SESSIONS = path.join(DATA_DIR, 'sessions');
for (const dir of [DATA_DIR, FILES, SESSIONS]) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

const empty = { users: [], families: [], memberships: [], documents: [], invites: [], audit: [] };
let db;
try {
  db = fs.existsSync(DATA) ? { ...structuredClone(empty), ...JSON.parse(fs.readFileSync(DATA, 'utf8')) } : structuredClone(empty);
} catch {
  throw new Error(`DOMIQ could not read ${DATA}. Restore a valid backup before starting; the database was not overwritten.`);
}

function save() {
  const tmp = `${DATA}.${process.pid}.tmp`;
  const fd = fs.openSync(tmp, 'w', 0o600);
  try { fs.writeFileSync(fd, JSON.stringify(db, null, 2)); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
  fs.renameSync(tmp, DATA);
  try { fs.chmodSync(DATA, 0o600); } catch {}
}

// Local development gets persistent, randomly generated secrets on first run.
// Production must supply independently generated secrets; insecure defaults are never used.
function loadSecret(name, bytes = 32) {
  if (process.env[name]) return process.env[name];
  if (process.env.NODE_ENV === 'production') throw new Error(`${name} must be set in production.`);
  const secretsPath = path.join(DATA_DIR, '.secrets.json');
  let secrets = {};
  if (fs.existsSync(secretsPath)) {
    try { secrets = JSON.parse(fs.readFileSync(secretsPath, 'utf8')); } catch { throw new Error('DOMIQ development secrets file is invalid. Restore it or create new secrets (existing sessions/files may become inaccessible).'); }
  }
  if (!secrets[name]) {
    secrets[name] = crypto.randomBytes(bytes).toString('hex');
    const tmp = `${secretsPath}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(secrets, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, secretsPath);
    try { fs.chmodSync(secretsPath, 0o600); } catch {}
  }
  return secrets[name];
}
const SESSION_SECRET = loadSecret('SESSION_SECRET');
const ENCRYPTION_SECRET = loadSecret('DOMIQ_ENCRYPTION_KEY');
const KEY = crypto.createHash('sha256').update(ENCRYPTION_SECRET).digest();
const isProduction = process.env.NODE_ENV === 'production';
if (isProduction && !process.env.APP_ORIGIN) throw new Error('APP_ORIGIN must be set in production.');
const APP_ORIGIN = process.env.APP_ORIGIN || 'http://127.0.0.1:5173';
const FileStore = FileStoreFactory(session);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', isProduction ? 1 : false);
app.use(helmet({
  contentSecurityPolicy: isProduction ? {
    directives: {
      defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'blob:'], connectSrc: ["'self'"],
      objectSrc: ["'none'"], baseUri: ["'self'"], frameAncestors: ["'none'"],
      formAction: ["'self'"],
    },
  } : false, // Vite development assets require a separate CSP configuration.
  crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: 'no-referrer' },
}));
app.use(express.json({ limit: '100kb' }));
app.use(session({
  store: new FileStore({ path: SESSIONS, ttl: 8 * 60 * 60, retries: 0, reapInterval: 60 * 60, logFn: () => {} }),
  name: 'domiq.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: isProduction,
    maxAge: 8 * 60 * 60 * 1000,
    path: '/',
  },
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many authentication attempts. Try again in 15 minutes.' } });
const inviteLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const uploadLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024, files: 1, fields: 8, fieldSize: 2000 },
  fileFilter: (req, file, cb) => {
    const ok = ['application/pdf', 'image/jpeg', 'image/png'].includes(file.mimetype);
    cb(ok ? null : new Error('Only PDF, JPG and PNG files are allowed.'), ok);
  },
});

const id = () => crypto.randomUUID();
const safeEqual = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const aa = Buffer.from(a), bb = Buffer.from(b);
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
};
function audit(userId, familyId, action, documentId = null, document = null) {
  db.audit.unshift({
    id: id(), userId, familyId, action, documentId,
    documentVisibility: document?.visibility || null,
    documentOwnerId: document?.ownerId || null,
    at: new Date().toISOString(),
  });
  db.audit = db.audit.slice(0, 1000);
  save();
}
function userSafe(u) { return { id: u.id, name: u.name, email: u.email }; }
function membership(userId, familyId) { return db.memberships.find(m => m.userId === userId && m.familyId === familyId); }
function current(req, res, next) {
  const u = db.users.find(x => x.id === req.session.userId);
  if (!u) return res.status(401).json({ error: 'Please log in.' });
  req.user = u;
  next();
}
function familyContext(req, res, next) {
  const m = db.memberships.find(x => x.userId === req.user.id);
  if (!m) return res.status(403).json({ error: 'You are not a member of a family.' });
  const family = db.families.find(f => f.id === m.familyId);
  if (!family) return res.status(403).json({ error: 'Family vault is unavailable.' });
  req.membership = m;
  req.family = family;
  next();
}
function canRead(doc, user, mem) {
  return !!doc && doc.familyId === mem.familyId && (doc.visibility === 'FAMILY' || doc.ownerId === user.id);
}
function canManage(doc, user, mem) {
  return canRead(doc, user, mem) && (doc.ownerId === user.id || (doc.visibility === 'FAMILY' && mem.role === 'ADMIN'));
}
function encrypt(buffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const body = Buffer.concat([cipher.update(buffer), cipher.final()]);
  return { iv: iv.toString('hex'), tag: cipher.getAuthTag().toString('hex'), body };
}
function decryptWithKey(doc, key) {
  const filePath = path.join(FILES, path.basename(doc.stored));
  const raw = fs.readFileSync(filePath);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(doc.iv, 'hex'));
  decipher.setAuthTag(Buffer.from(doc.tag, 'hex'));
  return Buffer.concat([decipher.update(raw), decipher.final()]);
}
function decrypt(doc) { return decryptWithKey(doc, KEY); }

// Upgrade files created by the previous MVP without discarding user test data.
// Previous builds used either the configured DOMIQ_ENCRYPTION_KEY or this documented
// development fallback. Each migrated file is written under a new name before its
// metadata is committed, so a failed migration leaves the original file untouched.
function migrateLegacyDocuments() {
  const legacyKey = crypto.createHash('sha256').update('DEVELOPMENT-ONLY-CHANGE-THIS-KEY-32').digest();
  let migrated = 0;
  for (const doc of db.documents) {
    if (doc.encryptionVersion === 1) continue;
    let plaintext;
    try { plaintext = decryptWithKey(doc, KEY); }
    catch {
      try { plaintext = decryptWithKey(doc, legacyKey); }
      catch { throw new Error(`Could not migrate existing document ${doc.id}. Restore the old DOMIQ_ENCRYPTION_KEY in .env or restore your original backup before continuing.`); }
    }
    const encrypted = encrypt(plaintext);
    const previousStored = doc.stored;
    const nextStored = `${id()}.enc`;
    fs.writeFileSync(path.join(FILES, nextStored), encrypted.body, { mode: 0o600, flag: 'wx' });
    doc.stored = nextStored;
    doc.iv = encrypted.iv;
    doc.tag = encrypted.tag;
    doc.encryptionVersion = 1;
    save();
    try { fs.unlinkSync(path.join(FILES, path.basename(previousStored))); } catch {}
    migrated++;
  }
  if (migrated) console.log(`DOMIQ migrated ${migrated} existing encrypted document(s).`);
}
migrateLegacyDocuments();

function publicDoc(d) {
  return {
    id: d.id, name: d.name, originalName: d.originalName, category: d.category,
    ownerId: d.ownerId, ownerName: db.users.find(u => u.id === d.ownerId)?.name || 'Family member',
    visibility: d.visibility, emergency: d.emergency, size: d.size, mime: d.mime,
    expiryDate: d.expiryDate || null, createdAt: d.createdAt,
  };
}
function fileSignatureValid(file) {
  const b = file.buffer;
  if (file.mimetype === 'application/pdf') return b.length >= 5 && b.subarray(0, 5).toString() === '%PDF-';
  if (file.mimetype === 'image/jpeg') return b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  if (file.mimetype === 'image/png') return b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  return false;
}
function cleanFilename(name) {
  const base = path.basename(String(name || 'document')).replace(/[\u0000-\u001f\u007f]/g, '').trim();
  return (base || 'document').slice(0, 180);
}
function csrf(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  if (origin && origin !== APP_ORIGIN) return res.status(403).json({ error: 'Request origin was not allowed.' });
  if (!safeEqual(req.get('x-csrf-token'), req.session.csrfToken)) return res.status(403).json({ error: 'Security token expired. Refresh the page and try again.' });
  next();
}
app.use('/api', csrf);

app.get('/api/health', (req, res) => res.json({ ok: true, app: 'DOMIQ', environment: isProduction ? 'production' : 'development' }));
app.get('/api/csrf', (req, res) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  res.json({ csrfToken: req.session.csrfToken });
});

app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const { name, email, password, familyName, inviteCode } = req.body || {};
    if (typeof name !== 'string' || !name.trim() || name.trim().length > 80 ||
        typeof email !== 'string' || email.trim().length > 254 ||
        typeof password !== 'string' || password.length < 12 || Buffer.byteLength(password, 'utf8') > 72) {
      return res.status(400).json({ error: 'Enter your name, a valid email and a password of at least 12 characters (maximum 72 UTF-8 bytes).' });
    }
    const normalized = email.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) return res.status(400).json({ error: 'Enter a valid email address.' });
    if (db.users.some(u => u.email === normalized)) return res.status(409).json({ error: 'An account with this email already exists.' });
    let family, role = 'ADMIN', invite = null;
    if (inviteCode) {
      invite = db.invites.find(i => i.codeHash === crypto.createHash('sha256').update(String(inviteCode).trim().toUpperCase()).digest('hex') && !i.used && new Date(i.expiresAt) > new Date());
      if (!invite) return res.status(400).json({ error: 'This family invitation is invalid or expired.' });
      family = db.families.find(f => f.id === invite.familyId);
      if (!family) return res.status(400).json({ error: 'This invitation no longer points to an active family.' });
      role = 'MEMBER';
    } else {
      if (typeof familyName !== 'string' || !familyName.trim() || familyName.trim().length > 100) return res.status(400).json({ error: 'Enter a family vault name (maximum 100 characters).' });
      family = { id: id(), name: familyName.trim(), createdAt: new Date().toISOString() };
      db.families.push(family);
    }
    const user = { id: id(), name: name.trim(), email: normalized, passwordHash: await bcrypt.hash(password, 12), createdAt: new Date().toISOString() };
    db.users.push(user);
    db.memberships.push({ id: id(), userId: user.id, familyId: family.id, role, joinedAt: new Date().toISOString() });
    if (invite) invite.used = true;
    save();
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Account created, but session could not be started. Please sign in.' });
      req.session.userId = user.id;
      req.session.csrfToken = crypto.randomBytes(32).toString('hex');
      audit(user.id, family.id, 'ACCOUNT_CREATED');
      req.session.save(saveErr => {
        if (saveErr) return res.status(500).json({ error: 'Account created, but session could not be saved. Please sign in.' });
        res.status(201).json({ user: userSafe(user), family: { id: family.id, name: family.name }, role, csrfToken: req.session.csrfToken });
      });
    });
  } catch {
    res.status(500).json({ error: 'Could not create account.' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  const { email, password } = req.body || {};
  const normalized = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const u = db.users.find(x => x.email === normalized);
  if (!u || typeof password !== 'string' || !await bcrypt.compare(password, u.passwordHash)) return res.status(401).json({ error: 'Email or password is incorrect.' });
  const m = db.memberships.find(x => x.userId === u.id);
  const f = m && db.families.find(x => x.id === m.familyId);
  if (!m || !f) return res.status(403).json({ error: 'This account is not an active family member.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Could not start session.' });
    req.session.userId = u.id;
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    audit(u.id, m.familyId, 'LOGIN');
    req.session.save(saveErr => {
      if (saveErr) return res.status(500).json({ error: 'Could not save session.' });
      res.json({ user: userSafe(u), family: { id: f.id, name: f.name }, role: m.role, csrfToken: req.session.csrfToken });
    });
  });
});

app.post('/api/auth/logout', current, (req, res) => {
  audit(req.user.id, db.memberships.find(m => m.userId === req.user.id)?.familyId, 'LOGOUT');
  req.session.destroy(err => {
    res.clearCookie('domiq.sid', { httpOnly: true, sameSite: 'strict', secure: isProduction, path: '/' });
    if (err) return res.status(500).json({ error: 'Could not end session.' });
    res.json({ ok: true });
  });
});

app.get('/api/me', current, familyContext, (req, res) => res.json({
  user: userSafe(req.user), family: { id: req.family.id, name: req.family.name }, role: req.membership.role,
}));
app.get('/api/members', current, familyContext, (req, res) => {
  const ms = db.memberships.filter(m => m.familyId === req.family.id).map(m => {
    const u = db.users.find(x => x.id === m.userId);
    return u ? { ...userSafe(u), role: m.role, joinedAt: m.joinedAt } : null;
  }).filter(Boolean);
  res.json(ms);
});
app.post('/api/invitations', current, familyContext, inviteLimiter, (req, res) => {
  if (req.membership.role !== 'ADMIN') return res.status(403).json({ error: 'Only the family administrator can invite members.' });
  const code = crypto.randomBytes(16).toString('hex').toUpperCase();
  const invite = {
    id: id(), codeHash: crypto.createHash('sha256').update(code).digest('hex'),
    familyId: req.family.id, createdBy: req.user.id,
    expiresAt: new Date(Date.now() + 7 * 86400000).toISOString(), used: false,
  };
  db.invites.push(invite);
  save();
  audit(req.user.id, req.family.id, 'INVITATION_CREATED');
  res.json({ code, expiresAt: invite.expiresAt });
});

app.get('/api/documents', current, familyContext, (req, res) => {
  const docs = db.documents.filter(d => canRead(d, req.user, req.membership)).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  res.json(docs.map(publicDoc));
});
app.post('/api/documents', current, familyContext, uploadLimiter, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Choose a file first.' });
  if (!fileSignatureValid(req.file)) return res.status(400).json({ error: 'The file content does not match its type. Upload a genuine PDF, JPG or PNG.' });
  const visibility = req.body.visibility === 'OWNER_ONLY' ? 'OWNER_ONLY' : 'FAMILY';
  const allowedCategories = ['Identity', 'Medical records', 'Prescriptions', 'Insurance', 'Education', 'Property', 'Bills', 'Other'];
  const category = allowedCategories.includes(req.body.category) ? req.body.category : 'Other';
  const expiryDate = typeof req.body.expiryDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(req.body.expiryDate) ? req.body.expiryDate : null;
  const encrypted = encrypt(req.file.buffer);
  const stored = `${id()}.enc`;
  const filePath = path.join(FILES, stored);
  fs.writeFileSync(filePath, encrypted.body, { mode: 0o600, flag: 'wx' });
  const originalName = cleanFilename(req.file.originalname);
  const d = {
    id: id(), familyId: req.family.id, ownerId: req.user.id,
    name: path.parse(originalName).name.slice(0, 120), originalName, category, visibility,
    emergency: req.body.emergency === 'true' && visibility === 'FAMILY',
    expiryDate, size: req.file.size, mime: req.file.mimetype,
    stored, iv: encrypted.iv, tag: encrypted.tag, encryptionVersion: 1, createdAt: new Date().toISOString(),
  };
  db.documents.push(d);
  save();
  audit(req.user.id, req.family.id, 'DOCUMENT_UPLOADED', d.id, d);
  res.status(201).json(publicDoc(d));
});
app.get('/api/documents/:id/download', current, familyContext, (req, res) => {
  const d = db.documents.find(x => x.id === req.params.id);
  if (!d || !canRead(d, req.user, req.membership)) return res.status(404).json({ error: 'Document not found.' });
  try {
    const data = decrypt(d);
    audit(req.user.id, req.family.id, 'DOCUMENT_DOWNLOADED', d.id, d);
    res.setHeader('Content-Type', d.mime);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', `attachment; filename="document"; filename*=UTF-8''${encodeURIComponent(d.originalName)}`);
    res.setHeader('Content-Length', data.length);
    res.setHeader('Cache-Control', 'private, no-store');
    res.send(data);
  } catch {
    res.status(500).json({ error: 'Could not decrypt this document. Verify that the encryption key and stored file are intact.' });
  }
});
app.patch('/api/documents/:id', current, familyContext, (req, res) => {
  const d = db.documents.find(x => x.id === req.params.id);
  if (!d || !canManage(d, req.user, req.membership)) return res.status(404).json({ error: 'Document not found or you do not have permission.' });
  const { visibility, category, emergency, expiryDate } = req.body || {};
  if (visibility !== undefined) {
    if (!['FAMILY', 'OWNER_ONLY'].includes(visibility)) return res.status(400).json({ error: 'Invalid access setting.' });
    d.visibility = visibility;
    if (visibility === 'OWNER_ONLY') d.emergency = false;
  }
  if (category !== undefined) {
    const allowed = ['Identity', 'Medical records', 'Prescriptions', 'Insurance', 'Education', 'Property', 'Bills', 'Other'];
    if (!allowed.includes(category)) return res.status(400).json({ error: 'Invalid document category.' });
    d.category = category;
  }
  if (expiryDate !== undefined) {
    if (expiryDate !== null && (typeof expiryDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(expiryDate))) return res.status(400).json({ error: 'Invalid expiry date.' });
    d.expiryDate = expiryDate;
  }
  if (emergency !== undefined) d.emergency = !!emergency && d.visibility === 'FAMILY';
  save();
  audit(req.user.id, req.family.id, 'DOCUMENT_UPDATED', d.id, d);
  res.json(publicDoc(d));
});
app.delete('/api/documents/:id', current, familyContext, (req, res) => {
  const idx = db.documents.findIndex(x => x.id === req.params.id), d = db.documents[idx];
  if (!d || !canManage(d, req.user, req.membership)) return res.status(404).json({ error: 'Document not found or you do not have permission.' });
  try { fs.unlinkSync(path.join(FILES, path.basename(d.stored))); } catch {}
  audit(req.user.id, req.family.id, 'DOCUMENT_DELETED', d.id, d);
  db.documents.splice(idx, 1);
  save();
  res.json({ ok: true });
});
app.get('/api/emergency', current, familyContext, (req, res) => {
  const docs = db.documents.filter(d => d.familyId === req.family.id && d.emergency && d.visibility === 'FAMILY');
  res.json(docs.map(publicDoc));
});
app.get('/api/audit', current, familyContext, (req, res) => {
  const rows = db.audit.filter(a => {
    if (a.familyId !== req.family.id) return false;
    if (!a.documentId) return true;
    if (a.documentVisibility === 'OWNER_ONLY') return a.documentOwnerId === req.user.id;
    if (a.documentVisibility === 'FAMILY') return true;
    const doc = db.documents.find(d => d.id === a.documentId);
    return doc ? canRead(doc, req.user, req.membership) : false;
  }).slice(0, 100).map(a => ({ ...a, userName: db.users.find(u => u.id === a.userId)?.name || 'Member' }));
  res.json(rows);
});

// Do not expose stack traces, filesystem paths or internal errors to clients.
app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    const message = err.code === 'LIMIT_FILE_SIZE' ? 'Maximum file size is 15 MB.' : 'Upload limit reached.';
    return res.status(400).json({ error: message });
  }
  if (err) return res.status(400).json({ error: err.message || 'Request failed.' });
  next();
});

if (isProduction) {
  const distDir = path.resolve(__dirname, '../dist');
  app.use(express.static(distDir, { index: false, maxAge: '1h', setHeaders: res => res.setHeader('Cache-Control', 'public, max-age=3600') }));
  app.get('*', (req, res) => {
    if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'API endpoint not found.' });
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

const port = Number(process.env.PORT || 4000);
const host = process.env.HOST || '127.0.0.1';
app.listen(port, host, () => console.log(`DOMIQ API running at http://${host}:${port}`));
