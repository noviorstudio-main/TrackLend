import express from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import { createClient } from '@libsql/client';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';

const {
  TURSO_DATABASE_URL, TURSO_AUTH_TOKEN,
  APP_USER = 'admin', APP_PASSWORD,   // owner's bootstrap credentials
  SESSION_SECRET, APP_ORIGIN,
  WHOP_CHECKOUT_URL,       // your hosted Whop checkout link; the Billing page sends customers here to pay
} = process.env;

if (!TURSO_DATABASE_URL || !TURSO_AUTH_TOKEN || !APP_PASSWORD) {
  console.error('Missing env vars: TURSO_DATABASE_URL, TURSO_AUTH_TOKEN, APP_PASSWORD');
  process.exit(1);
}

const db = createClient({ url: TURSO_DATABASE_URL, authToken: TURSO_AUTH_TOKEN });

/* ============ PASSWORD HELPERS (must be defined before schema runs) ============ */
function hashPassword(pw) {
  return crypto.scryptSync(String(pw), 'tracklend-salt', 64).toString('base64');
}
function checkPassword(pw, hash) {
  try {
    const derived = crypto.scryptSync(String(pw), 'tracklend-salt', 64);
    return crypto.timingSafeEqual(derived, Buffer.from(hash, 'base64'));
  } catch { return false; }
}

/* ============ AUTO-MIGRATION ============
   Detects old single-user tables and replaces them cleanly.
   Old app_state had integer 'id'; old passkeys/proofs had no 'user_id'.
   Also drops any broken half-created 'users' table from a failed deploy.
*/
async function columnNames(table) {
  try {
    const r = await db.execute({ sql: `PRAGMA table_info(${table})`, args: [] });
    return r.rows.map(row => String(row.name));
  } catch { return []; }
}

// Drop a broken 'users' table if it exists but is missing password_hash
// (this happens when a previous failed deploy created the table incorrectly)
const userCols = await columnNames('users');
if (userCols.length && !userCols.includes('password_hash')) {
  console.log('Dropping malformed users table...');
  await db.execute('DROP TABLE IF EXISTS users');
}

// app_state: old version has integer 'id', new has 'user_id'
const appStateCols = await columnNames('app_state');
if (appStateCols.length && !appStateCols.includes('user_id')) {
  console.log('Migrating old app_state table...');
  await db.execute('ALTER TABLE app_state RENAME TO app_state_legacy');
} else if (appStateCols.includes('user_id')) {
  // Drop any broken new-style app_state left from a failed deploy
  // (it may exist but have no owner row, causing the password_hash error)
  const linked = await db.execute('SELECT COUNT(*) as n FROM users').catch(() => ({ rows: [{ n: 0 }] }));
  if (Number(linked.rows[0]?.n) === 0) {
    console.log('Dropping orphaned app_state table (no users exist)...');
    await db.execute('DROP TABLE IF EXISTS app_state');
  }
}

// passkeys: old version has no 'user_id'
const passkeyCols = await columnNames('passkeys');
if (passkeyCols.length && !passkeyCols.includes('user_id')) {
  console.log('Migrating old passkeys table...');
  await db.execute('ALTER TABLE passkeys RENAME TO passkeys_legacy');
}

// proofs: old version has no 'user_id'
const proofCols = await columnNames('proofs');
if (proofCols.length && !proofCols.includes('user_id')) {
  console.log('Migrating old proofs table...');
  await db.execute('ALTER TABLE proofs RENAME TO proofs_legacy');
}

/* ============ SCHEMA ============ */

// User accounts. Each person who signs up gets a row here.
await db.execute(`CREATE TABLE IF NOT EXISTS users (
  id   TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  rate  REAL NOT NULL DEFAULT 0.40,
  created_at TEXT NOT NULL
)`);

// Per-user loan data. One row per user; versioned for optimistic concurrency.
await db.execute(`CREATE TABLE IF NOT EXISTS app_state (
  user_id TEXT NOT NULL PRIMARY KEY REFERENCES users(id),
  data    TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
)`);

// Passkeys are scoped to a user so each person can use biometrics independently.
await db.execute(`CREATE TABLE IF NOT EXISTS passkeys (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id),
  public_key TEXT NOT NULL,
  counter    INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
)`);
await db.execute('CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys (user_id)');

// Proof-of-payment files. user_id is stored here directly so we can enforce ownership
// without joining through payments → loans → app_state.
await db.execute(`CREATE TABLE IF NOT EXISTS proofs (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id),
  payment_id TEXT NOT NULL,
  name       TEXT NOT NULL,
  mime       TEXT NOT NULL,
  size       INTEGER NOT NULL,
  data       BLOB NOT NULL,
  created_at TEXT NOT NULL
)`);
await db.execute('CREATE INDEX IF NOT EXISTS proofs_payment ON proofs (payment_id)');
await db.execute('CREATE INDEX IF NOT EXISTS proofs_user    ON proofs (user_id)');

// Billing / access columns (added safely to existing databases; no data is touched)
const uCols = await columnNames('users');
for (const [col, ddl] of [
  ['access',        "ALTER TABLE users ADD COLUMN access TEXT NOT NULL DEFAULT 'active'"],
  ['locked_at',     'ALTER TABLE users ADD COLUMN locked_at TEXT'],
  ['trial_ends_at', 'ALTER TABLE users ADD COLUMN trial_ends_at TEXT'],
  ['admin_note',    'ALTER TABLE users ADD COLUMN admin_note TEXT'],
  ['billing_email', 'ALTER TABLE users ADD COLUMN billing_email TEXT'],
  ['full_name',     'ALTER TABLE users ADD COLUMN full_name TEXT'],
]) if (!uCols.includes(col)) await db.execute(ddl);

/* ---- seed the owner account from env vars if it doesn't exist yet ---- */
const ownerExists = await db.execute({
  sql: 'SELECT id FROM users WHERE username = ? COLLATE NOCASE',
  args: [APP_USER],
});
if (!ownerExists.rows.length) {
  const ownerId = crypto.randomUUID();
  await db.execute({
    sql: 'INSERT INTO users (id, username, password_hash, rate, created_at) VALUES (?, ?, ?, ?, ?)',
    args: [ownerId, APP_USER, hashPassword(APP_PASSWORD), 0.40, new Date().toISOString()],
  });
  // Pull existing loan data from the legacy table (your old data) into the owner's new row
  const legacy = await db.execute('SELECT data FROM app_state_legacy LIMIT 1').catch(() => ({ rows: [] }));
  const legacyData = legacy.rows[0]?.data ?? 'null';
  await db.execute({
    sql: 'INSERT OR IGNORE INTO app_state (user_id, data, version, updated_at) VALUES (?, ?, 0, ?)',
    args: [ownerId, legacyData, new Date().toISOString()],
  });
  console.log(`Owner account "${APP_USER}" created. Legacy data migrated: ${legacyData !== 'null' ? 'yes' : 'no'}`);
}

const OWNER_ID = String((await db.execute({ sql: 'SELECT id FROM users WHERE username = ? COLLATE NOCASE', args: [APP_USER] })).rows[0].id);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

/* ============ HELPERS ============ */
const KEY = crypto.createHash('sha256').update(SESSION_SECRET || `tl:${APP_PASSWORD}:${TURSO_AUTH_TOKEN}`).digest();
const SESSION_MS  = 30 * 24 * 60 * 60 * 1000;
const CHALLENGE_MS = 5 * 60 * 1000;
const IDLE_MS = 11 * 60 * 1000; // auto-lock safety net: a session that makes no request for 11 min is dead. The app pings every minute while you use it and locks itself at 10 min (public/idle.js).

const sign = payload => {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${body}.${crypto.createHmac('sha256', KEY).update(body).digest('base64url')}`;
};
const unsign = token => {
  if (typeof token !== 'string') return null;
  const dot = token.lastIndexOf('.');
  if (dot < 1) return null;
  const body = token.slice(0, dot), mac = token.slice(dot + 1);
  const good = crypto.createHmac('sha256', KEY).update(body).digest('base64url');
  const gbuf = Buffer.from(good), mbuf = Buffer.from(mac);
  if (gbuf.length !== mbuf.length || !crypto.timingSafeEqual(gbuf, mbuf)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.exp > Date.now() ? p : null;
  } catch { return null; }
};

const cookies = req => Object.fromEntries(
  (req.get('cookie') || '').split(';').map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(([k]) => k)
);
const cookieOpts = (req, maxAge, p = '/') => ({ httpOnly: true, secure: req.secure, sameSite: 'lax', maxAge, path: p });

// Session carries uid and rate so we avoid a DB hit on every request
const startSession = (req, res, uid, rate) =>
  res.cookie('tl_session', sign({ t: 's', uid, rate, exp: Date.now() + SESSION_MS, last: Date.now() }), cookieOpts(req, SESSION_MS));

const getSession = req => {
  const p = unsign(cookies(req).tl_session);
  if (!(p && p.t === 's' && p.uid)) return null;
  if (p.last && Date.now() - p.last > IDLE_MS) return null;   // idle too long: logged out
  return p;
};
// Slide the idle clock forward (called for app requests, not for static files)
const touchSession = (req, res) => {
  const p = getSession(req);
  if (p) res.cookie('tl_session', sign({ ...p, last: Date.now() }), cookieOpts(req, SESSION_MS));
};
const authed    = req => !!getSession(req);
const sessionUid  = req => getSession(req)?.uid;
const sessionRate = req => getSession(req)?.rate ?? 0.40;

// Passkey challenge
const setChallenge = (req, res, challenge, type, uid) =>
  res.cookie('tl_chal', sign({ c: challenge, t: type, uid, exp: Date.now() + CHALLENGE_MS }), cookieOpts(req, CHALLENGE_MS, '/api/passkey'));
const takeChallenge = (req, res, type) => {
  const p = unsign(cookies(req).tl_chal);
  res.clearCookie('tl_chal', { path: '/api/passkey' });
  return (p && p.t === type) ? p : null;
};

const originOf = req => APP_ORIGIN || `${req.protocol}://${req.get('host')}`;
const rpIdOf   = req => new URL(originOf(req)).hostname;

// Rate limiter: 10 failures / 15 min / IP
const fails = new Map();
const FAIL_WINDOW = 15 * 60 * 1000, FAIL_MAX = 10;
const recent  = ip => { const now = Date.now(); const a = (fails.get(ip) || []).filter(t => now - t < FAIL_WINDOW); fails.set(ip, a); return a; };
const blocked = req => recent(req.ip).length >= FAIL_MAX;
const fail    = req => recent(req.ip).push(Date.now());
setInterval(() => { for (const ip of [...fails.keys()]) if (!recent(ip).length) fails.delete(ip); }, FAIL_WINDOW).unref();

const small = express.json({ limit: '50kb' });
const h = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* ============ PUBLIC ROUTES ============ */

app.get('/login',  (req, res) => {
  if (authed(req)) return res.redirect('/');
  res.set('Cache-Control', 'no-store').sendFile('login.html', { root: path.resolve('public') });
});
app.get('/signup', (req, res) => {
  if (authed(req)) return res.redirect('/');
  res.set('Cache-Control', 'no-store').sendFile('signup.html', { root: path.resolve('public') });
});

// --- login ---
app.post('/api/login', small, h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const { username = '', password = '' } = req.body || {};
  const { rows } = await db.execute({ sql: 'SELECT id, password_hash, rate FROM users WHERE username = ? COLLATE NOCASE', args: [username.trim()] });
  if (!rows.length || !checkPassword(password, rows[0].password_hash)) {
    fail(req); return res.status(401).json({ error: 'Wrong username or password' });
  }
  startSession(req, res, rows[0].id, Number(rows[0].rate));
  res.json({ ok: true });
}));

// --- signup ---
app.post('/api/signup', small, h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const { username = '', password = '', rate, noInterest = false, fullName = '', acceptedTerms = false } = req.body || {};
  if (acceptedTerms !== true) return res.status(400).json({ error: 'You must accept the terms and conditions to create an account.' });
  const uname = username.trim();
  const fname = String(fullName).trim().replace(/\s+/g, ' ');
  if (fname.length < 2 || fname.length > 80) return res.status(400).json({ error: 'Enter your full name.' });
  if (uname.length < 3 || uname.length > 40) return res.status(400).json({ error: 'Username must be 3–40 characters.' });
  if (!/^[\w.\-@]+$/.test(uname)) return res.status(400).json({ error: 'Username may only contain letters, numbers, dots, hyphens and @.' });
  if (String(password).length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  const r = noInterest === true ? 0 : Number(rate);
  if (noInterest !== true && (isNaN(r) || r < 1 || r > 200)) return res.status(400).json({ error: 'Interest rate must be between 1% and 200%.' });

  const existing = await db.execute({ sql: 'SELECT id FROM users WHERE username = ? COLLATE NOCASE', args: [uname] });
  if (existing.rows.length) return res.status(409).json({ error: 'That username is already taken. Choose another.' });

  const uid = crypto.randomUUID();
  const rateDecimal = r / 100;
  await db.execute({
    sql: 'INSERT INTO users (id, username, password_hash, rate, created_at, access, trial_ends_at, full_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    args: [uid, uname, hashPassword(password), rateDecimal, new Date().toISOString(), 'trial', new Date(Date.now() + TRIAL_DAYS * 86400_000).toISOString(), fname],
  });
  await db.execute({
    sql: 'INSERT INTO app_state (user_id, data, version, updated_at) VALUES (?, ?, 0, ?)',
    args: [uid, 'null', new Date().toISOString()],
  });
  startSession(req, res, uid, rateDecimal);
  res.json({ ok: true });
}));

app.post('/api/logout', (req, res) => {
  res.clearCookie('tl_session', { path: '/' });
  res.json({ ok: true });
});

// --- passkey login (public — no session needed yet) ---
app.post('/api/passkey/login/options', h(async (req, res) => {
  // We don't know the user yet; we'll resolve them from the passkey id during verify
  const options = await generateAuthenticationOptions({ rpID: rpIdOf(req), userVerification: 'required' });
  // Store a temporary challenge cookie with no uid yet
  res.cookie('tl_chal', sign({ c: options.challenge, t: 'auth', exp: Date.now() + CHALLENGE_MS }), cookieOpts(req, CHALLENGE_MS, '/api/passkey'));
  res.json(options);
}));

app.post('/api/passkey/login/verify', small, h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const chalPayload = unsign(cookies(req).tl_chal);
  res.clearCookie('tl_chal', { path: '/api/passkey' });
  if (!chalPayload || chalPayload.t !== 'auth') return res.status(400).json({ error: 'Timed out. Please try again.' });

  const resp = req.body;
  const { rows } = typeof resp?.id === 'string'
    ? await db.execute({ sql: 'SELECT p.*, u.rate FROM passkeys p JOIN users u ON u.id = p.user_id WHERE p.id = ?', args: [resp.id] })
    : { rows: [] };
  if (!rows.length) { fail(req); return res.status(401).json({ error: 'Biometric login is not set up for this device. Use your password.', code: 'no_passkey' }); }
  const row = rows[0];
  try {
    const v = await verifyAuthenticationResponse({
      response: resp,
      expectedChallenge: chalPayload.c,
      expectedOrigin: originOf(req),
      expectedRPID: rpIdOf(req),
      credential: {
        id: row.id,
        publicKey: new Uint8Array(Buffer.from(row.public_key, 'base64url')),
        counter: Number(row.counter),
        transports: JSON.parse(row.transports || '[]'),
      },
      requireUserVerification: true,
    });
    if (!v.verified) throw new Error('not verified');
    await db.execute({ sql: 'UPDATE passkeys SET counter = ? WHERE id = ?', args: [v.authenticationInfo.newCounter, row.id] });
    startSession(req, res, row.user_id, Number(row.rate));
    res.json({ ok: true });
  } catch (e) {
    fail(req);
    console.error('Biometric check failed:', e.message);
    res.status(401).json({ error: 'Biometric check failed. Use your password.' });
  }
}));

/* ============ AUTH GATE ============ */
const PUBLIC_PATHS = new Set(['/manifest.webmanifest', '/sw.js', '/logo.png', '/signup', '/terms.pdf']);
app.use((req, res, next) => {
  if (PUBLIC_PATHS.has(req.path) || req.path.startsWith('/icons/')) return next();
  if (authed(req)) {
    if (req.path.startsWith('/api/') || req.path === '/' || req.path === '/billing' || req.path === '/admin') touchSession(req, res);
    return next();
  }
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Login required' });
  res.redirect('/login');
});

/* ============ LOCK GATE ============
   Locked users can still log in, see /billing and pay. Everything else is refused.
   Nothing is ever deleted when a user is locked: their data waits in the database. */
const TRIAL_DAYS = 7;
const userCache = new Map(); // uid -> { u, t }
const getUser = async uid => {
  const hit = userCache.get(uid);
  if (hit && Date.now() - hit.t < 10_000) return hit.u;
  const { rows } = await db.execute({ sql: 'SELECT id, username, access, trial_ends_at FROM users WHERE id = ?', args: [uid] });
  const r0 = rows[0];
  // access: 'trial' (7 days from signup), 'active' (paid / unlocked by you), 'locked' (locked by you).
  // A trial that has run out counts as locked. Existing customers stay 'active'.
  const u = r0 ? { id: String(r0.id), username: r0.username, access: r0.access, trialEndsAt: r0.trial_ends_at || null } : null;
  if (u) {
    u.trialExpired = u.access === 'trial' && !!u.trialEndsAt && Date.parse(u.trialEndsAt) <= Date.now();
    u.locked = u.access === 'locked' || u.trialExpired;
    u.daysLeft = u.access === 'trial' && u.trialEndsAt && !u.trialExpired ? Math.max(1, Math.ceil((Date.parse(u.trialEndsAt) - Date.now()) / 86400_000)) : 0;
  }
  userCache.set(uid, { u, t: Date.now() });
  return u;
};
const dropCache = uid => userCache.delete(uid);
const LOCK_OK = p => p === '/billing' || p === '/billing.html' || p.startsWith('/api/billing') || p === '/api/me'
  || p === '/api/logout' || p === '/api/ping' || p === '/idle.js' || p === '/sw.js' || p === '/logo.png' || p === '/manifest.webmanifest' || p.startsWith('/icons/');

app.use(h(async (req, res, next) => {
  const uid = sessionUid(req);
  if (!uid) return next();
  const u = await getUser(uid);
  if (!u) { res.clearCookie('tl_session', { path: '/' }); return req.path.startsWith('/api/') ? res.status(401).json({ error: 'Login required' }) : res.redirect('/login'); }
  req.user = u;
  req.isOwner = u.id === OWNER_ID;
  if (!u.locked || req.isOwner || LOCK_OK(req.path)) return next();
  if (req.path.startsWith('/api/')) return res.status(402).json({ error: 'Your subscription is inactive. Renew to continue.', code: 'locked' });
  res.redirect('/billing');
}));

const ownerOnly = (req, res, next) => req.isOwner ? next() : res.status(403).json({ error: 'Not allowed' });

// Keep-alive from public/idle.js while the person is active (the auth gate above already refreshed the idle clock)
app.post('/api/ping', (req, res) => res.status(204).end());

app.use(express.json({ limit: '10mb' }));

/* ============ AUTHENTICATED ROUTES ============ */

// Current user info (the frontend reads this to know the interest rate)
app.get('/api/me', h(async (req, res) => {
  const uid = sessionUid(req);
  const { rows } = await db.execute({ sql: 'SELECT username, rate, full_name FROM users WHERE id = ?', args: [uid] });
  if (!rows.length) return res.status(401).json({ error: 'Login required' });
  res.set('Cache-Control', 'no-store').json({ username: rows[0].username, fullName: rows[0].full_name || '', rate: Number(rows[0].rate), access: req.user.locked ? 'locked' : req.user.access, isOwner: req.isOwner, trialEndsAt: req.user.access === 'trial' && !req.user.locked ? req.user.trialEndsAt : null, serverTime: Date.now() });
}));

// Update interest rate
app.patch('/api/me', small, h(async (req, res) => {
  const uid = sessionUid(req);
  const r = Number(req.body?.rate);
  if (isNaN(r) || r < 0 || r > 2) return res.status(400).json({ error: 'Rate must be 0%–200%.' });
  await db.execute({ sql: 'UPDATE users SET rate = ? WHERE id = ?', args: [r, uid] });
  // Refresh the session cookie with the new rate
  const sess = getSession(req);
  startSession(req, res, uid, r);
  res.json({ ok: true, rate: r });
}));

/* ---- passkey management (logged in) ---- */
app.get('/api/passkey/status', h(async (req, res) => {
  const uid = sessionUid(req);
  const { rows } = await db.execute({ sql: 'SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?', args: [uid] });
  res.set('Cache-Control', 'no-store').json({ count: Number(rows[0].n) });
}));

app.post('/api/passkey/register/options', h(async (req, res) => {
  const uid = sessionUid(req);
  const { rows: ukRows } = await db.execute({ sql: 'SELECT username FROM users WHERE id = ?', args: [uid] });
  const username = ukRows[0]?.username ?? uid;
  const { rows } = await db.execute({ sql: 'SELECT id, transports FROM passkeys WHERE user_id = ?', args: [uid] });
  // Each user gets their own WebAuthn user handle derived from their uid
  const userHandle = new Uint8Array(crypto.createHash('sha256').update(uid).digest());
  const options = await generateRegistrationOptions({
    rpName: 'TrackLend',
    rpID: rpIdOf(req),
    userName: username,
    userDisplayName: username,
    userID: userHandle,
    attestationType: 'none',
    supportedAlgorithmIDs: [-8, -7, -257],
    excludeCredentials: rows.map(r => ({ id: r.id, transports: JSON.parse(r.transports || '[]') })),
    authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
  });
  setChallenge(req, res, options.challenge, 'reg', uid);
  res.json(options);
}));

app.post('/api/passkey/register/verify', h(async (req, res) => {
  const uid = sessionUid(req);
  const chal = takeChallenge(req, res, 'reg');
  if (!chal || chal.uid !== uid) return res.status(400).json({ error: 'Timed out. Please try again.' });
  try {
    const v = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: chal.c,
      expectedOrigin: originOf(req),
      expectedRPID: rpIdOf(req),
      requireUserVerification: true,
    });
    if (!v.verified) throw new Error('not verified');
    const c = v.registrationInfo.credential;
    await db.execute({
      sql: 'INSERT OR REPLACE INTO passkeys (id, user_id, public_key, counter, transports, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      args: [c.id, uid, Buffer.from(c.publicKey).toString('base64url'), c.counter, JSON.stringify(c.transports || req.body?.response?.transports || []), new Date().toISOString()],
    });
    res.json({ ok: true });
  } catch (e) {
    console.error('Biometric setup failed:', e.message);
    res.status(400).json({ error: 'Could not turn on biometric login.' });
  }
}));

app.post('/api/passkey/remove/options', h(async (req, res) => {
  const uid = sessionUid(req);
  const options = await generateAuthenticationOptions({ rpID: rpIdOf(req), userVerification: 'required' });
  setChallenge(req, res, options.challenge, 'rm', uid);
  res.json(options);
}));

app.post('/api/passkey/remove/verify', h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const uid = sessionUid(req);
  const chal = takeChallenge(req, res, 'rm');
  if (!chal || chal.uid !== uid) return res.status(400).json({ error: 'Timed out. Please try again.' });

  const resp = req.body;
  const { rows } = typeof resp?.id === 'string'
    ? await db.execute({ sql: 'SELECT * FROM passkeys WHERE id = ? AND user_id = ?', args: [resp.id, uid] })
    : { rows: [] };
  if (!rows.length) { fail(req); return res.status(401).json({ error: 'Biometric login is not set up for this device.', code: 'no_passkey' }); }
  const row = rows[0];
  try {
    const v = await verifyAuthenticationResponse({
      response: resp,
      expectedChallenge: chal.c,
      expectedOrigin: originOf(req),
      expectedRPID: rpIdOf(req),
      credential: {
        id: row.id,
        publicKey: new Uint8Array(Buffer.from(row.public_key, 'base64url')),
        counter: Number(row.counter),
        transports: JSON.parse(row.transports || '[]'),
      },
      requireUserVerification: true,
    });
    if (!v.verified) throw new Error('not verified');
    await db.execute({ sql: 'DELETE FROM passkeys WHERE user_id = ?', args: [uid] });
    res.json({ ok: true });
  } catch (e) {
    fail(req);
    res.status(401).json({ error: 'Biometric check failed. Use your password.' });
  }
}));

app.post('/api/passkey/remove/password', small, h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const uid = sessionUid(req);
  const { rows } = await db.execute({ sql: 'SELECT password_hash FROM users WHERE id = ?', args: [uid] });
  if (!rows.length || !checkPassword(req.body?.password ?? '', rows[0].password_hash)) {
    fail(req); return res.status(401).json({ error: 'Wrong password' });
  }
  await db.execute({ sql: 'DELETE FROM passkeys WHERE user_id = ?', args: [uid] });
  res.json({ ok: true });
}));

/* ---- proof of payment ---- */
const PROOF_MAGIC = { 'image/jpeg': [0xff, 0xd8, 0xff], 'image/png': [0x89, 0x50, 0x4e, 0x47], 'application/pdf': [0x25, 0x50, 0x44, 0x46] };
const PROOF_MAX_PER_PAYMENT = 8;

app.get('/api/proofs/summary', h(async (req, res) => {
  const uid = sessionUid(req);
  const { rows } = await db.execute({ sql: 'SELECT payment_id, COUNT(*) AS n FROM proofs WHERE user_id = ? GROUP BY payment_id', args: [uid] });
  res.set('Cache-Control', 'no-store').json(Object.fromEntries(rows.map(r => [r.payment_id, Number(r.n)])));
}));

app.get('/api/payments/:pid/proofs', h(async (req, res) => {
  const uid = sessionUid(req);
  const { rows } = await db.execute({
    sql: 'SELECT id, name, mime, size, created_at FROM proofs WHERE payment_id = ? AND user_id = ? ORDER BY created_at',
    args: [req.params.pid, uid],
  });
  res.set('Cache-Control', 'no-store').json(rows.map(r => ({ id: r.id, name: r.name, mime: r.mime, size: Number(r.size), created_at: r.created_at })));
}));

app.post('/api/payments/:pid/proofs', express.raw({ type: () => true, limit: '8mb' }), h(async (req, res) => {
  const uid = sessionUid(req);
  const { pid } = req.params;
  const mime = (req.get('content-type') || '').split(';')[0].trim().toLowerCase();
  const magic = PROOF_MAGIC[mime];
  if (!/^[\w-]{1,64}$/.test(pid)) return res.status(400).json({ error: 'Invalid payment' });
  if (!magic || !Buffer.isBuffer(req.body) || !req.body.length || !magic.every((b, i) => req.body[i] === b)) {
    return res.status(400).json({ error: 'Please use a photo, screenshot or PDF.' });
  }
  const { rows } = await db.execute({ sql: 'SELECT COUNT(*) AS n FROM proofs WHERE payment_id = ? AND user_id = ?', args: [pid, uid] });
  if (Number(rows[0].n) >= PROOF_MAX_PER_PAYMENT) return res.status(400).json({ error: `You can add up to ${PROOF_MAX_PER_PAYMENT} proofs per payment.` });
  const id = crypto.randomUUID();
  const name = String(req.query.name || 'Proof').slice(0, 80);
  await db.execute({
    sql: 'INSERT INTO proofs (id, user_id, payment_id, name, mime, size, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    args: [id, uid, pid, name, mime, req.body.length, req.body, new Date().toISOString()],
  });
  res.json({ id });
}));

app.get('/api/proofs/:id', h(async (req, res) => {
  const uid = sessionUid(req);
  // Only serve the proof if it belongs to this user
  const { rows } = await db.execute({ sql: 'SELECT mime, data FROM proofs WHERE id = ? AND user_id = ?', args: [req.params.id, uid] });
  if (!rows.length) return res.status(404).json({ error: 'Not found' });
  res.set({ 'Content-Type': rows[0].mime, 'Cache-Control': 'private, max-age=86400', 'X-Content-Type-Options': 'nosniff' }).send(Buffer.from(rows[0].data));
}));

app.delete('/api/proofs/:id', h(async (req, res) => {
  const uid = sessionUid(req);
  await db.execute({ sql: 'DELETE FROM proofs WHERE id = ? AND user_id = ?', args: [req.params.id, uid] });
  res.json({ ok: true });
}));

/* ---- data API ---- */
app.get('/api/data', h(async (req, res) => {
  const uid = sessionUid(req);
  const { rows } = await db.execute({ sql: 'SELECT data, version FROM app_state WHERE user_id = ?', args: [uid] });
  if (!rows.length) {
    // First time this user touches the data endpoint (shouldn't happen after signup, but be safe)
    await db.execute({ sql: 'INSERT OR IGNORE INTO app_state (user_id, data, version, updated_at) VALUES (?, ?, 0, ?)', args: [uid, 'null', new Date().toISOString()] });
    return res.set('Cache-Control', 'no-store').json({ data: null, version: 0 });
  }
  res.set('Cache-Control', 'no-store').json({ data: JSON.parse(rows[0].data), version: Number(rows[0].version) });
}));

app.put('/api/data', h(async (req, res) => {
  const uid = sessionUid(req);
  const d = req.body;
  const valid = d && ['customers', 'loans', 'payments', 'notes', 'docs'].every(k => Array.isArray(d[k])) && typeof d.counter === 'number';
  if (!valid) return res.status(400).json({ error: 'Invalid data' });
  const base = Number(req.get('If-Match'));
  const r = await db.execute({
    sql: 'UPDATE app_state SET data = ?, version = version + 1, updated_at = ? WHERE user_id = ? AND version = ?',
    args: [JSON.stringify(d), new Date().toISOString(), uid, base],
  });
  if (r.rowsAffected === 0) return res.status(409).json({ error: 'Changed on another device' });
  // Clean up orphaned proofs for this user
  try {
    const ids = d.payments.map(x => String(x.id));
    const cutoff = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    await db.execute(ids.length
      ? { sql: `DELETE FROM proofs WHERE user_id = ? AND created_at < ? AND payment_id NOT IN (${ids.map(() => '?').join(',')})`, args: [uid, cutoff, ...ids] }
      : { sql: 'DELETE FROM proofs WHERE user_id = ? AND created_at < ?', args: [uid, cutoff] });
  } catch (e) { console.error('Proof cleanup failed:', e.message); }
  res.json({ version: base + 1 });
}));

/* ---- billing (reachable even when locked) ---- */
app.get('/billing', (req, res) => res.set('Cache-Control', 'no-store').sendFile('billing.html', { root: path.resolve('public') }));

app.get('/api/billing', h(async (req, res) => {
  dropCache(req.user.id);
  const u = await getUser(req.user.id);
  res.set('Cache-Control', 'no-store').json({
    access: u.locked ? 'locked' : u.access, locked: u.locked, trialExpired: u.trialExpired, daysLeft: u.daysLeft,
    trialEndsAt: u.trialEndsAt, isOwner: req.isOwner, username: u.username, checkoutUrl: WHOP_CHECKOUT_URL || null,
  });
}));

/* ---- admin (owner only) ---- */
app.use((req, res, next) => req.path === '/admin.html' ? res.redirect('/admin') : next());
app.get('/admin', (req, res) => {
  if (!req.isOwner) return res.redirect('/');
  res.set('Cache-Control', 'no-store').sendFile('admin.html', { root: path.resolve('public') });
});

app.get('/api/admin/users', ownerOnly, h(async (req, res) => {
  const { rows } = await db.execute(`SELECT u.id, u.username, u.access, u.trial_ends_at, u.locked_at, u.admin_note, u.created_at, s.updated_at AS last_active
    FROM users u LEFT JOIN app_state s ON s.user_id = u.id ORDER BY u.created_at DESC`);
  res.set('Cache-Control', 'no-store').json(rows.map(r => ({
    id: String(r.id), username: r.username, access: r.access, trialEndsAt: r.trial_ends_at,
    lockedAt: r.locked_at, note: r.admin_note || '', createdAt: r.created_at, lastActive: r.last_active, isOwner: String(r.id) === OWNER_ID,
  })));
}));

app.post('/api/admin/users/:id/access', ownerOnly, small, h(async (req, res) => {
  const { id } = req.params;
  const access = req.body?.access;
  if (access !== 'active' && access !== 'locked') return res.status(400).json({ error: 'Invalid access value' });
  if (id === OWNER_ID) return res.status(400).json({ error: 'You cannot lock your own account.' });
  const r = await db.execute({
    sql: 'UPDATE users SET access = ?, locked_at = ? WHERE id = ?',
    args: [access, access === 'locked' ? new Date().toISOString() : null, id],
  });
  if (!r.rowsAffected) return res.status(404).json({ error: 'User not found' });
  dropCache(id);
  res.json({ ok: true, access });
}));

app.post('/api/admin/users/:id/note', ownerOnly, small, h(async (req, res) => {
  const note = String(req.body?.note ?? '').slice(0, 300);
  await db.execute({ sql: 'UPDATE users SET admin_note = ? WHERE id = ?', args: [note, req.params.id] });
  res.json({ ok: true });
}));

app.get('/sw.js', (req, res, next) => { res.set('Cache-Control', 'no-cache'); next(); });
app.use(express.static('public'));
app.use((err, req, res, next) => {
  if (err.status === 413 || err.type === 'entity.too.large') return res.status(413).json({ error: 'That file is too large.' });
  console.error(err); res.status(500).json({ error: 'Server error' });
});

app.listen(process.env.PORT || 3000, () => console.log('TrackLend running'));
