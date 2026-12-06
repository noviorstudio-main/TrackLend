import express from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import { createClient } from '@libsql/client';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';

const { TURSO_DATABASE_URL, TURSO_AUTH_TOKEN, APP_USER = 'admin', APP_PASSWORD, SESSION_SECRET, APP_ORIGIN } = process.env;
if (!TURSO_DATABASE_URL || !TURSO_AUTH_TOKEN || !APP_PASSWORD) {
  console.error('Missing env vars: TURSO_DATABASE_URL, TURSO_AUTH_TOKEN, APP_PASSWORD');
  process.exit(1);
}

const db = createClient({ url: TURSO_DATABASE_URL, authToken: TURSO_AUTH_TOKEN });
await db.execute(`CREATE TABLE IF NOT EXISTS app_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  data TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
)`);
await db.execute({
  sql: `INSERT OR IGNORE INTO app_state (id, data, version, updated_at) VALUES (1, 'null', 0, ?)`,
  args: [new Date().toISOString()],
});
// Saved biometric logins (passkeys). Only public keys are stored, never your fingerprint or face.
await db.execute(`CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
)`);

// Proof-of-payment files (photos, screenshots, PDFs) live in their own table, separate from the loan data
await db.execute(`CREATE TABLE IF NOT EXISTS proofs (
  id TEXT PRIMARY KEY,
  payment_id TEXT NOT NULL,
  name TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  data BLOB NOT NULL,
  created_at TEXT NOT NULL
)`);
await db.execute('CREATE INDEX IF NOT EXISTS proofs_payment ON proofs (payment_id)');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // Render sits behind a proxy; this makes req.protocol / req.ip correct

/* ================= helpers ================= */
const sha = s => crypto.createHash('sha256').update(String(s)).digest();
const KEY = sha(SESSION_SECRET || `${APP_PASSWORD}:${TURSO_AUTH_TOKEN}`);
const SESSION_MS = 30 * 24 * 60 * 60 * 1000; // stay logged in for 30 days
const CHALLENGE_MS = 5 * 60 * 1000;

// Signed tokens, so the server needs no session table
const sign = payload => {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${body}.${crypto.createHmac('sha256', KEY).update(body).digest('base64url')}`;
};
const unsign = token => {
  if (typeof token !== 'string') return null;
  const [body, mac] = token.split('.');
  if (!body || !mac) return null;
  const good = Buffer.from(crypto.createHmac('sha256', KEY).update(body).digest('base64url'));
  const got = Buffer.from(mac);
  if (got.length !== good.length || !crypto.timingSafeEqual(got, good)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.exp > Date.now() ? p : null;
  } catch { return null; }
};
const cookies = req => Object.fromEntries(
  (req.get('cookie') || '').split(';').map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(([k]) => k)
);
const cookieOpts = (req, maxAge, p = '/') => ({ httpOnly: true, secure: req.secure, sameSite: 'lax', maxAge, path: p });
const startSession = (req, res) => res.cookie('tl_session', sign({ t: 's', exp: Date.now() + SESSION_MS }), cookieOpts(req, SESSION_MS));
const authed = req => { const p = unsign(cookies(req).tl_session); return !!p && p.t === 's'; };

// Passkey challenge travels in a short-lived signed cookie
const setChallenge = (req, res, challenge, type) =>
  res.cookie('tl_chal', sign({ c: challenge, t: type, exp: Date.now() + CHALLENGE_MS }), cookieOpts(req, CHALLENGE_MS, '/api/passkey'));
const takeChallenge = (req, res, type) => {
  const p = unsign(cookies(req).tl_chal);
  res.clearCookie('tl_chal', { path: '/api/passkey' });
  return p && p.t === type ? p.c : null;
};

// Where the site lives. Passkeys are tied to this address.
const originOf = req => APP_ORIGIN || `${req.protocol}://${req.get('host')}`;
const rpIdOf = req => new URL(originOf(req)).hostname;
const USER_HANDLE = new Uint8Array(sha('tracklend-owner'));

// Wrong-guess limiter: 10 failures per 15 minutes per IP
const fails = new Map();
const FAIL_WINDOW = 15 * 60 * 1000, FAIL_MAX = 10;
const recent = ip => { const now = Date.now(); const a = (fails.get(ip) || []).filter(t => now - t < FAIL_WINDOW); fails.set(ip, a); return a; };
const blocked = req => recent(req.ip).length >= FAIL_MAX;
const fail = req => recent(req.ip).push(Date.now());
setInterval(() => { for (const ip of [...fails.keys()]) if (!recent(ip).length) fails.delete(ip); }, FAIL_WINDOW).unref();

const small = express.json({ limit: '50kb' });
// Express 4 doesn't catch errors thrown inside async handlers, so pass them on instead of crashing
const h = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* ================= public routes (no login needed) ================= */
app.get('/login', (req, res) => {
  if (authed(req)) return res.redirect('/');
  res.set('Cache-Control', 'no-store').sendFile('login.html', { root: path.resolve('public') });
});

app.post('/api/login', small, (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const { username = '', password = '' } = req.body || {};
  const ok = crypto.timingSafeEqual(sha(username), sha(APP_USER)) & crypto.timingSafeEqual(sha(password), sha(APP_PASSWORD));
  if (!ok) { fail(req); return res.status(401).json({ error: 'Wrong username or password' }); }
  startSession(req, res);
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => {
  res.clearCookie('tl_session', { path: '/' });
  res.json({ ok: true });
});

app.post('/api/passkey/login/options', h(async (req, res) => {
  const options = await generateAuthenticationOptions({ rpID: rpIdOf(req), userVerification: 'required' });
  setChallenge(req, res, options.challenge, 'auth');
  res.json(options);
}));

// Checks a fingerprint / Face ID response against the saved passkeys. Used for login and for removing biometrics.
async function checkAssertion(req, res, type) {
  const expectedChallenge = takeChallenge(req, res, type);
  if (!expectedChallenge) return { status: 400, error: 'Timed out. Please try again.' };
  const resp = req.body;
  const { rows } = typeof resp?.id === 'string'
    ? await db.execute({ sql: 'SELECT * FROM passkeys WHERE id = ?', args: [resp.id] })
    : { rows: [] };
  if (!rows.length) { fail(req); return { status: 401, error: 'Biometric login is not set up for this device. Use your password.', code: 'no_passkey' }; }
  const row = rows[0];
  try {
    const v = await verifyAuthenticationResponse({
      response: resp,
      expectedChallenge,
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
    return { ok: true };
  } catch (e) {
    fail(req);
    console.error('Biometric check failed:', e.message);
    return { status: 401, error: 'Biometric check failed. Use your password.' };
  }
}

app.post('/api/passkey/login/verify', small, h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const r = await checkAssertion(req, res, 'auth');
  if (!r.ok) return res.status(r.status).json({ error: r.error, code: r.code });
  startSession(req, res);
  res.json({ ok: true });
}));

/* ================= everything below needs a login ================= */
// PWA files and the logo must load before login or the browser can't install the app (they contain no private data)
const PUBLIC_PATHS = new Set(['/manifest.webmanifest', '/sw.js', '/logo.png']);
app.use((req, res, next) => {
  if (PUBLIC_PATHS.has(req.path) || req.path.startsWith('/icons/') || authed(req)) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Login required' });
  res.redirect('/login');
});

app.use(express.json({ limit: '10mb' }));

/* ---- passkey management (logged in) ---- */
app.get('/api/passkey/status', h(async (req, res) => {
  const { rows } = await db.execute('SELECT COUNT(*) AS n FROM passkeys');
  res.set('Cache-Control', 'no-store').json({ count: Number(rows[0].n) });
}));

app.post('/api/passkey/register/options', h(async (req, res) => {
  const { rows } = await db.execute('SELECT id, transports FROM passkeys');
  const options = await generateRegistrationOptions({
    rpName: 'TrackLend',
    rpID: rpIdOf(req),
    userName: APP_USER,
    userDisplayName: 'TrackLend',
    userID: USER_HANDLE,
    attestationType: 'none',
    supportedAlgorithmIDs: [-8, -7, -257], // EdDSA, ES256, RS256
    excludeCredentials: rows.map(r => ({ id: r.id, transports: JSON.parse(r.transports || '[]') })),
    authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
  });
  setChallenge(req, res, options.challenge, 'reg');
  res.json(options);
}));

app.post('/api/passkey/register/verify', h(async (req, res) => {
  const expectedChallenge = takeChallenge(req, res, 'reg');
  if (!expectedChallenge) return res.status(400).json({ error: 'Timed out. Please try again.' });
  try {
    const v = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge,
      expectedOrigin: originOf(req),
      expectedRPID: rpIdOf(req),
      requireUserVerification: true,
    });
    if (!v.verified) throw new Error('not verified');
    const c = v.registrationInfo.credential;
    await db.execute({
      sql: 'INSERT OR REPLACE INTO passkeys (id, public_key, counter, transports, created_at) VALUES (?, ?, ?, ?, ?)',
      args: [c.id, Buffer.from(c.publicKey).toString('base64url'), c.counter, JSON.stringify(c.transports || req.body?.response?.transports || []), new Date().toISOString()],
    });
    res.json({ ok: true });
  } catch (e) {
    console.error('Biometric setup failed:', e.message);
    res.status(400).json({ error: 'Could not turn on biometric login.' });
  }
}));

// Removing biometric logins needs a fresh fingerprint / Face ID check, or the password as a backup
app.post('/api/passkey/remove/options', h(async (req, res) => {
  const options = await generateAuthenticationOptions({ rpID: rpIdOf(req), userVerification: 'required' });
  setChallenge(req, res, options.challenge, 'rm');
  res.json(options);
}));

app.post('/api/passkey/remove/verify', h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const r = await checkAssertion(req, res, 'rm');
  if (!r.ok) return res.status(r.status).json({ error: r.error, code: r.code });
  await db.execute('DELETE FROM passkeys');
  res.json({ ok: true });
}));

app.post('/api/passkey/remove/password', h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  if (!crypto.timingSafeEqual(sha(req.body?.password ?? ''), sha(APP_PASSWORD))) { fail(req); return res.status(401).json({ error: 'Wrong password' }); }
  await db.execute('DELETE FROM passkeys');
  res.json({ ok: true });
}));

/* ---- proof of payment (logged in) ---- */
const PROOF_MAGIC = { 'image/jpeg': [0xff, 0xd8, 0xff], 'image/png': [0x89, 0x50, 0x4e, 0x47], 'application/pdf': [0x25, 0x50, 0x44, 0x46] };
const PROOF_MAX_PER_PAYMENT = 8;

app.get('/api/proofs/summary', h(async (req, res) => {
  const { rows } = await db.execute('SELECT payment_id, COUNT(*) AS n FROM proofs GROUP BY payment_id');
  res.set('Cache-Control', 'no-store').json(Object.fromEntries(rows.map(r => [r.payment_id, Number(r.n)])));
}));

app.get('/api/payments/:pid/proofs', h(async (req, res) => {
  const { rows } = await db.execute({ sql: 'SELECT id, name, mime, size, created_at FROM proofs WHERE payment_id = ? ORDER BY created_at', args: [req.params.pid] });
  res.set('Cache-Control', 'no-store').json(rows.map(r => ({ id: r.id, name: r.name, mime: r.mime, size: Number(r.size), created_at: r.created_at })));
}));

app.post('/api/payments/:pid/proofs', express.raw({ type: () => true, limit: '8mb' }), h(async (req, res) => {
  const { pid } = req.params;
  const mime = (req.get('content-type') || '').split(';')[0].trim().toLowerCase();
  const magic = PROOF_MAGIC[mime];
  if (!/^[\w-]{1,64}$/.test(pid)) return res.status(400).json({ error: 'Invalid payment' });
  if (!magic || !Buffer.isBuffer(req.body) || !req.body.length || !magic.every((b, i) => req.body[i] === b)) {
    return res.status(400).json({ error: 'Please use a photo, screenshot or PDF.' });
  }
  const { rows } = await db.execute({ sql: 'SELECT COUNT(*) AS n FROM proofs WHERE payment_id = ?', args: [pid] });
  if (Number(rows[0].n) >= PROOF_MAX_PER_PAYMENT) return res.status(400).json({ error: `You can add up to ${PROOF_MAX_PER_PAYMENT} proofs per payment.` });
  const id = crypto.randomUUID();
  const name = String(req.query.name || 'Proof').slice(0, 80);
  await db.execute({
    sql: 'INSERT INTO proofs (id, payment_id, name, mime, size, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    args: [id, pid, name, mime, req.body.length, req.body, new Date().toISOString()],
  });
  res.json({ id });
}));

app.get('/api/proofs/:id', h(async (req, res) => {
  const { rows } = await db.execute({ sql: 'SELECT mime, data FROM proofs WHERE id = ?', args: [req.params.id] });
  if (!rows.length) return res.status(404).json({ error: 'Not found' });
  res.set({ 'Content-Type': rows[0].mime, 'Cache-Control': 'private, max-age=86400', 'X-Content-Type-Options': 'nosniff' }).send(Buffer.from(rows[0].data));
}));

app.delete('/api/proofs/:id', h(async (req, res) => {
  await db.execute({ sql: 'DELETE FROM proofs WHERE id = ?', args: [req.params.id] });
  res.json({ ok: true });
}));

/* ---- data API ---- */
app.get('/api/data', h(async (req, res) => {
  const { rows } = await db.execute('SELECT data, version FROM app_state WHERE id = 1');
  res.set('Cache-Control', 'no-store').json({ data: JSON.parse(rows[0].data), version: Number(rows[0].version) });
}));

app.put('/api/data', h(async (req, res) => {
  const d = req.body;
  const valid = d && ['customers', 'loans', 'payments', 'notes', 'docs'].every(k => Array.isArray(d[k])) && typeof d.counter === 'number';
  if (!valid) return res.status(400).json({ error: 'Invalid data' });
  const base = Number(req.get('If-Match'));
  const r = await db.execute({
    sql: 'UPDATE app_state SET data = ?, version = version + 1, updated_at = ? WHERE id = 1 AND version = ?',
    args: [JSON.stringify(d), new Date().toISOString(), base],
  });
  if (r.rowsAffected === 0) return res.status(409).json({ error: 'Changed on another device' });
  // Tidy up: proofs whose payment was deleted (the 10 minute grace period protects brand-new uploads)
  try {
    const ids = d.payments.map(x => String(x.id));
    const cutoff = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    await db.execute(ids.length
      ? { sql: `DELETE FROM proofs WHERE created_at < ? AND payment_id NOT IN (${ids.map(() => '?').join(',')})`, args: [cutoff, ...ids] }
      : { sql: 'DELETE FROM proofs WHERE created_at < ?', args: [cutoff] });
  } catch (e) { console.error('Proof cleanup failed:', e.message); }
  res.json({ version: base + 1 });
}));

app.get('/sw.js', (req, res, next) => { res.set('Cache-Control', 'no-cache'); next(); });
app.use(express.static('public'));
app.use((err, req, res, next) => {
  if (err.status === 413 || err.type === 'entity.too.large') return res.status(413).json({ error: 'That file is too large.' });
  console.error(err); res.status(500).json({ error: 'Server error' });
});

app.listen(process.env.PORT || 3000, () => console.log('TrackLend running'));
