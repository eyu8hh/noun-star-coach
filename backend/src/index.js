// Noun Star Coach API — Cloudflare Worker + D1
// Free tier only, zero dependencies, no secrets in code.
// Contract: see ../README.md

const CATEGORIES = ['senior', 'U17', 'U15', 'U13', 'U11', 'U9'];
const KINDS = ['team', 'player', 'match', 'session', 'exercise', 'bagform', 'finance'];
// Finance is director-only in every direction (read, write, delete, pull),
// even for a coach assigned to that category who knows the record ids.
const FINANCE_KIND = 'finance';
const FINANCE_TYPES = ['income', 'expense'];
const FINANCE_METHODS = ['cash', 'transfer', 'other'];
const SENSITIVE_FORM_TYPES = new Set([
  'player-medical-card',
  'injury-return-report',
  'player-parent-meeting',
]);
const ROLES = ['director', 'coach'];

const PBKDF2_ITERATIONS = 210000;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 10;
const MAX_PUSH_RECORDS = 200;
const MAX_RECORD_BYTES = 512 * 1024; // 512 KiB per record payload
const MAX_PUSH_BODY_BYTES = 10 * 1024 * 1024;
const MAX_SMALL_BODY_BYTES = 16 * 1024;
const MAX_PULL_LIMIT = 1000;
const MIN_PASSWORD_LENGTH = 10;

const ALLOWED_ORIGIN_EXACT = 'https://eyu8hh.github.io';
const LOCAL_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?$/;

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

const enc = new TextEncoder();

function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

function base64url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return bytesToHex(new Uint8Array(digest));
}

async function hashPassword(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations },
    key,
    256,
  );
  return bytesToHex(new Uint8Array(bits));
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const iso = (ms) => new Date(ms).toISOString();
const now = () => Date.now();

function normalizeEmail(v) {
  if (typeof v !== 'string') return null;
  const email = v.trim().toLowerCase();
  if (email.length < 3 || email.length > 254) return null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  return email;
}

function validPassword(v) {
  return typeof v === 'string' && v.length >= MIN_PASSWORD_LENGTH && v.length <= 1024;
}

function validCategories(v) {
  if (!Array.isArray(v)) return null;
  const out = [];
  for (const c of v) {
    if (!CATEGORIES.includes(c)) return null;
    if (!out.includes(c)) out.push(c);
  }
  return CATEGORIES.filter((c) => out.includes(c));
}

function isSensitive(kind, payload) {
  if (kind === FINANCE_KIND) return true; // defense in depth; explicit checks below govern
  return (
    kind === 'bagform' &&
    isPlainObject(payload) &&
    SENSITIVE_FORM_TYPES.has(payload.formType)
  );
}

// Finance payload contract (client v12): one income/expense operation.
// The payload category must match the record category so totals can never
// be filed under a different category than the access check used.
function validFinancePayload(category, payload) {
  if (!isPlainObject(payload)) return false;
  if (payload.category !== category) return false;
  if (!FINANCE_TYPES.includes(payload.type)) return false;
  if (!FINANCE_METHODS.includes(payload.method)) return false;
  if (typeof payload.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(payload.date)) return false;
  const d = new Date(payload.date + 'T00:00:00Z');
  if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== payload.date) return false;
  if (typeof payload.item !== 'string' || !payload.item.trim() || payload.item.trim().length > 120) return false;
  if (typeof payload.amount !== 'number' || !Number.isFinite(payload.amount) ||
      payload.amount <= 0 || payload.amount > 100000000) return false;
  if (payload.note !== undefined &&
      (typeof payload.note !== 'string' || payload.note.length > 500)) return false;
  return true;
}

// ---------------------------------------------------------------------------
// HTTP plumbing: CORS, security headers, JSON bodies, generic errors
// ---------------------------------------------------------------------------

function corsHeaders(request) {
  const origin = request.headers.get('Origin');
  if (!origin) return {};
  if (origin !== ALLOWED_ORIGIN_EXACT && !LOCAL_ORIGIN_RE.test(origin)) return {};
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}

function respond(request, status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      ...corsHeaders(request),
      ...extraHeaders,
    },
  });
}

const err = (request, status, code) => respond(request, status, { error: code });

// Returns { body } or { response } (an error response to send as-is).
async function readJsonBody(request, maxBytes) {
  const ct = request.headers.get('Content-Type') || '';
  if (!ct.toLowerCase().includes('application/json')) {
    return { response: err(request, 415, 'unsupported_media_type') };
  }
  const declared = Number(request.headers.get('Content-Length') || 0);
  if (declared > maxBytes) return { response: err(request, 413, 'payload_too_large') };
  const text = await request.text();
  if (enc.encode(text).length > maxBytes) {
    return { response: err(request, 413, 'payload_too_large') };
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return { response: err(request, 400, 'invalid_request') };
  }
  if (!isPlainObject(body)) return { response: err(request, 400, 'invalid_request') };
  return { body };
}

function sessionCookie(token) {
  return `session=${token}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`;
}

const CLEAR_COOKIE =
  'session=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0';

function cookieToken(request) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === 'session' && rest.length) return rest.join('=');
  }
  return null;
}

// ---------------------------------------------------------------------------
// Users / sessions
// ---------------------------------------------------------------------------

async function userCategories(db, userId) {
  const { results } = await db
    .prepare('SELECT category FROM user_categories WHERE user_id = ?')
    .bind(userId)
    .all();
  const set = new Set(results.map((r) => r.category));
  return CATEGORIES.filter((c) => set.has(c));
}

function publicUser(row, categories) {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role,
    categories,
    mustChange: row.must_change === 1,
  };
}

// Authenticated user row + categories, or null. Disabled/expired => null.
async function authenticate(request, env) {
  const token = cookieToken(request);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT u.*, s.expires_at AS session_expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?`,
  )
    .bind(tokenHash)
    .first();
  if (!row) return null;
  if (row.session_expires_at <= now()) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return null;
  }
  if (row.disabled === 1) return null;
  row.categories = await userCategories(env.DB, row.id);
  row.tokenHash = tokenHash;
  return row;
}

async function createSession(env, userId) {
  const token = base64url(randomBytes(32));
  const tokenHash = await sha256Hex(token);
  const t = now();
  await env.DB.prepare(
    'INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)',
  )
    .bind(tokenHash, userId, t + SESSION_TTL_MS, t)
    .run();
  return token;
}

async function createInvite(env, userId) {
  const token = base64url(randomBytes(32));
  const tokenHash = await sha256Hex(token);
  const expiresAt = now() + INVITE_TTL_MS;
  await env.DB.prepare(
    'INSERT INTO invites (token_hash, user_id, expires_at, used_at) VALUES (?, ?, ?, NULL)',
  )
    .bind(tokenHash, userId, expiresAt)
    .run();
  return { inviteToken: token, inviteExpiresAt: iso(expiresAt) };
}

async function setPassword(env, userId, password) {
  const salt = randomBytes(16);
  const hash = await hashPassword(password, salt, PBKDF2_ITERATIONS);
  await env.DB.prepare(
    'UPDATE users SET pass_hash = ?, salt = ?, iterations = ?, must_change = 0 WHERE id = ?',
  )
    .bind(hash, bytesToHex(salt), PBKDF2_ITERATIONS, userId)
    .run();
}

function clientIp(request) {
  return (
    request.headers.get('CF-Connecting-IP') ||
    (request.headers.get('X-Forwarded-For') || '').split(',')[0].trim() ||
    'unknown'
  );
}

// ---------------------------------------------------------------------------
// Auth endpoints
// ---------------------------------------------------------------------------

async function handleLogin(request, env) {
  const { body, response } = await readJsonBody(request, MAX_SMALL_BODY_BYTES);
  if (response) return response;
  const email = normalizeEmail(body.email);
  const password = body.password;
  if (!email || typeof password !== 'string' || password.length === 0 || password.length > 1024) {
    return err(request, 400, 'invalid_request');
  }

  const ipHash = await sha256Hex(clientIp(request));
  const windowStart = now() - LOGIN_WINDOW_MS;
  await env.DB.prepare('DELETE FROM login_attempts WHERE ts < ?').bind(windowStart).run();
  const countRow = await env.DB.prepare(
    'SELECT COUNT(*) AS n FROM login_attempts WHERE email = ? AND ip_hash = ? AND ts >= ?',
  )
    .bind(email, ipHash, windowStart)
    .first();
  if (countRow.n >= LOGIN_MAX_FAILURES) return err(request, 429, 'too_many_attempts');

  const user = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();

  let ok = false;
  if (user && user.pass_hash && user.salt && user.iterations) {
    const candidate = await hashPassword(password, hexToBytes(user.salt), user.iterations);
    ok = timingSafeEqual(candidate, user.pass_hash) && user.disabled !== 1;
  } else {
    // Spend comparable time so missing/passwordless accounts are not obvious.
    await hashPassword(password, new Uint8Array(16), PBKDF2_ITERATIONS);
  }

  if (!ok) {
    await env.DB.prepare('INSERT INTO login_attempts (email, ip_hash, ts) VALUES (?, ?, ?)')
      .bind(email, ipHash, now())
      .run();
    return err(request, 401, 'invalid_credentials');
  }

  await env.DB.prepare('DELETE FROM login_attempts WHERE email = ? AND ip_hash = ?')
    .bind(email, ipHash)
    .run();
  const token = await createSession(env, user.id);
  const categories = await userCategories(env.DB, user.id);
  return respond(request, 200, { user: publicUser(user, categories) }, {
    'Set-Cookie': sessionCookie(token),
  });
}

async function handleLogout(request, env) {
  const token = cookieToken(request);
  if (token) {
    const tokenHash = await sha256Hex(token);
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
  }
  return respond(request, 200, { ok: true }, { 'Set-Cookie': CLEAR_COOKIE });
}

async function handleMe(request, env) {
  const user = await authenticate(request, env);
  if (!user) return err(request, 401, 'unauthorized');
  return respond(request, 200, { user: publicUser(user, user.categories) });
}

async function handleChangePassword(request, env) {
  const user = await authenticate(request, env);
  if (!user) return err(request, 401, 'unauthorized');
  const { body, response } = await readJsonBody(request, MAX_SMALL_BODY_BYTES);
  if (response) return response;
  if (typeof body.current !== 'string' || !validPassword(body.next)) {
    return err(request, 400, 'invalid_request');
  }
  if (!user.pass_hash || !user.salt || !user.iterations) {
    return err(request, 401, 'invalid_credentials');
  }
  const candidate = await hashPassword(body.current, hexToBytes(user.salt), user.iterations);
  if (!timingSafeEqual(candidate, user.pass_hash)) {
    return err(request, 401, 'invalid_credentials');
  }
  await setPassword(env, user.id, body.next);
  // Keep the current session, revoke the user's other sessions.
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?')
    .bind(user.id, user.tokenHash)
    .run();
  return respond(request, 200, { ok: true });
}

async function handleAcceptInvite(request, env) {
  const { body, response } = await readJsonBody(request, MAX_SMALL_BODY_BYTES);
  if (response) return response;
  if (typeof body.token !== 'string' || !body.token || !validPassword(body.password)) {
    return err(request, 400, 'invalid_request');
  }
  let name = null;
  if (body.name !== undefined) {
    if (typeof body.name !== 'string' || body.name.trim().length > 100) {
      return err(request, 400, 'invalid_request');
    }
    name = body.name.trim() || null;
  }
  const tokenHash = await sha256Hex(body.token);
  const invite = await env.DB.prepare('SELECT * FROM invites WHERE token_hash = ?')
    .bind(tokenHash)
    .first();
  if (!invite || invite.used_at !== null || invite.expires_at <= now()) {
    return err(request, 400, 'invalid_invite');
  }
  const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?')
    .bind(invite.user_id)
    .first();
  if (!user || user.disabled === 1) return err(request, 400, 'invalid_invite');

  // Consume exactly once: only the first concurrent claim wins.
  const claim = await env.DB.prepare(
    'UPDATE invites SET used_at = ? WHERE token_hash = ? AND used_at IS NULL',
  )
    .bind(now(), tokenHash)
    .run();
  if (!claim.meta || claim.meta.changes !== 1) return err(request, 400, 'invalid_invite');

  await setPassword(env, user.id, body.password);
  if (name) {
    await env.DB.prepare('UPDATE users SET name = ? WHERE id = ?').bind(name, user.id).run();
    user.name = name;
  }
  // Any other outstanding invites for this account are dead now.
  await env.DB.prepare('DELETE FROM invites WHERE user_id = ? AND token_hash != ?')
    .bind(user.id, tokenHash)
    .run();

  const token = await createSession(env, user.id);
  const categories = await userCategories(env.DB, user.id);
  user.must_change = 0;
  return respond(request, 200, { user: publicUser(user, categories) }, {
    'Set-Cookie': sessionCookie(token),
  });
}

// ---------------------------------------------------------------------------
// Admin endpoints (director only)
// ---------------------------------------------------------------------------

async function requireDirector(request, env) {
  const user = await authenticate(request, env);
  if (!user) return { response: err(request, 401, 'unauthorized') };
  if (user.role !== 'director') return { response: err(request, 403, 'forbidden') };
  return { user };
}

async function handleAdminListUsers(request, env) {
  const { response } = await requireDirector(request, env);
  if (response) return response;
  const { results: users } = await env.DB.prepare(
    'SELECT * FROM users ORDER BY created_at ASC, email ASC',
  ).all();
  const { results: cats } = await env.DB.prepare(
    'SELECT user_id, category FROM user_categories',
  ).all();
  const byUser = new Map();
  for (const c of cats) {
    if (!byUser.has(c.user_id)) byUser.set(c.user_id, new Set());
    byUser.get(c.user_id).add(c.category);
  }
  return respond(request, 200, {
    users: users.map((u) => ({
      id: u.id,
      email: u.email,
      name: u.name,
      role: u.role,
      categories: CATEGORIES.filter((c) => (byUser.get(u.id) || new Set()).has(c)),
      disabled: u.disabled === 1,
      createdAt: iso(u.created_at),
      hasPassword: Boolean(u.pass_hash),
    })),
  });
}

async function handleAdminCreateUser(request, env) {
  const { response } = await requireDirector(request, env);
  if (response) return response;
  const { body, response: bodyErr } = await readJsonBody(request, MAX_SMALL_BODY_BYTES);
  if (response) return response;
  if (bodyErr) return bodyErr;
  const email = normalizeEmail(body.email);
  const categories = validCategories(body.categories === undefined ? [] : body.categories);
  if (
    !email ||
    typeof body.name !== 'string' ||
    body.name.trim().length === 0 ||
    body.name.trim().length > 100 ||
    !ROLES.includes(body.role) ||
    categories === null
  ) {
    return err(request, 400, 'invalid_request');
  }
  const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?')
    .bind(email)
    .first();
  if (existing) return err(request, 409, 'email_exists');

  const id = crypto.randomUUID();
  const createdAt = now();
  try {
    await env.DB.prepare(
      `INSERT INTO users (id, email, name, role, pass_hash, salt, iterations, must_change, disabled, created_at)
       VALUES (?, ?, ?, ?, NULL, NULL, NULL, 0, 0, ?)`,
    )
      .bind(id, email, body.name.trim(), body.role, createdAt)
      .run();
  } catch {
    return err(request, 409, 'email_exists');
  }
  if (categories.length) {
    await env.DB.batch(
      categories.map((c) =>
        env.DB.prepare('INSERT INTO user_categories (user_id, category) VALUES (?, ?)').bind(id, c),
      ),
    );
  }
  const invite = await createInvite(env, id);
  return respond(request, 201, {
    user: { id, email, name: body.name.trim(), role: body.role, categories },
    inviteToken: invite.inviteToken,
    inviteExpiresAt: invite.inviteExpiresAt,
  });
}

async function handleAdminPatchUser(request, env, targetId) {
  const { user: actor, response } = await requireDirector(request, env);
  if (response) return response;
  const { body, response: bodyErr } = await readJsonBody(request, MAX_SMALL_BODY_BYTES);
  if (bodyErr) return bodyErr;

  const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
  if (!target) return err(request, 404, 'not_found');

  const updates = [];
  const binds = [];
  if (body.name !== undefined) {
    if (typeof body.name !== 'string' || !body.name.trim() || body.name.trim().length > 100) {
      return err(request, 400, 'invalid_request');
    }
    updates.push('name = ?');
    binds.push(body.name.trim());
  }
  if (body.role !== undefined) {
    if (!ROLES.includes(body.role)) return err(request, 400, 'invalid_request');
    if (targetId === actor.id && body.role !== 'director') {
      return err(request, 400, 'cannot_modify_self');
    }
    updates.push('role = ?');
    binds.push(body.role);
  }
  if (body.disabled !== undefined) {
    if (typeof body.disabled !== 'boolean') return err(request, 400, 'invalid_request');
    if (targetId === actor.id && body.disabled) {
      return err(request, 400, 'cannot_modify_self');
    }
    updates.push('disabled = ?');
    binds.push(body.disabled ? 1 : 0);
  }
  let categories = null;
  if (body.categories !== undefined) {
    categories = validCategories(body.categories);
    if (categories === null) return err(request, 400, 'invalid_request');
  }

  if (updates.length) {
    await env.DB.prepare(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`)
      .bind(...binds, targetId)
      .run();
  }
  if (categories !== null) {
    const stmts = [
      env.DB.prepare('DELETE FROM user_categories WHERE user_id = ?').bind(targetId),
      ...categories.map((c) =>
        env.DB.prepare('INSERT INTO user_categories (user_id, category) VALUES (?, ?)').bind(
          targetId,
          c,
        ),
      ),
    ];
    await env.DB.batch(stmts);
  }
  if (body.disabled === true) {
    await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId).run();
  }

  const fresh = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
  const freshCats = await userCategories(env.DB, targetId);
  return respond(request, 200, {
    user: {
      ...publicUser(fresh, freshCats),
      disabled: fresh.disabled === 1,
      createdAt: iso(fresh.created_at),
      hasPassword: Boolean(fresh.pass_hash),
    },
  });
}

async function handleAdminResetInvite(request, env, targetId) {
  const { response } = await requireDirector(request, env);
  if (response) return response;
  const target = await env.DB.prepare('SELECT id FROM users WHERE id = ?').bind(targetId).first();
  if (!target) return err(request, 404, 'not_found');
  // A reset must actually lock the old credential out: sessions, pending
  // invites and the old password all die; only the new invite reopens it.
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId),
    env.DB.prepare('DELETE FROM invites WHERE user_id = ?').bind(targetId),
    env.DB.prepare(
      'UPDATE users SET pass_hash = NULL, salt = NULL, iterations = NULL WHERE id = ?',
    ).bind(targetId),
  ]);
  const invite = await createInvite(env, targetId);
  return respond(request, 200, invite);
}

async function handleAdminDeleteUser(request, env, targetId) {
  const { user: actor, response } = await requireDirector(request, env);
  if (response) return response;
  if (targetId === actor.id) return err(request, 400, 'cannot_modify_self');
  const target = await env.DB.prepare('SELECT id FROM users WHERE id = ?').bind(targetId).first();
  if (!target) return err(request, 404, 'not_found');
  // Records stay, still attributed to this user id (created_by / updated_by).
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId),
    env.DB.prepare('DELETE FROM invites WHERE user_id = ?').bind(targetId),
    env.DB.prepare('DELETE FROM user_categories WHERE user_id = ?').bind(targetId),
    env.DB.prepare('DELETE FROM users WHERE id = ?').bind(targetId),
  ]);
  return respond(request, 200, { ok: true });
}

// ---------------------------------------------------------------------------
// Sync endpoints
// ---------------------------------------------------------------------------

function recordView(row) {
  let payload;
  try {
    payload = JSON.parse(row.payload);
  } catch {
    payload = {};
  }
  return {
    category: row.category,
    kind: row.kind,
    entityId: row.entity_id,
    payload,
    version: row.version,
    seq: row.seq,
    deleted: row.deleted === 1,
    sensitive: row.sensitive === 1,
    updatedAt: iso(row.updated_at),
    updatedBy: row.updated_by,
    createdBy: row.created_by,
  };
}

function canAccessCategory(user, category) {
  return user.role === 'director' || user.categories.includes(category);
}

// Sensitive records: creator + director only, for reading and writing alike.
function canAccessRecord(user, row) {
  if (row.kind === FINANCE_KIND) return user.role === 'director';
  if (!canAccessCategory(user, row.category)) return false;
  if (row.sensitive === 1 && user.role !== 'director' && row.created_by !== user.id) return false;
  return true;
}

async function nextSeq(env) {
  const row = await env.DB.prepare(
    "UPDATE meta SET value = value + 1 WHERE key = 'seq' RETURNING value",
  ).first();
  return row.value;
}

async function pushOne(request, env, user, rec) {
  const denied = (category, kind, entityId) => ({
    category: typeof category === 'string' ? category : null,
    kind: typeof kind === 'string' ? kind : null,
    entityId: typeof entityId === 'string' ? entityId : null,
    status: 'denied',
    version: 0,
  });

  if (!isPlainObject(rec)) return denied(null, null, null);
  const { category, kind, entityId, baseVersion } = rec;
  const deleted = rec.deleted === true;
  if (
    !CATEGORIES.includes(category) ||
    !KINDS.includes(kind) ||
    typeof entityId !== 'string' ||
    entityId.length === 0 ||
    entityId.length > 200 ||
    !Number.isInteger(baseVersion) ||
    baseVersion < 0 ||
    (rec.deleted !== undefined && typeof rec.deleted !== 'boolean')
  ) {
    return denied(category, kind, entityId);
  }
  if (!deleted && !isPlainObject(rec.payload)) return denied(category, kind, entityId);
  if (deleted && rec.payload !== undefined && rec.payload !== null && !isPlainObject(rec.payload)) {
    return denied(category, kind, entityId);
  }
  if (!canAccessCategory(user, category)) return denied(category, kind, entityId);
  // Finance: director only, before any lookup, so a coach gets the same
  // generic denial whether or not the record exists (no existence leak).
  if (kind === FINANCE_KIND && user.role !== 'director') return denied(category, kind, entityId);
  if (kind === FINANCE_KIND && !deleted && !validFinancePayload(category, rec.payload)) {
    return denied(category, kind, entityId);
  }
  if (kind === FINANCE_KIND && deleted && isPlainObject(rec.payload) &&
      !validFinancePayload(category, rec.payload)) {
    return denied(category, kind, entityId);
  }

  const existing = await env.DB.prepare(
    'SELECT * FROM records WHERE category = ? AND kind = ? AND entity_id = ?',
  )
    .bind(category, kind, entityId)
    .first();

  // Tombstone without a payload keeps the last known payload.
  let payload = rec.payload;
  if (deleted && (payload === undefined || payload === null)) {
    payload = existing ? JSON.parse(existing.payload) : {};
  }
  const payloadText = canonical(payload);
  if (enc.encode(payloadText).length > MAX_RECORD_BYTES) {
    return denied(category, kind, entityId);
  }
  const sensitive = isSensitive(kind, payload) ? 1 : 0;

  if (existing) {
    if (!canAccessRecord(user, existing)) return denied(category, kind, entityId);
    // Turning someone else's record sensitive would hide it from its creator.
    if (sensitive === 1 && existing.sensitive !== 1 && user.role !== 'director' && existing.created_by !== user.id) {
      return denied(category, kind, entityId);
    }
    const identical =
      existing.payload === payloadText && (existing.deleted === 1) === deleted;
    if (identical) {
      // Idempotent re-push: no write, no version/seq bump, never a conflict.
      return { category, kind, entityId, status: 'ok', version: existing.version };
    }
    if (baseVersion !== existing.version) {
      return {
        category,
        kind,
        entityId,
        status: 'conflict',
        version: existing.version,
        server: recordView(existing),
      };
    }
    const seq = await nextSeq(env);
    const t = now();
    // Conditional on version: a concurrent writer turns this into a conflict.
    const res = await env.DB.prepare(
      `UPDATE records
          SET payload = ?, version = version + 1, seq = ?, updated_at = ?,
              updated_by = ?, deleted = ?, sensitive = ?
        WHERE category = ? AND kind = ? AND entity_id = ? AND version = ?`,
    )
      .bind(payloadText, seq, t, user.id, deleted ? 1 : 0, sensitive, category, kind, entityId, existing.version)
      .run();
    if (!res.meta || res.meta.changes !== 1) {
      const fresh = await env.DB.prepare(
        'SELECT * FROM records WHERE category = ? AND kind = ? AND entity_id = ?',
      )
        .bind(category, kind, entityId)
        .first();
      if (fresh && canAccessRecord(user, fresh)) {
        return {
          category, kind, entityId, status: 'conflict',
          version: fresh.version, server: recordView(fresh),
        };
      }
      return denied(category, kind, entityId);
    }
    return { category, kind, entityId, status: 'ok', version: existing.version + 1 };
  }

  // New record: baseVersion must be 0.
  if (baseVersion !== 0) {
    return { category, kind, entityId, status: 'conflict', version: 0, server: null };
  }
  const seq = await nextSeq(env);
  const t = now();
  try {
    await env.DB.prepare(
      `INSERT INTO records
         (category, kind, entity_id, payload, version, seq, updated_at, updated_by, created_by, deleted, sensitive)
       VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(category, kind, entityId, payloadText, seq, t, user.id, user.id, deleted ? 1 : 0, sensitive)
      .run();
  } catch {
    // Someone created it concurrently; report the current server copy if visible.
    const fresh = await env.DB.prepare(
      'SELECT * FROM records WHERE category = ? AND kind = ? AND entity_id = ?',
    )
      .bind(category, kind, entityId)
      .first();
    if (fresh && canAccessRecord(user, fresh)) {
      if (fresh.payload === payloadText && (fresh.deleted === 1) === deleted) {
        return { category, kind, entityId, status: 'ok', version: fresh.version };
      }
      return {
        category, kind, entityId, status: 'conflict',
        version: fresh.version, server: recordView(fresh),
      };
    }
    return denied(category, kind, entityId);
  }
  return { category, kind, entityId, status: 'ok', version: 1 };
}

async function handlePush(request, env) {
  const user = await authenticate(request, env);
  if (!user) return err(request, 401, 'unauthorized');
  const { body, response } = await readJsonBody(request, MAX_PUSH_BODY_BYTES);
  if (response) return response;
  if (!Array.isArray(body.records) || body.records.length > MAX_PUSH_RECORDS) {
    return err(request, 400, 'invalid_request');
  }
  await env.DB.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES ('seq', 0)").run();
  const results = [];
  for (const rec of body.records) {
    results.push(await pushOne(request, env, user, rec));
  }
  return respond(request, 200, { results });
}

async function handlePull(request, env, url) {
  const user = await authenticate(request, env);
  if (!user) return err(request, 401, 'unauthorized');
  const sinceRaw = url.searchParams.get('since');
  const since = sinceRaw === null ? 0 : Number(sinceRaw);
  if (!Number.isInteger(since) || since < 0) return err(request, 400, 'invalid_request');

  let rows;
  if (user.role === 'director') {
    const { results } = await env.DB.prepare(
      'SELECT * FROM records WHERE seq > ? ORDER BY seq ASC LIMIT ?',
    )
      .bind(since, MAX_PULL_LIMIT)
      .all();
    rows = results;
  } else if (user.categories.length === 0) {
    rows = [];
  } else {
    const placeholders = user.categories.map(() => '?').join(', ');
    const { results } = await env.DB.prepare(
      `SELECT * FROM records
        WHERE seq > ? AND category IN (${placeholders})
          AND kind != '${FINANCE_KIND}'
          AND (sensitive = 0 OR created_by = ?)
        ORDER BY seq ASC LIMIT ?`,
    )
      .bind(since, ...user.categories, user.id, MAX_PULL_LIMIT)
      .all();
    rows = results;
  }

  // Cursor only advances over records actually returned, so records hidden
  // by category/sensitivity today are not skipped if access is granted later.
  const cursor = rows.length ? rows[rows.length - 1].seq : since;
  return respond(request, 200, { records: rows.map(recordView), cursor });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, '') || '/';
      const method = request.method;

      if (method === 'OPTIONS') {
        const headers = corsHeaders(request);
        if (!headers['Access-Control-Allow-Origin']) {
          return err(request, 403, 'forbidden');
        }
        return new Response(null, { status: 204, headers });
      }

      if (method === 'GET' && path === '/health') {
        return respond(request, 200, { ok: true, service: 'noun-star-coach-api', version: 1 });
      }
      if (method === 'POST' && path === '/auth/login') return handleLogin(request, env);
      if (method === 'POST' && path === '/auth/logout') return handleLogout(request, env);
      if (method === 'GET' && path === '/auth/me') return handleMe(request, env);
      if (method === 'POST' && path === '/auth/change-password') {
        return handleChangePassword(request, env);
      }
      if (method === 'POST' && path === '/auth/accept-invite') {
        return handleAcceptInvite(request, env);
      }
      if (method === 'GET' && path === '/admin/users') return handleAdminListUsers(request, env);
      if (method === 'POST' && path === '/admin/users') return handleAdminCreateUser(request, env);

      const resetMatch = path.match(/^\/admin\/users\/([^/]+)\/reset-invite$/);
      if (method === 'POST' && resetMatch) {
        return handleAdminResetInvite(request, env, decodeURIComponent(resetMatch[1]));
      }
      const userMatch = path.match(/^\/admin\/users\/([^/]+)$/);
      if (method === 'PATCH' && userMatch) {
        return handleAdminPatchUser(request, env, decodeURIComponent(userMatch[1]));
      }
      if (method === 'DELETE' && userMatch) {
        return handleAdminDeleteUser(request, env, decodeURIComponent(userMatch[1]));
      }

      if (method === 'POST' && path === '/sync/push') return handlePush(request, env);
      if (method === 'GET' && path === '/sync/pull') return handlePull(request, env, url);

      return err(request, 404, 'not_found');
    } catch {
      // Generic error only: no internal details ever leave the worker.
      return err(request, 500, 'internal_error');
    }
  },
};
