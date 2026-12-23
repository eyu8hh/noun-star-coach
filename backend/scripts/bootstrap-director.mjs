#!/usr/bin/env node
// Create the FIRST director account + a one-time invite (7 days).
// The director opens the app, accepts the invite and sets their password;
// no password is ever chosen or stored here. Only the invite token's
// SHA-256 hash is written to D1; the raw token is printed exactly once.
//
// Usage (after schema is applied, see deploy.sh):
//   node scripts/bootstrap-director.mjs director@example.com "Director Name"
//   node scripts/bootstrap-director.mjs director@example.com "Name" --local
//
// Requires wrangler on PATH or WRANGLER env var pointing at the binary.
// Refuses to run if a director already exists (use /admin/users after that).

import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const backendDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const wrangler = process.env.WRANGLER || 'wrangler';
const [emailRaw, nameRaw, ...flags] = process.argv.slice(2);
const local = flags.includes('--local');
const email = (emailRaw || '').trim().toLowerCase();
const name = (nameRaw || '').trim();

if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !name) {
  console.error('Usage: node scripts/bootstrap-director.mjs <email> "<name>" [--local]');
  process.exit(1);
}

const sqlString = (v) => `'${String(v).replace(/'/g, "''")}'`;

function d1(command) {
  const args = [
    'd1', 'execute', 'noun-star-coach-db',
    local ? '--local' : '--remote',
    '--json', '--command', command,
  ];
  const out = execFileSync(wrangler, args, { cwd: backendDir, encoding: 'utf8' });
  return JSON.parse(out);
}

const existing = d1("SELECT COUNT(*) AS n FROM users WHERE role = 'director';");
const directorCount = existing?.[0]?.results?.[0]?.n ?? 0;
if (directorCount > 0) {
  console.error('A director already exists. Create further accounts via POST /admin/users.');
  process.exit(1);
}

const id = randomUUID();
const token = randomBytes(32).toString('base64url');
const tokenHash = createHash('sha256').update(token).digest('hex');
const now = Date.now();
const expiresAt = now + 7 * 24 * 60 * 60 * 1000;

d1(
  `INSERT INTO users (id, email, name, role, pass_hash, salt, iterations, must_change, disabled, created_at)
   VALUES (${sqlString(id)}, ${sqlString(email)}, ${sqlString(name)}, 'director', NULL, NULL, NULL, 0, 0, ${now});
   INSERT INTO invites (token_hash, user_id, expires_at, used_at)
   VALUES (${sqlString(tokenHash)}, ${sqlString(id)}, ${expiresAt}, NULL);`,
);

console.log(`Director created: ${name} <${email}>`);
console.log(`Invite token (shown once, expires ${new Date(expiresAt).toISOString()}):`);
console.log(token);
console.log('Give this token to the director only; they accept it in the app and set a password.');
