# Noun Star Coach API — backend

Cloudflare Worker (`noun-star-coach-api`) + D1 (`noun-star-coach-db`, binding `DB`).
Free tier only, zero dependencies, no secrets in code. **Not deployed yet** —
deployment waits for Ayoub to link a Cloudflare account (see `deploy.sh`).

## Files

| File | Purpose |
|---|---|
| `src/index.js` | The whole Worker: auth, admin, sync, CORS, rate limiting |
| `schema.sql` | D1 tables + indexes (idempotent, `IF NOT EXISTS`); fresh installs include `finance` |
| `migrations/2026-12-23-finance-kind.sql` | One-time rebuild of `records` widening the kind CHECK to allow `finance` on an existing live DB (rows copied, none lost) |
| `wrangler.jsonc` | Worker name, `compatibility_date` 2026-12-01, D1 binding; `database_id` is a placeholder to replace at creation time |
| `deploy.sh` | Documented, step-by-step deploy: create D1 → paste id → apply schema → deploy → first director invite |
| `scripts/bootstrap-director.mjs` | Creates the **first** director + one-time invite (7 days); refuses if a director exists |
| `test.mjs` | Automated local test (`wrangler dev --local` + throwaway local D1) |
| `TEST_REPORT.md` | Latest local test results |

## Data model

- `users(id, email UNIQUE, name, role director|coach, pass_hash, salt, iterations, must_change, disabled, created_at)`
- `user_categories(user_id, category)` — category ∈ `senior, U17, U15, U13, U11, U9`
- `sessions(token_hash PK, user_id, expires_at, created_at)` — only the SHA-256 hash is stored
- `invites(token_hash PK, user_id, expires_at, used_at)` — only the hash is stored
- `login_attempts(id, email, ip_hash, ts)` — failed logins only
- `records(category, kind, entity_id, payload, version, seq, updated_at, updated_by, created_by, deleted, sensitive, PK(category, kind, entity_id))` — kind ∈ `team, player, match, session, exercise, bagform, finance`; `created_by` is fixed at first creation and never changes
- `meta(key, value)` — global `seq` counter

Timestamps are epoch ms in D1 and ISO strings in API responses. User ids are UUIDs.

## Security

- Passwords: PBKDF2-SHA256 via WebCrypto, 210,000 iterations, 16-byte random salt, constant-time compare. A dummy derivation runs for unknown/passwordless accounts.
- Sessions: 32-byte random token, hash-only storage, cookie `HttpOnly; Secure; SameSite=None; Path=/; Max-Age=2592000` (30 days). Clients must send `credentials: 'include'`.
- Login rate limit: 10 failures / 15 min per email+IP → `429` (even for the correct password) until the window passes. Success clears the counter.
- Invites: 32-byte random token shown once, hash-only storage, 7-day expiry, single use (atomic claim), accepting kills other pending invites.
- CORS: only `https://eyu8hh.github.io` and `http(s)://localhost` / `127.0.0.1` on any port, with credentials; foreign preflights get `403` and no CORS headers.
- JSON only (`415` otherwise), body caps (16 KiB auth/admin, 10 MiB push, 512 KiB per record payload), security headers, generic errors (`{error: "<code>"}`) with no internal details.
- `/health` is the only public endpoint and returns no data.

## Permissions (enforced on every endpoint)

- **Director**: everything, all categories.
- **Coach**: read/write only assigned categories.
- **Sensitive records** — server-decided: `kind = bagform` **and** `payload.formType` ∈ `player-medical-card`, `injury-return-report`, `player-parent-meeting` — are visible/writable only by their creator (`created_by`) and the director. Another coach in the same category neither sees them in pull nor can write them (denied, no server copy leaked), and cannot turn someone else's record sensitive.
- **Finance records** (`kind = finance`, client v12) are **director-only in every direction**: a coach never receives them in pull (not even tombstones), and create/edit/delete pushes are `denied` with no server copy — including for a coach assigned to that category who knows the record id. Finance is also stored `sensitive = 1` as defense in depth. Payload is validated server-side: `type` income|expense, `method` cash|transfer|other, real `YYYY-MM-DD` date, non-empty `item` ≤120 chars, `amount` a finite number in (0, 100000000] (MAD), optional `note` ≤500 chars, and payload `category` must equal the record category.
- Admin endpoints are director-only. A director cannot disable, demote, or delete themselves. Disabling or deleting a user kills their sessions; their records stay, still attributed to their id.
- `reset-invite` kills sessions, pending invites **and the old password** — only the new invite reopens the account.

## Endpoints

```
GET    /health                          -> {ok:true, service:"noun-star-coach-api", version:1}
POST   /auth/login        {email,password}        -> Set-Cookie + {user:{id,email,name,role,categories,mustChange}}
POST   /auth/logout                               -> {ok:true} + cleared cookie, session deleted
GET    /auth/me                                   -> {user} | 401
POST   /auth/change-password {current,next}       -> {ok:true}   (next >= 10 chars; other sessions revoked)
POST   /auth/accept-invite   {token,password,name?} -> Set-Cookie + {user}
GET    /admin/users                               -> {users:[{id,email,name,role,categories,disabled,createdAt,hasPassword}]}
POST   /admin/users  {email,name,role,categories} -> 201 {user,inviteToken,inviteExpiresAt}
PATCH  /admin/users/:id {name?,categories?,disabled?,role?} -> {user}
POST   /admin/users/:id/reset-invite              -> {inviteToken,inviteExpiresAt}
DELETE /admin/users/:id                           -> {ok:true}
POST   /sync/push {records:[{category,kind,entityId,payload,baseVersion,deleted}]}
       -> {results:[{category,kind,entityId,status:"ok"|"conflict"|"denied",version,server?}]}
GET    /sync/pull?since=N
       -> {records:[{category,kind,entityId,payload,version,seq,deleted,sensitive,updatedAt,updatedBy,createdBy}],cursor}
```

Sync semantics:

- Push accepts ≤ 200 records; each result is independent.
- New record requires `baseVersion: 0` → `version: 1`. Each real write bumps `version` by 1 and takes the next global `seq`.
- `baseVersion` ≠ current version **and** content differs → `conflict` with the current server copy in `server` (`server: null` when the record does not exist yet).
- Identical content (payload + deleted flag) is an idempotent `ok` at the current version — no bump, never a conflict.
- `deleted: true` writes a tombstone; without a payload it keeps the last known payload so pull can deliver it.
- `denied` (wrong category, sensitive record of another coach, invalid category/kind, payload > 512 KiB) returns `version: 0` and never leaks a server copy.
- Pull returns ≤ 1000 records ordered by `seq`; `cursor` advances only over records actually returned, so records hidden by category/sensitivity today are not skipped if access is granted later. Page by re-pulling with `since=cursor`.

## Local development & test

```bash
node test.mjs        # full automated suite against wrangler dev --local + temp D1
wrangler dev --local # manual local run (needs a local D1: apply schema.sql with --local first)
```

`test.mjs` finds wrangler at `../../riwaq-sahara/node_modules/.bin/wrangler` by
default; override with `WRANGLER=/path/to/wrangler`.

## Finance migration on the existing live DB (v12)

The live D1 was created before `finance` existed, so its `records` CHECK
rejects finance rows. Run `migrations/2026-12-23-finance-kind.sql` **once**,
in this order: (1) export a D1 backup, (2) note `SELECT COUNT(*) FROM records`,
(3) execute the migration file (`wrangler d1 execute noun-star-coach-db
--remote --file=migrations/2026-12-23-finance-kind.sql`, or paste it in the
D1 console), (4) verify the row count is unchanged and the `records` SQL
contains `'finance'`, (5) deploy the new Worker, (6) publish client v12.
The old Worker keeps working on the migrated schema, and a v12 phone that
arrives early just queues finance pushes (denied) without losing them.
Fresh installs skip the migration: `schema.sql` already includes finance.

## Deploy (later, after Cloudflare account linking)

1. Ayoub links a free Cloudflare account (`wrangler login`, or a scoped API token via environment — never in the repo).
2. `bash deploy.sh` — creates D1 `noun-star-coach-db`, stops so the printed `database_id` can be pasted into `wrangler.jsonc`.
3. `bash deploy.sh` again — applies `schema.sql` to remote D1 and deploys the Worker.
4. `node scripts/bootstrap-director.mjs <director-email> "<Director Name>"` — prints the first director invite token once.
5. Point the client at the deployed `workers.dev` URL; director accepts the invite in the app and creates coach accounts from there.

Known caveat: the session cookie is cross-site (`eyu8hh.github.io` →
`*.workers.dev`) with `SameSite=None; Secure`, which is the correct setting,
but some browsers (notably Safari) block third-party cookies. Android Chrome
is expected to work; if a browser blocks it, the fix is a custom domain on
the same site or a token-based fallback — a decision for later, not now.
<!-- Workers Builds connected: deploys backend/src/index.js via wrangler. -->
<!-- Repository authorized for Cloudflare Workers Builds. -->
