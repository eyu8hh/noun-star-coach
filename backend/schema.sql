-- Noun Star Coach API — D1 schema
-- Apply: wrangler d1 execute noun-star-coach-db --remote --file=schema.sql
-- Local: wrangler d1 execute noun-star-coach-db --local  --file=schema.sql
-- Timestamps are epoch milliseconds (INTEGER). API converts to ISO strings.

CREATE TABLE IF NOT EXISTS users (
  id          TEXT PRIMARY KEY,
  email       TEXT NOT NULL UNIQUE,
  name        TEXT NOT NULL DEFAULT '',
  role        TEXT NOT NULL CHECK (role IN ('director', 'coach')),
  pass_hash   TEXT,
  salt        TEXT,
  iterations  INTEGER,
  must_change INTEGER NOT NULL DEFAULT 0 CHECK (must_change IN (0, 1)),
  disabled    INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_categories (
  user_id  TEXT NOT NULL REFERENCES users(id),
  category TEXT NOT NULL CHECK (category IN ('senior', 'U17', 'U15', 'U13', 'U11', 'U9')),
  PRIMARY KEY (user_id, category)
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS invites (
  token_hash TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
);

CREATE TABLE IF NOT EXISTS login_attempts (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  email   TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  ts      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS records (
  category   TEXT NOT NULL CHECK (category IN ('senior', 'U17', 'U15', 'U13', 'U11', 'U9')),
  kind       TEXT NOT NULL CHECK (kind IN ('team', 'player', 'match', 'session', 'exercise', 'bagform', 'finance')),
  entity_id  TEXT NOT NULL,
  payload    TEXT NOT NULL DEFAULT '{}',
  version    INTEGER NOT NULL,
  seq        INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL,
  created_by TEXT NOT NULL,
  deleted    INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
  sensitive  INTEGER NOT NULL DEFAULT 0 CHECK (sensitive IN (0, 1)),
  PRIMARY KEY (category, kind, entity_id)
);

CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value INTEGER NOT NULL
);

INSERT OR IGNORE INTO meta (key, value) VALUES ('seq', 0);

CREATE INDEX IF NOT EXISTS idx_user_categories_user ON user_categories (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user        ON sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires     ON sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_invites_user         ON invites (user_id);
CREATE INDEX IF NOT EXISTS idx_login_attempts_key   ON login_attempts (email, ip_hash, ts);
CREATE INDEX IF NOT EXISTS idx_records_seq          ON records (seq);
CREATE INDEX IF NOT EXISTS idx_records_category_seq ON records (category, seq);
