-- Noun Star Coach — migration: allow kind='finance' in records (client v12).
--
-- WHY: the live D1 database was created with the old CHECK constraint
-- (kind IN team/player/match/session/exercise/bagform). SQLite cannot alter
-- a CHECK constraint, so the table is rebuilt with the widened constraint
-- and every row is copied across. No row is changed or dropped.
--
-- SAFE ORDER (coordinator):
--   1. Export a D1 backup first (wrangler d1 export noun-star-coach-db
--      --remote --output=backup-before-finance.sql) and keep it.
--   2. Note the row count: SELECT COUNT(*) FROM records;
--   3. Run this file ONCE:
--        wrangler d1 execute noun-star-coach-db --remote \
--          --file=migrations/2026-12-23-finance-kind.sql
--      (or paste it into the Cloudflare D1 console query editor)
--   4. Verify: SELECT COUNT(*) FROM records;  -- same count as step 2
--              SELECT sql FROM sqlite_master WHERE name = 'records';
--              -- must contain 'finance' in the kind CHECK
--   5. Only then deploy the new Worker code, then publish client v12.
--      The old Worker keeps working on the migrated schema (the widened
--      CHECK accepts everything it accepted before), so there is no
--      downtime window. If client v12 reached a phone before steps 3-5,
--      finance pushes are simply denied by the old Worker and stay queued
--      on the device — nothing is lost.
--
-- Fresh installs do NOT need this file: schema.sql already includes finance.
-- Re-running this file after a successful run rebuilds the table again
-- with the same definition and copies all rows — harmless, but pointless.
-- Do not interrupt it mid-run; if it is interrupted after DROP TABLE and
-- before RENAME, finish manually with:
--   ALTER TABLE records_finance_migration RENAME TO records;
-- then re-create the two indexes at the bottom of this file.

CREATE TABLE IF NOT EXISTS records_finance_migration (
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

INSERT OR REPLACE INTO records_finance_migration
  (category, kind, entity_id, payload, version, seq, updated_at, updated_by, created_by, deleted, sensitive)
SELECT
  category, kind, entity_id, payload, version, seq, updated_at, updated_by, created_by, deleted, sensitive
FROM records;

DROP TABLE records;

ALTER TABLE records_finance_migration RENAME TO records;

CREATE INDEX IF NOT EXISTS idx_records_seq          ON records (seq);
CREATE INDEX IF NOT EXISTS idx_records_category_seq ON records (category, seq);
