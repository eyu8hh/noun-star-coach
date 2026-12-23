#!/usr/bin/env bash
# Noun Star Coach API — deploy steps (free Cloudflare tier only).
#
# Prerequisites (done by Ayoub, once):
#   1. A free Cloudflare account.
#   2. `wrangler login` on a machine with a browser, OR a scoped API token
#      provided through the environment (never committed to this repo).
#
# This script is intentionally step-by-step and stops when a manual value
# is needed. Run it from the backend/ directory:  bash deploy.sh
set -euo pipefail
cd "$(dirname "$0")"

WRANGLER="${WRANGLER:-wrangler}"
command -v "$WRANGLER" >/dev/null 2>&1 || {
  echo "wrangler not found. Install it (free) or set WRANGLER=/path/to/wrangler" >&2
  exit 1
}

# --- Step 1: create the D1 database (once) ---------------------------------
# If database_id in wrangler.jsonc is still the placeholder, create the DB,
# copy the printed database_id into wrangler.jsonc, then re-run this script.
if grep -q 'REPLACE_WITH_D1_DATABASE_ID' wrangler.jsonc; then
  echo "==> Creating D1 database noun-star-coach-db ..."
  "$WRANGLER" d1 create noun-star-coach-db
  echo
  echo "Copy the database_id printed above into wrangler.jsonc"
  echo "(replace REPLACE_WITH_D1_DATABASE_ID), then re-run: bash deploy.sh"
  exit 0
fi

# --- Step 2: apply the schema to the remote D1 -----------------------------
echo "==> Applying schema.sql to remote D1 ..."
"$WRANGLER" d1 execute noun-star-coach-db --remote --file=schema.sql

# --- Step 3: deploy the Worker ---------------------------------------------
echo "==> Deploying Worker noun-star-coach-api ..."
"$WRANGLER" deploy

echo
echo "Deployed. Note the workers.dev URL printed above; the client needs it."
echo
echo "--- Step 4 (once): create the first director invite -------------------"
echo "  node scripts/bootstrap-director.mjs <director-email> \"<Director Name>\""
echo "The invite token is printed once (valid 7 days). The director accepts"
echo "it in the app and sets their own password. Further coaches are then"
echo "created from inside the app via POST /admin/users."
echo
echo "Verify:  curl https://<your-worker-url>/health"
