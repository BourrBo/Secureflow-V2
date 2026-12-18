#!/usr/bin/env bash
set -euo pipefail

: "${GITHUB_RUN_ID:?Run this provisioning job on a disposable CI runner}"
: "${RUNNER_TEMP:?Run this provisioning job on a disposable CI runner}"
root="$(cd "$(dirname "$0")/../../.." && pwd)"
phases="$root/secureflow/P2-Context-and-Supply-Chain"
phase0="$phases/Phase-0 (Ground Truth and Safety Net)/local"
phase1="$phases/Phase-1 (Supply Chain Evidence Foundation)"
phase2="$phases/Phase-2 (Asset Identity and Graph Storage)"
work="$(mktemp -d "$RUNNER_TEMP/sf-p2-ci.XXXXXXXX")"
project="sf-p2-ci-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT:-1}"
export P2_TEST_DB_CONTAINER="supabase_db_$project"
cli=(npx --yes supabase@2.82.0 --workdir "$work")
"${cli[@]}" init
sed -i -E "s/^project_id = .*/project_id = \"$project\"/; s/5432([0-9])/5483\1/g" "$work/supabase/config.toml"
trap '"${cli[@]}" stop >"$work/shutdown.log" 2>&1 || true' EXIT
"${cli[@]}" start -x analytics,vector,edge-runtime,imgproxy,storage-api,realtime,pg-meta,studio,inbucket >"$work/start.private.log" 2>&1 ||
  { echo "Disposable Supabase provisioning failed"; exit 1; }
umask 077
"${cli[@]}" status -o env >"$work/status.private"
# The pinned CLI writes shell assignments for the local project.
source "$work/status.private"
[[ "$DB_URL" == postgres*://*@127.0.0.1:54832/postgres && "$API_URL" == http://127.0.0.1:54831 ]]
for value in "$ANON_KEY" "$SERVICE_ROLE_KEY" "$DB_URL"; do
  printf '::add-mask::%s\n' "$value"
done
export DATABASE_URL="$DB_URL" SUPABASE_URL="$API_URL" SUPABASE_ANON_KEY="$ANON_KEY"
export INTEGRATIONS_DATABASE_URL="$DB_URL" P2_LOCAL_SUPABASE_SERVICE_ROLE="$SERVICE_ROLE_KEY"
export P2_CLOSURE_SCHEMA=true P2_CONTEXT_ENABLED=true P2_VEX_IMPORT_ENABLED=true

apply_sql() {
  echo "Applying $(basename "$1")"
  docker exec -i "$P2_TEST_DB_CONTAINER" psql -X -q -U postgres -d postgres -v ON_ERROR_STOP=1 < "$1"
}
apply_sql "$phase0/provisional_core.sql"
apply_sql "$phase0/provisional_auxiliary.sql"
cd "$root/backend"
python scripts/migrate_dedup_lifecycle.py
apply_sql "$phase0/target_preflight.sql"
apply_sql "$phase1/migrations/001_supply_chain.sql"
apply_sql "$phase2/migrations/001_graph.sql"
apply_sql "$phase1/migrations/002_openvex_import.sql"
apply_sql "$phase2/migrations/002_live_scope.sql"
apply_sql "$phase1/migrations/003_evidence_lifecycle.sql"
apply_sql "$phase1/migrations/004_vex_publication.sql"
apply_sql "$phase1/migrations/005_scan_coverage.sql"
apply_sql "$phase2/migrations/003_application_root.sql"
apply_sql "$phase1/migrations/006_native_evidence_permissions.sql"
apply_sql "$phase1/migrations/007_publisher_lifecycle.sql"
apply_sql "$phases/Phase-7 (Hardening and Handoff)/fixtures/rls_scope.sql"

archive=trivy_0.73.0_Linux-64bit.tar.gz
curl -fLsS --proto '=https' "https://github.com/aquasecurity/trivy/releases/download/v0.73.0/$archive" -o "$work/$archive"
printf '%s  %s\n' 2edd39da482bb4e9831962487b68f68e3928ec3137794757f54d00383d79547b "$work/$archive" | sha256sum -c -
tar -xzf "$work/$archive" -C "$work" trivy
export PATH="$work:$PATH" TRIVY_CACHE_DIR="$work/trivy-cache"
export P2_LOCAL_TRIVY_IMAGE=alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
docker pull "$P2_LOCAL_TRIVY_IMAGE"
trivy image --download-db-only
export TRIVY_OFFLINE_SCAN=true TRIVY_SKIP_DB_UPDATE=true TRIVY_SKIP_JAVA_DB_UPDATE=true TRIVY_IMAGE_SRC=docker
trivy --version
sha256sum "$TRIVY_CACHE_DIR/db/trivy.db"
python -m pytest tests "$phases" -ra --tb=short --junitxml="$RUNNER_TEMP/p2-live.xml"
