#!/usr/bin/env bash
# Copies KarryGo media-file-service rows into CF Media's `karrygo` schema (identical tables, same IDs).
# Run on the VPS as root. Source is read-only (pg_dump). Target tables must be empty (refuses otherwise).
# Usage: scripts/karrygo-db-copy.sh <public_base_url e.g. https://media.cosmicforgegroup.cloud/api/v1/media-files> <r2_bucket>
set -euo pipefail
BASE="${1:?public base url}"; BUCKET="${2:?r2 bucket}"
SRC=karrygo-media-file-db; DST=cfmedia-postgres
TABLES=(media_assets media_legacy_asset_events media_legacy_adoptions media_objects media_object_secondary_bindings
  media_upload_authorizations media_object_history media_audit_records media_deletion_requests media_outbox
  media_admin_case_policy_heads media_admin_case_grants media_admin_case_redemptions media_admin_case_revocations)
dst_psql() { docker exec -i "$DST" psql -U cfmedia -d cfmedia -v ON_ERROR_STOP=1 -At "$@"; }

existing=$(dst_psql -c "select coalesce(sum(n),0) from (select count(*) n from karrygo.media_assets union all select count(*) from karrygo.media_objects) t")
[[ "$existing" == "0" ]] || { echo "Refusing: karrygo.media_assets/media_objects already contain $existing rows" >&2; exit 1; }

args=(); for t in "${TABLES[@]}"; do args+=(-t "public.$t"); done
# shellcheck disable=SC2016
docker exec "$SRC" sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --data-only --no-owner --no-privileges --disable-triggers "$@"' _ "${args[@]}" \
  | sed -E 's/^(COPY|ALTER TABLE|ALTER TABLE ONLY) public\./\1 karrygo./; s/^SELECT pg_catalog\.setval\('"'"'public\./SELECT pg_catalog.setval('"'"'karrygo./' \
  | sed -E "s/^SELECT pg_catalog.set_config\('search_path', '', false\);/SELECT pg_catalog.set_config('search_path', 'karrygo', false);/" \
  | dst_psql >/dev/null

dst_psql <<SQL
BEGIN;
UPDATE karrygo.media_assets  SET storage_bucket = '$BUCKET' WHERE storage_bucket <> '$BUCKET';
UPDATE karrygo.media_objects SET storage_bucket = '$BUCKET' WHERE storage_bucket <> '$BUCKET';
-- Profile-photo links pointed at Firebase; they now go through CF Media's public download route.
UPDATE karrygo.media_assets SET public_url = '$BASE/' || id::text || '/download'
  WHERE purpose = 'profile_photo' AND deleted_at IS NULL;
COMMIT;
SQL
echo "Row counts (source -> target):"
for t in "${TABLES[@]}"; do
  s=$(docker exec "$SRC" sh -c "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -At -c 'select count(*) from public.$t'")
  d=$(dst_psql -c "select count(*) from karrygo.$t")
  printf '  %-34s %6s -> %6s %s\n' "$t" "$s" "$d" "$([[ "$s" == "$d" ]] && echo OK || echo MISMATCH)"
done
