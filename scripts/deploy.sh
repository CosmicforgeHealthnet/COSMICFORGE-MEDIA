#!/usr/bin/env bash
# Deploy a committed revision of CF Media to the VPS.
# Usage: scripts/deploy.sh <vps_host> <domain> [git_ref=HEAD]
# Needs on first run: a local file deploy/.env.prod (never committed) with R2_* values.
# Server-side secrets (POSTGRES_PASSWORD, ADMIN_API_KEY, SIGNING_SECRET) are generated on the VPS once and kept.
set -euo pipefail
HOST="${1:?vps host}"; DOMAIN="${2:?domain}"; REF="${3:-HEAD}"
USER_="${VPS_USER:-root}"; PORT="${APP_HOST_PORT:-18200}"; DIR=/opt/cosmicforge-media
cd "$(git rev-parse --show-toplevel)"
[[ -z "$(git status --porcelain)" ]] || { echo "Refusing: uncommitted changes." >&2; exit 1; }
SHA=$(git rev-parse "$REF")
SSH=(ssh -o BatchMode=yes "$USER_@$HOST")

echo "Deploying $SHA to $HOST:$DIR ($DOMAIN, port $PORT)"
"${SSH[@]}" "mkdir -p $DIR/app && find $DIR/app -mindepth 1 -delete"
git archive "$SHA" | "${SSH[@]}" "tar -x -C $DIR/app"
"${SSH[@]}" "cp $DIR/app/deploy/compose/docker-compose.prod.yml $DIR/app/docker-compose.prod.yml && echo $SHA > $DIR/REVISION"

# .env: create once on the server; R2 values come from local deploy/.env.prod.
if ! "${SSH[@]}" "test -f $DIR/.env"; then
  [[ -f deploy/.env.prod ]] || { echo "Missing deploy/.env.prod with R2_* values" >&2; exit 1; }
  "${SSH[@]}" "umask 077; cat > $DIR/.env" < <(
    grep -E '^R2_' deploy/.env.prod
    echo "PUBLIC_BASE_URL=https://$DOMAIN"
    echo "MAX_UPLOAD_MB=100"
    echo "RATE_LIMIT_PER_MIN=600"
    echo "APP_HOST_PORT=$PORT"
  )
  "${SSH[@]}" "umask 077; cd $DIR && {
    echo POSTGRES_PASSWORD=\$(openssl rand -hex 24)
    echo ADMIN_API_KEY=\$(openssl rand -hex 24)
    echo SIGNING_SECRET=\$(openssl rand -base64 48 | tr -d '/+=\n')
  } >> .env && chmod 600 .env"
  echo "Created $DIR/.env (secrets generated on server)."
fi
"${SSH[@]}" "ln -sf $DIR/.env $DIR/app/.env && cd $DIR/app && docker compose -p cfmedia --env-file .env -f docker-compose.prod.yml \$( [ -f $DIR/docker-compose.override.yml ] && echo -f $DIR/docker-compose.override.yml ) up -d --build 2>&1 | tail -5"

echo -n "Waiting for health"
for i in $(seq 40); do
  if "${SSH[@]}" "curl -sf http://127.0.0.1:$PORT/health >/dev/null"; then echo " ok"; exit 0; fi
  echo -n "."; sleep 3
done
echo " FAILED"; "${SSH[@]}" "docker logs --tail 40 cfmedia-app" >&2; exit 1
