#!/usr/bin/env bash
# Runs KarryGo's REAL Go mediaclient against a running CF Media with KARRYGO_COMPAT_ENABLED=true.
# Usage: KARRYGO_DIR=../karrygo MEDIA_BASE=http://localhost:8090 TOK_DISPATCH=... TOK_TAXI=... test/contract/karrygo/run.sh
set -euo pipefail
: "${KARRYGO_DIR:?path to KarryGo checkout}" "${MEDIA_BASE:?}" "${TOK_DISPATCH:?}" "${TOK_TAXI:?}"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cp "$(dirname "$0")/mediaclient_test.go" "$work/"
cat > "$work/go.mod" <<MOD
module gocontract
go 1.26.3
require cosmicforge/logistics/shared/go v0.0.0
replace cosmicforge/logistics/shared/go => $(cd "$KARRYGO_DIR" && pwd)/shared/go
MOD
(cd "$work" && GOFLAGS=-mod=mod go mod tidy >/dev/null && go test -count=1 -v ./...)

# Private API: fleet-partner's real client, injected with -overlay (nothing is written into the KarryGo checkout).
if [[ -n "${FLEET_SECRET:-}" ]]; then
  f="$(cd "$KARRYGO_DIR" && pwd)/services/fleet-partner-service"
  cp "$(dirname "$0")/fleet_private_contract_test.go.txt" "$work/zz.go"
  echo "{\"Replace\":{\"$f/internal/platformclients/zz_cfmedia_contract_test.go\":\"$work/zz.go\"}}" > "$work/overlay.json"
  (cd "$f" && CFMEDIA_BASE="$MEDIA_BASE" CFMEDIA_FLEET_SECRET="$FLEET_SECRET" go test -overlay "$work/overlay.json" -count=1 -run TestCFMediaPrivateContract -v ./internal/platformclients/)
fi
