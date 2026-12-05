#!/usr/bin/env bash
set -euo pipefail

# Run from the repository root. Never replace an operator's existing config.
export SOLOID_COMMIT="${SOLOID_COMMIT:-$(git rev-parse HEAD)}"
# A unique project owns its disposable volume; never run down -v on operator state.
project="soloid-smoke-$$-$RANDOM"
export SOLOID_IMAGE="soloid-smoke:$project"
compose() { docker compose -p "$project" -f deploy/compose.yaml "$@"; }
if [[ -e deploy/config/config.json ]]; then
  echo 'Refusing to replace deploy/config/config.json' >&2
  exit 1
fi
mkdir -p deploy/config
cleanup() {
  compose logs --no-color || true
  compose down --volumes || true
  rm -f deploy/config/config.json
}
trap cleanup EXIT
go run ./scripts/fixture-config > deploy/config/config.json
# Disposable fixture only: the non-root container needs read access.
chmod 644 deploy/config/config.json
compose up --build -d --wait --wait-timeout 120
curl -fsS http://localhost:3000/.well-known/openid-configuration | jq -e '.issuer == "http://localhost:3000" and .code_challenge_methods_supported == ["S256"]'
curl -fsS http://localhost:3000/jwks.json | jq -e '(.keys | length) == 1 and .keys[0].kty == "RSA" and .keys[0].d == null'
curl -fsS http://localhost:3000/app.css > /dev/null
page=$(curl -fsS http://localhost:3000/)
[[ "$page" == *"href=\"https://github.com/st3fan/SoloID/commit/$SOLOID_COMMIT\""* ]]
[[ "$page" == *">${SOLOID_COMMIT:0:7}</a>"* ]]
if [[ -n "${SOLOID_VERSION:-}" ]]; then
  [[ "$page" == *"href=\"https://github.com/st3fan/SoloID/releases/tag/$SOLOID_VERSION\""* ]]
else
  [[ "$page" != *'/releases/tag/'* ]]
fi
compose exec -T soloid /soloid check --config /config/config.json
container=$(compose ps -q soloid)
docker inspect "$container" | jq -e '.[0].Config.User == "65532:65532" and .[0].HostConfig.ReadonlyRootfs and ([.[0].Mounts[] | select(.Destination == "/data" and .Type == "volume" and .RW)] | length) == 1' >/dev/null
# Inspect metadata without a root helper container or printing private key data.
docker cp "$container:/data" - | tar --numeric-owner -tvf - | awk '
  $6 == "data/" { dir = ($1 == "drwx------" && $2 == "65532/65532") }
  $6 == "data/keys.json" { key = ($1 == "-rw-------" && $2 == "65532/65532") }
  END { exit !(dir && key) }
'
key_digest() { docker cp "$(compose ps -q soloid):/data/keys.json" - | tar -xOf - | sha256sum; }
before=$(key_digest)
jwks=$(curl -fsS http://localhost:3000/jwks.json)
compose down
compose up -d --wait --wait-timeout 120
[[ "$before" == "$(key_digest)" ]]
[[ "$jwks" == "$(curl -fsS http://localhost:3000/jwks.json)" ]]
compose exec -T soloid /soloid check --config /config/config.json
echo 'Compose smoke test passed: non-root owner-only state, read-only root, restart durability, discovery, public JWKS, CSS, build identity, CLI'
