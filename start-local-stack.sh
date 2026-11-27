#!/usr/bin/env bash
# start-local-stack.sh: starts only what the credential POCs need
# (db, vault, identity, credential-schema, credential, oid4vc-service).
# Safe to re-run: after a restart it just unseals vault and starts the services.
#
# First time, build the local images:
#   docker build -t sunbird-rc-identity:local          services/identity-service
#   docker build -t sunbird-rc-credential-schema:local services/credential-schema
#   docker build -t sunbird-rc-credential:local        services/credentials-service
#   docker build -t sunbird-rc-oid4vc-service:local    services/oid4vc-service
#
# Usage: bash start-local-stack.sh      Stop: docker compose --profile oid4vc stop
set -euo pipefail
cd "$(dirname "$0")"

[[ -f .env ]] || { cp .env.poc .env; echo "[INFO]  .env created from .env.poc"; }

docker compose up -d db
echo "[INFO]  Waiting for postgres..."
until docker compose exec -T db pg_isready -U postgres >/dev/null 2>&1; do sleep 2; done

# vault init/unseal, per-service databases, identity -> credential-schema -> credential
SKIP_REGISTRY=1 bash enable-v2.sh

docker compose --profile oid4vc up -d oid4vc-service
echo "[INFO]  Waiting for oid4vc-service..."
for i in $(seq 1 40); do
  curl -sf http://localhost:3400/health >/dev/null && break
  [[ $i -eq 40 ]] && { echo "[ERROR] oid4vc-service did not come up: docker compose logs oid4vc-service"; exit 1; }
  sleep 3
done

echo ""
echo "Stack up: identity :3332  credential-schema :3333  credential :3000  oid4vc :3400"
echo "  credential-ui:   cd ../poc-sunbird-rc/credential-ui  && node serve.mjs   -> http://localhost:5050"
echo "  gestao-escolar:  cd ../poc-sunbird-rc/gestao-escolar && node server.mjs  -> http://localhost:5070"
