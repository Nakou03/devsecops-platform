#!/usr/bin/env bash
# Crée .env avec des mots de passe aléatoires pour Docker Compose.
# Ne remplace jamais un .env existant (les données du volume en dépendent).
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -e .env ]]; then
  echo ".env existe déjà : rien à faire." >&2
  exit 0
fi
umask 077
{
  echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
  echo "API_DB_PASSWORD=$(openssl rand -hex 24)"
  echo "DEVSECOPS_CORS_ORIGINS=[\"http://localhost:5173\"]"
  echo "DEVSECOPS_ENABLE_DOCS=true"
} > .env
echo ".env créé (lisible par vous seul)." >&2
