#!/bin/sh
# Exécuté une seule fois, à la création du volume PostgreSQL.
# Deux rôles : le propriétaire du schéma (migrations) et l'API, limitée aux données.
# Une injection SQL dans l'API ne pourrait ni supprimer ni modifier les tables.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v api_password="$API_DB_PASSWORD" -v owner="$POSTGRES_USER" -v db="$POSTGRES_DB" <<'SQL'
CREATE ROLE devsecops_api LOGIN PASSWORD :'api_password';
GRANT CONNECT ON DATABASE :"db" TO devsecops_api;
GRANT USAGE ON SCHEMA public TO devsecops_api;
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO devsecops_api;
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO devsecops_api;
SQL
