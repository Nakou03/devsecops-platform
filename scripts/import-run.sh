#!/usr/bin/env bash
# Importe dans l'API le résultat d'un ou plusieurs runs GitHub Actions.
#
# Usage : import-run.sh <propriétaire/dépôt> [id-de-run ...]
#
# Sans identifiant, importe le dernier run terminé qui a produit un résultat.
# La CI GitHub ne peut pas joindre une API locale : le pipeline conserve son
# résultat normalisé (artefact `secgate-result`), que ce script récupère puis envoie.
#
# Prérequis : gh connecté (gh auth login), Python 3.11+.
# Variables d'environnement :
#   SECGATE_API_TOKEN  jeton d'envoi du projet (create-token --scope ingest --project ...)
#   DEVSECOPS_API_URL  adresse de l'API (défaut : http://localhost:8000)
set -euo pipefail

PLATFORM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT=secgate-result

usage() { sed -n '2,/^set -euo/p' "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 2; }
die() { echo "import-run.sh : $*" >&2; exit 2; }

[[ $# -ge 1 ]] || usage
REPO="$1"
shift
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "dépôt invalide : $REPO (attendu : propriétaire/dépôt)"
[[ -n "${SECGATE_API_TOKEN:-}" ]] || die "SECGATE_API_TOKEN non définie (jeton d'envoi du projet)"
command -v gh >/dev/null || die "gh (GitHub CLI) introuvable"
API_URL="${DEVSECOPS_API_URL:-http://localhost:8000}"

RUNS=("$@")
if [[ ${#RUNS[@]} -eq 0 ]]; then
  # Un run annulé n'a pas d'artefact : on prend le plus récent qui en a un.
  mapfile -t candidates < <(gh run list -R "$REPO" --status completed --limit 10 \
    --json databaseId,conclusion -q '.[] | select(.conclusion != "cancelled") | .databaseId')
  [[ ${#candidates[@]} -gt 0 ]] || die "aucun run terminé dans $REPO"
  RUNS=("${candidates[0]}")
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

status=0
for run in "${RUNS[@]}"; do
  [[ "$run" =~ ^[0-9]+$ ]] || die "identifiant de run invalide : $run"
  dir="$WORK/$run"
  if ! gh run download "$run" -R "$REPO" -n "$ARTIFACT" -D "$dir" >/dev/null 2>&1; then
    echo "Run $run : pas d'artefact $ARTIFACT (run annulé, expiré, ou scanner en erreur)." >&2
    status=2
    continue
  fi
  printf 'Run %s : ' "$run"
  PYTHONPATH="$PLATFORM_DIR${PYTHONPATH:+:$PYTHONPATH}" \
    python3 -m secgate upload "$dir/secgate.json" --url "$API_URL" || status=2
done
exit "$status"
