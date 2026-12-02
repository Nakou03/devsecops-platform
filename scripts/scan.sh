#!/usr/bin/env bash
# Lance les scanners de la plateforme DevSecOps, à l'identique en CI et en local.
#
# Usage : scan.sh <commande> <dossier-source> [dossier-rapports]
#
# Commandes :
#   sast      Semgrep (règles p/default + règles de la plateforme)
#   sca       Trivy sur les dépendances du dépôt
#   secrets   Gitleaks sur l'historique Git (ou le dossier s'il n'est pas un dépôt)
#   iac       Checkov (Terraform, Kubernetes, Helm, Dockerfile, CloudFormation, workflows)
#   image     construit l'image Docker puis l'analyse avec Trivy
#   evaluate  normalise les rapports présents et applique la politique (secgate)
#   upload    envoie secgate.json à l'API (DEVSECOPS_API_URL, SECGATE_API_TOKEN)
#   all       tout ce qui précède, dans l'ordre (upload seulement si DEVSECOPS_API_URL est définie)
#
# Variables d'environnement (toutes optionnelles) :
#   IMAGE_DOCKERFILE   Dockerfile relatif à la source       (défaut : Dockerfile)
#   IMAGE_CONTEXT      contexte de build relatif à la source (défaut : .)
#   SCAN_IMAGE         false pour sauter l'analyse d'image   (défaut : true si un Dockerfile existe)
#   GITLEAKS_LOG_OPTS  plage de commits, ex. "abc123..def456" (défaut : tout l'historique)
#   SECGATE_ARGS       arguments supplémentaires pour secgate evaluate
#   TRIVY_CACHE_DIR    cache de la base de vulnérabilités Trivy
#   DEVSECOPS_API_URL  adresse de l'API, ex. http://localhost:8000
#   SECGATE_API_TOKEN  jeton d'envoi du projet (devsecops-admin create-token)
#
# Politique : <source>/.devsecops/policy.toml si présent, sinon config/policy.toml.
# Exceptions : <source>/.devsecops/exceptions.toml si présent.
set -euo pipefail

# Images épinglées par version ET par digest : un tag peut être déplacé par
# quiconque contrôle le registre, un digest non. Mise à jour : docs/maintenance.md
SEMGREP_IMAGE="semgrep/semgrep:1.185.0@sha256:67518c174185a2043fdbed16c70631b79209499b3671178e7194379b48295a0d"
TRIVY_IMAGE="aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
CHECKOV_IMAGE="bridgecrew/checkov:3.4.5@sha256:122602cf32cc72286155d39f1f234b7b594818f7b8d7fdf490701620e521368b"
GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"

PLATFORM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() { sed -n '2,/^set -euo/p' "$0" | grep '^#' | sed 's/^# \{0,1\}//'; exit 2; }
log() { printf '\033[1;34m==> %s\033[0m\n' "$*" >&2; }

[[ $# -ge 2 ]] || usage
COMMAND="$1"
SRC="$(cd "$2" && pwd)"
OUT="${3:-$SRC/../devsecops-reports}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/devsecops/trivy}"
mkdir -p "$TRIVY_CACHE_DIR"

# Les conteneurs tournent avec l'utilisateur courant : rapports non possédés par
# root, et Git ne refuse pas le dépôt monté (« dubious ownership »).
USER_ARGS=(--user "$(id -u):$(id -g)" -e HOME=/tmp)

run_sast() {
  log "SAST : Semgrep"
  docker run --rm "${USER_ARGS[@]}" \
    -v "$SRC:/src:ro" -v "$PLATFORM_DIR/rules/semgrep:/rules:ro" -v "$OUT:/reports" -w /src \
    "$SEMGREP_IMAGE" \
    semgrep scan --metrics=off --disable-version-check --quiet \
      --config p/default --config /rules \
      --json-output=/reports/semgrep.json --sarif-output=/reports/semgrep.sarif . >&2
}

trivy() {
  docker run --rm "${USER_ARGS[@]}" -v "$TRIVY_CACHE_DIR:/cache" -v "$OUT:/reports" "$@"
}

run_sca() {
  log "SCA : Trivy (dépendances)"
  trivy -v "$SRC:/src:ro" "$TRIVY_IMAGE" \
    fs --cache-dir /cache --scanners vuln --skip-dirs "**/.venv" --quiet --format json --output /reports/trivy-fs.json /src
  trivy "$TRIVY_IMAGE" convert --format sarif --output /reports/trivy-fs.sarif /reports/trivy-fs.json
}

run_secrets() {
  log "Secrets : Gitleaks"
  local mode=(dir /src) range=()
  if git -C "$SRC" rev-parse --git-dir >/dev/null 2>&1; then
    mode=(git /src)
    [[ -n "${GITLEAKS_LOG_OPTS:-}" ]] && range=(--log-opts "$GITLEAKS_LOG_OPTS")
  fi
  local fmt
  for fmt in json sarif; do
    docker run --rm "${USER_ARGS[@]}" \
      -v "$SRC:/src:ro" -v "$PLATFORM_DIR/config:/cfg:ro" -v "$OUT:/reports" -w /src \
      "$GITLEAKS_IMAGE" "${mode[@]}" "${range[@]}" \
        --config /cfg/gitleaks.toml --redact --no-banner --log-level warn --exit-code 0 \
        --report-format "$fmt" --report-path "/reports/gitleaks.$fmt"
  done
}

run_iac() {
  log "IaC : Checkov"
  # Les secrets relèvent de Gitleaks et les dépendances de Trivy : Checkov se
  # limite aux fichiers de configuration. --skip-download : aucun appel à
  # l'API Prisma Cloud, résultat identique hors ligne.
  docker run --rm "${USER_ARGS[@]}" -v "$SRC:/src:ro" -v "$OUT:/reports" -w /src \
    "$CHECKOV_IMAGE" \
      -d . --quiet --compact --soft-fail --skip-download \
      --framework terraform,cloudformation,kubernetes,helm,kustomize,dockerfile,github_actions \
      -o json -o sarif --output-file-path /reports >/dev/null
  mv "$OUT/results_json.json" "$OUT/checkov.json"
  mv "$OUT/results_sarif.sarif" "$OUT/checkov.sarif"
}

run_image() {
  local dockerfile="${IMAGE_DOCKERFILE:-Dockerfile}" context="${IMAGE_CONTEXT:-.}"
  if [[ "${SCAN_IMAGE:-auto}" == false || ! -f "$SRC/$dockerfile" ]]; then
    log "Image : ignorée (pas de $dockerfile ou SCAN_IMAGE=false)"
    rm -f "$OUT/trivy-image.json" "$OUT/trivy-image.sarif"
    return 0
  fi
  local tag="devsecops-scan-target:local"
  log "Image : build de $dockerfile"
  docker build --quiet --pull -t "$tag" -f "$SRC/$dockerfile" "$SRC/$context" >/dev/null
  docker save "$tag" -o "$OUT/image.tar"
  log "Image : Trivy"
  trivy "$TRIVY_IMAGE" image --cache-dir /cache --input /reports/image.tar --scanners vuln \
    --quiet --format json --output /reports/trivy-image.json
  rm -f "$OUT/image.tar"
  trivy "$TRIVY_IMAGE" convert --format sarif --output /reports/trivy-image.sarif /reports/trivy-image.json
}

run_evaluate() {
  log "Décision : secgate"
  local reports=() name policy="$PLATFORM_DIR/config/policy.toml"
  for name in semgrep trivy-fs trivy-image gitleaks checkov; do
    [[ -f "$OUT/$name.json" ]] && reports+=(-r "$OUT/$name.json")
  done
  [[ ${#reports[@]} -gt 0 ]] || { echo "Aucun rapport dans $OUT" >&2; exit 2; }
  [[ -f "$SRC/.devsecops/policy.toml" ]] && policy="$SRC/.devsecops/policy.toml"
  # shellcheck disable=SC2086 # SECGATE_ARGS est volontairement découpé en mots
  PYTHONPATH="$PLATFORM_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m secgate evaluate \
    "${reports[@]}" --source-root "$SRC" --policy "$policy" \
    --exceptions "$SRC/.devsecops/exceptions.toml" \
    --output-json "$OUT/secgate.json" ${SECGATE_ARGS:-}
}

run_upload() {
  log "Envoi à l'API : ${DEVSECOPS_API_URL:?DEVSECOPS_API_URL non définie}"
  PYTHONPATH="$PLATFORM_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m secgate upload \
    "$OUT/secgate.json" --url "$DEVSECOPS_API_URL" --source-root "$SRC"
}

run_all() {
  run_sast; run_sca; run_secrets; run_iac; run_image
  local status=0
  run_evaluate || status=$?
  # L'historique est enregistré même (surtout) quand la porte échoue. Un échec
  # d'envoi est signalé sans changer la décision.
  if [[ -n "${DEVSECOPS_API_URL:-}" && $status -le 1 ]]; then
    run_upload || echo "Avertissement : envoi à l'API impossible, décision inchangée." >&2
  fi
  return "$status"
}

case "$COMMAND" in
  sast) run_sast ;;
  sca) run_sca ;;
  secrets) run_secrets ;;
  iac) run_iac ;;
  image) run_image ;;
  evaluate) run_evaluate ;;
  upload) run_upload ;;
  all) run_all ;;
  *) usage ;;
esac
