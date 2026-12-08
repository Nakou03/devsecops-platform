# Plateforme DevSecOps

Contrôles de sécurité automatisés à chaque push et pull request : analyse du code
(SAST), des dépendances (SCA), des secrets, de l'infrastructure as code (IaC) et
des images Docker. Les résultats de
tous les scanners sont **normalisés dans un modèle commun**, puis une **politique
versionnée** décide si le pipeline passe, avertit ou échoue.

> **Pour utiliser la plateforme sur vos dépôts : [guide d'utilisation](docs/guide-utilisateur.md).**
>
> Projet HUB Epitech. Pour la soutenance : [scénario de démonstration](docs/demo.md)
> et [rapport de tests](docs/test-report.md) (détections, faux positifs étudiés, blocages).

## Fonctionnement

```mermaid
flowchart LR
    A[push / pull request] --> B[Workflow réutilisable]
    B --> S1[SAST<br/>Semgrep]
    B --> S2[SCA<br/>Trivy fs]
    B --> S3[Secrets<br/>Gitleaks]
    B --> S5[IaC<br/>Checkov]
    B --> S4[Image<br/>build + Trivy]
    S1 & S2 & S3 & S5 & S4 -->|rapports JSON| G[secgate<br/>normalisation + politique]
    S1 & S2 & S3 & S5 & S4 -->|SARIF| T[Onglet Security GitHub]
    G -->|succès / avertissement / échec| D[Statut du pipeline<br/>+ résumé + annotations]
    G -->|secgate.json| F[API FastAPI] --> P[(PostgreSQL)]
    W[Tableau de bord React] -->|lecture| F
```

- Les **5 scanners tournent en parallèle**, dans des conteneurs épinglés par digest.
- **secgate** (Python, aucune dépendance externe) convertit chaque rapport en
  constats normalisés (outil, catégorie, règle, sévérité, fichier, ligne, paquet,
  CVE, CWE, empreinte), applique la politique et les exceptions, puis rend la décision.
- Le pipeline affiche un résumé, annote le code en ligne et conserve le résultat
  normalisé (`secgate.json`).
- Chaque image analysée a aussi son **SBOM CycloneDX** (artefact `sbom`) :
  l'inventaire de ses composants, pour savoir en quelques secondes si une image
  est touchée par une nouvelle CVE.
- L'**API** enregistre chaque `secgate.json` et compare les scans par empreinte :
  constats **nouveaux**, **corrigés** et **persistants**, ancienneté de chaque
  constat, évolution par branche. Voir [docs/api.md](docs/api.md).
- Le **tableau de bord** montre l'état des projets, leur évolution et ce que chaque
  PR corrige ou introduit. Voir [docs/dashboard.md](docs/dashboard.md).

## Démarrage rapide en local

Prérequis : Docker, Python 3.11 ou plus récent, Git.

```bash
scripts/scan.sh all ../demo-vulnerable-app /tmp/rapports
```

La commande lance exactement les mêmes analyses que la CI, puis affiche la décision.
Code de sortie : `0` succès ou avertissement, `1` échec, `2` erreur.
Un scanner seul : `scripts/scan.sh sast|sca|secrets|iac|image <source> [rapports]`.

## API et historique

```bash
scripts/init-env.sh                 # .env avec des mots de passe aléatoires (une fois)
docker compose up -d --build        # PostgreSQL, migrations, API (:8000), tableau de bord (:8080)

# Jeton d'envoi pour un projet (affiché une seule fois)
docker compose exec api python -m app.admin create-token \
  --scope ingest --project Nakou03/devsecops-demo-app --label local

export DEVSECOPS_API_URL=http://localhost:8000 SECGATE_API_TOKEN=dso_...
scripts/scan.sh all ../demo-vulnerable-app /tmp/rapports   # analyse, décision, puis envoi
```

Avec `DEVSECOPS_API_URL` définie, `scan.sh all` envoie le résultat à l'API, même
quand la porte échoue. La CI GitHub ne peut pas joindre une API locale : son
résultat normalisé (artefact `secgate-result`) s'importe avec
`scripts/import-run.sh propriétaire/dépôt [id-de-run ...]` (dernier run par défaut).
La documentation interactive
est sur http://localhost:8000/docs (activée par `init-env.sh`, désactivée par défaut).

Le tableau de bord est sur http://127.0.0.1:8080, avec un jeton de lecture :
`docker compose exec api python -m app.admin create-token --scope read --label dashboard`.

## Intégrer un dépôt

Ajouter `.github/workflows/security.yml` :

```yaml
name: security
on:
  push:
    branches: [main]
  pull_request:
permissions: {}
jobs:
  devsecops:
    uses: Nakou03/devsecops-platform/.github/workflows/security-scan.yml@v1.0.0
    permissions:
      contents: read
      security-events: write
      actions: read
    with:
      platform-ref: v1.0.0
```

| Entrée | Défaut | Rôle |
|---|---|---|
| `platform-ref` | `main` | version de la plateforme, la même que dans `uses:` (un tag comme `v1.0.0` de préférence) |
| `scan-image` | `true` | construire et analyser les images Docker |
| `images` | vide | plusieurs images, une par ligne : `Dockerfile [contexte]` (contexte par défaut : dossier du Dockerfile) |
| `dockerfile` / `docker-context` | `Dockerfile` / `.` | une seule image, si `images` est vide |
| `upload-sarif` | `true` | publier dans l'onglet Security (gratuit sur un dépôt public) |

Sortie `decision` : `pass`, `warn` ou `fail`.

Plusieurs images, par exemple une API et un front :

```yaml
    with:
      platform-ref: v1.0.0
      images: |
        backend/Dockerfile
        frontend/Dockerfile
        tools/Dockerfile.worker tools
```

Les images sont construites et analysées l'une après l'autre dans le job `image`.
Un Dockerfile listé mais absent fait échouer l'analyse : une faute de frappe ne
désactive pas le contrôle en silence. Chaque constat indique son Dockerfile
(résumé, tableau de bord), et l'onglet Security place les alertes sur ce fichier.

## Politique de sécurité

La politique par défaut est dans [`config/policy.toml`](config/policy.toml). Un
dépôt peut la remplacer par `.devsecops/policy.toml`.

| Règle | Action | Condition |
|---|---|---|
| `block-secrets` | bloque | tout secret détecté |
| `block-critical-fixable` | bloque | CVE critique dans une dépendance ou l'image **avec correctif disponible** |
| `block-sast-high-confidence` | bloque | faille de code HIGH détectée avec une confiance HIGH |
| `block-iac-high` | bloque | configuration HIGH : accès public, réseau ouvert, conteneur privilégié |
| `warn-high` | avertit | toute sévérité HIGH ou CRITICAL restante |
| `warn-iac` | avertit | mauvaise configuration d'infrastructure |

Si plusieurs règles correspondent, la plus stricte l'emporte. Ne bloquer que les
CVE critiques **corrigeables** évite de bloquer une équipe qui ne peut rien faire.
Le risque résiduel reste visible en avertissement.

### Exceptions

Un risque accepté se déclare dans `.devsecops/exceptions.toml` du dépôt analysé :

```toml
[[exceptions]]
rule_id = "CVE-2020-14343"   # ou fingerprint = "..." (voir secgate.json)
package = "PyYAML"
justification = "yaml.load n'est jamais appelé sur une entrée externe"
owner = "sacha.taupin"
expires = 2026-12-31
```

La justification, le responsable et la date d'expiration sont **obligatoires**, avec
au maximum 90 jours. Une exception expirée n'est plus appliquée et le pipeline le
signale. Les exceptions appliquées apparaissent dans le résumé.

## Normalisation des sévérités

| Outil | Sévérité d'origine | Sévérité interne |
|---|---|---|
| Semgrep | ERROR / WARNING / INFO | HIGH / MEDIUM / LOW |
| Trivy | CRITICAL … LOW | identique, sauf UNKNOWN → MEDIUM (prudence) |
| Gitleaks | aucune | CRITICAL (un secret exposé est exploitable immédiatement) |
| Checkov | aucune en open source | table [`config/checkov-severity.toml`](config/checkov-severity.toml), LOW par défaut |

Les règles Semgrep portant sur Dockerfile, Terraform ou Kubernetes sont classées
`iac`, pas `sast`.

## Structure

```
secgate/            moteur : modèle, parseurs, politique, restitution, envoi, CLI
  parsers/          un module par scanner (semgrep, trivy, gitleaks, checkov)
config/             politique par défaut, sévérités Checkov, configuration Gitleaks
rules/semgrep/      règles Semgrep maison et leurs tests (semgrep --test)
scripts/scan.sh     lancement des scanners, identique en CI et en local
scripts/import-run.sh  import d'un run GitHub dans l'API
backend/            API FastAPI : modèle SQL, migrations Alembic, tests sur PostgreSQL
frontend/           tableau de bord React (Vite, TypeScript), servi par nginx
deploy/postgres/    initialisation de la base (rôle de l'API à droits restreints)
compose.yaml        plateforme complète en local
tests/              tests pytest sur de vrais rapports de scanners
.github/workflows/  workflow réutilisable, CI de la plateforme, auto-analyse
docs/               architecture, API, tableau de bord, maintenance, démo, rapport de tests
```

## Qualité

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest --cov=secgate      # 102 tests, couverture ~97 %
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

L'API se teste sur un vrai PostgreSQL (voir `backend/tests/conftest.py`) : 46 tests,
couverture ~98 %. Ils utilisent le vrai secgate pour produire les rapports : si le
format de sortie change sans que l'API suive, les tests échouent.

Le tableau de bord a 28 tests (Vitest), le lint et la vérification des types : voir
[docs/dashboard.md](docs/dashboard.md#qualité).

La CI de la plateforme exécute aussi les tests des règles Semgrep et shellcheck.
La plateforme s'analyse elle-même avec son propre workflow (`self-scan.yml`), y
compris les images de l'API et du tableau de bord.

Les résultats mesurés sur la démo, les faux positifs étudiés et les cas fail-closed
sont dans le [rapport de tests](docs/test-report.md).

Voir [docs/architecture.md](docs/architecture.md) pour les choix techniques et
[docs/maintenance.md](docs/maintenance.md) pour mettre à jour les versions épinglées,
[docs/api.md](docs/api.md) pour l'API, [docs/dashboard.md](docs/dashboard.md) pour le tableau de bord.
