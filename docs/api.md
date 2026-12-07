# API de la plateforme

L'API enregistre les résultats de secgate (`secgate.json`) et répond à trois
questions que le pipeline seul ne permet pas : **qu'est-ce qui a changé** depuis le
dernier scan, **depuis quand** un problème existe, et **comment évolue** un projet.

## Architecture

```mermaid
flowchart LR
    CI[CI / scan.sh] -->|POST secgate.json<br/>jeton ingest| API[API FastAPI]
    UI[Tableau de bord] -->|GET<br/>jeton read| API
    API -->|rôle devsecops_api<br/>SELECT/INSERT/UPDATE/DELETE| DB[(PostgreSQL)]
    M[migrate<br/>Alembic] -->|rôle propriétaire| DB
```

| Table | Contenu |
|---|---|
| `projects` | un dépôt (`propriétaire/dépôt`) et sa branche de référence |
| `scans` | un rapport : commit, référence Git, run, décision, compteurs |
| `findings` | les constats normalisés d'un scan, avec leur empreinte |
| `api_tokens` | empreinte SHA-256 des jetons, portée, projet, dernière utilisation |

## Authentification

Chaque requête porte `Authorization: Bearer <jeton>`. Les jetons se créent en ligne
de commande, jamais par l'API :

```bash
docker compose exec api python -m app.admin create-token --scope ingest --project owner/repo --label ci
docker compose exec api python -m app.admin create-token --scope read --label dashboard
docker compose exec api python -m app.admin list-tokens
docker compose exec api python -m app.admin revoke-token 3
```

| Portée | Droits |
|---|---|
| `ingest` | envoyer des scans **d'un seul projet**. Le projet est celui du jeton, pas celui écrit dans le rapport : un dépôt compromis ne peut pas écrire dans l'historique d'un autre. |
| `read` | lire tous les projets (tableau de bord). |

Le jeton n'est affiché qu'à sa création ; la base n'en garde que l'empreinte.
Un jeton absent, inconnu ou révoqué donne la même réponse (401).

## Routes

| Méthode | Route | Rôle |
|---|---|---|
| POST | `/api/v1/scans` | enregistrer un `secgate.json` (201 ; 200 si déjà reçu) |
| GET | `/api/v1/projects` | projets et leur dernier scan |
| GET | `/api/v1/projects/{id}` | un projet et son dernier scan |
| GET | `/api/v1/projects/{id}/refs` | branches et PR scannées |
| GET | `/api/v1/projects/{id}/scans?ref=` | historique des scans, récent d'abord |
| GET | `/api/v1/projects/{id}/trend?ref=` | évolution des compteurs (branche par défaut si `ref` absent) |
| GET | `/api/v1/scans/{id}?base=` | détail d'un scan, nombre de nouveaux et corrigés |
| GET | `/api/v1/scans/{id}/findings` | constats ; filtres `status` (new, persistent), `min_severity`, `tool`, `category`, `action` ; `grouped=true` masque les doublons Semgrep (sans effet avec `status`) ; pagination `limit`, `offset` |
| GET | `/api/v1/scans/{id}/diff?base=` | listes des nouveaux et des corrigés, nombre de persistants |
| GET | `/healthz` | état de l'API et de la base |

La documentation OpenAPI (`/docs`) n'est servie que si `DEVSECOPS_ENABLE_DOCS=true`.

## Comparaison de scans

Deux constats sont « le même » s'ils ont la même **empreinte** (voir
[architecture.md](architecture.md#décisions)) : elle ne dépend ni des numéros de
ligne, ni du tag de l'image, ni du run.

Le scan de référence, si `base` n'est pas précisé :

1. le scan précédent **sur la même référence** (branche ou PR) ;
2. sinon, le scan de la **branche par défaut** le plus récent avant lui, ou à défaut
   le premier après. Une PR est donc comparée à `main` dès son premier scan : on voit
   directement ce qu'elle corrige et ce qu'elle introduit.

| Statut | Définition |
|---|---|
| nouveau | dans le scan, absent de la référence |
| corrigé | dans la référence, absent du scan |
| persistant | dans les deux |

`first_seen_at` donne la date du premier scan du projet contenant le constat : son
ancienneté, base d'un indicateur de délai de correction.

**Exemple réel** (démo, PR de correction comparée à `main`) : 16 constats bloquants
corrigés. Il y a aussi 241 « nouveaux » constats : la nouvelle image de base Debian
contient d'autres paquets, avec des CVE sans correctif. Ces CVE ne sont qu'en
avertissement.

## Robustesse et sécurité

- **Validation stricte** du rapport : types, tailles, formats (empreinte, SHA,
  identifiant de run), dates avec fuseau. La cohérence est aussi vérifiée : les
  compteurs doivent correspondre aux constats, la décision aux bloquants, et aucune
  empreinte ne doit être en double. Un rapport invalide est refusé en entier (422),
  sans renvoyer les valeurs reçues.
- **Limites** : corps de 25 Mo au plus, vérifié pendant la lecture même sans
  `Content-Length` (413) ; 50 000 constats par scan.
- **Idempotence** : renvoyer le même rapport rend le scan existant (empreinte du
  contenu, contrainte d'unicité en base, même en cas d'envois simultanés).
- **Moindre privilège en base** : l'API se connecte avec un rôle limité aux données
  (`deploy/postgres/01-api-role.sh`). Seul le service `migrate` modifie le schéma.
- **Conteneurs** : image non root, dépendances installées avec `--require-hashes`,
  système de fichiers en lecture seule, aucune capacité Linux,
  `no-new-privileges`. La base n'expose aucun port ; l'API n'écoute que sur
  `127.0.0.1`.
- **En-têtes** : `nosniff`, `Cache-Control: no-store`, CSP `default-src 'none'` ;
  CORS en lecture seule, limité aux origines configurées.
- **Envoi** (`secgate upload`) : le jeton est lu dans `SECGATE_API_TOKEN`, jamais en
  argument. HTTPS est obligatoire, sauf vers la machine locale.

## Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `DEVSECOPS_DATABASE_URL` | (obligatoire) | `postgresql+psycopg://...` |
| `DEVSECOPS_CORS_ORIGINS` | `[]` | origines du tableau de bord, liste JSON |
| `DEVSECOPS_ENABLE_DOCS` | `false` | servir `/docs` et `/openapi.json` |
| `DEVSECOPS_ALLOW_ANONYMOUS_READ` | `false` | lecture sans jeton (démonstration uniquement) |
| `DEVSECOPS_MAX_BODY_BYTES` | 25 Mo | taille maximale d'un rapport |
| `DEVSECOPS_MAX_FINDINGS_PER_SCAN` | 50 000 | nombre maximal de constats |

## Limites connues

- Pas de limitation de débit : à confier au proxy inverse (TLS, débit) en production.
- La CI GitHub ne peut envoyer qu'à une API joignable depuis Internet. En local,
  `secgate upload` importe l'artefact `secgate-result` d'un run.
- Pas de purge automatique : environ 700 constats par scan pour la démo.
- Les données sont conservées sans limite de durée. Elles ne contiennent ni secret
  (Gitleaks en `--redact`) ni auteur de commit.
