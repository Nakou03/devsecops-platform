# Tableau de bord

Interface web en lecture seule sur l'API : elle montre où en est chaque projet,
comment il évolue, et ce qu'une PR corrige ou introduit.

## Pages

| Page | Contenu |
|---|---|
| Projets (`/`) | un projet par carte : décision du dernier scan, bloquants, avertissements |
| Projet (`/projects/:id?ref=`) | évolution des bloquants et avertissements, historique des scans, choix de la branche ou PR |
| Scan (`/scans/:id`) | synthèse, nouveaux et corrigés par rapport à la référence, répartition par gravité et par outil, exceptions expirées ou inutilisées |
| Constats | filtres (statut, gravité, décision, catégorie, outil), règles Semgrep regroupées par ligne (ou toutes affichées), pagination, détail d'un constat (CVE, CWE, correctif, première détection, références) |
| Comparaison (`?tab=diff`) | corrigés et nouveaux côte à côte |

Les filtres sont dans l'URL : un lien copié montre la même vue.

**Scénario de soutenance** : la PR de correction de la démo affiche « −16 »
bloquants par rapport à `main`. L'onglet Comparaison liste ce qui a été corrigé.

## Lancer

```bash
docker compose up -d --build                 # http://127.0.0.1:8080
docker compose exec api python -m app.admin create-token --scope read --label dashboard
```

Coller le jeton sur la page de connexion. En développement, Vite relaie `/api`
vers l'API locale :

```bash
cd frontend && npm ci && npm run dev         # http://127.0.0.1:5173
```

## Architecture

```mermaid
flowchart LR
    B[Navigateur] -->|/ , /assets| N[nginx<br/>fichiers statiques]
    B -->|GET /api/... + jeton read| N -->|proxy| A[API]
```

- **React 19, React Router, TypeScript strict**, construits par Vite. Pas de
  bibliothèque de graphiques ni de gestion d'état : le graphique est un SVG maison
  et un petit hook `useApi` gère le chargement. Il y a 3 dépendances d'exécution.
- **Même origine** : nginx sert l'interface et relaie `/api/` vers l'API. Il n'y a
  donc ni CORS ni cookie.

## Sécurité

| Risque | Mesure |
|---|---|
| XSS par les données des scans (titres, descriptions, chemins viennent des dépôts analysés) | React échappe tout le texte ; ESLint **interdit** `dangerouslySetInnerHTML` et `innerHTML` ; CSP stricte (`script-src 'self'`, sans `unsafe-inline`) |
| Liens piégés (`javascript:`) dans les références d'un constat | seuls les liens `http(s)` sont cliquables (`safeUrl`), ouverts avec `noopener noreferrer` |
| Vol du jeton | `sessionStorage`, effacé à la fermeture de l'onglet ; jamais dans l'URL ; `credentials: "omit"` ; `Referrer-Policy: no-referrer` |
| CSRF | aucun cookie : le jeton est ajouté explicitement à chaque requête |
| Clickjacking | `frame-ancestors 'none'`, `X-Frame-Options: DENY` |
| Écriture via le tableau de bord | le proxy n'accepte que `GET` (403 sinon) ; le jeton `read` ne peut pas envoyer de scan |
| Jeton révoqué | le premier 401 efface le jeton et ramène à la connexion |
| Paquet npm piégé | versions exactes, `npm ci` sur le lock (intégrité), **aucun script d'installation**, délai de **14 jours** après publication (`min-release-age`), `npm audit signatures` en CI |
| Image | nginx non root (uid 101), correctifs Alpine appliqués au build, système de fichiers en lecture seule, aucune capacité Linux |

L'exception au délai de 14 jours est déclarée dans `frontend/.npmrc` avec sa
justification. C'est le même principe que les exceptions de la politique : un
correctif de sécurité récent passe avant le délai.

## Qualité

```bash
cd frontend
npm run lint && npm run typecheck
npm run coverage        # 28 tests (Vitest + Testing Library), ~96 % des lignes
```

Les tests rendent l'application complète (routeur compris) avec une API simulée.
Ils couvrent la connexion, l'expiration du jeton, les filtres dans l'URL, la
pagination, la comparaison, l'échappement du HTML et le filtrage des liens.
