# Démonstration de soutenance

Il suit le scénario imposé (§ 11 du cahier des charges) : une vulnérabilité est
**détectée, bloquée, corrigée puis validée**, et l'historique montre la différence.
Durée : environ 15 minutes, dont 2 × 2 minutes de pipeline. Un plan B sans GitHub
est prévu à la fin.

| Étape | Ce qu'on montre | Où |
|---|---|---|
| 1 | Le dépôt de démonstration et ses cas de test | GitHub |
| 2 | Le pipeline démarre et lance les 5 familles de contrôles en parallèle | GitHub Actions |
| 3 | La politique **bloque** : résumé, annotations, onglet Security | GitHub Actions |
| 4 | Le backend ingère le résultat, le tableau de bord l'affiche | terminal, tableau de bord |
| 5 | Correction dans une pull request : nouveau pipeline **vert** | GitHub |
| 6 | L'historique compare les deux exécutions | tableau de bord |

## Préparation (la veille, puis 15 minutes avant)

```bash
cd platform
docker compose up -d --build          # db, api (:8000), web (:8080)
docker compose ps                     # trois services « healthy »
gh auth status                        # gh connecté au compte qui possède les dépôts
```

Jetons (affichés une seule fois, à garder dans le gestionnaire de mots de passe) :

```bash
docker compose exec api python -m app.admin list-tokens
# si besoin :
docker compose exec api python -m app.admin create-token --scope ingest \
  --project Nakou03/devsecops-demo-app --label soutenance
docker compose exec api python -m app.admin create-token --scope read --label navigateur
```

Dans le terminal de la démo, définir le jeton d'envoi sans l'écrire dans l'historique
du shell :

```bash
read -rs SECGATE_API_TOKEN && export SECGATE_API_TOKEN   # coller le jeton ingest
```

Onglets à ouvrir :
1. http://127.0.0.1:8080, connecté avec le jeton `read` ;
2. le dépôt de démonstration : README, puis l'onglet Actions ;
3. ce document.

Vérifier que `main` du dépôt de démonstration est **vulnérable** : son dernier run
doit être rouge. Ne jamais merger une PR de correction : elle rendrait `main` propre
pour la démonstration suivante.

## Déroulé

### 1. Le dépôt à analyser (2 min)

Montrer le tableau du [README de la démo](https://github.com/Nakou03/devsecops-demo-app#readme) :
un cas de test par contrôle, repéré par `[CAS …]` dans le code. Insister : le secret
est **factice**, rien ne touche à un système tiers.

Montrer l'intégration : [`.github/workflows/security.yml`](https://github.com/Nakou03/devsecops-demo-app/blob/main/.github/workflows/security.yml).
C'est tout ce qu'un dépôt ajoute : une dizaine de lignes, aucun secret.

### 2. Le pipeline démarre (≈ 2 min de run)

```bash
gh workflow run security -R Nakou03/devsecops-demo-app --ref main
sleep 5   # le temps que GitHub enregistre le run
gh run watch -R Nakou03/devsecops-demo-app "$(gh run list -R Nakou03/devsecops-demo-app -L 1 --json databaseId -q '.[0].databaseId')"
```

Le cahier des charges parle d'un push : le même workflow se déclenche sur push vers
`main`. Le déclenchement manuel évite d'ajouter un commit à chaque répétition.

Pendant le run, présenter l'architecture (schéma du [README](../README.md#fonctionnement)) :
- les scanners en parallèle, épinglés par digest ;
- secgate : modèle commun, politique versionnée ;
- fail-closed : un scanner en erreur bloque.

### 3. Le pipeline est bloqué (2 min)

Dans le run :
- job **décision** rouge ; le résumé donne 17 bloquants et la règle qui bloque chacun ;
- **annotations** sur le code : `app/app.py`, `requirements.txt`, `infra/…` ;
- onglet **Security** du dépôt : les alertes des 5 outils au format SARIF.

Montrer [`config/policy.toml`](../config/policy.toml) : c'est une règle configurable
qui bloque. Par exemple `block-critical-fixable` ne bloque une CVE critique que si
un correctif existe.

### 4. Le backend ingère, le tableau de bord affiche (2 min)

La CI GitHub ne peut pas joindre une API locale : le pipeline conserve son résultat
normalisé, que l'on importe.

```bash
scripts/import-run.sh Nakou03/devsecops-demo-app
# Run … : Scan n°N enregistré. Par rapport au scan n°… : … nouveau(x), … corrigé(s).
```

Tableau de bord :
- la liste des projets affiche la démo **Bloqué** ;
- le projet montre son évolution et son historique de scans ;
- dans le scan, filtrer **Action : bloque** pour voir les 17 constats, et déplier
  PyYAML (CVE, version corrigée, règle de politique, première détection).

### 5. Correction et nouveau pipeline vert (≈ 3 min, dont 2 de run)

```bash
cd ../demo-vulnerable-app
git fetch origin && git switch -c fix/soutenance-live origin/main
cp fixes/app/app.py app/app.py
cp fixes/requirements.txt fixes/Dockerfile .
cp -r fixes/infra/. infra/
git diff --stat
git commit -am "fix: corrige les failles détectées" && git push -u origin fix/soutenance-live
gh pr create --fill --base main
sleep 5
gh run watch "$(gh run list -b fix/soutenance-live -L 1 --json databaseId -q '.[0].databaseId')"
```

Le check de la PR passe au vert. Montrer le résumé : 0 bloquant. Les avertissements
restants sont des CVE de l'image de base **sans correctif publié** : visibles, mais
pas bloquants.

### 6. L'historique montre la différence (2 min)

```bash
cd ../platform
scripts/import-run.sh Nakou03/devsecops-demo-app
```

Tableau de bord, scan de la PR :
- onglet **Comparaison** : **17 bloquants corrigés, 0 introduit** ;
- tuiles « Corrigés (tous) » et « Nouveaux (tous) » ;
- les « nouveaux » sont les CVE de la nouvelle image Debian.

Le projet a désormais deux références : `main` et `PR #…`.

### Après la démonstration

```bash
gh pr close fix/soutenance-live -R Nakou03/devsecops-demo-app --delete-branch
```

Ne pas merger : `main` doit rester vulnérable.

## Questions probables

| Question | Réponse courte, et où le montrer |
|---|---|
| Pourquoi pas juste les actions officielles des scanners ? | Normalisation, politique unique, empreintes, historique : c'est la valeur du projet. `trivy-action` a été compromise en mars 2026 : [architecture.md](architecture.md#décisions) |
| Comment gérer un faux positif ? | Exception justifiée, avec responsable et expiration (90 jours au plus) : README, section Exceptions ; [rapport de tests](test-report.md#3-faux-positifs-et-bruit-étudiés) |
| Et si un scanner plante ? | Fail-closed : la décision échoue. [test-report.md § 5](test-report.md#5-fail-closed-vérifié) |
| Comment comparer deux scans ? | Empreintes stables, indépendantes des numéros de ligne et du tag d'image : [api.md](api.md#comparaison-de-scans) |
| Sécurité de la plateforme elle-même ? | Jetons hachés, portée par projet, rôle PostgreSQL limité, conteneurs non root en lecture seule, CSP stricte, auto-analyse à chaque push |
| Combien de minutes GitHub ? | Environ 2 minutes par run, sur un dépôt public. Tout tourne aussi en local avec `scan.sh` |

## Plan B : sans GitHub

Si GitHub ou le réseau tombe, le même scénario tourne en local. Les scanners et la
politique sont identiques à la CI, car le workflow appelle `scan.sh`.

```bash
cd platform
export DEVSECOPS_API_URL=http://localhost:8000      # SECGATE_API_TOKEN déjà défini
scripts/scan.sh all ../demo-vulnerable-app /tmp/rapports-vuln     # code 1 : bloqué, envoyé à l'API

git clone -q -b fix/demo-soutenance https://github.com/Nakou03/devsecops-demo-app /tmp/demo-fix
GITLEAKS_LOG_OPTS=origin/main..HEAD \
  scripts/scan.sh all /tmp/demo-fix /tmp/rapports-fix            # code 0 : passe, envoyé à l'API
```

- `GITLEAKS_LOG_OPTS` limite l'analyse des secrets aux commits de la correction,
  comme la CI d'une pull request. Sans cette plage, Gitleaks parcourt tout
  l'historique et retrouve le jeton dans les anciens commits : la correction reste
  bloquée. C'est voulu, car un secret commité doit être **révoqué**, pas seulement
  supprimé. Bon point à montrer si le temps le permet.
- Pour la même raison, l'analyse locale de `main` trouve le jeton dans deux commits :
  18 bloquants au lieu de 17 en CI.
- Utiliser un clone, pas un `git worktree` : le `.git` d'un worktree pointe hors du
  dossier monté dans le conteneur Gitleaks, et l'analyse des secrets échoue.

Le premier lancement télécharge les images des scanners et la base Trivy : le faire
la veille, pour avoir le cache. Avec le cache, compter quelques minutes par analyse.

Les runs déjà enregistrés servent de secours : vulnérable
[46845878348](https://github.com/Nakou03/devsecops-demo-app/actions/runs/46845878348),
corrigé [46846029609](https://github.com/Nakou03/devsecops-demo-app/actions/runs/46846029609).
Leurs résultats sont dans le [rapport de tests](test-report.md).
