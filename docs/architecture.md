# Architecture et choix techniques

## Séparation des responsabilités

| Couche | Rôle | Implémentation |
|---|---|---|
| Exécution | lancer les scanners de façon reproductible | `scripts/scan.sh`, conteneurs épinglés |
| Orchestration CI | déclencher, paralléliser, transmettre les rapports | workflow réutilisable GitHub Actions |
| Normalisation | convertir chaque rapport vers le modèle commun | `secgate/parsers/` |
| Décision | appliquer politique et exceptions | `secgate/policy.py` |
| Restitution | résumé, annotations, JSON, onglet Security | `secgate/report.py`, SARIF |
| Historique | stocker, comparer, suivre l'évolution | `backend/` (FastAPI, PostgreSQL), voir [api.md](api.md) |

Les scanners sont des outils externes. La valeur de la plateforme est dans
l'orchestration, le modèle commun, la décision et la restitution.

## Décisions

**Un seul script pour la CI et le local.** Le workflow appelle `scan.sh` au lieu de
réécrire les commandes. Une démonstration sans GitHub produit donc exactement le même
résultat, et un bug corrigé l'est partout.

**Scanners dans des conteneurs épinglés par digest.** Un tag (`:latest`, `:0.76.2`)
peut être republié, un digest non. L'attaque de la chaîne d'approvisionnement de
`trivy-action` en mars 2026 montre que les outils de sécurité sont eux-mêmes des
cibles. Les actions GitHub sont épinglées par SHA de commit pour la même raison.

**secgate sans dépendance externe.** La porte de décision tourne avec la bibliothèque
standard de Python (TOML via `tomllib`). Rien à installer en CI, donc rien à
compromettre.

**Fail-closed.** Un scanner qui plante, un rapport illisible ou une politique invalide
font échouer la porte (code 2). Un contrôle de sécurité qui échoue silencieusement
en « succès » serait pire que pas de contrôle.

**Empreintes stables.** Chaque constat reçoit une empreinte (SHA-256 tronqué) calculée
à partir d'éléments qui ne changent pas d'un scan à l'autre :

| Outil | Éléments de l'empreinte |
|---|---|
| Semgrep | règle, fichier, **contenu normalisé** de la ligne (pas son numéro) |
| Trivy fs | fichier de dépendances, paquet, version, identifiant de vulnérabilité |
| Trivy image | Dockerfile de l'image (sauf `Dockerfile` racine), couche de paquets (ex. `os-pkgs/debian`), paquet, version, vulnérabilité, **sans le tag de l'image** |
| Gitleaks | règle, fichier, commit |
| Checkov | contrôle, fichier, **ressource** (ex. `aws_s3_bucket.demo`) |

Ajouter des lignes au-dessus d'un constat ou reconstruire l'image avec un autre tag
ne le fait pas passer pour « nouveau ». C'est indispensable pour comparer deux scans
(nouveaux constats, corrigés, persistants) et pour cibler une exception précise.
Semgrep ne fournit plus d'empreinte sans compte connecté, d'où ce calcul maison.

**Plusieurs images.** Deux images construites sur la même base ont les mêmes CVE :
sans le Dockerfile dans l'empreinte, leurs constats se confondraient et l'API
refuserait le rapport (empreintes en double). Trivy ne connaît que l'archive
analysée : `scan.sh` ajoute au rapport une clé `x-devsecops` avec le Dockerfile
d'origine. L'image du `Dockerfile` racine garde l'empreinte d'avant, pour que
l'historique des projets à une seule image reste comparable. Les SARIF des images
sont réunis en une seule analyse (`secgate merge-sarif`) : l'onglet Security
refuse plusieurs analyses du même outil dans une catégorie.

**Ne bloquer que ce qui est actionnable.** Les CVE critiques ne bloquent que si un
correctif existe. Une image Debian à jour contient presque toujours des CVE sans
correctif : les bloquer rendrait le pipeline toujours rouge, et l'équipe finirait par
ignorer l'outil.

**Sévérités IaC maison.** Checkov open source ne renseigne aucune sévérité. Sans
table, tout serait au même niveau : impossible de bloquer un bucket S3 public sans
bloquer aussi l'absence de réplication inter-régions. La table
`config/checkov-severity.toml` classe les contrôles selon un critère explicite :
- exposition ou isolation directe (accès public, réseau ouvert, conteneur privilégié) : HIGH ou CRITICAL ;
- durcissement : MEDIUM ;
- hygiène : LOW, la valeur par défaut.

C'est une donnée versionnée et testée, pas du code. Checkov est lancé avec
`--skip-download` : aucun appel à une API tierce, et un résultat identique hors ligne.
Il exclut les secrets et les dépendances, déjà couverts par Gitleaks et Trivy. Un
fichier qu'il ne sait pas lire devient un constat au lieu d'être ignoré en silence.

**Secrets : analyse incrémentale.** Sur une pull request, Gitleaks analyse les
commits de la PR ; sur un push, la plage `avant..après`. Sinon, il analyse tout
l'historique : nouvelle branche, force-push ou déclenchement manuel. Supprimer un
secret dans un nouveau commit ne l'efface pas de l'historique : il doit être
**révoqué**. L'analyse complète manuelle le rappelle.

**Données personnelles.** Le rapport Gitleaks est produit avec `--redact`, et secgate
ne conserve ni le secret, ni l'auteur, ni son e-mail.

**Permissions minimales.** Tous les jobs sont en lecture seule. Seul le job de
publication SARIF a `security-events: write`. Aucune expression `${{ }}` n'est
interpolée dans un script : tout passe par des variables d'environnement, contre
l'injection via un nom de branche ou un titre de PR.

**L'API ne recalcule rien.** Elle stocke la décision et les constats produits par
secgate, sans réévaluer la politique. Il y a une seule source de vérité pour la
décision, et le pipeline ne dépend pas de l'API : si elle est indisponible, la CI
décide quand même.

**Contrat secgate ↔ API testé de bout en bout.** Les tests de l'API produisent leurs
rapports avec le vrai secgate. Une évolution du format sans adaptation de l'API
fait échouer la CI.

**PostgreSQL plutôt qu'un stockage de fichiers.** La comparaison de deux scans de
700 constats est une requête `NOT EXISTS` sur un index d'empreinte. Les contraintes
garantissent l'intégrité : unicité, valeurs autorisées, clés étrangères.

## Limites connues

- Le ruleset Semgrep `p/default` est téléchargé à chaque analyse : il peut évoluer
  entre deux exécutions. Les règles maison, elles, sont versionnées.
- Plusieurs règles Semgrep signalent souvent le même problème, par exemple 4 règles
  sur une injection SQL. secgate les regroupe par ligne : le résumé, les annotations
  et le tableau de bord n'affichent qu'un constat, avec la liste des autres règles.
  Chaque règle reste un constat à part entière pour la politique, les exceptions et
  l'historique, et seuls des constats de même décision sont regroupés : un constat
  bloquant n'est jamais masqué. Deux problèmes différents sur une même ligne sont
  aussi regroupés : la liste des règles les montre tous les deux.
- La base de vulnérabilités Trivy est téléchargée à chaque job en CI (pas de cache).
- Les outils automatisés ont des faux positifs et des faux négatifs : la plateforme
  aide à décider, elle ne garantit pas l'absence de vulnérabilités.
- Les images sont analysées l'une après l'autre, dans un seul job : la durée
  s'additionne. Une matrice dynamique (un job par image) serait plus rapide,
  au prix d'un job de préparation de plus.
