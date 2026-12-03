# Rapport de tests

Ce rapport montre ce que la plateforme détecte, ce qu'elle bloque, et les faux
positifs étudiés. Les chiffres viennent de **vrais runs GitHub Actions** du
[dépôt de démonstration](https://github.com/Nakou03/devsecops-demo-app), mesurés le
2 décembre 2026. Ils évoluent avec les bases de vulnérabilités : un nouveau CVE
publié sur un paquet de l'image change les totaux sans changer le code.

| Run | Code analysé | Décision | Constats | Bloquants |
|---|---|---|---|---|
| [46845878348](https://github.com/Nakou03/devsecops-demo-app/actions/runs/46845878348) | `main`, vulnérable (push) | **échec** | 740 | 17 |
| [46846029609](https://github.com/Nakou03/devsecops-demo-app/actions/runs/46846029609) | PR #2, corrections appliquées | avertissement | 252 | 0 |

Pour reproduire les résultats sans GitHub :

```bash
scripts/scan.sh all ../demo-vulnerable-app /tmp/rapports
```

## 1. Détections : chaque cas de test est trouvé

Le dépôt de démonstration contient un cas maîtrisé par famille de contrôle (commentaires
`[CAS …]`). Aucun n'est manqué :

| Contrôle | Cas de test | Détecté par | Règle de politique | Résultat |
|---|---|---|---|---|
| SAST | `subprocess` avec `shell=True` et entrée utilisateur (`app.py:41`) | Semgrep : règle maison `flask-tainted-shell-command` + règle officielle, confiance HIGH | `block-sast-high-confidence` | **bloque** |
| SAST | injection SQL par f-string (`app.py:33`) | Semgrep, 5 règles dont la règle maison | `warn-high` (confiance < HIGH) | avertit |
| SAST | `yaml.load` non sûr, MD5 pour un mot de passe, `debug=True` | Semgrep | `warn-high` ou aucune | avertit / visible |
| SCA | PyYAML 5.3.1, CVE-2020-14343 (critique, corrigée en 5.4) | Trivy fs | `block-critical-fixable` | **bloque** |
| SCA | Flask, Werkzeug, Jinja2 anciens (17 CVE HIGH à LOW) | Trivy fs | `warn-high` | avertit |
| Secrets | jeton factice `DEMO_…` (`app.py:18`) | Gitleaks, règle `demo-fake-token` | `block-secrets` | **bloque** |
| Image | Python 3.8 sur Debian 12 non mise à jour : 8 CVE critiques corrigeables (OpenSSL, GnuTLS, Perl, PyYAML) | Trivy image | `block-critical-fixable` | **bloque** |
| IaC | S3 public en lecture (`CKV_AWS_20`), SSH ouvert à Internet (`CKV_AWS_24`) | Checkov | `block-iac-high` | **bloque** |
| IaC | conteneur privilégié (`CKV_K8S_16`), élévation de privilèges (`CKV_K8S_20`) | Checkov (et Semgrep, MEDIUM) | `block-iac-high` | **bloque** |
| IaC | Dockerfile sans `USER` | Semgrep `missing-user` (HIGH), Checkov `CKV_DOCKER_3` (MEDIUM) | `block-iac-high` | **bloque** |

**Les 17 bloquants du run vulnérable** : 1 secret, 2 SAST (même ligne, deux règles),
1 SCA, 8 image, 5 IaC.

**Répartition des 740 constats** : Trivy 678 (18 dépendances, 660 image), Checkov 40,
Semgrep 21, Gitleaks 1. Sévérités : 12 CRITICAL, 184 HIGH, 335 MEDIUM, 209 LOW.

## 2. Blocage puis correction

| | `main` vulnérable | PR de correction |
|---|---|---|
| Décision | **échec** : le job `décision` est rouge | avertissement : pipeline vert |
| Bloquants | 17 | 0 |
| Avertissements | 193 | 59 |
| Constats | 740 | 252 |

La correction ([FIXES.md](https://github.com/Nakou03/devsecops-demo-app/blob/main/FIXES.md))
supprime le secret et l'injection, passe PyYAML en 6.0.4, reconstruit l'image sur une
base à jour, et corrige la configuration Kubernetes, Terraform et Docker.

L'API compare la PR au dernier scan de `main` : **729 constats corrigés, 241 nouveaux**.
Les nouveaux sont des CVE de la nouvelle image Debian **sans correctif publié**. Ils
restent en avertissement, aucun n'est bloquant. Le tableau de bord les montre dans
l'onglet « Comparaison » : 17 bloquants corrigés, 0 introduit.

## 3. Faux positifs et bruit étudiés

| Constat | Analyse | Traitement |
|---|---|---|
| Semgrep `dynamic-urllib-use-detected` dans `secgate/upload.py:78` (auto-analyse de la plateforme) | **Faux positif.** L'URL est validée avant l'appel par `check_url` : HTTPS obligatoire, sauf vers la machine locale. Le test `test_upload.py` le vérifie. | MEDIUM sans confiance élevée : visible, ne bloque pas. Pas d'exception : le constat reste visible pour les relecteurs. |
| Une même injection signalée par plusieurs règles Semgrep (5 sur `app.py:33`, 4 sur `app.py:41`) | **Doublons**, pas des faux positifs : `p/default` contient des règles proches pour Flask, Django et SQLAlchemy. | Gardés : la décision reste juste, car la règle la plus stricte l'emporte. Le regroupement par emplacement et CWE est une amélioration identifiée ([architecture.md](architecture.md#limites-connues)). |
| Checkov signale `fixes/infra/…` en plus de `infra/…` | Les fichiers de `fixes/` sont les **versions corrigées de référence** de la démo. Les constats restants sont de l'hygiène (LOW : réplication, journalisation S3…). | Aucun n'est bloquant : sans effet sur la décision. Laissé tel quel pour ne pas masquer une partie du dépôt. |
| CVE de l'image sans correctif (229 sur 240 après correction, statuts `affected` et `fix_deferred`) | Ce ne sont **pas** des faux positifs, mais l'équipe ne peut rien y faire. | La politique ne bloque que les critiques **corrigeables** (`fix_available = true`). Sinon, le pipeline serait toujours rouge et l'outil serait contourné. |
| Rapports de scanners dans `tests/fixtures/` de la plateforme | Le rapport Gitleaks de test contient le jeton factice de la démo : Gitleaks le signalerait dans la plateforme elle-même. | Exclusion **limitée à ce chemin** dans `config/gitleaks.toml`. Le reste du dépôt reste analysé. |
| Checkov sans sévérité (version open source) | Sans table, un bucket S3 public pèserait autant que l'absence de réplication. | Table versionnée et testée `config/checkov-severity.toml` (critère : exposition, durcissement, hygiène). |

Le secret de la démo est **factice** (`DEMO_` + 32 caractères) : il est reconnu par une
règle dédiée, sans jamais manipuler de vrai secret ni déclencher la protection de
GitHub.

## 4. Tests automatisés

| Composant | Tests | Contenu |
|---|---|---|
| secgate | 95 (pytest), ~97 % des lignes | parseurs sur de vrais rapports de chaque scanner, empreintes stables, politique, exceptions (expiration, durée maximale), CLI, envoi, plusieurs images, fusion SARIF |
| Règles Semgrep maison | `semgrep --test` | cas positifs (`ruleid:`) et négatifs (`ok:`) pour chaque règle |
| API | 45 (pytest, PostgreSQL réel) | jetons et portées, validation stricte, idempotence, limites de taille, comparaison de scans, historique |
| Tableau de bord | 27 (Vitest), ~96 % des lignes | connexion, jeton révoqué, filtres dans l'URL, pagination, comparaison, échappement du contenu, liens sûrs |
| Workflows et scripts | actionlint, shellcheck | lancés à chaque push |

Chaque push sur la plateforme lance aussi l'auto-analyse (`self-scan.yml`) : la
plateforme passe ses propres contrôles, y compris les images de l'API et du tableau
de bord. Dernier résultat : avertissement, 0 bloquant.

## 5. Fail-closed vérifié

| Situation | Comportement | Vérifié par |
|---|---|---|
| Un scanner plante | job `décision` rouge : « Au moins un scanner a échoué » | workflow, `needs.scan.result` |
| Rapport vide, tronqué ou inconnu | secgate sort en erreur (code 2) | `test_parsers.py`, `test_cli.py` |
| Politique ou exception invalide, exception expirée | erreur, ou constat de nouveau bloquant | `test_policy.py` |
| Dockerfile listé mais absent, chemin hors du dépôt | `scan.sh` refuse avant tout build | `test_images.py` |
| Rapport incohérent envoyé à l'API (compteurs, doublons) | refus complet (422) | `backend/tests` |
