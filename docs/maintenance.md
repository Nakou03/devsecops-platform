# Maintenance

## Mettre à jour un scanner

Les images sont épinglées dans `scripts/scan.sh` (tag + digest). Choisir une version
publiée depuis au moins deux semaines : on laisse le temps à une éventuelle version
compromise d'être détectée et retirée.

```bash
docker pull aquasec/trivy:0.77.0
docker inspect --format '{{index .RepoDigests 0}}' aquasec/trivy:0.77.0
```

Remplacer la ligne `TRIVY_IMAGE=` par `aquasec/trivy:0.77.0@sha256:...`, puis :

1. relancer `scripts/scan.sh all ../demo-vulnerable-app /tmp/r` ;
2. si le format a changé, régénérer la fixture dans `tests/fixtures/` et lancer `pytest`.

## Ajuster la sévérité d'un contrôle Checkov

Ajouter ou modifier la ligne du contrôle dans `config/checkov-severity.toml`
(`CKV_AWS_24 = "HIGH"`), avec un commentaire sur le risque. Les identifiants sont
dans le rapport `checkov.json` ou dans la documentation de Checkov. Lancer `pytest` :
la table est validée par les tests.

## Mettre à jour une dépendance de l'API

Modifier la version dans `backend/pyproject.toml` (publiée depuis au moins deux
semaines), puis régénérer le verrou avec ses empreintes, dans la même version de
Python que l'image :

```bash
cd backend
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/w" -w /w python:3.13-slim \
  sh -c 'python -m venv /tmp/v && /tmp/v/bin/pip install -q pip-tools==7.7.0 &&
         /tmp/v/bin/pip-compile -q --generate-hashes --strip-extras --no-header \
           --output-file requirements.lock pyproject.toml'
```

La CI vérifie que le verrou correspond à `pyproject.toml`.

## Mettre à jour une dépendance du tableau de bord

Node n'a pas besoin d'être installé : tout passe par l'image épinglée du Dockerfile.

```bash
cd frontend
docker run --rm -it -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/app" -w /app \
  node:26.13.1-alpine3.24 npm install --save-exact paquet@version
```

`.npmrc` refuse toute version publiée depuis moins de 14 jours, y compris pour les
dépendances indirectes. Si `npm audit` signale une faille dont le correctif est plus
récent, ajouter `min-release-age-exclude[]=paquet` avec la justification, puis
`npm audit fix`. **Retirer l'exemption** dès que le correctif a 14 jours.

## Faire évoluer le schéma de la base

Modifier `backend/app/models.py`, puis générer et relire la migration :

```bash
cd backend && DEVSECOPS_DATABASE_URL=postgresql+psycopg://... .venv/bin/alembic revision --autogenerate -m "..."
```

Elle est appliquée par le service `migrate` au prochain `docker compose up`.

## Sauvegarder la base

```bash
docker compose exec -T db pg_dump -U devsecops_owner -Fc devsecops > devsecops.dump
```

## Mettre à jour une action GitHub

```bash
git ls-remote https://github.com/actions/checkout 'refs/tags/v7.0.1*'
```

Pour un tag annoté, prendre la ligne `^{}` : c'est le SHA du commit. Mettre à jour
toutes les occurrences avec le commentaire de version (`# v7.0.1`). Dependabot
(`package-ecosystem: github-actions`) sait proposer ces mises à jour en gardant
l'épinglage par SHA.

## Ajouter un scanner

1. Ajouter une fonction `run_<nom>` dans `scripts/scan.sh` et l'entrée dans la matrice
   du workflow.
2. Créer `secgate/parsers/<nom>.py` avec `TOOL`, `matches()` et `parse()`, puis
   l'enregistrer dans `secgate/parsers/__init__.py`.
3. Ajouter un vrai rapport dans `tests/fixtures/` et ses tests.

## Dépannage

| Symptôme | Cause probable |
|---|---|
| `secgate: erreur : format de rapport non reconnu` | rapport vide ou tronqué : le scanner a échoué, voir son job |
| Job `décision` rouge avec « Au moins un scanner a échoué » | fail-closed : corriger le scanner en erreur |
| Étape « onglet Security » en erreur, pipeline vert | dépôt privé sans GitHub Advanced Security : sans effet sur la décision |
| `dubious ownership` avec Gitleaks en local | le dépôt n'appartient pas à l'utilisateur courant |
| API : `401 jeton invalide` | jeton révoqué, mal copié, ou d'une autre instance (`list-tokens`) |
| API : `403` à l'envoi | jeton `read` utilisé pour envoyer : créer un jeton `ingest` |
| `migrate` échoue au démarrage | `.env` modifié après la création du volume : les mots de passe ne correspondent plus |
| Deuxième copie de la plateforme : `migrate` échoue, ou la première copie est modifiée | le nom de projet Compose est fixé (`devsecops`) : deux copies partagent conteneurs et volume. Arrêter la première (ports 8000 et 8080), puis lancer la seconde avec `docker compose -p devsecops-test up -d` |
| Tableau de bord : retour à la connexion | jeton révoqué ou base réinitialisée : en créer un nouveau (`--scope read`) |
| Tableau de bord : `502 Bad Gateway` | l'API ne répond pas : `docker compose ps`, `docker compose logs api` |
| `npm install` : `No matching version` | la version demandée a moins de 14 jours (`min-release-age`) |
| `scan.sh : Image : … introuvable` | Dockerfile listé dans `images` mais absent (chemin relatif à la racine du dépôt) |
| `scan.sh : chemin refusé` | chemin absolu ou avec `..` dans `images` : seuls les chemins du dépôt sont acceptés |
| Un secret supprimé est encore signalé | analyse de tout l'historique (scan local, déclenchement manuel, nouvelle branche, push forcé) : révoquer le secret, puis l'ajouter en exception ou réécrire l'historique |
