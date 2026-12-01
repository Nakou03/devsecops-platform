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
| Un secret supprimé est encore signalé | analyse de tout l'historique : révoquer le secret, puis l'ajouter en exception ou réécrire l'historique |
