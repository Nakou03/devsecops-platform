# Guide d'utilisation

Ce guide explique comment utiliser la plateforme DevSecOps sur vos propres dépôts
GitHub. Vous n'avez pas besoin de connaître le code de la plateforme.

## Ce que fait la plateforme

À chaque push et à chaque pull request, cinq contrôles de sécurité analysent
votre dépôt :

| Contrôle | Ce qu'il cherche |
|---|---|
| Code (SAST) | failles dans votre code : injection SQL, commande système, etc. |
| Dépendances (SCA) | bibliothèques utilisées qui ont une vulnérabilité connue (CVE) |
| Secrets | mots de passe, clés d'API ou jetons écrits dans le code ou l'historique Git |
| Infrastructure (IaC) | Dockerfile, Terraform, Kubernetes mal configurés |
| Image Docker | vulnérabilités dans l'image construite à partir de votre Dockerfile |

La plateforme rend ensuite **une seule décision** :

- **Succès** : rien de bloquant.
- **Avertissement** : des problèmes à corriger, mais le pipeline passe.
- **Échec** : un problème grave, par exemple un secret exposé ou une faille critique
  qui a un correctif. Le pipeline est rouge.

Il y a deux façons de l'utiliser :

1. **Le contrôle dans GitHub** (étape 1). C'est le plus simple, il n'y a rien à installer.
2. **Le tableau de bord et l'historique** (étape 3), si vous voulez suivre
   l'évolution dans le temps. Il tourne sur votre machine avec Docker.

---

## Étape 1 : activer le contrôle sur un dépôt

**Prérequis :** un dépôt GitHub avec GitHub Actions activé. Les minutes Actions
sont gratuites et illimitées pour un dépôt public.

1. Dans votre dépôt, créez le fichier `.github/workflows/security.yml` avec ce
   contenu :

   ```yaml
   name: security
   on:
     push:
       branches: [main]
     pull_request:
     workflow_dispatch:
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

   `v1.0.0` fixe la version de la plateforme : votre contrôle ne change pas
   tant que vous ne changez pas ce numéro. Gardez le même numéro dans `uses:`
   et dans `platform-ref`. Les versions sont listées dans les
   [releases](https://github.com/Nakou03/devsecops-platform/releases).
   Pour un usage réel, épinglez plutôt par SHA : voir
   [Usage en production](#usage-en-production).

2. Faites un commit et un push.
3. Ouvrez l'onglet **Actions** du dépôt : le workflow `security` démarre. Il dure
   environ 2 minutes.

### Selon votre dépôt

Ajoutez ces options sous `with:` si besoin :

| Situation | Option à ajouter |
|---|---|
| Dépôt **privé** (l'onglet Security est payant sur un dépôt privé) | `upload-sarif: false` |
| Pas de Dockerfile dans le dépôt | `scan-image: false` |
| Dockerfile ailleurs qu'à la racine | `dockerfile: chemin/Dockerfile` et `docker-context: chemin` |
| Plusieurs images | `images:` avec un Dockerfile par ligne (voir le README) |

### Bloquer vraiment les fusions

Un pipeline rouge n'empêche pas une fusion tout seul. Pour l'empêcher :

1. **Settings** → **Branches** (ou **Rules**) → ajoutez une règle pour `main`.
2. Cochez **Require status checks to pass**.
3. Choisissez le contrôle **`devsecops / décision`**.

Une pull request qui introduit un problème bloquant ne pourra plus être fusionnée.

---

## Étape 2 : lire les résultats

Les résultats apparaissent à trois endroits :

- **Page du run** (onglet Actions) : un résumé avec la décision, la liste des
  problèmes, leur gravité, le fichier et la ligne.
- **Pull request** : le statut est affiché en bas de la PR, et les problèmes sont
  annotés directement sur les lignes de code concernées.
- **Onglet Security** → **Code scanning** (dépôts publics) : la liste de toutes les
  alertes.
- **Artefact `sbom`** (page du run, en bas) : l'inventaire CycloneDX de chaque
  image, c'est-à-dire la liste de tous les paquets qu'elle contient.

Pour corriger, suivez ce qui est indiqué pour chaque problème. Par exemple :
mettre à jour la dépendance, retirer le secret ou corriger la ligne. Ensuite, poussez à
nouveau : le contrôle repasse.

> **Un secret a été détecté ?** Le retirer du code ne suffit pas : il reste dans
> l'historique Git. Il faut d'abord **révoquer le secret** chez le service concerné
> et en créer un nouveau.

---

## Accepter un risque (exception)

Si un problème est un faux positif ou un risque accepté, déclarez-le dans le
fichier `.devsecops/exceptions.toml` de votre dépôt :

```toml
[[exceptions]]
rule_id = "CVE-2020-14343"
package = "PyYAML"
justification = "yaml.load n'est jamais appelé sur une entrée externe"
owner = "prenom.nom"
expires = 2027-03-01
```

- `justification`, `owner` (responsable) et `expires` (date de fin) sont
  **obligatoires**.
- La date de fin est au **maximum à 90 jours**. Après cette date, l'exception
  n'est plus appliquée et le pipeline le signale : il faut la revoir.
- Pour viser un seul problème précis, utilisez `fingerprint = "..."` à la place
  de `rule_id`. L'empreinte se trouve dans le fichier `secgate.json` du run.

## Changer les règles (politique)

Les règles par défaut sont dans
[`config/policy.toml`](../config/policy.toml) de la plateforme. Pour les adapter à
votre dépôt, copiez ce fichier dans `.devsecops/policy.toml` et modifiez-le.

---

## Étape 3 (facultatif) : tableau de bord et historique

Le tableau de bord montre l'état de chaque projet, son évolution, et compare deux
analyses : problèmes **nouveaux**, **corrigés** et **persistants**. Il tourne sur
votre machine.

**Prérequis :** Docker avec Docker Compose, Git, Python 3.11 ou plus récent, et la
[GitHub CLI](https://cli.github.com) connectée (`gh auth login`).

### Installer

```bash
git clone https://github.com/Nakou03/devsecops-platform
cd devsecops-platform
scripts/init-env.sh
docker compose up -d --build
```

`init-env.sh` crée le fichier `.env` avec des mots de passe aléatoires. Ne le
partagez pas et ne le commitez pas.

### Créer les jetons d'accès

Chaque jeton s'affiche **une seule fois** : copiez-le tout de suite.

```bash
# Jeton d'envoi, un par dépôt à suivre
docker compose exec api python -m app.admin create-token \
  --scope ingest --project votre-compte/votre-depot --label import

# Jeton de lecture pour le tableau de bord
docker compose exec api python -m app.admin create-token \
  --scope read --label tableau-de-bord
```

Pour lister les jetons : `docker compose exec api python -m app.admin list-tokens`.
Pour en révoquer un : `docker compose exec api python -m app.admin revoke-token <id>`.

### Importer les analyses GitHub

GitHub ne peut pas joindre une plateforme installée sur votre machine. Vous
importez donc les résultats vous-même :

```bash
export SECGATE_API_TOKEN=dso_...        # le jeton d'envoi du dépôt
scripts/import-run.sh votre-compte/votre-depot            # dernier run
scripts/import-run.sh votre-compte/votre-depot 123456789  # un run précis
```

L'identifiant du run est le nombre à la fin de l'adresse de la page du run.

### Ouvrir le tableau de bord

Allez sur http://127.0.0.1:8080 et collez le **jeton de lecture**.

### Arrêter et relancer

```bash
docker compose stop      # arrête, les données sont gardées
docker compose up -d     # relance
```

---

## Analyser sans GitHub

Vous pouvez lancer exactement les mêmes contrôles sur un dossier de votre machine,
sans passer par GitHub :

```bash
scripts/scan.sh all ../mon-projet /tmp/rapports
```

La décision s'affiche à la fin. Les rapports sont écrits dans `/tmp/rapports`.

Pour envoyer aussi le résultat au tableau de bord, définissez ces variables avant la commande :
`export DEVSECOPS_API_URL=http://localhost:8000 SECGATE_API_TOKEN=dso_...`.

---

## En cas de problème

| Symptôme | Cause et solution |
|---|---|
| Le workflow ne démarre pas | Le fichier n'est pas dans `.github/workflows/`, ou Actions est désactivé (Settings → Actions). |
| `publish` / onglet Security en erreur sur un dépôt privé | Ajoutez `upload-sarif: false`. |
| Le job `image` échoue | Le Dockerfile indiqué n'existe pas, ou l'image ne se construit pas. Vérifiez `dockerfile` et `docker-context`, ou mettez `scan-image: false`. |
| Décision en échec alors qu'aucun problème n'est listé | Un scanner a planté : la plateforme bloque par prudence. Relancez le run ; si l'erreur revient, regardez le job en rouge. |
| `import-run.sh` : « pas d'artefact » | Le run a été annulé ou a plus de 30 jours (durée de conservation du résultat). Prenez un run plus récent. |
| Le tableau de bord demande à nouveau le jeton | Le jeton a été révoqué, ou l'onglet a été fermé : le jeton n'est gardé que pendant la session. |
| `docker compose up` échoue sur les mots de passe | Lancez `scripts/init-env.sh` avant la première fois. |

## Usage en production

Pour un usage réel, sur des dépôts qui comptent, quatre points en plus.

### Épingler la plateforme par SHA

Un tag comme `v1.0.0` peut être déplacé. Si le compte qui publie la plateforme
était compromis, le tag pourrait pointer vers du code malveillant, qui
s'exécuterait dans tous les dépôts qui l'utilisent. C'est ce qui est arrivé à
`trivy-action` en mars 2026. Un SHA de commit, lui, ne peut pas changer :

```yaml
    uses: Nakou03/devsecops-platform/.github/workflows/security-scan.yml@92c733345b8ce4b71620a9218df1c1b5a843351a # v1.0.0
    ...
    with:
      platform-ref: 92c733345b8ce4b71620a9218df1c1b5a843351a
```

Le SHA d'une version s'obtient avec `git rev-list -n1 v1.0.0`, ou sur la page
de la release. Gardez le même SHA aux deux endroits, et le commentaire `# v1.0.0`
pour savoir de quelle version il s'agit. Pour changer de version, relisez les
changements, puis remplacez les deux SHA.

### Héberger la plateforme dans une organisation

Pour une école ou une entreprise, forkez la plateforme (ou faites-la transférer)
dans votre organisation GitHub, avec plusieurs mainteneurs. Les dépôts utilisent
alors `votre-organisation/devsecops-platform` dans `uses:`. Vous ne dépendez plus
du compte d'une seule personne, et vous décidez vous-même quand adopter une
nouvelle version.

### Dépôt existant : les anciens secrets

Selon l'événement, Gitleaks n'analyse pas la même partie de l'historique Git :

| Événement | Commits analysés |
|---|---|
| Push | seulement les commits poussés |
| Pull request | seulement les commits de la PR |
| Déclenchement manuel (Run workflow), nouvelle branche, push forcé | **tout l'historique** |
| `scripts/scan.sh` en local | **tout l'historique** |

Un secret commité il y a longtemps, même supprimé depuis, ne bloque donc pas les
push et les PR habituels. Il apparaît en revanche dès qu'un scan lit tout
l'historique, par exemple au premier déclenchement manuel. C'est voulu : le
secret est toujours lisible dans l'historique. Pour faire le point sur un dépôt
existant, lancez une fois le workflow à la main (onglet **Actions** →
**security** → **Run workflow**). Pour chaque secret trouvé :

1. vérifiez s'il s'agit d'un vrai secret ou d'une valeur de test ;
2. si c'est un vrai secret, **révoquez-le** chez le service concerné ;
3. déclarez une exception par `fingerprint`, avec la justification (« révoqué le
   … » ou « valeur de test »).

Évitez une exception par `rule_id` pour un secret : elle couvrirait aussi les
futurs vrais secrets de la même règle.

### Entretien régulier

- **Exceptions :** elles expirent au plus tard après 90 jours. Revoyez-les avant
  l'échéance, sinon le pipeline bloque à nouveau.
- **Versions :** la base de CVE de Trivy et les règles Semgrep `p/default` sont
  téléchargées à chaque scan. En revanche, les scanners eux-mêmes sont épinglés
  dans la plateforme : les nouvelles règles de Checkov et de Gitleaks n'arrivent
  qu'avec une nouvelle version de la plateforme. Suivez les
  [releases](https://github.com/Nakou03/devsecops-platform/releases).
- **Tableau de bord :** il est prévu pour un usage local. Pour une équipe, il faut
  l'héberger sur un serveur en HTTPS, derrière une authentification. Les jetons
  d'accès ne remplacent pas des comptes utilisateurs.

## Limites

- La plateforme aide à trouver et à décider. Elle **ne garantit pas** l'absence de
  faille.
- Le tableau de bord est prévu pour un usage local. Pour une équipe, il faudrait
  l'héberger sur un serveur en HTTPS (hors périmètre du projet).
- Documentation technique complète : [architecture](architecture.md),
  [API](api.md), [tableau de bord](dashboard.md), [maintenance](maintenance.md).
