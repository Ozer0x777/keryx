# Fichier de déploiement

`deploiement.toml` décrit vos machines et leur dimensionnement. Keryx le contrôle et en tire un fichier Compose par machine. Il est
**facultatif** : sans lui, le kit fonctionne comme avant. Décision : ADR-0048, section 7.

Il ne contient **aucun secret**. Il décrit en revanche votre architecture (adresses, zones) : le garder dans un dépôt privé.

## 1. Écrire le fichier

Partir de `deploy/docker/deploiement.exemple.toml`.

| Table | Contenu |
|---|---|
| `niveau` | 1 : une machine. 2 : base redondante. 3 : plusieurs API et workers (`docs/plusieurs-instances.md`) |
| `[machines.nom]` | `adresse`, `zone`, `hote` (machine physique), `roles`, et si vous voulez le contrôle, `memoire` |
| `[base]` | `hotes` : serveurs PostgreSQL à part (`docs/base-externe.md`). Sans cette ligne : la base du kit |
| `[stockage]` | `type` : `disque` ou `objet` |
| `[services.*]` | Mémoire, processeurs, processus. API et worker : connexions à la base. API : `processus` et `fils` |
| `[taches]` | `KERYX_TACHES_BAIL_S` et `KERYX_TACHES_ARRET_S` |
| `[limites.*]` | Limites de l'instance, valeurs par défaut des clients, plafond |

Rôles : `proxy`, `api`, `worker`, `postgres`, `antivirus`, `objets`, `sauvegarde`, `portail`.

## 2. Le contrôler

Depuis `deploy/docker` :

```
cut -d= -f1 .env | grep -v '^#' > noms-env.txt
docker compose run --rm --no-deps -T -v "$PWD:/kit:ro" keryx \
    python -m keryx.cli deploiement verifier /kit/deploiement.toml --noms-env /kit/noms-env.txt
```

`noms-env.txt` ne contient que des noms de variables. Un réglage écrit à la fois dans `.env` et dans le fichier est refusé : l'ôter
de `.env`.

Sont refusés aussi : une clé inconnue, une valeur qui ressemble à un secret, deux bases sur le même hôte à partir du niveau 2, aucune
sauvegarde hors des hôtes de la base à partir du niveau 2, plus de connexions que la base n'en admet, plus de mémoire que la machine n'en a.

## 3. En tirer le fichier Compose

```
docker compose run --rm --no-deps -T -v "$PWD:/kit:ro" keryx \
    python -m keryx.cli deploiement rendre /kit/deploiement.toml --machine an-1 > docker-compose.deploiement.yml
```

L'en-tête du fichier donne les lignes à écrire dans `.env`, par exemple :

```
COMPOSE_FILE=docker-compose.yml:docker-compose.base-externe.yml:docker-compose.deploiement.yml
```

`docker-compose.deploiement.yml` se met en dernier. `install.sh` ne modifie jamais un `.env` existant : cette ligne s'ajoute à la
main. Relire avec `docker compose config`, puis `./install.sh`.

Seules les machines `api` ou `worker` reçoivent ce kit. PostgreSQL et le stockage objet à part, et les portails, suivent leur propre
mode d'emploi.

## 4. À savoir

- **Plusieurs processus.** `processus = 2` partage le travail entre deux processus sur la même machine. Ce n'est pas de la
  redondance : la machine reste unique.
- **Fils et connexions.** Garder `fils` au plus égal à `pool + pool_debordement`, sinon des requêtes attendent une connexion.
- **Budget d'ingestion de l'instance** : divisé entre les processus d'une machine. Avec deux machines API, il vaut pour chacune : le
  budget réel est double.
- **Rôle oublié.** Sans le rôle `antivirus`, `objets` ou `sauvegarde` sur la machine de l'API, le fichier produit n'en dit rien :
  `COMPOSE_PROFILES` décide comme avant.
- **Mémoire.** Les limites du kit sont prises pour les services que le fichier ne règle pas ; 1 Gio est laissé au système.
- Aucune valeur de l'exemple n'est une mesure. La tenue en charge n'a pas été mesurée.
