# Archivage continu de la base

Option du kit Docker (ADR-0048, lot 3). La base est sauvegardée chaque jour et chacune de ses écritures part au fil de
l'eau vers un partage d'une autre machine. Objectifs publiés : quinze minutes de données perdues au plus, reprise en
quatre heures. PDIS IV.3.6.

Elle complète la sauvegarde horaire (profil `sauvegarde`) sans la remplacer : `keryx backup` contient aussi les pièces
déposées, et ne dépend pas de la version de PostgreSQL. **Les pièces ne sont pas dans l'archivage continu.**

## Activer

Préparer d'abord un partage d'une autre machine, monté sur l'hôte (NFS, SMB), où l'utilisateur 999 peut écrire.

- **Nouvelle installation** : `install.sh` pose la question (`KERYX_ARCHIVE_DEPOT`).
- **Installation existante** : ajouter à `deploy/docker/.env`, puis relancer `./install.sh` (PostgreSQL redémarre) :

  ```sh
  COMPOSE_FILE=docker-compose.yml:docker-compose.archivage.yml
  KERYX_ARCHIVE_DEPOT=/mnt/archives-keryx
  ```

  Avec une console ou un portail, garder le fichier déjà cité et ajouter `:docker-compose.archivage.yml` à la fin.

`install.sh` écrit `KERYX_ARCHIVE_CLE` dans `.env` : le dépôt est chiffré (AES-256-CBC) avec elle. **Sans cette clé, il est
illisible** : la mettre au coffre avec `KERYX_SECRET_KEY`, jamais à côté du dépôt.

## Ce qui tourne

| Quand | Quoi |
|---|---|
| Au plus 60 s après une écriture | Le journal de transactions part au dépôt (`archive_timeout`) |
| Chaque heure | Contrôle qu'un journal arrive bien au dépôt (`pgbackrest check`) |
| Chaque jour | Sauvegarde différentielle ; complète le dimanche ; deux complètes gardées |

Le conteneur `archivage` devient `unhealthy` dès que le partage n'est plus monté, qu'un contrôle échoue ou que des journaux
ont été abandonnés, et si aucune sauvegarde ne réussit pendant deux jours : le surveiller. Il n'a aucun réseau et lit la base par sa prise locale.

**Partage coupé.** Rien n'est écrit sur le disque local à sa place. PostgreSQL garde les journaux et réessaie. Au-delà
de 4 Gio en attente, pgBackRest les abandonne pour ne pas remplir le disque : la restauration à un instant de cette
période n'est plus possible. Dès le retour du partage, une sauvegarde est lancée sans attendre le lendemain ; la sonde
reste rouge jusqu'à sa réussite.

**Partage remonté après le démarrage de Docker.** Les conteneurs déjà démarrés voient toujours le répertoire vide d'en
dessous. Relancer `./install.sh`, qui redémarre ceux qui ne voient pas le partage, ou :

```sh
docker compose restart postgres archivage sauvegarde
```

Pour l'éviter, faire dépendre Docker du montage (option `x-systemd.before=docker.service` dans `/etc/fstab`
**[proposé, non essayé]**).

**Partage accepté.** `install.sh` accepte sans question NFS, SMB et les autres partages réseau. Pour tout autre système de
fichiers, il demande si le support est bien hors de la machine (`KERYX_PARTAGE_LOCAL=oui` sans question).

## Exercice, au moins une fois par an (PDIS IV.3.6.b)

```sh
cd deploy/docker && ./exercice-archivage.sh
```

Restaure le dépôt dans un volume jetable, sans toucher au service, et affiche deux mesures à consigner : le délai entre
une écriture et son arrivée au dépôt, et la durée de restauration de la base.

## Restaurer

```sh
./restaurer-archive.sh                              # jusqu'à la dernière écriture archivée
./restaurer-archive.sh "2026-12-28 10:15:00+00"     # jusqu'à cet instant, en UTC
```

Le script demande confirmation, arrête le service, garde la base actuelle dans un volume à part, restaure, vérifie
le journal d'audit, avance la numérotation des tickets, puis rouvre. Prévoir la place d'une seconde copie de la base.
Suite : `docs/reprise-autre-site.md`, section 3.

Sur une autre machine : même version du kit, même `.env`, partage monté au même endroit, `docker compose build`, puis ce
script. Ce cas n'a pas encore été rejoué.

## Ce qui a été essayé

Le 28/12/2026, sur un kit jetable installé par `install.sh` (dépôt sur un autre système de fichiers de la même machine) :
archivage, sauvegarde, exercice (écriture au dépôt en 57 s, base presque vide restaurée en 3 s) et restauration à un
instant : dix tickets revenus, une écriture postérieure absente, numérotation avancée, journal intègre. **Non essayé** :
un partage NFS ou SMB réel, une base volumineuse, une seconde machine, une console ou un portail séparé.
