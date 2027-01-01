# Guide de haute disponibilité

Ce guide aide à choisir et à exploiter la sauvegarde, la base PostgreSQL et la redondance de Keryx. Il est à jour de la
version 0.23.0. Décisions et essais : ADR-0048 (`docs/adr/0048-haute-disponibilite.md`).

**Ce que Keryx fournit, et ce qu'il ne garantit pas.** Tout ce qui suit est facultatif : une installation simple reste sur une
machine. Les options ont été essayées avec de vrais processus arrêtés brutalement, mais **sur une seule machine** : ni plusieurs
machines réelles, ni une coupure réseau entre elles, ni la tenue en charge. La bascule de la base est manuelle.

| Niveau | Ce qu'il apporte | Ce qu'il faut | Mode d'emploi |
|---|---|---|---|
| 1 | Repartir après la perte de la machine, en perdant 2 h au plus | Profil `sauvegarde`, copie sur une autre machine | Section 1.2, `docs/reprise-autre-site.md` |
| 1, avec archivage | Revenir à un instant choisi, en perdant 15 min au plus | Un partage d'une autre machine | `docs/archivage-continu.md` |
| 2 | La base survit à la perte de son serveur | Deux serveurs PostgreSQL | Section 2, `docs/base-externe.md` |
| 3 | Keryx survit à la perte d'une API ou d'un worker | Le niveau 2, un stockage objet, deux machines pour Keryx | `docs/plusieurs-instances.md` |

**Par où commencer** : le niveau 1, toujours. C'est lui qui sauve d'une erreur, d'une base abîmée ou d'un site perdu ; les niveaux 2 et
3 ne font que réduire la durée d'une panne. `docs/deploiement-fichier.md` décrit les machines et les contrôle avant l'installation.

Chaque procédure porte une mention : **[essayé]** (rejouée sur un poste : le 24/12/2026 avec
PostgreSQL 18.7 hors conteneur, ou plus tard quand une date est donnée), **[existant]** (commande déjà documentée dans le dépôt), **[proposé]** (non
essayé, à valider sur vos machines), **[doc]** (fait lu dans une documentation officielle, citée dans l'ADR).

Deux mots reviennent :

- **RPO**, perte de données maximale : l'âge de la donnée la plus récente qu'on accepte de perdre ;
- **RTO**, durée de reprise : le temps entre la panne et le retour du service.

## 1. Niveau 1 : repartir vite, en perdant peu

### 1.1 Ce qu'il faut sauvegarder

Le référentiel PDIS demande trois volets (IV.3.6.a) et un dispositif de sauvegarde dédié, en zone d'administration
(IV.3.6.c).

| Volet | Quoi | Où c'est | Comment |
|---|---|---|---|
| Données | Base de Keryx | Volume `postgres_data` | `keryx backup` (export logique chiffré), puis archivage des WAL (1.3) |
| Données | Pièces sur disque | Volume `keryx_data` | Comprises dans `keryx backup` |
| Données | Pièces sur Garage | Volumes `garage_meta` et `garage_data` | À sauvegarder à part : `keryx backup` ne les contient pas (`docs/deploiement-stockage-garage.md`) |
| Données | Base de Keycloak | Volume `keycloak_db_data` | Export de la base `keycloak` |
| Données | Fichier des points de contrôle du journal | Répertoire de `KERYX_AUDIT_CONTROLE_DIR` | Copie hors de la machine : c'est sa raison d'être |
| Configurations | `.env`, dont `KERYX_SECRET_KEY` | `deploy/docker/.env` | Coffre séparé des sauvegardes. Sans cette clé, sauvegardes, pièces et secrets TOTP sont illisibles |
| Configurations | Certificats, autorité de synchronisation, autorités de confiance | `deploy/docker/certs`, `synchro`, `confiance` | Copie chiffrée |
| Configurations | Données de Caddy (compte ACME, certificats obtenus) | Volume `caddy_data` | Copie ; à défaut, Caddy redemande ses certificats |
| Systèmes | Version du kit et des images | Dépôt, `KERYX_VERSION`, images épinglées par empreinte | Noter la version ; garder les images dans un registre interne |
| Systèmes | Machine hôte | Hyperviseur ou système | Image de la machine, ou procédure d'installation rejouable |

### 1.2 Étape A : sauvegarde horaire, copiée ailleurs

Objectifs publiés (ADR-0048, section 14, décision 1) : perte de deux heures au plus (sauvegarde horaire, plus le
délai de la copie hors machine) et reprise en un jour ouvré. La perte réelle dépend de l'intervalle choisi.

1. Activer le profil `sauvegarde` : une sauvegarde par heure ; par défaut, 48 archives et une par jour pendant 14 jours depuis la
   0.22 [existant]. Sur une installation existante : ajouter `sauvegarde` à `COMPOSE_PROFILES` dans `.env`, puis relancer
   `./install.sh`. La première archive part au démarrage du conteneur, qui devient `unhealthy` si aucune sauvegarde (ou aucune
   copie demandée) ne réussit pendant deux intervalles.

2. Copier les archives hors de la machine : monter sur l'hôte un partage de la machine de sauvegarde, puis donner son
   chemin à `install.sh` ou l'écrire dans `.env` et relancer le script [essayé par les tests du script, pas sur un
   partage réel] :

   ```sh
   # deploy/docker/.env
   COMPOSE_PROFILES=antivirus,sauvegarde
   KERYX_BACKUP_COPIE=/mnt/sauvegarde-keryx
   ```

   Chaque archive est complète (base et pièces sur disque) : vérifier la place prise par toutes les archives gardées (62 au plus par
   défaut), ici et sur le partage, où elles sont dans un sous-répertoire au nom de l'installation. C'est un flux de plus à inscrire dans la matrice des flux.

   Mieux encore : que la machine de sauvegarde vienne chercher les archives, pour qu'une machine de Keryx compromise
   ne puisse pas effacer les copies (`docs/reprise-autre-site.md`, section 1).

3. Mettre `.env` dans un coffre, à part des archives. Une archive et sa clé au même endroit ne protègent rien.

4. Sauvegarder ce que `keryx backup` ne contient pas : Garage, Keycloak, certificats (tableau 1.1). Pour Keycloak
   [proposé] :

   ```sh
   docker compose exec -T keycloak-db pg_dump -U keycloak -Fc keycloak \
     | age -r "$CLE_PUBLIQUE_ADMINISTRATION" > keycloak-$(date +%F).dump.age
   ```

   Cette sauvegarde est un secret du même rang que `KERYX_SECRET_KEY` : la base de Keycloak contient en clair la
   clé privée qui signe les jetons du realm, ainsi que les empreintes de mots de passe et les secrets TOTP des
   opérateurs (ADR-0048, section 16.1, décision 2). Qui la lit peut fabriquer des jetons. Elle est donc chiffrée à
   la source, jamais écrite en clair sur le disque, et rangée en zone d'administration, à part des sauvegardes de
   Keryx. Le chiffrement par `age` vers une clé publique dont la clé privée reste en zone d'administration n'est
   qu'un exemple ; tout chiffrement à la source convient.

### 1.3 Étape B : archivage continu des WAL

Objectifs publiés après le lot 3 (ADR-0048, section 14, décision 1) : perte de quinze minutes au plus et reprise en
quatre heures. Une perte plus faible est possible avec les réglages ci-dessous ; elle ne se publie qu'une fois
mesurée.

**Dans le kit** : option livrée en 0.22 [essayé], voir `docs/archivage-continu.md`. Ce qui suit vaut pour un PostgreSQL
installé hors du kit ; ces réglages sont tirés du guide de pgBackRest 2.60.2 [doc] et n'ont pas été essayés avec Keryx
[proposé].

Sur le serveur PostgreSQL, `postgresql.conf` :

```
archive_mode = on
archive_command = 'pgbackrest --stanza=keryx archive-push %p'
archive_timeout = 60
```

`archive_timeout` force la fermeture d'un segment au moins toutes les 60 secondes, ce qui borne l'âge de ce qui
n'est pas encore archivé. La documentation de PostgreSQL juge raisonnable une valeur de l'ordre de la minute et
déconseille une valeur très courte, qui gonfle l'archive [doc].

Sur le serveur PostgreSQL, `/etc/pgbackrest/pgbackrest.conf` :

```ini
[global]
repo1-host=sv-1.admin.interne
repo1-host-user=pgbackrest
archive-async=y
spool-path=/var/spool/pgbackrest

[keryx]
pg1-path=/var/lib/postgresql/16/main
```

Sur la machine de sauvegarde, le dépôt est chiffré (`repo1-cipher-type=aes-256-cbc`, avec une phrase secrète
gardée dans le coffre, jamais dans un fichier versionné) et sa durée de conservation est réglée
(`repo1-retention-full`).

Commandes [doc] :

```sh
pgbackrest --stanza=keryx stanza-create      # une fois
pgbackrest --stanza=keryx check              # l'archivage arrive bien au dépôt
pgbackrest --stanza=keryx --type=full backup # sauvegarde complète, par exemple chaque semaine
pgbackrest --stanza=keryx --type=diff backup # différentielle, par exemple chaque jour
pgbackrest --stanza=keryx info               # état du dépôt
```

Restauration à un instant [doc] :

```sh
pgbackrest --stanza=keryx --type=time "--target=2026-12-24 10:15:00+00" --target-action=promote restore
```

Les WAL ne restaurent pas les fichiers de configuration de PostgreSQL [doc] : ils sont dans le volet
« configurations ». Garder `keryx backup` en plus : il ne dépend pas de la version de PostgreSQL et contient les
pièces sur disque.

### 1.4 Machine de secours

Une seconde machine, ailleurs, prête à recevoir le service :

- Docker et le kit, à la même version (`KERYX_VERSION`), images déjà construites ou tirées ;
- la copie de `.env`, des certificats et de l'autorité de synchronisation, sortie du coffre le jour venu ;
- un accès aux archives ;
- le nom du service (DNS) ou l'adresse à rediriger vers elle, et le filtrage déjà ouvert pour elle : managers
  Wazuh des clients, portails, relais de messagerie, récepteur syslog.

La machine de secours peut être la machine de sauvegarde si elle est assez grosse. Elle ne doit pas être sur le
même hôte physique que la machine principale.

### 1.5 Objectifs proposés et mesure

| Étape | RPO proposé | RTO proposé | D'où vient le chiffre |
|---|---|---|---|
| A (sauvegarde horaire copiée) | 2 h | Un jour ouvré | Intervalle de sauvegarde plus le délai de la copie ; durée de l'exercice |
| B (archivage des WAL, lot 3) | 15 min | 4 h | `archive_timeout` plus le délai d'envoi, avec une marge ; durée de l'exercice |

Ces valeurs sont des propositions. Les vôtres se mesurent, puis s'inscrivent dans la convention de service.

**Mesurer le RPO.** Juste avant de simuler la panne, relever la tête du journal d'audit et noter l'heure soi-même.
La commande n'écrit rien au journal et n'affiche pas l'heure [essayé à la relecture] :

```sh
date -u +%FT%TZ
docker compose exec keryx python -m keryx.cli checkpoint     # affiche NUMÉRO:SCEAU de la dernière entrée
```

Après la restauration, la dernière entrée du journal donne l'instant jusqu'où les données sont revenues. Le RPO
mesuré est l'écart entre cet instant et celui de la panne. Si le repère lui-même est présent
(`keryx verify-audit --checkpoint NUMÉRO:SCEAU` réussit), rien n'a été perdu avant lui.

**Mesurer le RTO.** Noter quatre heures : la panne ; la décision de basculer ; la fin de la restauration ; le
service rendu. Le service est rendu quand ces trois contrôles passent : un analyste se connecte et ouvre un
ticket ; une alerte d'essai crée un ticket ; une notification d'essai part. Le RTO est l'écart entre la première
et la dernière heure. L'écart entre la panne et la décision est souvent le plus long : il dépend de la
surveillance (1.7), pas de la technique.

### 1.6 Exercice de restauration

À faire à l'installation, puis une fois par an au minimum (PDIS IV.3.6.b ; `docs/exploitation.md` propose chaque
trimestre), et après chaque changement de version
majeure de PostgreSQL. Chronométrer chaque étape.

La suite « sauvegarde, restauration dans une base vide, rôles, démarrage, contrôle » a été rejouée pour cette
étude, hors conteneur [essayé] : la chaîne d'audit est restée intègre et l'instance restaurée a accepté une
nouvelle alerte. Les commandes `docker compose` ci-dessous transposent cette suite au kit, à partir des commandes de
`docs/exploitation.md` et de `deploy/docker/README.md`. Elles n'ont pas été rejouées dans le kit [proposé].

1. Sur la machine principale : relever le repère (1.5), noter l'heure, attendre la sauvegarde suivante ou la
   lancer :

   ```sh
   docker compose exec -e TMPDIR=/data keryx python -m keryx.cli backup /data/exercice.kxb
   docker compose cp keryx:/data/exercice.kxb .
   docker compose exec keryx rm /data/exercice.kxb
   ```

2. Sur la machine de secours : placer `.env` (le même), puis démarrer la base seule. Elle doit être **vide** : ne
   pas lancer les migrations avant la restauration.

   ```sh
   docker compose up -d --wait postgres
   ```

3. Restaurer avec le rôle propriétaire de la base. Son mot de passe n'est donné qu'à ce conteneur temporaire :

   ```sh
   docker compose run --rm --no-deps -e TMPDIR=/data -v "$PWD/exercice.kxb:/tmp/exercice.kxb:ro" \
     keryx python -m keryx.cli restore /tmp/exercice.kxb --to /data/restauration \
     --pg-url "postgresql+psycopg://keryx:$(sed -n 's/^POSTGRES_PASSWORD=//p' .env)@postgres:5432/keryx"
   ```

   La commande vérifie les empreintes de l'archive et la chaîne d'audit de la base restaurée. Elle affiche un
   avertissement, sans gravité, si elle ne peut pas inscrire l'opération au journal de l'instance courante
   [essayé]. `TMPDIR=/data` : sans lui, l'archive est déchiffrée dans `/tmp`, qui est en mémoire et limité à
   256 Mo dans le kit [lu]. Les pièces sont extraites dans `/data/restauration/attachments` : les replacer dans
   `/data/attachments`, puis supprimer `/data/restauration`, qui contient aussi l'export de la base en clair
   (`keryx.pgdump`).

4. Recréer le rôle applicatif et ses droits, puis mettre le schéma à niveau. Le service `migrations` fait les
   deux :

   ```sh
   docker compose run --rm migrations
   ```

5. Démarrer et contrôler :

   ```sh
   docker compose up -d
   docker compose exec keryx python -m keryx.cli verify-audit --checkpoint NUMÉRO:SCEAU
   docker compose exec keryx python -m keryx.cli roles-base --etat
   ```

6. Faire les trois contrôles de service (1.5), noter les heures, remplir la fiche :

   | Relevé | Valeur |
   |---|---|
   | Heure de la panne simulée | |
   | Heure de la décision | |
   | Heure de fin de restauration | |
   | Heure du service rendu | |
   | Dernière entrée du journal après restauration (numéro, date) | |
   | Repère présent | oui ou non |
   | RPO mesuré, RTO mesuré | |
   | Écarts et corrections à apporter à la procédure | |

7. Détruire la machine d'exercice ou sa base : elle contient des données de clients.

### 1.7 Surveillance externe

- `/healthz` répond 200 même quand la base est arrêtée [essayé]. Il dit seulement que le processus vit. Ne pas en
  faire la seule sonde.
- **`/readyz`** (depuis la 0.21.0) répond 200 et `{"status": "ok"}` quand la base répond et que son schéma est à
  la révision du code, 503 et `{"status": "indisponible"}` sinon [essayé]. C'est elle qu'une surveillance externe
  interroge pour mesurer la disponibilité (PDIS IV.5.1.e). Elle est publique et ne rend aucun détail : la cause est
  dans le journal du conteneur `keryx`. Elle n'interroge la base qu'une fois toutes les 2 secondes au plus, quel
  que soit le nombre de sondes. Quand le conteneur `keryx` lui-même est arrêté, Caddy répond 503 à sa place.

  Sonde à la main ou depuis une tâche planifiée, sur une machine extérieure (code 0 si prêt) [essayé sur le kit] :

  ```
  curl --silent --fail --max-time 10 --output /dev/null https://keryx.exemple.fr/readyz
  ```

  Avec Prometheus et blackbox_exporter [proposé, d'après leur documentation, non essayé] : module `http` qui
  attend le code 200, cible `https://keryx.exemple.fr/readyz`, une mesure par minute, alerte après trois échecs de
  suite. Avec Uptime Kuma [proposé] : sonde « HTTP(s) », même adresse, codes acceptés `200-200`.

  Garder aussi une sonde sur `/healthz` : `/healthz` à 200 et `/readyz` à 503 désignent la base ou le schéma, pas
  Keryx.
- `/readyz` ne dit rien des tâches de fond ni de la chaîne d'ingestion. Surveiller aussi, depuis une machine
  extérieure :
  - l'état des conteneurs (`docker compose ps`, tous `healthy`) ;
  - les tâches de fond : `docker compose exec worker python -m keryx.cli worker --etat` (code 1 si une tâche est en
    retard) [existant] ;
  - le battement de cœur d'un client d'essai (ADR-0032) : il traverse toute la chaîne, de Wazuh à la base ;
  - l'âge de la dernière archive sur la machine de sauvegarde, et le résultat de `pgbackrest check`.
- Alerter par un canal qui ne dépend pas de la machine surveillée.

### 1.8 Après une restauration : ce qui est propre à Keryx

- **Journal d'audit.** Les entrées écrites après l'instant restauré n'existent plus en base, alors que leur copie
  est peut-être déjà chez le récepteur syslog ou dans le fichier des points de contrôle. Le contrôle automatique
  ne signale la rupture que si `KERYX_AUDIT_CONTROLE_DIR` est réglé et qu'un point du fichier est postérieur à
  l'instant restauré (motif « point de contrôle absent ou différent ») : c'est alors exact, il y a bien eu retour
  en arrière. Sinon rien ne s'affiche : comparer soi-même la tête du journal avec le récepteur syslog. Dans les
  deux cas, l'inscrire au registre des incidents,
  garder la copie externe comme preuve, puis reprendre le contrôle après examen (Administration, État du système)
  [lu, non essayé].
- **Portails.** Ils sont en avance sur la console. La synchronisation renvoie les objets avec un numéro supérieur
  [lu, non essayé]. Les saisies de clients rejouées après l'instant restauré sont perdues côté console : prévenir
  les clients concernés.
- **Wazuh 4.** Les alertes émises pendant la panne attendent sur le manager : le script d'intégration les garde en
  file sur disque, 50 000 au plus, et les renvoie [lu]. Les alertes reçues après l'instant restauré ne sont plus
  dans la base : depuis la 0.21.0, pour un client dont l'indexeur est réglé, le rattrapage (ADR-0049) les relit dans
  l'indexeur depuis le curseur restauré, borné par `KERYX_RATTRAPAGE_W4_MAX_PAR_PASSAGE` à chaque passage [lu, non
  essayé]. Pour un client sans indexeur réglé, elles restent perdues.
- **Wazuh 5.** Les findings sont relus depuis le curseur restauré : rattrapage automatique, borné par
  `KERYX_WAZUH5_MAX_PAR_PASSAGE` à chaque passage [lu, non essayé].
- **Notifications.** Un client a pu recevoir un courriel pour un ticket qui n'existe plus : le lui dire. Son numéro ne
  sert pas à un autre ticket : `keryx restore` avance la numérotation de chaque client de 1000 et l'inscrit au journal
  (depuis la 0.22). Base restaurée sans cette commande (pg_restore, retour à un instant) : lancer
  `keryx apres-restauration` avant de rouvrir le service.
- **Portails séparés.** Un portail n'est pas restauré avec la console. Un portail restauré de sa propre
  sauvegarde, ou redémarré sur une copie plus ancienne, est rattrapé par la console depuis la 0.21.1
  (`docs/deploiement-portail.md`, « Perte d'un portail »).

## 2. Niveau 2 en bref

La base se règle avec `docs/base-externe.md` (option du kit, barrière de sortie, bascule manuelle). Ce qui suit donne le
raisonnement.

- Deux serveurs PostgreSQL sur deux hôtes : un primaire, un réplica en flux. Bascule automatique avec Patroni et
  un magasin de consensus de trois nœuds, ou bascule manuelle.
- Keryx suit le primaire par son URL [essayé, hors conteneur] :

  ```
  KERYX_DATABASE_URL=postgresql+psycopg://keryx_app:…@bd-1,bd-2:5432/keryx?target_session_attrs=read-write&connect_timeout=3
  ```

  Pendant l'essai, le primaire a été arrêté sous charge et le réplica promu : les deux instances de Keryx se sont
  reconnectées seules, aucune alerte acquittée n'a été perdue ni doublée, la chaîne d'audit est restée intègre.
  Depuis la 0.21.0 (lot 1), chaque connexion est contrôlée avant de servir : la requête qui suit une coupure ne
  finit plus en erreur 500 [essayé sur un redémarrage de la base, puis sur une bascule sous charge le 31/12/2026]. Une requête en cours au
  moment de la coupure échoue toujours : l'émetteur la renvoie. Écrire un seul
  port, après le dernier hôte : la forme `bd-1:5432,bd-2:5432` est refusée par SQLAlchemy [essayé à la relecture,
  sans réseau]. Avec deux ports différents, employer la forme
  `…@/keryx?host=bd-1:5432&host=bd-2:5433&target_session_attrs=read-write` [essayé, deux fois le même serveur].
- La même URL à plusieurs hôtes s'écrit dans `KERYX_DATABASE_URL_MIGRATIONS` (rôle propriétaire : migrations et
  `keryx roles-base`) et sert à `keryx backup`, `keryx restore --pg-url` et `keryx copier-base` [essayé pour le
  moteur et pour `pg_dump`, sans réseau]. `connect_timeout` vaut pour chaque hôte : réglé par
  `KERYX_DB_CONNECT_TIMEOUT_S` (5 s), ou dans l'URL. Les keepalives (`KERYX_DB_KEEPALIVES_*`,
  `KERYX_DB_TCP_USER_TIMEOUT_MS`) bornent le temps passé sur une connexion dont l'hôte a disparu [proposé, non
  essayé].
- **Bascule manuelle, dans cet ordre** (détail et commandes : `docs/base-externe.md`) : s'assurer que l'ancien primaire est arrêté et ne redémarrera
  pas seul (machine éteinte, service désactivé) ; promouvoir le réplica (`pg_ctl promote`) ; contrôler
  (`keryx verify-audit`, une alerte d'essai) ; reconstruire l'ancien primaire comme réplica avant de le rallumer.
  Un ancien primaire qui revient en écriture est le pire cas : avec l'URL ci-dessus, Keryx retournerait vers lui.
- **Réplication asynchrone avec deux PostgreSQL** (ADR-0048, section 14, décisions 2 et 3) : en synchrone, la
  perte de l'unique réplica bloquerait toutes les écritures. Une panne du primaire peut donc perdre les dernières
  transactions validées. Les alertes perdues sont relues par le rattrapage (Wazuh 4 avec indexeur, ADR-0049) ou
  par le curseur (Wazuh 5) ; un numéro de ticket déjà notifié serait, lui, réattribué sans `keryx apres-bascule`. Le
  réplica est déclaré synchrone mais `synchronous_commit = local` partout, et seule une « barrière de sortie »
  attend le réplica, avec un délai borné, avant chaque envoi vers l'extérieur ; `keryx apres-bascule` avance la
  numérotation après une bascule (ADR-0048, section 24) [essayé].
- **Réplication synchrone seulement avec trois PostgreSQL sur un même site** : Patroni en quorum (un réplica sur
  deux), mode non strict ; en mode non strict, le primaire continue seul quand les réplicas manquent [doc]. Vers un
  autre site, toujours asynchrone.
- Pièces sur Garage à trois nœuds, un par hôte (`docs/deploiement-stockage-garage.md`). Donner à
  Keryx l'adresse des trois nœuds, séparées par des virgules (`KERYX_S3_ENDPOINT`) : il passe seul au suivant quand un
  nœud tombe [essayé, trois nœuds sur une machine].

## 3. Répartir les rôles sur des serveurs ou sur Proxmox VE

### 3.1 Règles

1. **Ce qui est redondant par lui-même ne va jamais sur le même hôte** : les deux PostgreSQL, les trois nœuds
   Garage, les trois membres du magasin de consensus, les deux API. Dans Proxmox VE 9, cela s'écrit par des règles
   d'affinité négative entre ressources ; les anciens « groupes HA » sont remplacés par des règles d'affinité de
   nœud depuis la version 9.0 [doc].
2. **Ce qui est redondant par lui-même n'a pas besoin de la haute disponibilité de Proxmox.** Un réplica
   PostgreSQL ou un nœud Garage qui redémarrerait sur l'hôte de son jumeau annulerait la redondance. Les garder
   liés à leur hôte.
3. **Ce qui n'existe qu'en un exemplaire se confie à la haute disponibilité de Proxmox** : Caddy, l'API et le
   worker (niveaux 1 et 2), Keycloak, chaque portail. Redémarrage sur un autre nœud en deux minutes environ [doc] :
   c'est la détection et la bascule ; le démarrage de la machine et de ses conteneurs s'y ajoute (non mesuré).
   Un portail redémarré sur une copie plus ancienne de son disque (réplication ZFS) est rattrapé par la console
   depuis la 0.21.1 ; les comptes dont un secret a changé depuis la copie sont à réactiver
   (`docs/deploiement-portail.md`, « Perte d'un portail »).
4. **Quorum.** Trois nœuds, ou deux nœuds et un vote externe (QDevice) placé sur une troisième machine [doc]. Pour
   un prestataire qualifié, pas sur la machine de sauvegarde : le PDIS veut un dispositif de sauvegarde dédié
   (IV.3.6.c). Jamais deux nœuds seuls : à la première coupure entre eux, aucun ne sait
   s'il doit continuer.
5. **Isolement d'un nœud en panne.** Proxmox s'appuie sur un chien de garde : un nœud qui perd le quorum redémarre
   de lui-même au bout de 60 secondes, avant que ses machines ne soient relancées ailleurs. Un chien de garde
   matériel est plus sûr que celui du noyau [doc].
6. **Stockage.**
   - Disques locaux : simple et rapide. La redondance vient alors de PostgreSQL et de Garage, pas du stockage.
   - Réplication ZFS entre nœuds : par intervalles (une minute au mieux, quinze par défaut). Ce qui a été écrit
     depuis la dernière réplication est perdu au redémarrage [doc]. Bien pour l'API, le worker et Caddy ; à éviter
     pour la machine de la base (ADR-0048, section 6). Pour les portails, à partir de la 0.21.1 : avant, un
     portail redémarré sur une copie ancienne n'était pas rattrapé par la console.
   - Ceph : rien n'est perdu de ce qui était écrit, mais il faut trois nœuds, un réseau de 10 Gbit/s réservé, et
     des disques sans contrôleur RAID [doc].
7. **Réseaux.** Un réseau par usage, séparés au moins par VLAN : administration des hyperviseurs ; Corosync
   (faible latence, un second lien sur un autre réseau physique [doc]) ; stockage ; un réseau par zone de
   confiance ; un réseau par portail de client. Les flux entre zones passent par le filtrage, jamais par un pont
   commun. Le chiffrement IP entre zones reste à la charge du prestataire (`docs/deploiement-portail.md`,
   section 7).
8. **Sauvegardes hors de la grappe**, sur une machine de la zone d'administration (PDIS IV.3.6.c). Une grappe ne
   se sauvegarde pas sur elle-même.
9. **Heure.** Tous les nœuds et toutes les machines à l'heure du même serveur de temps : les baux des tâches de
   fond et les codes TOTP en dépendent, ainsi que les limites de débit, les sessions et les dates du journal. Un
   écart de 80 secondes environ suffit pour qu'une machine reprenne une tâche encore en cours sur une autre.
10. **Fichiers et adresses de chaque machine.** Toute machine qui porte l'API ou le worker reçoit le même `.env`,
    les mêmes dossiers `confiance` et `synchro` (certificat et clé de la console), et les autorités du récepteur
    syslog et de l'horodatage. Chacune est une adresse source de plus à ouvrir chez les tiers : managers et
    indexeurs Wazuh des clients, portails, relais de messagerie, récepteur syslog (matrice des flux, IV.3.8.d).

### 3.2 Topologie A : petite équipe (tout-en-un, sans qualification)

Deux machines. Niveau 1.

```
 Site principal                              Ailleurs (autre salle, autre site)
 ┌─────────────────────────────┐            ┌──────────────────────────────────┐
 │ Machine 1 (serveur ou VM)   │  archives  │ Machine 2 : sauvegarde + secours │
 │  kit tout-en-un :           │───────────▶│  dépôt des archives (chiffrées)  │
 │  caddy, keryx, worker,      │   WAL      │  kit installé, à l'arrêt         │
 │  postgres, clamav           │            │  sonde externe de la machine 1   │
 └─────────────────────────────┘            └──────────────────────────────────┘
```

| Machine | Rôle | Taille indicative |
|---|---|---|
| 1 | Tout le kit | 4 cœurs, 16 Go (ClamAV en prend 3), disque SSD |
| 2 | Archives, secours, sonde | Assez pour faire tourner le kit le jour venu ; disque pour 30 jours d'archives |

Variante Proxmox : deux nœuds et un QDevice sur la machine 2, réplication ZFS de la machine virtuelle. Le
redémarrage est alors automatique en deux minutes, mais sur une copie vieille d'une à quinze minutes, et avec le
piège décrit dans l'ADR pour la base : après un tel redémarrage, restaurer la base depuis les archives. Trois
machines en tout.

### 3.3 Topologie B : prestataire moyen (console et portails, sans qualification)

Quatre machines : trois nœuds Proxmox et une machine de sauvegarde. Niveau 2.

```
            Nœud A                    Nœud B                    Nœud C               Hors grappe
 ┌───────────────────────┐ ┌───────────────────────┐ ┌───────────────────────┐ ┌──────────────────┐
 │ bd-1  PostgreSQL (P)  │ │ bd-2  PostgreSQL (R)  │ │ temoin (consensus)    │ │ sv-1 sauvegardes │
 │ cs-1  consensus       │ │ cs-2  consensus       │ │                       │ │  dépôt des WAL   │
 │ garage-1              │ │ garage-2              │ │ garage-3              │ │  archives Keryx  │
 │ console* (caddy, api, │ │ sso* (Keycloak)       │ │ portail-ACME*         │ │  images de VM    │
 │  worker, clamav)      │ │ portail-DELTA*        │ │ portail-…*            │ │  sonde externe   │
 └───────────────────────┘ └───────────────────────┘ └───────────────────────┘ └──────────────────┘
   * : machine redémarrée ailleurs par la haute disponibilité de Proxmox
   P : primaire, R : réplica. Les machines sans * restent sur leur nœud.
```

| Machines virtuelles | Nombre | Haute disponibilité Proxmox | Règle |
|---|---|---|---|
| PostgreSQL | 2 | Non | Jamais sur le même nœud |
| Consensus (etcd) | 3, dont un témoin | Non | Un par nœud |
| Garage | 3 | Non | Un par nœud |
| Console (Caddy, API, worker, ClamAV) | 1 | Oui | Disque répliqué (ZFS) ou Ceph ; elle ne garde aucune donnée si les pièces sont sur Garage |
| Keycloak | 1 | Oui | Sa base à part, à côté de Keycloak, jamais sur la grappe de Keryx : elle contient en clair la clé qui signe les jetons (ADR-0048, section 16.1, décision 2) |
| Portail | 1 par client | Oui | Un réseau par portail ; répartis sur les trois nœuds |
| Sauvegarde | 1 machine physique | Sans objet | Hors de la grappe |

Chaque nœud doit pouvoir accueillir les machines d'un nœud voisin : prévoir un tiers de marge en mémoire.

### 3.4 Topologie C : prestataire qualifié PDIS

Six ou sept machines, plus les équipements de filtrage : trois en zone d'analyse, une ou deux en zone d'échange,
deux en zone d'administration. Niveau 2 pour la console ; deux instances de l'API sont une cible, pas une
condition (`docs/plusieurs-instances.md`).

Choix retenu : **des hyperviseurs dédiés par zone** (ADR-0048, section 16.1, décision 3). Ce que dit chaque texte :

- **Le PDIS n'impose pas** cette séparation : il demande des zones cloisonnées « notamment » par filtrage,
  authentification et contrôle d'accès (IV.3.8.c) et admet une machine virtuelle par commanditaire (IV.3.13.b). Il
  n'impose une séparation physique que vis-à-vis des prestations non qualifiées (IV.3.8.a) [lu].
- **Les guides de l'ANSSI la recommandent par défaut** : un socle physique par zone de confiance et des socles
  dédiés à l'administration (guide d'administration sécurisée PA-022, § 3.4 et R7), des grappes par zone (guide
  de virtualisation BP-103, R8) [lu en ligne].
- **Une grappe Proxmox forme un seul domaine d'administration** : sa configuration est répliquée sur tous les
  nœuds et les clés SSH de root y sont partagées [doc].

Keryx ne documente donc aucun schéma où deux zones partagent un hyperviseur. Un tel partage relève de l'analyse de
risque du prestataire et de l'appréciation de son auditeur. Trois règles s'ajoutent : le plan de contrôle de chaque
zone s'administre depuis la zone d'administration ; aucun conteneur LXC ne porte un rôle d'une autre zone ; une
migration de machine virtuelle passe toujours par un lien chiffré.

```
 ZONE D'ANALYSE : grappe de 3 nœuds          ZONE D'ÉCHANGE : 2 hôtes, sans grappe
 ┌──────────┬──────────┬──────────┐           ┌──────────────┬──────────────┐
 │ Nœud A   │ Nœud B   │ Nœud C   │  TLS      │ Nœud E1      │ Nœud E2      │
 │ api-1    │ api-2    │ worker-2 │  mutuel   │ portail-ACME*│ portail-DELTA*│
 │ worker-1 │ proxy-2  │ clamav   │──────────▶│ portail-…*   │ portail-…*   │
 │ proxy-1  │ bd-2 (R) │ bd-3 (R) │  8443     │ (un réseau par portail)     │
 │ bd-1 (P) │ cs-2     │ cs-3     │           └──────────────┴──────────────┘
 │ cs-1     │ garage-2 │ garage-3 │
 │ garage-1 │          │          │           ZONE D'ADMINISTRATION : 2 machines
 └──────────┴──────────┴──────────┘           ┌──────────────┬──────────────┐
   api-2, worker-2, proxy-2 : au choix        │ sv-1         │ adm-1        │
   (plusieurs instances). Sinon, une API, un  │ sauvegardes  │ Keycloak SOC │
   worker et un Caddy redémarrés par Proxmox  │ dépôt des WAL│ et sa base,  │
                                              │ (dédiée)     │ bastion,     │
                                              │              │ journaux,    │
                                              │              │ temps        │
                                              └──────────────┴──────────────┘
```

| Zone | Machines physiques | Ce qu'elles portent |
|---|---|---|
| Analyse | 3 | Une API, un worker, un Caddy (deux de chaque au niveau 3), trois PostgreSQL (un primaire, deux réplicas, quorum synchrone un réplica sur deux, non strict ; ingestion en `local`), consensus, Garage, ClamAV |
| Échange | 2 hôtes Proxmox indépendants, sans grappe ni vote externe ; un seul si l'indisponibilité mesurée est acceptée | Un portail par commanditaire (IV.3.13.b), chacun sur son réseau. Le portail d'un hôte en panne est repris à la main sur l'autre hôte, depuis sa sauvegarde, puis réinitialisé depuis la console |
| Administration | 2 | Sauvegardes et dépôt des WAL (IV.3.6.c), annuaire des opérateurs, bastion, journaux, temps |
| Notification, mise à jour | Selon l'infrastructure du prestataire | Relais de messagerie (IV.3.12), registre d'images relais (IV.3.11) : hors de ce guide |

Sans grappe, la zone d'échange n'a pas de quorum à tenir : aucun vote externe, donc aucun flux de plus vers la
zone d'administration. En échange, un portail ne redémarre pas seul sur l'autre hôte : la reprise est manuelle et
écrite (`docs/deploiement-portail.md`, « Perte d'un portail »).

La zone d'administration n'a que deux machines aux rôles différents : ce n'est pas une grappe. Keycloak n'y est
donc pas redémarré ailleurs en cas de panne de `adm-1`, et Keycloak n'est pas redondant (ADR-0048, section 16.1,
décision 2). Sa reprise est à froid, depuis sa sauvegarde chiffrée, sur une machine de remplacement de la zone
d'administration, jamais sur `sv-1` ; elle est décrite et essayée à l'exercice annuel. Pendant l'arrêt du SSO,
l'Admin garde sa connexion locale et les sessions déjà ouvertes continuent.

Avec trois PostgreSQL en quorum, la perte d'un nœud laisse encore un réplica. Si le dernier réplica manque aussi,
le primaire continue seul (mode non strict) : surveiller l'alerte « dernier réplica synchrone perdu » de Patroni.
Recette à faire chez le prestataire : un réplica arrêté, aucune écriture bloquée plus d'une seconde ; primaire
coupé, aucune action humaine acquittée absente après la promotion.

### 3.5 Ce que coûte chaque panne

Les durées « 2 min » viennent de la documentation de Proxmox VE [doc] : détection et bascule, sans le démarrage de
la machine et des conteneurs, qui s'y ajoute. Les durées de bascule de la base par
Patroni ne sont **pas mesurées** : elles dépendent de ses délais, à régler et à mesurer. Les durées de la
topologie A dépendent de l'exercice de restauration.

| Panne | Topologie A (2 machines) | Topologie B (4 machines) | Topologie C (6 ou 7 machines) |
|---|---|---|---|
| Un conteneur ou un processus de Keryx s'arrête | Redémarré par Docker : quelques secondes. Rien de perdu | Idem | Idem (niveau 3 : l'autre instance sert) |
| Le worker s'arrête en plein travail | Notifications et synchronisation reprennent à son redémarrage. Reprise des envois interrompus par la boîte d'envoi | Idem | Idem (niveau 3 : l'autre worker reprend à l'échéance du bail, 2 min au plus) |
| L'hôte de l'API tombe | Service arrêté. Restauration sur la machine 2 : RTO de l'exercice (un jour ouvré publié). Perte : jusqu'à 2 h (étape A) ou 15 min (étape B) | Console redémarrée sur un autre nœud : environ 2 min. Rien de perdu : les données sont en base et sur Garage | Idem (niveau 3 : l'adresse virtuelle passe à l'autre machine, en 15 s environ avec l'exemple de keepalived, non essayé) |
| Le PostgreSQL primaire tombe | Comme la ligne précédente | Bascule vers le réplica : durée non mesurée, visée sous 5 min. Réplication asynchrone : les dernières transactions validées peuvent être perdues ; alertes relues par le rattrapage ou le curseur ; lancer `keryx apres-bascule` | Bascule par Patroni. Quorum synchrone : aucune action humaine acquittée perdue ; les dernières alertes ingérées (en `local`) peuvent l'être, relues par le rattrapage ou le curseur |
| Un disque de la base est perdu | Restauration complète : heures | Le réplica prend le relais ; reconstruire l'autre | Idem |
| La base est corrompue ou une table est effacée par erreur | Restauration à un instant : heures ; perte selon l'instant choisi | **La redondance n'aide pas** : le réplica a la même erreur. Restauration à un instant depuis le dépôt : heures | Idem |
| Un nœud Garage tombe | Sans objet (pièces sur disque) | La grappe Garage continue de lire et d'écrire [doc]. Keryx aussi, si `KERYX_S3_ENDPOINT` donne l'adresse des trois nœuds : 20 s pour la première lecture, puis sans délai [essayé sur une machine] | Idem |
| Keycloak tombe | Connexions SSO impossibles ; l'Admin garde la connexion locale | Redémarré : 2 min | Pas de redémarrage automatique (zone d'administration sans grappe, 3.4) : comme la topologie A |
| ClamAV tombe | Les pièces déposées sont gardées avec la mention « non analysée » (`keryx/attachments.py:253`) [lu] | Idem | Idem |
| L'hôte d'un portail tombe | Sans objet | Portail redémarré : 2 min. La console rattrape, y compris sur une copie plus ancienne de son disque (ZFS) : comptes dont un secret a changé depuis à réactiver | Pas de redémarrage automatique (zone d'échange sans grappe) : reprise manuelle sur l'autre hôte, comme la ligne suivante |
| Le portail d'un client est détruit | Sans objet | Restaurer sa sauvegarde (la console rattrape seule), ou le réinstaller puis « Réinitialiser » : comptes à réactiver (`docs/deploiement-portail.md`) | Idem |
| La machine de sauvegarde tombe | Aucun arrêt, mais plus de filet : réparer avant tout | Idem ; l'archivage des WAL s'accumule sur le primaire : surveiller son disque | Idem |
| Le réseau coupe la grappe en deux | Sans objet | Le côté minoritaire s'arrête de lui-même (quorum) ; le côté majoritaire continue | Idem |
| Le site entier est perdu | Restauration ailleurs depuis la machine 2 si elle est ailleurs | **Arrêt.** Restauration depuis les sauvegardes, qui doivent être sur un autre site | **Arrêt.** Idem : aucune de ces topologies ne couvre la perte du site. C'est le plan de reprise, pas la haute disponibilité (ADR-0048, section 16.1, décision 4) ; le manager et l'indexeur Wazuh du site tombent aussi |
| Mise à jour de Keryx avec changement de schéma | Arrêt de quelques minutes | Arrêt de quelques minutes | Arrêt de quelques minutes (toutes les instances) |
| `KERYX_SECRET_KEY` perdue | **Irréparable** : sauvegardes, pièces et secrets TOTP illisibles | Idem | Idem |

Trois lectures de ce tableau :

- la redondance ne remplace jamais la sauvegarde (ligne « base corrompue », ligne « site perdu ») ;
- le plus gros gain vient du niveau 1 fait sérieusement : sans lui, toute panne d'hôte coûte une journée ;
- la clé maîtresse est le seul point que rien ne redonde : la garder en deux lieux sûrs.

## 4. Ce qui a été essayé, et ce qui ne l'a pas été

| Sujet | Essayé, sur une seule machine | Pas essayé |
|---|---|---|
| Sauvegarde et restauration | `keryx backup` et `keryx restore`, à chaque modification (intégration continue) | Le déroulé complet sur une seconde machine ; la copie vers un partage NFS ou SMB réel |
| Archivage continu | Kit jetable, 28/12/2026 : exercice et restauration à un instant | Une base volumineuse ; une seconde machine ; des portails en service |
| Coupure de la base | Redémarrage sous l'application, `/readyz` base arrêtée, migrations simultanées | Un hôte qui disparaît sans fermer ses connexions |
| Base avec réplica | Bascule sous charge ; primaire du kit tué, service revenu en 3 s (31/12/2026) | Deux machines, une vraie coupure réseau, Patroni, etcd |
| Stockage objet | Un nœud Garage sur trois tué (31/12/2026) | Trois nœuds sur trois sites |
| Plusieurs instances | Deux API et deux workers, une API et un worker tués pendant 300 alertes : aucune perdue ni comptée deux fois | Deux machines, l'adresse virtuelle, un portail synchronisé par deux workers |
| Hyperviseur | | Aucune grappe Proxmox VE montée : chiffres tirés de sa documentation (version 9.3.1) |
| Sondes externes | `curl` sur `/readyz` | Prometheus, Uptime Kuma |

Non mesurés, quel que soit le montage : la tenue en charge, et les durées sur une base de taille réelle. Les mesurer chez soi avant
de les inscrire dans une convention de service (`docs/clauses-convention.md`).

Le détail des essais est dans l'ADR-0048, sections 4, 13, 15, 18 et 24 à 27.
