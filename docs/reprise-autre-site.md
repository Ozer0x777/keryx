# Reprise sur un autre site

Ce que l'on fait quand la machine de Keryx, ou tout le site, est perdue. C'est un plan de reprise, pas de la haute
disponibilité : aucune bascule automatique (ADR-0048, section 16.1, décision 4). Objectifs publiés : deux heures de
données perdues au plus, reprise en un jour ouvré. PDIS IV.3.6.b : rejouer ce plan au moins une fois par an.

**État** : `keryx backup`, `keryx restore` et l'avance de la numérotation sont couverts par des tests automatiques.
L'ensemble du déroulé ci-dessous n'a pas encore été rejoué sur une seconde machine.

## 1. Avant : ce qui doit exister hors du site

| Élément | Où | Sans lui |
|---|---|---|
| Archives `keryx-*.kxb` | Partage d'une autre machine (`KERYX_BACKUP_COPIE`), et une copie que le site principal ne peut pas effacer | Tout est perdu |
| `deploy/docker/.env` | Coffre, jamais à côté des archives | Archives illisibles (`KERYX_SECRET_KEY`), dépôt de l'archivage continu aussi (`KERYX_ARCHIVE_CLE`) |
| `certs/`, `synchro/`, `confiance/` | Copie chiffrée | Certificats à refaire, portails à raccorder de nouveau |
| Base de Keycloak (profil `sso`) | Copie chiffrée à la source, en zone d'administration | Comptes et seconds facteurs à recréer |
| Pièces sur Garage (profil `objets`) | Réplication de Garage | Pièces perdues : elles ne sont pas dans l'archive |
| Version du kit et des images | Note, registre interne | Restauration par une version différente |

**Une copie que le site principal ne peut pas effacer.** Le partage de `KERYX_BACKUP_COPIE` est accessible en écriture
depuis Keryx : une machine compromise pourrait donc le vider. Ajouter l'un des deux :

- la machine de sauvegarde vient chercher les archives (copie tirée) avec un compte que Keryx ne connaît pas ;
- un stockage à verrouillage d'objet, ou des instantanés en lecture seule faits par le serveur de fichiers.

## 2. Remettre Keryx en service

1. Couper l'ancien site s'il répond encore (arrêt de `keryx`, `worker` et `caddy`) : deux instances ouvertes en même
   temps donneraient deux suites de tickets et de notifications.
2. Sur la nouvelle machine : même version du kit, `.env` et dossiers de certificats remis en place.
3. Démarrer la base seule : `docker compose up -d postgres`. Elle doit être vide.
4. Restaurer la dernière archive. L'URL est celle du rôle propriétaire `keryx` (`POSTGRES_PASSWORD`) :

   ```sh
   docker compose run --rm --no-deps -e TMPDIR=/data -v /chemin/archives:/archives:ro \
     keryx python -m keryx.cli restore /archives/keryx-AAAAMMJJTHHMMSSZ.kxb --to /data/restauration \
     --pg-url "postgresql+psycopg://keryx:$(sed -n 's/^POSTGRES_PASSWORD=//p' .env)@postgres:5432/keryx"
   ```

   Les archives sont dans le sous-répertoire du partage au nom de l'installation (`KERYX_DOMAIN`). `TMPDIR=/data` : `/tmp` est
   en mémoire et limité. Même forme que `docs/guide-haute-disponibilite.md`. La commande vérifie les empreintes et la chaîne du
   journal d'audit, puis avance la numérotation des tickets de 1000 par client : un numéro déjà notifié à un client ne
   resservira pas. Le saut est inscrit au journal (`base.restauration`, `client.numerotation`).
5. Remettre les pièces : `/data/restauration/attachments` va dans `/data/attachments` (volume `keryx_data`) ; supprimer
   ensuite `/data/restauration`, qui contient la base en clair.
6. `./install.sh` : il garde `.env`, crée le rôle applicatif, migre si besoin et démarre.
7. Base restaurée autrement (`pg_restore` à la main, copie de disque) : lancer
   `docker compose run --rm keryx python -m keryx.cli apres-restauration` **avant** l'étape 6. Elle refuse un journal
   d'audit rompu.

## 3. Vérifier avant de rouvrir

- `https://<domaine>/readyz` répond 200 ; Administration, État du système : journal d'audit intègre.
- Un ticket et une pièce s'ouvrent. L'alerte de battement de cœur d'un client arrive.
- Wazuh : le nom de domaine pointe vers la nouvelle adresse, ou `hook_url` est changé sur chaque manager. Les alertes
  reçues après l'archive reviennent par le rattrapage si l'indexeur du client est réglé (ADR-0049).
- Portails séparés : la console les rejoint ; ils sont en avance sur elle (`docs/guide-haute-disponibilite.md`).
- Clients : les prévenir des tickets notifiés après l'archive et absents de la base.
- Inscrire la reprise au registre des incidents, avec l'heure de l'archive et la durée mesurée.

## 4. Keycloak à froid (profil `sso`)

Keycloak n'est pas redondant (ADR-0048, section 16.1, décision 2). Il se remonte à partir de sa sauvegarde, sur une
machine de la zone d'administration autre que la machine de sauvegarde.

1. En attendant, les comptes Keryx qui ont un mot de passe local et un second facteur se connectent sans Keycloak.
2. Démarrer sa base vide : `docker compose up -d keycloak-db`.
3. Déchiffrer et charger la sauvegarde sans l'écrire en clair sur le disque **[proposé, non essayé]** :

   ```sh
   age -d -i cle-administration keycloak-AAAA-MM-JJ.dump.age \
     | docker compose exec -T keycloak-db pg_restore -U keycloak -d keycloak --no-owner
   ```

4. `docker compose up -d keycloak`, puis une connexion d'essai par realm (`soc`, `clients`).
5. Sauvegarde peut-être lue par un tiers : renouveler les clés de signature des deux realms, car elle les contient.
6. Pas de sauvegarde : Keycloak recrée les realms du kit, vides. Recréer les comptes avec la même adresse courriel
   vérifiée, puis refaire la liaison (ADR-0017).
