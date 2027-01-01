# Base PostgreSQL redondante, hors du kit

Pour un service qui doit survivre à la perte de la machine de sa base. Décisions et limites : ADR-0048, sections 14, 16.1 et 24.
Les commandes ci-dessous ont été essayées le 31/12/2026 avec PostgreSQL 16.16 en conteneurs, sur une seule machine : pas entre
deux machines, ni avec Patroni.

## 1. Ce qu'il faut

- Deux serveurs PostgreSQL 16 sur deux hôtes physiques : un primaire, un réplica en flux. La bascule est alors manuelle.
- Pour une bascule automatique : trois machines, avec Patroni et un magasin de consensus. Voir la section 6.
- Un certificat par serveur, à son nom, et l'autorité qui les signe.

## 2. Régler les deux serveurs

Dans `postgresql.conf`, sur **les deux** (le réplica devient primaire un jour) :

```
ssl = on
password_encryption = scram-sha-256
synchronous_commit = local
synchronous_standby_names = 'replica'
```

`synchronous_commit = local` est indispensable : sans lui, la perte du réplica bloque toutes les écritures de Keryx.

Dans `pg_hba.conf`, seules les machines utiles, en `hostssl` et `scram-sha-256` : l'hôte de Keryx sur la base `keryx`, et l'autre
serveur pour la réplication (`hostssl replication …`). Chiffrer le disque des deux serveurs : Keryx ne chiffre pas le contenu des
tickets en base. Créer le rôle `keryx` (propriétaire, droit `CREATEROLE`) et la base `keryx` ; le kit crée lui-même
le rôle applicatif `keryx_app`.

Le réplica se crée avec `pg_basebackup`, sous le nom déclaré plus haut :

```
pg_basebackup -h bd-1 -U replication -D "$PGDATA" -R -X stream \
  -d 'application_name=replica sslmode=verify-full sslrootcert=/chemin/base-ca.pem'
```

Contrôle, sur le primaire : `SELECT application_name, sync_state FROM pg_stat_replication;` doit dire `replica | sync`.

## 3. Régler le kit

Déposer l'autorité dans `confiance/base-ca.pem`, puis dans `.env` :

```
COMPOSE_FILE=docker-compose.yml:docker-compose.base-externe.yml
KERYX_BASE_HOTES=bd-1,bd-2:5432
```

Un seul port, après le dernier nom. `POSTGRES_PASSWORD` est le mot de passe du rôle `keryx` de vos serveurs, `POSTGRES_APP_PASSWORD`
celui que le kit donnera à `keryx_app`. Puis `docker compose up -d`. Le conteneur `postgres` du kit n'est plus démarré ; s'il
tournait, l'arrêter avec `docker compose stop postgres` une fois ses données reprises par `keryx backup` et `keryx restore --pg-url`.

**Pare-feu.** Trois réseaux Docker du kit, fermés jusque-là, peuvent maintenant sortir de la machine. Limiter cette sortie, sur
l'hôte (chaîne `DOCKER-USER`), aux adresses et au port de vos serveurs PostgreSQL.

**Archivage continu.** `docker-compose.archivage.yml` archive la base du kit : ne pas l'employer ici. pgBackRest s'installe sur vos
serveurs PostgreSQL. La réplication ne remplace pas une sauvegarde : une suppression est répliquée aussi.

## 4. Avant chaque envoi : la barrière

Une notification, un message d'astreinte, une ligne remise au SIEM ou à un portail ne se rappelle pas. Avant chacun, Keryx attend
que le réplica ait tout reçu, 5 secondes au plus (`KERYX_BARRIERE_S`, 0 pour ne pas attendre). Quelques millisecondes en temps
normal.

Si aucune connexion à la base n'est libre, le premier envoi attend en plus `KERYX_DB_POOL_TIMEOUT_S`.

Sans réponse du réplica, **l'envoi part quand même**. Keryx l'inscrit au journal d'audit (`replication.absente`), n'attend plus
qu'une fois par minute, et inscrit `replication.retablie` au retour, avec le nombre d'envois faits sans lui. Surveiller ces deux
actions dans le SIEM.

## 5. Bascule manuelle

1. **Arrêter l'ancien primaire et s'assurer qu'il ne redémarrera pas seul** (machine éteinte ou service désactivé). S'il revenait en
   écriture, Keryx pourrait retourner vers lui : c'est le pire cas.
2. Sur le réplica : `SELECT pg_promote();`
3. Attendre que `/readyz` réponde 200. Keryx suit seul, sans redémarrage : 3 secondes à l'essai.
4. `docker compose exec keryx python -m keryx.cli apres-bascule` : la numérotation de chaque client avance de 100, pour qu'un numéro
   notifié juste avant la panne ne serve pas à un autre ticket. La bascule est inscrite au journal (`base.bascule`).
5. `docker compose exec keryx python -m keryx.cli verify-audit`
6. Reconstruire l'ancien primaire comme réplica (`pg_basebackup`, section 2) avant de le rallumer. D'ici là, la barrière signale
   l'absence de réplica : c'est normal.

**Ce qui peut être perdu** : les dernières écritures que le réplica n'avait pas reçues, puisqu'elles ne l'attendent pas. Les alertes
Wazuh sont relues par le rattrapage ou par le curseur. Une action d'analyste faite dans la dernière seconde peut l'être.

## 6. Trois serveurs et Patroni

Non essayé par le projet. La forme décidée : `synchronous_mode: quorum`, un réplica sur deux, non strict, sur un seul site. Keryx s'y
raccorde de la même façon, avec les trois noms dans `KERYX_BASE_HOTES`. `keryx apres-bascule` reste à lancer après chaque bascule :
Patroni peut l'appeler par son rappel `on_role_change`.
