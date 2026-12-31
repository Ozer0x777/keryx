# Keryx avec Docker : mode d'emploi

Référence complète (durcissement ANSSI, matrice des flux, PDIS, limites) : [`docs/deploiement-docker.md`](../../docs/deploiement-docker.md). Décision : [ADR-0023](../../docs/adr/0023-deploiement-par-conteneurs.md).

**À qui ce kit convient** : essais, démonstrations, petit SOC non qualifié. Tout tourne sur une seule machine : ce n'est pas le cloisonnement en zones qu'exige PDIS (voir « Ce déploiement et PDIS » dans la référence).

## Installer

Il faut : Docker Engine et `docker compose` 2.24 ou plus récent, les ports 80 et 443 libres, et pour une vraie mise en service un nom de domaine qui pointe vers la machine. Mémoire relevée à l'essai, au repos : 130 Mo pour Keryx, sa base et le reverse proxy ; 1 Go de plus pour ClamAV, 0,5 Go pour Keycloak (plafonds par conteneur dans `docker-compose.yml`).

```sh
cd deploy/docker
./install.sh
```

Le script pose ses questions, puis construit, démarre, attend que Keryx réponde et crée le premier compte Admin.

| Question | Réponses |
|---|---|
| Mode HTTPS | `acme` : certificat obtenu et renouvelé automatiquement (il faut donner l'adresse de l'annuaire ACME de l'autorité choisie, il n'y a pas d'autorité par défaut). `fourni` : votre certificat, déposé avant dans `certs/keryx.crt` (chaîne complète) et `certs/keryx.key`. `local` : essai sur cette machine, certificat interne. |
| Nom de domaine | Celui tapé dans le navigateur et dans Wazuh. `localhost` en mode `local`. Une adresse IPv4 est acceptée en mode `local` ou `fourni` (pas `acme`) : elle est vérifiée comme un nom, donc en mode `fourni` le certificat doit la porter dans ses noms alternatifs. |
| Profils | Aucun, ou une liste parmi `antivirus` (ClamAV), `sso` (Keycloak), `objets` (Garage), `sauvegarde` (sauvegarde chaque heure, copie sur une autre machine au choix), `worker` (tâches de fond dans un conteneur à part de l'API ; toujours ajouté pour une console). |
| Sorties réseau de Keryx | `non` par défaut. `oui` s'il doit envoyer des courriels, horodater, lire un indexeur Wazuh, exporter son audit en syslog ou interroger VirusTotal. |

Sans question, par exemple pour un essai local sur d'autres ports :

```sh
KERYX_NON_INTERACTIF=1 KERYX_HTTPS_MODE=local KERYX_HTTP_PORT=8080 KERYX_HTTPS_PORT=8443 \
  KERYX_PROFILES=antivirus,sauvegarde ./install.sh
```

À la fin, le script affiche **une seule fois** l'identifiant, le mot de passe temporaire et le code d'activation du compte Admin, puis le bloc `<integration>` à coller dans Wazuh.

## Console et portails séparés par client

Le même kit installe aussi une console (zone d'analyse) et le portail séparé d'un client (une machine virtuelle par
client, zone d'échange), joints en TLS mutuel. Certificats à préparer d'abord avec `keryx pki`, puis :

```sh
KERYX_DEPLOIEMENT=console ./install.sh                                  # sur la console
KERYX_DEPLOIEMENT=portail KERYX_PORTAIL_CLIENT=ACME ./install.sh        # sur la machine du portail ACME
```

Procédure complète, matrice des flux et exploitation : [`docs/deploiement-portail.md`](../../docs/deploiement-portail.md).

## Sauvegarder, tout de suite

1. **`deploy/docker/.env`** : il contient `KERYX_SECRET_KEY`, la clé maîtresse. Si elle est perdue, sont perdus sans recours les secrets TOTP de tous les comptes, les clés VirusTotal des analystes, les comptes de lecture des indexeurs Wazuh, les pièces du stockage objet et toutes les sauvegardes. Le copier hors de la machine, à part des sauvegardes.
2. **Les données** : le profil `sauvegarde` écrit chaque heure une archive chiffrée dans le volume `sauvegardes` (les 48 dernières sont gardées, plus une par jour pendant 14 jours). Ce volume est sur la même machine : monter un partage d'une autre machine et donner son chemin à `install.sh` (`KERYX_BACKUP_COPIE`), sinon copier à la main :
   ```sh
   docker compose cp sauvegarde:/sauvegardes ./copie-des-sauvegardes
   ```
   Sans ce profil : `docker compose exec -e TMPDIR=/data keryx python -m keryx.cli backup /data/keryx.kxb`, puis `docker compose cp keryx:/data/keryx.kxb .` et `docker compose exec keryx rm /data/keryx.kxb`.
3. Avec le profil `objets`, les pièces ne sont plus dans l'archive : sauvegarder aussi les volumes `garage_meta` et `garage_data`.

## Au quotidien

Les commandes se lancent dans `deploy/docker`.

| Besoin | Commande |
|---|---|
| État | `docker compose ps` |
| Journaux | `docker compose logs -f keryx` (ou `caddy`, `postgres`…) ; migrations et rôle de la base : `docker compose logs migrations` |
| Commande d'administration de Keryx | `docker compose exec keryx python -m keryx.cli verify-audit` |
| Essayer sans Wazuh | `docker compose exec keryx python -m keryx.cli demo` : client DEMO et dix incidents fictifs |
| Changer un réglage | modifier `.env`, puis `docker compose up -d`. Relancer `./install.sh` ne change rien aux réglages d'un `.env` existant : une réponse donnée en variable (`KERYX_DOMAIN=…`) est signalée comme ignorée |
| Ajouter un profil | l'ajouter à `COMPOSE_PROFILES` dans `.env`, puis `./install.sh` |
| Tâches de fond dans un conteneur à part | profil `worker` (imposé pour une console) : `install.sh` écrit `KERYX_TACHES=worker`. État : Administration > État du système, ou `docker compose exec worker python -m keryx.cli worker --etat` |
| Mettre à jour Keryx | `git pull`, puis `./install.sh` (reconstruit ; le service `migrations` applique les migrations avant le démarrage de Keryx). Depuis une version antérieure à la 0.19.0, `install.sh` ajoute `POSTGRES_APP_PASSWORD` à `.env` : Keryx se connecte désormais avec le rôle `keryx_app`, sans droit sur le schéma (ADR-0045) Règle : une seule version du schéma à la fois, arrêt court et annoncé ; sur plusieurs machines, arrêter toutes les instances avant de migrer (`docs/exploitation.md`, « Mise à jour et migrations »). Après la mise à jour, `/readyz` répond 200 quand la base est jointe et le schéma à jour |
| Contrôler les rôles de la base | `docker compose run --rm migrations python -m keryx.cli roles-base --etat` |
| Arrêter | `./uninstall.sh` : conteneurs et réseaux retirés, **volumes et `.env` conservés** |
| Redémarrer | `docker compose up -d` |
| Tout supprimer | `./uninstall.sh --purger` : demande de taper le nom du projet, puis supprime les volumes |

Deux pièges :

- Ne pas laisser de variable vide dans `.env` (`KERYX_SMTP_PORT=` empêche Keryx de démarrer) : commenter la ligne.
- Ne pas exporter de variable `KERYX_…` dans le terminal : pour `docker compose`, elle l'emporte sur `.env`. `install.sh` s'en protège, pas une commande `docker compose` tapée à la main.

## Fichiers

| Fichier | Rôle |
|---|---|
| `docker-compose.yml` | Les services, leurs réseaux, leur durcissement |
| `install.sh`, `uninstall.sh` | Installation relançable ; arrêt |
| `.env.example` | Toutes les variables, commentées (le vrai `.env` est écrit par `install.sh`) |
| `caddy/` | Reverse proxy : `Caddyfile`, un fichier par mode HTTPS dans `tls/`, le site de Keycloak |
| `certs/` | Mode `fourni` : `keryx.crt`, `keryx.key` (et `sso.crt`, `sso.key`, `ca.crt` si l'autorité est privée) |
| `confiance/` | Autorités de certification que Keryx doit reconnaître en plus de celles du système |
| `keycloak/` | Image de Keycloak et realms `soc` et `clients` importés au premier démarrage |
| `garage/` | Image et configuration de Garage |
| `sauvegarde.sh` | Boucle du profil `sauvegarde` |
| `docker-compose.base-externe.yml` | Base PostgreSQL hors du kit, avec réplica, en option (`docs/base-externe.md`) |
| `docker-compose.archivage.yml`, `postgres/` | Archivage continu de la base, en option (`docs/archivage-continu.md`) |
| `exercice-archivage.sh`, `restaurer-archive.sh` | Exercice de restauration mesuré ; restauration réelle, à un instant choisi |
