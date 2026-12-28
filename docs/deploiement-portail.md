# Déploiement à portails séparés : une console, un portail par client

Ce guide décrit l'architecture qui sépare le portail des clients de la console d'analyse, comme le demande le
référentiel PDIS (une machine par commanditaire pour le portail et son stockage, dans une zone d'échange distincte de
la zone d'analyse, IV.3.8.b et IV.3.13.b). Choix et raisons : ADR-0027 et ADR-0037. Le mode tout-en-un
(`docs/deploiement-docker.md`) reste le mode par défaut, pour un SOC qui ne vise pas la qualification.

Keryx fournit le logiciel, le kit et les contrôles décrits ici. La qualification porte sur le prestataire : zones,
filtrage, chiffrement IP entre zones, annuaires, exploitation et organisation restent à sa charge (section 6).

## 1. Architecture

```
 ZONE D'ANALYSE                                      ZONE D'ÉCHANGE (une machine virtuelle par client)
 ┌───────────────────────────────────┐               ┌─────────────────────────────────────────────────┐
 │ Console Keryx (KERYX_MODE=console) │  TLS mutuel   │ Portail ACME (KERYX_MODE=portail)               │
 │  équipe seulement, tous les clients├──────────────▶│  :8443 relais-synchro ─▶ keryx (synchronisation)│
 │  PostgreSQL, ClamAV, Caddy + WAF   │  port 8443    │  :443  Caddy + Coraza/OWASP CRS ◀── navigateurs │
 │                                    │  à l'initiative│        PostgreSQL, ClamAV, comptes ACME         │
 │                                    │  de la console ├─────────────────────────────────────────────────┤
 │                                    ├──────────────▶│ Portail DELTA …                                 │
 └──────────────┬────────────────────┘               └─────────────────────────────────────────────────┘
                │ SMTP (relais de la zone de notification) : seule la console envoie les notifications
```

La console a deux conteneurs applicatifs depuis la 0.18.0 (ADR-0043) : `keryx`, l'API à laquelle l'équipe se connecte,
et `worker`, qui exécute les tâches de fond. Les flèches du schéma qui partent de la console (synchronisation, SMTP)
partent du worker seul : l'API n'ouvre aucune connexion vers les portails, le relais de messagerie ni le modèle.

- La **console** est le kit Docker habituel en mode `console`. L'équipe s'y connecte, les alertes Wazuh y arrivent et
  les notifications en partent. Le rôle Client ne s'y connecte pas.
- Chaque **portail** est le même kit, sur sa propre machine virtuelle, en mode `portail`. Il ne contient que ce que le
  client voit : la projection de `keryx/projection.py`, sans alerte brute, commentaire interne ni donnée d'un autre
  client. Il ne sert que les routes du rôle Client, n'a aucun compte d'administration (guide ANSSI-PA-022 R56) et
  n'ouvre aucune connexion vers la console.
- La console pousse ce qui change dans la projection de chaque client. Elle vient chercher ce que le client saisit,
  le rejoue chez elle, et rapatrie le journal d'audit du portail, dont elle vérifie le scellement.

## 2. Autorité interne de synchronisation

Sur un poste d'administration hors ligne, avec Keryx installé (ou dans le conteneur de la console) :

```sh
keryx pki init    pki/            # autorité dédiée : pki/autorite.pem, pki/autorite.key
keryx pki console pki/            # certificat client de la console : pki/console.pem, pki/console.key
keryx pki portail pki/ ACME       # certificat serveur du portail ACME (acme.portail.keryx)
keryx pki portail pki/ DELTA
```

- Le certificat de la console n'a que l'usage « authentification client » ; celui d'un portail n'a que l'usage
  « authentification serveur », avec le nom `<clé>.portail.keryx`. Un portail compromis ne peut donc ni se présenter
  comme la console auprès d'un autre portail, ni se faire passer pour le portail d'un autre client.
- Conserver `autorite.key` hors ligne (support chiffré, coffre), jamais sur une machine du déploiement. Les
  certificats émis valent 825 jours : les renouveler avant leur échéance (section 5).
- Aucun fichier n'est écrasé : pour réémettre, déplacer l'ancien d'abord.

## 3. Installer la console

Sur la machine de la zone d'analyse, dans `deploy/docker` :

```sh
mkdir -p synchro && cp pki/autorite.pem pki/console.pem pki/console.key synchro/
KERYX_DEPLOIEMENT=console ./install.sh
```

`install.sh` écrit dans `.env` la ligne `COMPOSE_FILE=docker-compose.yml:docker-compose.console.yml`, que toutes les
commandes `docker compose` de ce dossier suivent ensuite, et ajoute le profil `worker` à `COMPOSE_PROFILES`. Il donne
les fichiers de `synchro/` au compte du conteneur de Keryx, le seul à pouvoir les lire ; ils ne sont montés que dans
le service `worker`.

**Console installée avant la 0.18.0.** Les tâches de fond ne tournent plus dans l'API d'une console. Avant de mettre à
jour, ajouter `worker` à `COMPOSE_PROFILES` dans `.env` (par exemple `COMPOSE_PROFILES=antivirus,worker`), puis
lancer `./install.sh` : il refuse de continuer tant que le profil manque. Sans worker, aucune notification ne part
et aucun portail n'est synchronisé ; Administration > État du système le montre (tâches en retard). Le reste de l'installation est celui du kit tout-en-un, avec le premier compte Admin.

## 4. Installer le portail d'un client

Sur la machine virtuelle du client (zone d'échange), dans `deploy/docker` :

```sh
mkdir -p synchro
cp pki/autorite.pem synchro/
cp pki/portail-acme.pem synchro/portail.pem
cp pki/portail-acme.key synchro/portail.key
KERYX_DEPLOIEMENT=portail KERYX_PORTAIL_CLIENT=ACME KERYX_DOMAIN=acme.portail.exemple.fr ./install.sh
docker compose exec keryx python -m keryx.cli portail cle-audit      # clé de scellement de son journal
```

- `install.sh` écrit `COMPOSE_FILE=docker-compose.yml:docker-compose.portail.yml` et `KERYX_PORTAIL_CLIENT` dans
  `.env`. Il impose le profil `antivirus` (ClamAV, IV.3.13.a) et ne crée aucun compte : un portail n'a pas
  d'administrateur (R56).
- Le portail utilise la base PostgreSQL du kit, comme la console (ADR-0038). Le profil `sauvegarde` y est admis.
- Le pare-feu applicatif Coraza avec l'OWASP CRS est en blocage devant le portail, comme dans le kit tout-en-un
  (IV.3.13.g, ADR-0035).
- Le port 8443 (interface de synchronisation) est publié à côté de 443. Le filtrage de la zone d'échange ne doit
  l'ouvrir qu'à l'adresse de la console. `KERYX_SYNC_ADRESSE` restreint l'interface d'écoute de la machine.
- **Sortie réseau du conteneur `keryx`.** Sur un portail, le conteneur `keryx` n'est que sur des réseaux Docker
  internes : il n'a aucune route vers l'extérieur (IV.3.10), et le réseau `keryx-sortie` y est interne quelle que
  soit la valeur de `KERYX_SORTIE_FERMEE`. Docker ne publie un port que depuis un réseau non interne : le port 8443
  est donc publié par le service `relais-synchro`, seul conteneur du réseau `synchro-entree`. Ce relais (même
  image, commande `python -m keryx.relais`) recopie les octets vers `keryx:8443` par le réseau interne
  `synchro-relais`. Il ne déchiffre rien : le TLS mutuel reste établi entre la console et `keryx`, qui seul détient
  le certificat et la clé du portail. Il n'a ni secret, ni volume, ni accès à la base ou aux pièces, et le même
  durcissement que les autres services (lecture seule, utilisateur non root, aucune capability, limites de mémoire,
  de processeur et de processus). Conséquence : dans les journaux de `keryx`, les connexions de la console portent
  l'adresse du relais ; l'adresse réelle de la console se lit dans les journaux du filtrage de la zone d'échange.
  Vérification :

  ```sh
  docker compose exec keryx python -c "import socket; socket.create_connection(('192.0.2.1', 443), 3)"
  ```

  doit échouer aussitôt par « Network is unreachable ». Essai du 23/12/2026 (Docker 29.10, kit du portail installé
  par `install.sh` sous un projet compose à part, supprimé ensuite) : avant le relais, cette connexion aboutissait
  depuis le conteneur `keryx` ; avec le relais, elle échoue, la résolution de noms externe aussi, et un cycle
  complet d'une console (`keryx synchroniser --complet`) passe par le port publié. Le relais ne résout ni
  `postgres`, ni `caddy`, ni `clamav`.
- **Défense en profondeur, facultative.** Le relais, lui, garde la route de sortie du réseau `synchro-entree`. Il
  ne détient rien, mais on peut la lui fermer sur l'hôte : la règle ci-dessous refuse toute connexion ouverte depuis
  ce réseau et laisse passer les réponses aux connexions de la console.

  ```sh
  PONT="br-$(docker network inspect -f '{{.Id}}' "$(docker compose config --format json | python3 -c \
    'import json,sys; print(json.load(sys.stdin)["networks"]["synchro-entree"]["name"])')" | cut -c1-12)"
  iptables -I DOCKER-USER -i "$PONT" -m conntrack --ctstate NEW -j DROP
  ```

  Le nom du pont suit l'identifiant du réseau : il change si le réseau est recréé (`docker compose down` puis
  `up`). La règle est alors à rejouer, et à inscrire dans le mécanisme qui rend le pare-feu de l'hôte persistant.

Puis, dans la console, **Administration > Portails > Déclarer un portail** (ou
`docker compose exec keryx python -m keryx.cli declarer-portail ACME https://<adresse>:8443 https://acme.portail.exemple.fr --cle-audit <clé>`) :

- l'interface de synchronisation `https://<adresse du portail>:8443` ;
- l'adresse du portail pour le client, utilisée dans les notifications et les courriels d'activation ;
- la clé de scellement du journal, qui permet de vérifier le journal rapatrié.

Le premier cycle copie la projection du client. L'écran montre ensuite, pour chaque portail : dernier échange réussi,
dernière erreur, objets en file, notifications retenues, état du journal.

**Comptes des clients.** L'Admin les crée dans la console, dans Administration > Comptes, avec le rôle Client. La
console ne garde aucun mot de passe ni second facteur. Le code d'activation est envoyé par courriel ou rendu une fois
à l'Admin, qui le transmet hors bande. Le client se connecte sur son portail avec son identifiant et ce code comme
mot de passe temporaire. Il enrôle ensuite son application TOTP et choisit son mot de passe, qui n'existe que sur le
portail. Une réinitialisation (mot de passe ou second facteur) délivre un nouveau code et efface les secrets du
portail. Une désactivation ferme aussitôt ses sessions.

## 5. Exploitation

- **Synchronisation.** Un changement déclenche un cycle aussitôt ; sans changement, un cycle a lieu au plus tard toutes
  les `KERYX_SYNC_INTERVAL_S` secondes (15) et une comparaison complète toutes les heures. Un portail coupé ne perd
  rien : la file d'envoi est dans la base de la console, tout est rattrapé dans l'ordre au retour. Les notifications
  au client attendent l'accusé de son portail deux minutes au plus, puis partent avec la mention « portail en retard ».
  Chaque portail est traité à part : un portail injoignable, défectueux ou qui répond n'importe quoi est noté en
  erreur dans Administration > Portails, sans arrêter la synchronisation des autres clients ni retenir leurs
  notifications. Si un portail a appliqué un envoi dont la réponse s'est perdue, il ignore l'envoi suivant du même
  objet, de même numéro de version : la console ne le tient pas pour appliqué et le renvoie aussitôt avec un numéro
  supérieur (désactivation d'un compte, commentaire repassé en interne, pièce retirée).
- **Saisies du client.** Le portail présente une saisie à la console tant qu'il n'a pas reçu son accusé. Si l'accusé
  se perd (délai dépassé, coupure, console arrêtée entre le rejeu et l'envoi) ou si deux cycles se croisent (tâche de
  fond et bouton « Synchroniser maintenant »), la saisie revient à la console : elle n'y est pas rejouée une seconde
  fois. La console garde l'identifiant de chaque saisie rejouée (table `saisies_rejouees`, clé unique par client) et
  rend l'accusé d'origine, appliquée ou refusée avec le même motif : ni commentaire, ni pièce, ni action en double
  (PDIS IV.2.3.l ; ADR-0041).
  Une panne de la console pendant le rejeu (stockage des pièces indisponible, erreur 5xx) n'est pas un refus : la
  saisie reste en attente sur le portail, qui garde le dépôt du client, et elle est rejouée aux cycles suivants, les
  saisies suivantes attendant leur tour. Le premier report est inscrit au journal (`portail.saisie_reportee`). Si la
  panne dure plus de 24 heures, la saisie est refusée et le client le voit sur son portail. Une saisie mal formée ou
  hors des bornes de l'API, un fichier plus gros que la taille maximale d'une pièce sont refusés sans être rejoués.
  Un dépôt isolé que la console ne sait pas ouvrir (`KERYX_QUARANTINE_PASSWORD` différent entre la console et le
  portail) n'est pas refusé : le portail est noté en erreur jusqu'à correction, et garde le dépôt.
  Cycle à la demande : bouton « Synchroniser maintenant » (fait par le worker, l'interface attend son résultat), ou
  `docker compose exec worker python -m keryx.cli synchroniser --complet`. La tâche, le bouton et la commande prennent
  le même bail : un seul cycle à la fois (ADR-0043).
- **Journal d'audit.** Le journal de chaque portail est copié dans la console et vérifié. Une rupture du scellement
  arrête la copie et s'affiche dans Administration > Portails jusqu'à ce que l'Admin la reprenne après examen.
- **Indicateurs** (PDIS IV.5.1.e, g). Le pilotage montre la disponibilité de chaque portail : la part des cycles
  réussis, heure par heure. Il montre aussi les connexions réussies et échouées au portail, et les comptes créés et
  désactivés par mois.
- **Disponibilité vue du client.** Le rapport périodique mesure la liaison entre la console et le portail, pas l'accès du
  client. Pour celui-ci : une sonde placée hors du réseau du prestataire, qui demande `https://<portail>/readyz` sur le
  port 443 chaque minute et attend un code 200.
- **Sauvegarde.** Sur un portail comme sur la console : profil `sauvegarde` (sauvegarde chiffrée planifiée), ou
  `docker compose exec keryx python -m keryx.cli backup <fichier>`.
- **Perte d'un portail.** Tout ce que voit le client se reconstruit depuis la console. Deux cas :
  - **Portail restauré de sa sauvegarde, ou redémarré sur une copie plus ancienne de son disque** (réplication ZFS
    par exemple) : depuis la 0.21.1, la console s'en aperçoit seule au cycle suivant, par le journal du portail
    (sa tête est plus basse que la dernière entrée copiée, ou l'entrée de ce numéro n'a plus le même sceau). Elle
    lui renvoie alors toute la projection du client, retraits compris, et remet à zéro les seuls comptes dont un
    secret (mot de passe, second facteur, codes de secours, clé WebAuthn, activation) a changé sur le portail après
    le point de retour : sans cela, l'ancien secret y redeviendrait valable. Leurs saisies faites depuis sont
    refusées. Ces comptes sont à réactiver avec un nouveau code d'activation ; Administration > Portails affiche la
    date du retour en arrière et leur liste, l'administration affiche une alerte, et le journal d'audit de la
    console porte l'entrée `portail.recul`. Le journal copié de l'installation est gardé tel quel, partie perdue par
    le portail comprise ; la suite est copiée sous le numéro d'installation suivant, à partir du point de retour.
    Avant la 0.21.1, la console ne voyait rien : un compte désactivé depuis la sauvegarde redevenait actif sur le
    portail. Ce qui reste perdu : les saisies du client faites après le dernier cycle (15 s par défaut) et les
    changements de secret faits depuis la dernière copie du journal. Si le journal du portail est signalé rompu, la
    détection attend que l'Admin ait repris la copie. **Plusieurs retours en arrière en moins d'une heure** (bascules
    successives, portail défaillant ou compromis) : tous les comptes du client sont remis à zéro, le portail est
    signalé à examiner, et il n'est rattrapé qu'une fois toutes les cinq minutes au plus ; les envois continuent
    entre-temps. L'examiner, puis le réinitialiser.
  - **Portail perdu sans sauvegarde** : le réinstaller (section 4), puis le réinitialiser.

  Réinitialiser, dans la console : Administration >
  Portails > « Réinitialiser après une réinstallation » (ou `keryx reinitialiser-portail ACME --confirm ACME
  --cle-audit <clé>`), avec la clé de scellement du nouveau portail : sans elle, si la clé secrète du portail a
  changé, son journal est signalé rompu dès la première entrée. La console renvoie toute la projection du client,
  pièces comprises, avec des numéros de version supérieurs : une réinitialisation faite par erreur sur un portail en
  place ne perd rien, mais tous les comptes du client sont alors à réactiver (depuis la 0.21.1, leurs secrets sur le
  portail sont effacés : un portail restauré ne garde ainsi aucun ancien secret). Le journal de l'ancienne installation reste dans la console ; celui de la nouvelle est copié
  et vérifié à part. Les comptes du client sont à réactiver avec un nouveau code d'activation (Administration >
  Comptes) : leurs secrets n'existaient que sur l'ancien portail, et les codes d'activation en cours sont annulés.
  Les saisies que la console n'avait pas encore rapatriées sont perdues.
- **Mises à jour.** Console et portails se mettent à jour avec la même version de Keryx. Mettre à jour la console en
  dernier : le protocole de synchronisation est versionné (`/sync/v1`). Une console et un portail de versions
  correctives différentes d'une même version mineure se parlent, dans les deux sens, le temps de la mise à jour.
- **Portail installé avant le relais de synchronisation (0.19.0 et antérieures).** Le port 8443 passe du conteneur
  `keryx` au conteneur `relais-synchro`. Après la mise à jour du kit et de `KERYX_VERSION`, relancer
  `./install.sh`, ou à la main, dans cet ordre :

  ```sh
  docker compose build
  docker compose up -d postgres keryx caddy    # keryx est recréé : il quitte le réseau publié et libère le port 8443
  docker compose up -d                         # démarre relais-synchro, qui publie le port 8443
  ```

  La synchronisation est coupée entre les deux commandes ; la console la reprend seule au cycle suivant. Rien ne
  change dans la console, ni dans `.env`, ni dans le filtrage de la zone d'échange (même adresse, même port). Si
  une règle `DOCKER-USER` avait été posée sur l'ancien pont `synchro-entree`, la vérifier : le réseau n'est pas
  recréé par cette mise à jour, mais il le serait par un `docker compose down`.
- **Portail installé en 0.14.0 (base SQLite).** Depuis la 0.15.0, le portail utilise PostgreSQL (ADR-0038). Après la
  mise à jour du kit et de `KERYX_VERSION`, sur le portail, recopier l'ancienne base avant de redémarrer Keryx :

  ```sh
  docker compose stop keryx
  docker compose up -d --wait postgres
  docker compose run --rm migrations          # rôle applicatif et schéma de la base neuve
  docker compose run --rm --no-deps \
    -e KERYX_DATABASE_URL_MIGRATIONS="postgresql+psycopg://keryx:$(sed -n 's/^POSTGRES_PASSWORD=//p' .env)@postgres:5432/keryx" \
    keryx python -m keryx.cli copier-base sqlite:////data/keryx.db
  docker compose up -d keryx
  ```

  La copie se fait avec le rôle propriétaire de la base (ADR-0045) : elle remet les numéros automatiques à niveau, ce
  que le rôle applicatif ne peut pas faire. Son mot de passe n'est donné qu'à ce conteneur temporaire.

  La copie garde les comptes du client et leurs secrets, le journal et le suivi de la synchronisation : rien n'est à
  réactiver, la console reprend où elle en était. Elle refuse une base PostgreSQL déjà remplie. Une fois le portail
  vérifié, l'ancien fichier `keryx.db` du volume `keryx_data` peut être supprimé.
- **Renouvellement des certificats.** Émettre les nouveaux certificats avec la même autorité, les déposer dans
  `synchro/`, redémarrer le service `keryx` de la machine concernée.
- **Fin de prestation** (PDIS IV.5.2). `keryx export-client` puis `keryx destroy-client` dans la console retirent le
  client, y compris le suivi de son portail. La machine virtuelle du portail se détruit à part, avec ses volumes.

## 6. Matrice des flux

| N° | Source | Destination | Port | Rôle | Chiffrement, authentification |
|---|---|---|---|---|---|
| P1 | Console, conteneur `worker` (zone d'analyse) | Portail du client (zone d'échange) | 8443/TCP | Synchronisation : projection, saisies, journal | TLS 1.3 mutuel, autorité dédiée ; IPsec agréé entre zones à la charge de l'infrastructure (IV.3.8.e) |
| P2 | Postes du client (enclave de consultation, IV.3.13.h) | Portail du client | 443/TCP | Portail du client | TLS (certificat du portail), pare-feu applicatif, mot de passe et second facteur |
| P3 | Console, conteneur `worker` | Relais de messagerie (zone de notification) | 587/TCP | Notifications au client (numéro du ticket seulement) | STARTTLS ; seule la console envoie (IV.3.12) |
| P4 | Portail | Serveurs de signatures ClamAV, ou miroir interne | 443/TCP | Mise à jour des signatures antivirus | HTTPS ; à faire passer par la zone de mise à jour (IV.3.11) |

Aucun flux ne part du portail vers la zone d'analyse. Aucun flux n'entre dans la console depuis un portail. Les flux
du kit tout-en-un (`docs/deploiement-docker.md`, matrice des flux) restent valables pour la console. Sur un portail,
Keryx n'ouvre aucune connexion sortante (aucune tâche de fond) et son conteneur n'a aucune route de sortie : le port
8443 est publié par le relais `relais-synchro`, qui ne joint que `keryx:8443` (section 4).

## 7. Ce qui reste à la charge du prestataire

Keryx ne fournit pas ces éléments, qui relèvent de l'infrastructure et de l'organisation :

- le chiffrement et l'authentification IP agréés entre zones et avec le SI du client (IV.3.8.e, IV.3.10.c) ;
- le filtrage qualifié aux interconnexions et l'enclave de consultation du client (IV.3.10.b, IV.3.13.h) ;
- le relais de messagerie de la zone de notification (IV.3.12) et la zone de mise à jour (IV.3.11) ;
- la garde de l'autorité de synchronisation, le cloisonnement des machines virtuelles (un hyperviseur ou un réseau par
  client selon l'analyse de risque) et la supervision externe des machines (IV.5.1).
