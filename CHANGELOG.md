# Journal des modifications

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Numérotation : voir `docs/versions.md`.

## [Non publié]

Migration 0058.

### Sécurité

- **Séparation des clients sur un manager Wazuh partagé** (ADR-0056, PDIS IV.3.8.g) : un même manager saisi sous deux adresses (son nom
  chez un client, son IP chez l'autre) passait pour deux serveurs. Keryx n'exigeait alors pas de groupe d'agents par client, et un
  client sans groupe pouvait voir les endpoints de l'autre. Le relevé reconnaît maintenant le manager à ses agents, s'arrête pour les deux
  clients, efface les parcs mêlés et indique à l'Admin lesquels corriger. À faire : la même adresse d'API pour tous les clients
  d'un manager, avec un groupe chacun.
- Horodatage : un jeton refusé rend une phrase de Keryx, plus le texte de la bibliothèque de vérification, qui va au journal (CWE-209).

### Corrigé

- Page Endpoints : une réponse mal formée ou imprévue du manager Wazuh donnait une erreur 500, sans rien signaler ensuite sur la page.
  L'échec est maintenant affiché à l'équipe.
- Alertes à attribuer : une alerte en échec au milieu d'une sélection cachait le sort des autres, déjà attribuées. Chaque alerte a
  maintenant son résultat (`echec` : gardée dans la liste). Une alerte illisible en base ne ferme plus toute la liste.

### Documentation

- Sauvegarde, PostgreSQL et haute disponibilité remis à jour pour la 0.23.0 : guide avec un tableau pour choisir, tableau de ce qui a
  été essayé ou non, liste des contrôles de sécurité de la base et des sauvegardes (`docs/securite.md`, section 7), menaces sur les
  sauvegardes et sur le lien avec la base, flux d'une base hors du kit, dossier d'homologation.

## [0.23.0] : 2027-01-01

Haute disponibilité en option, limites par client, nouvelle page de notifications.

**À lire avant la mise à jour** : migrations 0051 à 0057, appliquées par le service `migrations` du kit. Relancer `./install.sh`.
- **Courte coupure** : l'image de PostgreSQL est reconstruite (même version, 16.16), la base redémarre. Sauvegarder avant.
- **Limite d'alertes partagée** : les clés d'API d'un même client partagent 600 alertes par minute. L'Admin la règle par client.
- **Managers Wazuh 4** : recopier `custom-keryx.py` pour profiter de l'envoi par lots. L'ancien script continue de marcher.
- **`KERYX_SECRET_KEY`** : Keryx refuse maintenant de démarrer avec une clé qui n'est pas celle de la base.
- **Haute disponibilité** : essayée sur une seule machine, jamais sur plusieurs. Rien ne change pour une installation simple.

### Ajouté

- **Débit d'alertes par client** (ADR-0048, section 20) : 600 alertes par minute et par client, réglable par l'Admin, avec une part
  réservée aux alertes High et Critical et au heartbeat. L'équipe est prévenue quand une limitation dure cinq minutes. Les réponses
  429 portent `Retry-After`. Attention : les clés d'API d'un même client partagent maintenant une seule limite. Migration 0052.
- **Alertes reçues par lots** (ADR-0048, section 21) : `POST /api/v1/ingest/wazuh/lot`, 100 alertes au plus. Le script du manager
  vide sa file d'attente par lots de 50 ; recopier `custom-keryx.py` sur les managers pour en profiter.
- **Clôture groupée en false positive** (ADR-0048, section 22) : jusqu'à 200 tickets avec un seul motif, depuis la file. Les tickets
  High ou Critical et les équipements sensibles ou vitaux sont refusés et se traitent un par un.
- **« À approfondir »** (ADR-0055) : quatrième choix de la qualification, pour un ticket que l'analyste n'arrive pas à trancher. Note
  interne obligatoire, ticket toujours ouvert, échéance qui court, tuile dédiée dans la file. Un vrai verdict reste exigé pour
  répondre ou clore ; le client voit « En évaluation ». API : `approfondir` sur `GET /api/v1/tickets`. Migration 0053.
- **Serveur Wazuh partagé** (ADR-0056) : une seule clé d'API pour un manager qui sert plusieurs clients, chaque alerte allant au client
  du groupe de son agent. Sans client certain, l'alerte attend sur la page « Alertes à attribuer », réservée au manager affecté à
  tous les clients du serveur. API : `/api/v1/a-attribuer`, `serveur` à la création d'une clé. Migration 0054.
- **Partage de l'instance entre clients** (ADR-0048, section 23) : analyses IA servies à tour de rôle entre clients et file bornée par
  client ; budget de 6000 alertes par minute pour toute l'instance, qui ne freine que les clients au-dessus de leur part ; quota de
  pièces par client, réglable par l'Admin, sans quota par défaut ; 30 exports par minute et par utilisateur ; 120 secondes de lecture
  par client et par passage dans les indexeurs. Migration 0055.
- **Base PostgreSQL redondante** (ADR-0048, section 24 ; `docs/base-externe.md`) : option « base externe » du kit, barrière qui attend le
  réplica avant chaque envoi vers l'extérieur (5 secondes au plus, l'envoi part toujours), et `keryx apres-bascule`. Le stockage
  objet accepte plusieurs adresses (`KERYX_S3_ENDPOINT`) : la perte d'un nœud ne coupe plus l'accès aux pièces.
- **États partagés entre instances** (ADR-0048, section 25) : un jeton de déconnexion SSO rejoué vers une autre instance est sans effet ; un
  seul relevé du parc à la fois par client ; baux des tâches à l'heure de la base ; écart d'horloge dans « État du système ». Migration 0056.
- **Plusieurs instances** (ADR-0048, section 27 ; `docs/plusieurs-instances.md`) : deux API et deux workers sur une même base, essayés avec
  l'arrêt brutal d'un de chaque. « État du système » montre les instances en marche et ce qui diffère entre elles. Une instance dont la
  clé maîtresse n'est pas celle de la base refuse de démarrer (`keryx cle-acceptee` pour un changement voulu). Migration 0057.
- **Fichier de déploiement** (ADR-0048, section 26, facultatif) : `deploiement.toml` décrit les machines et leur dimensionnement ;
  `keryx deploiement` le contrôle et en tire un fichier Compose par machine. Nombre de processus et de fils de l'API réglables
  (`WEB_CONCURRENCY`, `KERYX_API_FILS`).

### Corrigé

- **Connexion SSO refusée au hasard par le pare-feu applicatif** : environ une connexion sur 2 800 recevait une erreur 403, parce qu'une
  valeur aléatoire de Keryx ressemblait à une injection SQL. Ces valeurs ne contiennent plus de tiret.
- **Activation d'un compte refusée au hasard** (403) : environ un code d'activation sur 10 000 ressemblait à une injection SQL pour
  le pare-feu applicatif du kit. Le code est maintenant fait de 22 lettres. Un code déjà remis et bloqué se remplace en
  réinitialisant la 2FA du compte.
- Interface en anglais : le motif d'un tuning ouvert par Keryx et deux messages sur les rules Wazuh restaient en français.

### Modifié

- **Notifications** (ADR-0054) : une page à la place du petit panneau, avec deux listes, « À faire » et « Pour info ». Marquer lu ou
  non lu, supprimer une ligne, une sélection ou toutes les lues, et annuler. Les échéances dépassées ne font plus une notification
  chacune : un seul bandeau les compte. Migration 0051.
- **Kanban des tickets** : il quitte le menu et devient une vue de la page Tickets, avec un choix « Liste / Kanban » qui garde la
  recherche, le client, la severity et « Mes tickets ». L'adresse `/kanban` ne change pas.
- **Endpoints** : nouveau nom de « Parc Wazuh » et de « Mon parc », dans le menu, les pages, le rapport PDF et l'export CSV
  (`endpoints-CLIENT.csv`). La page est à l'adresse `/endpoints` ; `/parc` y renvoie. Les routes de l'API restent `/api/v1/parc`.
- **Vocabulaire** : l'interface, les messages du serveur, les PDF et les messages d'on-call emploient les termes anglais : false
  positive, severity, criticality, rule, tuning, threshold, on-call, escalation, heartbeat, burst, containment, raw alert, chain of
  custody, post-mortem, hash, token, timestamp, indexer, decoder, audit log, dashboard, firewall, backup, password, mail. Les niveaux
  s'affichent Critical, High, Medium et Low. Les champs de l'API et les valeurs enregistrées ne changent pas (`Critique`,
  `Élevée`, `Moyenne`, `Faible`), sauf le texte des messages.
- Plus aucun tiret cadratin dans Keryx, réponses de l'analyse LLM comprises ; `scripts/verif_depot.py` le contrôle sur tous les
  fichiers. Les tickets déjà créés gardent leur titre.
- **Preuves d'un tuning** : tableau avec titre, machine, verdict et date. La fiche annonce les false positives de la rule qui ne sont
  pas cités (Keryx n'en joint que 50 en ouvrant un tuning seul) et les ajoute en un clic, par lots de 500.
- **Captures du README** refaites avec la nouvelle interface ; `e2e/captures.mjs` les reproduit sur des données fictives.

### Dépendances

- js-yaml 4.3.3 (CVE-2026-162278) : outil de développement seulement, absent de l'image livrée.
- Images de base reconstruites en amont, versions inchangées : Python 3.12, Node 22, PostgreSQL 16.16 (kit et archivage continu), ClamAV 1.5.5. Outils de développement : globals 17.15.1, playwright-core 1.66.1, CodeQL Action 4.39.7 (GHSA-r4rr-x8p7-qv2x, exposition possible de jetons).

## [0.22.0] : 2026-12-30

Interface de l'équipe refondue (console, fiche, palette Ctrl+K, contexte client), sauvegarde horaire et archivage continu de la base, garde-fou contre les rafales.

**À lire avant la mise à jour** : migrations 0049 (une colonne sur `tenants`) et 0050 (une table) ; aucune donnée réécrite. Kit Docker : relancer `./install.sh` et prévoir la place des sauvegardes (section « Modifié »). Pendant une rafale, l'astreinte n'est plus appelée ticket par ticket.

### Ajouté

- **Console des tickets** (ADR-0050) : colonnes « Dernière occurrence », « Machine » et « Client », filtre d'un clic sur la machine, la règle, le client ou la criticité, période (1 h, 24 h, 7 j, 30 j ou dates), colonnes masquables et de largeur réglable. API : `criticite`, `regle`, `agent`, `vu_depuis`, `vu_avant` et tri `last_seen` sur `GET /api/v1/tickets` ; `client` accepte plusieurs clés.
- **Fiche ticket en trois colonnes** (ADR-0051) : faits de l'alerte, alerte JSON complète repliable (recherche, copie, tickets de même valeur), passé de la machine et de la règle, note interne rapide, lien « Ouvrir dans Wazuh » dans l'en-tête. API : `GET /api/v1/tickets/{ref}/alertes`. Le modèle de lien Wazuh accepte `{agent_name}`.
- **Palette Ctrl+K** (ADR-0052) : depuis toute page de l'équipe, recherche de tickets avec le champ et la valeur trouvés, filtre de la file, recherche dans Wazuh, commandes (m'assigner, faux positif, vue regroupée, mes vues). Les alertes brutes ne sont lues que si les tickets, les commentaires et les valeurs relevées ne donnent rien ; la file cherche toujours partout. API : `GET /api/v1/recherche`. Migration 0049 : modèle d'URL de recherche Wazuh par client, facultatif, réglé par l'Admin.
- **Regrouper par** règle, machine ou client dans la console des tickets.
- **Contexte client** (ADR-0053) : consignes, périmètre et contacts en Markdown, montrés sur chaque ticket du client, avec aperçu et versions conservées. Interne au SOC : ni le client, ni son portail, ni son export ne le reçoivent. API : `GET` et `PUT /api/v1/contexte/{client}`, `GET /api/v1/contexte/{client}/versions`. Migration 0050.
- **Garde-fou contre les rafales** (ADR-0048, section 17) : au-delà de 20 tickets d'une même règle chez un client en 10 minutes, l'équipe reçoit un seul message, répété chaque heure si la rafale dure, et la console affiche un bandeau. L'astreinte n'est alors appelée que pour les tickets protégés (criticité Élevée ou Critique, équipement sensible ou vital). Rien ne change pour le client. `keryx rafales` compte les rafales passées. API : `GET /api/v1/rafales`.
- **Copie des sauvegardes hors de la machine** (kit) : `KERYX_BACKUP_COPIE`, demandé par `install.sh`, qui dit clairement à la fin quand aucune sauvegarde ne sort de la machine.
- **Archivage continu de la base** (kit, en option, ADR-0048 lot 3) : chaque écriture part en une minute environ vers un partage chiffré d'une autre machine ; restauration à un instant choisi (`restaurer-archive.sh`) et exercice mesuré (`exercice-archivage.sh`). Mode d'emploi : `docs/archivage-continu.md`.
- Commande `keryx apres-restauration` ; documents `docs/reprise-autre-site.md` et `docs/clauses-convention.md`.

### Corrigé

- Après une restauration, des numéros de ticket déjà notifiés à un client pouvaient resservir pour un autre ticket. `keryx restore` avance la numérotation de 1000 par client et l'inscrit au journal. Même chose pour les réglages (`ACME-R3`) et les règles Wazuh numérotées par Keryx (110000 et suivants) : 100 numéros sautés.
- Pare-feu applicatif du kit : la recherche de la page Règles était refusée (403) quand le texte ressemblait à une attaque.
- Assigné, affectation groupée : au clavier, une flèche suffisait à changer l'assigné. Le choix attend maintenant Entrée ou « Valider » ; à la souris, rien ne change.
- Commentaire et description : un texte tapé pendant l'envoi était effacé. La saisie est suspendue le temps de l'envoi.
- La sonde du conteneur `sauvegarde` restait verte quand les sauvegardes s'étaient arrêtées : elle contrôle l'âge de la dernière.
- Fiche du client : un contact sans seuil, qui reçoit un courriel pour chaque ticket, est signalé.
- Pare-feu applicatif du kit : un réglage de règle dont le motif ou les conditions citent une commande ou du HTML était refusé (403). `./install.sh` applique la nouvelle configuration.
- Rapport : la « disponibilité » des portails séparés mesurait la liaison avec la console ; le libellé le dit.
- Un filtre enregistré depuis « Critiques non assignés », « En attente du client » ou « Dossiers incomplets » perdait son critère.
- Un caractère nul dans l'adresse ou une date extrême donnait une erreur 500 au lieu d'un refus.
- `keryx backup` interrompu laissait une archive tronquée sous son nom définitif.

### Modifié

- **Kit, à vérifier à la mise à jour** : le profil `sauvegarde` fait une archive par heure et garde les 48 dernières, plus une par jour pendant 14 jours (une par jour et 14 auparavant) : prévoir la place. Disque plein, les plus vieilles sont supprimées, jamais les trois dernières. `KERYX_BACKUP_INTERVAL_S` et `KERYX_BACKUP_KEEP` déjà écrits dans `.env` sont respectés.
- File de l'équipe : triée par dernière occurrence (avant : par échéance) ; la colonne « Gravité » est retirée, le nom de la machine ne figure plus dans le titre affiché. Le portail client ne change pas.
- Fiche ticket : la fusion et l'ouverture du mode crise sont dans le menu « Actions », l'assigné dans l'en-tête, les tickets liés sous la description.
- Astreinte : un ticket qui ne l'avait pas prévenue l'appelle quand une nouvelle alerte le fait passer Élevé ou Critique, si cette criticité est choisie et que personne ne l'a pris en charge.
- Raccourcis clavier : actifs aussi quand le focus est sur une case à cocher.

## [0.21.1] : 2026-12-24

Correctif de sécurité des portails séparés, décisions de haute disponibilité du 24/12/2026 (ADR-0048, section 16) et guide aligné sur elles.

**À lire avant la mise à jour** : migration 0048 (deux colonnes sur `portails` ; aucune table nouvelle, aucune donnée réécrite). Mettre à jour la console : le rattrapage d'un portail restauré se fait côté console et marche avec des portails de la 0.21.0.

### Sécurité

- **Portail restauré d'une sauvegarde, ou redémarré sur une copie plus ancienne de son disque** (ADR-0048, sections 16.2 et 16.4) : la console ne s'en apercevait pas. Elle comparait ce qu'elle envoyait à son propre dernier envoi : un compte désactivé depuis la sauvegarde redevenait actif sur le portail, et un ancien mot de passe ou un ancien second facteur y redevenait valable. Elle le voit maintenant au cycle suivant par le journal du portail (tête plus basse que la dernière entrée copiée, ou sceau différent), lui renvoie tout, retraits compris, et remet à zéro les seuls comptes dont un secret a changé sur le portail depuis le point de retour (nouveau code d'activation à donner) ; leurs saisies faites depuis avec l'ancien secret sont refusées. Entrée d'audit `portail.recul` ; date et comptes à réactiver affichés dans Administration > Portails et dans les alertes de l'administration. La copie du journal de l'installation est gardée ; la suite est copiée sous le numéro d'installation suivant, à partir du point de retour. Plusieurs retours en arrière en moins d'une heure : tous les comptes du client remis à zéro, portail signalé à examiner, rattrapage au plus toutes les cinq minutes. « Réinitialiser » remet maintenant à zéro tous les comptes du client (un portail restauré ne garde aucun ancien secret). Une revue indépendante et sa contre-revue ont trouvé treize défauts dans les premiers jets, corrigés avant publication (ADR-0048, section 16.4).

### Corrigé

- Kit Docker : `./install.sh` redémarre Caddy quand un fichier de `caddy/` (Caddyfile, pare-feu applicatif) est plus récent que son démarrage. Caddy ne lit sa configuration qu'au démarrage : après une mise à jour du kit, l'ancienne configuration restait en service. La 0.21.0 annonçait que relancer `./install.sh` appliquait la règle 10050 du pare-feu : il fallait en fait `docker compose restart caddy`.

### Documentation

- **Portail restauré** (`docs/deploiement-portail.md`) : la page disait « rien d'autre à faire » après la restauration d'un portail ; elle décrit maintenant le rattrapage automatique (ci-dessus) et ce qui reste perdu.
- **Guide de haute disponibilité** aligné sur les décisions du 24/12/2026 (ADR-0048, sections 14 et 16) : sauvegarde de Keycloak chiffrée à la source (elle contient en clair la clé qui signe les jetons) ; base de Keycloak toujours à part ; objectifs publiés (2 h et un jour ouvré, puis 15 min et 4 h après le lot 3) ; réplication asynchrone avec deux PostgreSQL, quorum synchrone seulement avec trois sur un site ; topologie qualifiée sur des hyperviseurs dédiés par zone, avec les références de l'ANSSI, zone d'échange sur deux hôtes sans grappe, vote externe hors de la machine de sauvegarde ; portails sur réplication ZFS permis à partir de cette version.

## [0.21.0] : 2026-12-24

Haute disponibilité, premiers lots (ADR-0048) et rattrapage des alertes de Wazuh 4 (ADR-0049). La haute disponibilité reste à construire : une seule instance de l'API est prise en charge, et le guide `docs/guide-haute-disponibilite.md` décrit ce qui se fait dès maintenant (sauvegarde copiée hors de la machine, machine de secours, exercice de restauration).

**À lire avant la mise à jour** : migration 0047 (colonne `origine` sur `raw_alerts` et `alertes_ecartees`, colonnes `rattrapage_*` sur `tenants` ; aucune table nouvelle, aucune donnée réécrite), appliquée par le service `migrations` du kit. Relancer `./install.sh`.
- **Rattrapage Wazuh 4 actif par défaut** pour chaque client en Wazuh 4 dont l'indexeur est déjà réglé (« Contexte Wazuh »). Il part du premier passage après la mise à jour : l'historique ne devient pas des tickets. Le compte de lecture doit pouvoir lire `wazuh-alerts-*`, ce que le contexte demandait déjà ; Keryx interroge l'indexeur de ces clients une fois par minute. Sur un indexeur partagé, chaque client doit avoir sa source (manager ou cluster). Coupure par client dans Administration > Clients > Paramétrer, ou pour l'instance avec `KERYX_RATTRAPAGE_W4_POLL_S=0`.
- **Plusieurs managers pour un client** : chaque manager doit avoir son propre nom d'hôte.
- **`/readyz`**, nouvelle route publique : y pointer la surveillance externe. Elle répond 503 tant que la base ne répond pas ou que son schéma n'est pas à la révision du code. Un reverse proxy autre que celui du kit doit la laisser passer.
- **Réponses 503** avec `Retry-After` quand la base est injoignable (au lieu de 500) : un client de l'API qui réessayait sur 500 doit réessayer sur 503. Le script d'intégration Wazuh 4 le fait déjà.
- **Règle de mise à jour** (`docs/exploitation.md`) : une seule version du schéma à la fois, arrêt court et annoncé ; sur plusieurs machines, arrêter toutes les instances, migrer une fois, redémarrer partout.
- Nouveaux réglages, tous facultatifs : `KERYX_DB_*` (pool, délais, keepalives, `KERYX_DB_STATEMENT_TIMEOUT_MS` coupé par défaut), `KERYX_MIGRATIONS_ATTENTE_S` (600), `KERYX_RATTRAPAGE_W4_POLL_S` (60), `KERYX_RATTRAPAGE_W4_DELAI_S` (300), `KERYX_RATTRAPAGE_W4_FENETRE_S` (900), `KERYX_RATTRAPAGE_W4_MAX_PAR_PASSAGE` (20000). Sans réglage, chaque connexion à PostgreSQL est contrôlée avant usage, avec un délai de connexion de 5 s et des keepalives.

### Ajouté

- **Rattrapage des alertes de Wazuh 4.x** (ADR-0049) : Keryx relit les alertes dans l'indexeur du client et ingère celles que l'envoi du manager n'a pas apportées. `integratord` lance un processus par alerte et reprend la lecture de `alerts.json` à la fin du fichier quand le manager redémarre : en rafale, l'arriéré était perdu. Tâche de fond `rattrapage-wazuh4`, délai de grâce de cinq minutes, curseur par client, reprise exacte après une panne, aucun doublon avec l'envoi dans les deux ordres [PDIS IV.2.1.w, IV.2.1.aa]. Les alertes rattrapées sont comptées par client (administration, État du système, Politique) : un nombre non nul signale un problème dans la chaîne d'envoi. Essayé sur un manager et un indexeur Wazuh 4.14.10 jetables.
- `GET /readyz` : sonde de disponibilité ; `/healthz` reste le signe de vie (ADR-0048, lot 2 ; PDIS IV.5.1.e).
- Connexions à PostgreSQL robustes (ADR-0048, lot 1) : contrôle avant usage, délai de connexion, keepalives, pool réglable ; URL à plusieurs hôtes avec `target_session_attrs=read-write` lue partout où l'URL sert (moteur, migrations, sauvegarde, restauration, copie de base, rôles).
- Migrations sous verrou (ADR-0048, lot 4) : deux lancements simultanés réussissent, le second attend le premier.
- Étude de haute disponibilité (ADR-0048) et guide d'exploitation : audit « plusieurs instances », topologies physiques et Proxmox VE, objectifs publiés (aujourd'hui 2 h de perte au plus et reprise en un jour ouvré), décisions du mainteneur.

### Modifié

- Kit Docker : `install.sh` termine son attente sur `/readyz` ; Caddy répond 503 avec `Retry-After` quand Keryx est injoignable, au lieu d'une page 502 vide. La sonde du conteneur `keryx` reste sur `/healthz`.
- La lecture des findings de Wazuh 5 et le rattrapage partagent un moteur de lecture de l'indexeur (`keryx/lecture_indexeur.py`), sans changement de comportement.

### Corrigé

- Après un redémarrage ou une bascule de la base, la première requête de chaque instance finissait en erreur 500.
- Deux migrations lancées ensemble : l'une échouait.
- Deux managers d'un même client qui écrivaient le même identifiant d'alerte : la seconde alerte était prise pour un renvoi et perdue, sans trace. La clé de dédoublonnage est maintenant l'identifiant et le manager (nom, cluster, nœud).
- `keryx backup` avec une URL à plusieurs hôtes : `pg_dump` ne la comprenait pas.
- Kit Docker, pare-feu applicatif : un utilisateur pouvait être bloqué au hasard (403) juste après sa connexion, quand la valeur aléatoire de son cookie de session ou CSRF ressemblait à une injection SQL pour la règle 942100 du CRS (constaté en intégration continue). Ces deux cookies, tirés et vérifiés par Keryx, sont retirés des règles d'attaque (règle 10050) ; les autres cookies restent inspectés. Relancer `./install.sh` (ou redémarrer Caddy) pour l'appliquer.

### Sécurité

- `keryx backup` et `keryx restore --pg-url` passaient le mot de passe de la base dans l'argument `--dbname` de `pg_dump` et `pg_restore`, lisible dans la liste des processus de la machine le temps de la commande. Il ne passe plus que par `PGPASSWORD` (V-2026-007).
- Cloisonnement du rattrapage [PDIS IV.3.8.g] : relecture refusée sur un indexeur partagé sans source distincte par client, requête bornée par la source, chaque document revérifié, document hors source écarté et tracé. Un battement de cœur n'est jamais rattrapé (il masquerait une chaîne muette).
- Journal d'audit : activation, coupure, échecs, rétablissement et alertes rattrapées [PDIS IV.3.9.c].

## [0.20.0] : 2026-12-24

Réception des alertes de Wazuh 5 (ADR-0047). Wazuh 4.x continue de fonctionner sans changement : les deux versions sont prises en charge en même temps, avec une détection automatique par client.

**À lire avant la mise à jour** : migration 0046, appliquée par le service `migrations` du kit (relancer `./install.sh`). Elle ajoute des colonnes à `tenants`, `tickets` et `regles_client` et porte les identifiants de règle à 64 caractères ; aucune table nouvelle, rien n'est réécrit dans les données, les tickets existants sont tenus pour Wazuh 4.
- **Rien ne change pour un client en Wazuh 4.x.** La lecture des alertes de Wazuh 5 est coupée par défaut pour chaque client.
- **Brancher un client en Wazuh 5** (détail : `integrations/wazuh/README.md`, section « Wazuh 5 ») : un compte de lecture de l'indexeur limité à `read` sur `wazuh-findings-v5-*` et `wazuh-events-v5-*` (sur un indexeur partagé, sécurité au niveau du document sur `wazuh.agent.groups`) ; dans Keryx, Administration > Clients > Paramétrer : adresse de l'indexeur, compte, autorité de certification et source du client (« Cluster » ou « Groupe d'agents »), obligatoire dès que deux clients lisent le même indexeur ; cocher « Lire les alertes de Wazuh 5 ». Le worker doit pouvoir joindre l'indexeur.
- Les labels d'agent n'existent plus en Wazuh 5 : régler l'importance des équipements sur les fiches du parc. Les règles `high` ouvrent des tickets de criticité Moyenne : imposer la criticité d'une règle dans la Politique si besoin.
- Nouveaux réglages, tous facultatifs : `KERYX_MIN_NIVEAU_WAZUH5` (`medium`), `KERYX_WAZUH5_POLL_S` (60 ; 0 coupe la lecture), `KERYX_WAZUH5_FENETRE_S` (900), `KERYX_WAZUH5_MAX_PAR_PASSAGE` (5000).
- Essayé sur un indexeur et un manager Wazuh 5.0.0 jetables, sans agent connecté : la validation sur une préproduction Wazuh 5 avec de vrais agents reste à faire (liste dans `docs/memo-wazuh5.md`).

### Ajouté

- **Alertes de Wazuh 5** : Keryx lit lui-même les alertes (« findings ») dans l'indexeur de chaque client, avec son compte de lecture. Tâche de fond `findings-wazuh5`, curseur par client, fenêtre relue à chaque passage, dédoublonnage sur l'identifiant du finding, reprise exacte après une panne de Keryx ou de l'indexeur ; un finding que Keryx ne sait pas lire est journalisé, jamais ignoré en silence. Activation par client, par l'Admin [PDIS IV.2.1.w].
- Échelle de niveaux de Wazuh 5 : `critical` Critique, `high` Moyenne, `medium` Faible ; `low` et `informational` n'ouvrent pas de ticket. Le niveau d'origine est affiché sur le ticket, le rapport et le catalogue des règles. Pas de montée de criticité selon le nombre d'occurrences.
- Importance d'un équipement réglée dans Keryx, sur la fiche de l'agent (« Parc Wazuh », manager d'équipe) ; elle prime sur le label `importance` de Wazuh 4.x, qui reste lu [PDIS IV.2.1.q, r].
- Version de Wazuh d'un client : détectée (version du manager, puis format des dernières alertes), ou choisie par le manager d'équipe dans la Politique.
- Source Wazuh de type « groupe d'agents » (`groupe:<nom>`), pour un manager Wazuh 5 partagé entre plusieurs clients.
- Battement de cœur d'un client en Wazuh 5 : constaté à chaque lecture de l'indexeur, quand un événement récent de sa source y est écrit (plus d'agent 000 ni de règle XML).
- Contexte d'un ticket Wazuh 5 et dernier événement par agent du parc lus dans `wazuh-events-v5-*`.
- Catalogue des règles : une règle Wazuh 5 y entre à sa première alerte, sous l'identifiant porté par l'alerte, avec son identifiant Content Manager ; les findings conservés servent à l'essai avant mise en service d'un réglage Wazuh 5.

### Modifié

- Relevé du parc sur un manager Wazuh 5 : le champ `node_name` n'est plus demandé (le manager le refusait) ; le relevé réussit.
- Identifiants de règle portés à 64 caractères (tickets, catalogue, alertes écartées, table MITRE, criticité imposée par règle).
- L'ingestion, MITRE, les éléments relevés et l'analyse par le modèle lisent une structure unique (`keryx/alerte_wazuh.py`), qu'elle vienne d'une alerte 4.x ou d'un finding 5.x. L'alerte brute reste conservée telle quelle.

### Sécurité

- Cloisonnement de la lecture des findings [PDIS IV.3.8.g] : un finding lu par la connexion d'un client n'est rattaché qu'à ce client. Sur un indexeur partagé, la requête est bornée par la source du client et la lecture est refusée si cette borne manque ; chaque finding reçu est revérifié ; un agent portant les groupes de deux clients n'est lu pour aucun.
- Activation de la lecture, échecs, rétablissement, findings hors source, rejetés ou abandonnés : inscrits au journal d'audit [PDIS IV.3.9.c].

## [0.19.1] : 2026-12-23

Correctifs de la revue de code et de sécurité de la 0.19.0 : 34 constats (3 élevés, 10 moyens, 21 faibles, aucun critique), chacun couvert par un test de non-régression. Aucune fuite entre clients n'avait été obtenue par l'API.

**À lire avant la mise à jour** : migration 0045 (colonne `audit_export.seq_confirme` ; sous PostgreSQL, déclencheur d'ajout seul sur `audit_log` et `audit_portails`), appliquée par le service `migrations` du kit. Relancer `./install.sh`.
- **Journal d'audit en ajout seul dans la base** : le rôle applicatif n'a plus `UPDATE`, `DELETE` ni `TRUNCATE` sur `audit_log`. Un script d'exploitation maison qui modifiait le journal échouera : passer par le rôle propriétaire (`docs/exploitation.md`).
- **Export syslog** : à chaque redémarrage du processus qui exporte, le récepteur reçoit de nouveau les dernières entrées (au moins 200, et tout ce qui a moins de 5 minutes). Écarter les doublons sur le couple numéro et sceau.
- **Portails séparés, kit Docker** : le port de synchronisation 8443 passe du conteneur `keryx` au nouveau service `relais-synchro`, et `keryx` n'a plus aucune sortie réseau. Mettre à jour les portails d'abord, la console en dernier ; sur chaque portail, relancer `./install.sh` (procédure dans `docs/deploiement-portail.md`, section 4). Les deux sens restent compatibles pendant la mise à jour.
- **Pièces jointes** : une archive ZIP précédée de données (octets placés devant, exécutable auto-extractible) est désormais isolée comme « non analysable ». Les pièces déjà déposées ne sont pas reclassées.
- **Connexion** : la limite de débit dépend maintenant de l'adresse ; `FORWARDED_ALLOW_IPS` doit désigner le reverse proxy (déjà le cas dans le kit).
- **Kit** : `KERYX_BACKUP_KEEP=0` ou une valeur non entière arrête désormais le service `sauvegarde` au démarrage. Profil `sso` : une adresse de Keycloak avec un « ; » dans le chemin répond 400.
- Installation à un seul rôle superutilisateur (hors kit) : une ligne « CLOISONNEMENT AFFAIBLI » apparaît au démarrage, car la Row-Level Security ne s'applique pas à ce rôle.

### Sécurité

- Synchronisation : un objet que le portail ignore après une réponse perdue n'est plus tenu pour appliqué par la console ; la désactivation d'un compte client, un commentaire repassé en interne ou une pièce retirée arrivent toujours au portail (revue E1).
- Une alerte ne peut plus faire grossir un ticket sans limite : techniques MITRE dédoublonnées et bornées (20 techniques, 20 tactiques, 200 caractères par nom) ; une alerte de 45 ko donnait un ticket de 47 Mo (revue E2).
- Un portail défectueux ou compromis n'arrête plus la synchronisation des autres clients ni la libération de leurs notifications (revue E3).
- Pièces jointes : une archive chiffrée précédée de quelques octets n'échappe plus à l'isolement ; la pièce et chaque entrée sont lues par leur répertoire central (revue M1).
- Journal d'un portail : une entrée dont la date ou un sceau est mal formé est refusée au rapatriement et neutralisée à l'export ; un portail ne peut plus injecter de ligne dans le flux syslog de la console (revue M2).
- Journal d'audit en ajout seul sous PostgreSQL (déclencheur, droits retirés au rôle applicatif) ; le contrôle automatique ne suit plus un point de reprise écrit directement en base (revue M3).
- La console lit en flux et borne ce qu'un portail lui renvoie (pièce, archive d'un dépôt isolé) (revue M7).
- Connexion : un inconnu ne peut plus bloquer le compte d'un autre. Échecs comptés par identifiant et par adresse, avec un plafond par identifiant ; décision prise avant toute vérification du mot de passe (revue M9 ; ADR-0010 ; OWASP ASVS 5.0.0 6.3.1, 6.1.1).
- Kit du portail : le conteneur `keryx` n'est plus que sur des réseaux internes ; le port de synchronisation est publié par le service `relais-synchro` (même image, relais TCP sans secret ni volume, durci) (revue M10).
- Second facteur : des essais simultanés ne dépassent plus le plafond d'échecs ; la limite de débit en base est exacte sous des requêtes simultanées (revue F1). Le mot de passe actuel demandé pour le changer ou régénérer les codes de secours est limité à 10 échecs par 5 minutes (revue F3). Délier un compte du SSO ferme ses sessions SSO (revue F20).
- Un rôle PostgreSQL superutilisateur ou `BYPASSRLS` donné à l'application est signalé au démarrage et par `keryx roles-base --etat` (revue F4). Le filtre de l'ORM borne aussi les six tables filles, sous SQLite comme sous PostgreSQL (revue F21).
- Modèle de langage : la connexion part vers l'adresse contrôlée, sans seconde résolution du nom (revue F6). Le titre d'un ticket est rendu inerte dans Mattermost, Slack et Teams (mentions, liens) (revue F7).
- Kit, Keycloak : un chemin portant un « ; » est refusé avant le filtre de la console d'administration (revue F18). Rejeu des dépôts du portail : bornes du formulaire repassées (revue F19). Interface : les actions en attente d'un compte ne sont plus rejouées sous le compte suivant sur le même navigateur (revue F16).

### Corrigé

- Export syslog TCP ou TLS : ce qui avait été remis au réseau sans arriver est renvoyé après une coupure et à chaque démarrage (curseur confirmé en base ; `KERYX_SYSLOG_REJEU`, `KERYX_SYSLOG_REJEU_S`) (revue M4).
- Synchronisation sous PostgreSQL : un changement validé en retard ne passe plus sous le curseur du portail (revue M5). Une panne passagère de la console pendant le rejeu ne détruit plus le dépôt du client : la saisie attend et est rejouée (revue M6).
- Rapports PDF : plus d'erreur 500 sur un contenu long ou mal emboîté ; un rapport non produit n'est plus inscrit au journal (revue M8).
- Erreurs 500 supprimées : fiche d'un ticket dont l'alerte porte un nom de collecteur invalide (revue F5), analyse d'une alerte dont `data` n'est pas un objet (revue F10), import ATT&CK mal formé (422) (revue F11), réponses mal formées de Wazuh 4 et 5 (revue F12), webhook avec un caractère non ASCII, refusé à l'enregistrement (revue F13).
- Déconnexions annoncées par le fournisseur d'identité : seuls les jetons refusés comptent dans la limite (revue F2).
- Tâches de fond : un passage dont le bail est perdu s'arrête et est inscrit en erreur (revue F8). Une reprise du contrôle du journal n'est plus écrasée par un passage en cours (revue F9).
- Kit : `KERYX_VERIFIER_SIGNATURE=non` est pris en compte par `install.sh` (revue F14) ; `KERYX_BACKUP_KEEP=0` ne supprime plus toutes les sauvegardes (revue F15) ; le fichier des points de contrôle est monté aussi pour le worker (revue F17).

## [0.19.0] : 2026-12-23

**À lire avant la mise à jour** : migration 0044 (Row-Level Security), sans effet sur les données, réversible (`alembic downgrade 0043`), sans effet sous SQLite. Fin de l'architecture issue de l'audit de la 0.16.0 (ADR-0041, ADR-0045).
- **Kit Docker : relancer `./install.sh`**, pas `docker compose up -d` seul. Le script ajoute `POSTGRES_APP_PASSWORD` à `.env` ; sans elle, `docker compose` refuse de démarrer et le dit. L'API, le worker et la sauvegarde se connectent désormais avec le rôle `keryx_app`, sans droit sur le schéma. Le nouveau service `migrations` crée ce rôle et applique les migrations avant le démarrage de Keryx, puis s'arrête : `docker compose ps -a` le montre terminé (code 0), c'est normal. Sauvegarder le `.env` modifié. Essayé sur une installation 0.18.1 existante et sur une installation neuve.
- **Hors du kit** : rien n'est imposé. Sans `KERYX_DATABASE_URL_MIGRATIONS`, un seul rôle sert les migrations et l'application, comme avant ; la Row-Level Security s'applique quand même à ce rôle s'il n'est pas superutilisateur. Pour séparer les rôles : `docs/exploitation.md`, « Rôles PostgreSQL et Row-Level Security ».
- Un accès direct à la base avec un rôle non superutilisateur (`psql`, `pg_dump` à la main, outil de supervision qui lit les tickets) ne voit plus aucune ligne des tables à client sans `SET keryx.portee = 'systeme'`. `keryx backup` s'en charge.
- `keryx restore --pg-url` et `keryx copier-base` demandent le rôle propriétaire de la base cible. Portail 0.14.0 : la procédure de copie de `docs/deploiement-portail.md` a changé.

### Sécurité

- Row-Level Security de PostgreSQL (ADR-0045 ; ADR-0041, décision 4 ; PDIS IV.3.8.g, PRIS IV.3.d, OWASP ASVS 5.0.0 8.2.2, 8.3.1, 8.4.1) : la base applique elle-même le cloisonnement par client, sous les routes et sous le filtre de l'ORM. Activée et forcée sur les 27 tables à client et sur 6 tables filles (commentaires, événements d'un ticket, chaîne de possession, évaluations des analyses, événements et preuves d'un réglage). Chaque transaction annonce la portée de sa session par des réglages de transaction (`SET LOCAL`, jamais conservés par une connexion du pool) ; sans portée, aucune ligne. Le SQL brut est couvert. Contrôle par mutation : filtre des routes et filtre de l'ORM retirés ensemble, la matrice de cloisonnement passe encore.
- Rôles PostgreSQL séparés (ADR-0045 ; OWASP ASVS 5.0.0 13.2.2) : un rôle propriétaire du schéma applique les migrations ; le rôle applicatif ne peut ni créer, modifier, vider ou supprimer une table, ni désactiver une politique, et n'a pas `BYPASSRLS`. Kit Docker : le mot de passe du rôle propriétaire n'est plus donné qu'au service `migrations`.

### Ajouté

- Réglage des règles pour un client en Wazuh 5 (ADR-0040, lot 9 ; `docs/regles-wazuh5.md`). Keryx lit la règle Sigma dans l'indexeur du client et génère la règle modifiée : exception (sélection d'exclusion), changement de niveau, désactivation. Aperçu sur la fiche du réglage, fichier `keryx_<CLE>_wazuh5.json` avec empreinte, téléchargement inscrit à l'audit ; même circuit de validation, même registre et même bulletin qu'en Wazuh 4.x. Sur un indexeur partagé, une exception est limitée au groupe d'agents du client.
- Envoi des règles à Wazuh 5 par l'API Content Manager, avec les garde-fous de l'envoi 4.x (Wazuh dédié au client, compte d'écriture, accord écrit, décision d'un manager) : écriture en espace Draft, promotion en espace Test, relecture et essai avant toute mise en service, retour arrière. Essayé sur un indexeur Wazuh 5.0.0.
- Réglage `KERYX_DATABASE_URL_MIGRATIONS` et commande `keryx roles-base` (`--etat` contrôle les rôles et la Row-Level Security sans rien modifier). Kit Docker : service `migrations`, réseau `migrations-postgres`, `POSTGRES_APP_PASSWORD`.
- Tests : la description OpenAPI, l'ordre de résolution des routes, leurs dépendances, les intergiciels et les gestionnaires d'exceptions sont figés par une référence versionnée (`tests/data/openapi-reference.json`) ; une route ajoutée ou modifiée demande de la régénérer volontairement (`python scripts/reference_openapi.py --ecrire`).
- ADR-0045 (rôles PostgreSQL et Row-Level Security). Étude d'architecture : intégration de Velociraptor pour l'investigation et la réponse sur les postes depuis un ticket (ADR-0046, statut « proposé », sans code).

### Modifié

- Code : `keryx/api.py` découpé en modules de routes par domaine (1 812 lignes avant, 442 après : `routes_auth`, `routes_ingestion`, `routes_tickets`, `routes_traitement`, `routes_pieces`, `routes_interface`, `debit`), sans changement de comportement : la description OpenAPI est identique à l'octet (ADR-0041, complément du 23/12/2026).
- Un client en Wazuh 5 n'est plus refusé par le générateur de règles. Wazuh 5.0 ne permet ni de modifier ni de désactiver une règle fournie par Wazuh (espace Standard) : Keryx le dit sur la fiche du réglage et propose l'exception appliquée par Keryx.
- La version du manager lue par le relevé du parc est gardée même quand la liste des agents échoue (manager Wazuh 5). Le compte d'écriture des règles est effacé aussi quand l'adresse de l'indexeur du client change.
- `keryx backup` sous PostgreSQL lit à travers les politiques en portée système et n'exporte plus les droits ; après une restauration dans une base neuve, `keryx roles-base` les repose. Alembic repose les droits du rôle applicatif après chaque migration.
- Suite de tests sous PostgreSQL : l'application se connecte avec un rôle applicatif ; ni lui ni le rôle propriétaire des tests ne sont superutilisateurs.

### Limites connues

- La portée est annoncée par l'application : la Row-Level Security arrête une erreur de programmation (filtre oublié, SQL brut, table fille lue sans son ticket), pas l'exécution de SQL arbitraire avec le rôle applicatif. Tables sans politique, bornées par les routes : clients, comptes, sessions, cloche, suivi d'un portail. Coût non mesuré sur une base volumineuse.
- Kit Docker : le rôle propriétaire `keryx` reste superutilisateur de l'instance PostgreSQL (rôle d'initialisation de l'image) ; il n'est plus employé que par le service `migrations`.
- Wazuh 5 : Keryx ne reçoit pas encore les alertes de Wazuh 5 (ingestion à faire) ; l'essai d'un réglage sur événements conservés se réduit donc à la relecture des règles. Les identifiants de règle Wazuh 5 (UUID, 36 caractères) n'entrent pas encore au catalogue (32 caractères). Le relevé du parc d'un manager Wazuh 5 échoue encore (`node_name`).

## [0.18.1] : 2026-12-23

**À lire avant la mise à jour** : aucune migration. Kit Docker : relancer `./install.sh` (ou `docker compose build caddy`) pour reconstruire l'image de Caddy.

### Corrigé

- Kit Docker : Caddy ne démarrait pas (« exec /usr/bin/caddy: operation not permitted », redémarrage en boucle, `install.sh` en échec sur `/healthz`) avec un constructeur qui conserve les attributs étendus (Docker 29 et buildx). L'image de construction officielle de Caddy pose `XCADDY_SETCAP=1` : xcaddy ajoutait la capability `cap_net_bind_service` au binaire, que le conteneur durci (`cap_drop: ALL`, `no-new-privileges`, utilisateur non root) ne peut plus accorder au lancement. Elle est désactivée (`XCADDY_SETCAP=0`) ; Caddy écoute sur 80 et 443 sans capability (`ip_unprivileged_port_start=0`). Le durcissement du conteneur est inchangé (ADR-0023, ADR-0035).
- La construction de l'image de Caddy échoue si une capability réapparaît sur le binaire, et la CI vérifie que Caddy se lance avec le durcissement du kit.

## [0.18.0] : 2026-12-23

**À lire avant la mise à jour** : migrations 0042 (tâches de fond) et 0043 (points de contrôle du journal d'audit), additives, appliquées par l'image au démarrage. Architecture issue de l'audit de la 0.16.0 (ADR-0041, ADR-0043, ADR-0044).
- **Console (`KERYX_MODE=console`) : le déploiement change.** Les tâches de fond (notifications, astreinte, synchronisation des portails, analyse par le modèle, export et contrôle du journal) tournent dans le nouveau service `worker`, plus dans l'API. Avant la mise à jour, ajouter `worker` à `COMPOSE_PROFILES` dans `deploy/docker/.env`, puis lancer `./install.sh` (il refuse de continuer tant que le profil manque). Sans worker, aucune notification ne part et aucun portail n'est synchronisé ; « État du système » le montre. Les certificats de `synchro/` et le réseau `synchro-sortie` passent au worker ; `keryx synchroniser` se lance dans le worker. Le code d'activation d'un compte n'est plus envoyé par courriel : il est rendu une fois à l'Admin, qui le transmet hors bande.
- **Tout-en-un et portail** : rien à faire, les tâches restent dans l'API ; le worker est en option (profil `worker`).
- **Contrôle automatique du journal d'audit** activé par défaut (toutes les 24 h, `KERYX_AUDIT_CONTROLE_S`) : une rupture de la chaîne apparaît dans « État du système ». Un changement de `KERYX_SECRET_KEY` est vu comme une rupture.
- Les conteneurs `keryx` et `worker` ont 40 secondes pour s'arrêter, le temps que les tâches en cours se terminent.

### Sécurité

- Cloisonnement : seconde barrière sous les routes (ADR-0044 ; PDIS IV.3.8.g, PRIS IV.3.d, OWASP ASVS 5.0.0 8.2.2, 8.3.1, 8.4.1). Chaque session de base annonce sa portée (clients du compte, Admin, ou système avec un motif) ; toute requête de l'ORM sur une des 27 tables à client est bornée à cette portée : lectures, comptages, sous-requêtes, relations, UPDATE et DELETE en masse. Une route qui oublierait son contrôle de client ne rend plus l'objet d'un autre client. Une session sans portée déclarée ne lit aucune table à client (`PorteeAbsente`), et une écriture hors portée est refusée (`HorsPortee`). Les lectures voulues sur tous les clients sont déclarées une à une, avec leur motif. Contrôle par mutation : la fonction d'accès des routes privée de son filtre, la matrice de cloisonnement passe encore.
- Mode worker (défaut en console ; ADR-0041 décision 5, PDIS IV.3.8.d) : l'API exposée à l'équipe n'ouvre plus de connexion vers le relais de messagerie, les portails ni le modèle.
- Réseau Docker dédié au modèle de langage (`keryx-modele`, interne) : le worker seul y joint un serveur de modèle conteneurisé, sans que la sortie de Keryx soit ouverte, et ce serveur n'a aucune route vers l'extérieur (ADR-0039, complément du 23/12/2026).
- Journal d'audit : vérification et point de contrôle automatiques (ADR-0007, complément du 23/12/2026 ; PDIS IV.3.9.c). Vérification incrémentale depuis le dernier point vérifié, complète tous les 7 jours (`KERYX_AUDIT_VERIF_COMPLETE_S`) ; point de contrôle inscrit au journal, conservé en base, exporté en syslog, en option écrit dans un fichier d'un répertoire monté (`KERYX_AUDIT_CONTROLE_DIR`) et horodaté RFC 3161. Rupture (entrée modifiée, supprimée, sceau faux, fin du journal supprimée) signalée par une entrée `audit.controle_rompu`, l'état « rompu » et un bandeau de l'administration, avec le numéro de la première entrée en défaut.

### Ajouté

- Registre des tâches de fond (`keryx/taches.py`, ADR-0043) : dix tâches déclarées une fois, un bail par tâche en base (une tâche ne tourne jamais deux fois en même temps, même entre plusieurs processus ; bail repris après `KERYX_TACHES_BAIL_S`, 120 s), arrêt propre (`KERYX_TACHES_ARRET_S`, 25 s). « État du système » : dernier passage, durée, processus, dernière erreur de chaque tâche.
- Commande `keryx worker` (`--une-fois`, `--seulement TACHE`, `--etat`) et réglage `KERYX_TACHES` (`api`, `worker`, `aucune`). Kit Docker : service `worker` (profil `worker`, imposé pour une console).
- Commande `keryx controle-journal` (un passage à la demande ; `--reprendre NUMÉRO` après examen d'une rupture).
- Réglages `KERYX_AUDIT_CONTROLE_S`, `KERYX_AUDIT_CONTROLE_DIR`, `KERYX_AUDIT_VERIF_COMPLETE_S`, `KERYX_TACHES`, `KERYX_TACHES_BAIL_S`, `KERYX_TACHES_ARRET_S`, `KERYX_NOTIFY_ENVOI_S`, `KERYX_MODELE_RESEAU`.
- ADR-0043 (tâches de fond et worker), ADR-0044 (portée de session et filtre de l'ORM).

### Modifié

- Construire l'application ne démarre plus aucun fil : les tâches démarrent avec le serveur. `keryx travailleur-llm` équivaut à `keryx worker --seulement analyse-llm`.
- « Synchroniser maintenant », la réinitialisation d'un portail et `keryx synchroniser` prennent le bail de la tâche de synchronisation : un seul cycle à la fois.
- Avec plusieurs processus, il n'est plus nécessaire de couper les intervalles des tâches sur tous sauf un : le bail les départage.
- `keryx verify-audit`, « Vérifier la chaîne » et `keryx restore` relisent le journal par lots ; sur une entrée supprimée, le numéro signalé est celui de l'entrée manquante.
- Kit Docker : `KERYX_WAZUH_AGENTS_POLL_S` est transmis aux conteneurs (il était documenté mais pas transmis).

### Limites connues

- Le filtre de l'ORM ne couvre ni le SQL brut ni les tables filles sans `tenant_id` (commentaires, événements du ticket, chaîne de possession) : c'est l'objet de la Row-Level Security, prévue après la séparation des rôles PostgreSQL (ADR-0041, décision 4).
- Keryx ne notifie pas l'Admin d'une rupture du journal (ni courriel ni webhook) : l'alerte hors de Keryx passe par l'entrée exportée en syslog.

## [0.17.0] : 2026-12-23

**À lire avant la mise à jour** : migrations 0040 (boîte d'envoi des notifications, saisies rejouées des portails) et 0041 (curseur de l'export du journal d'audit), additives et réversibles, appliquées par l'image au démarrage. Fiabilité issue de l'audit de la 0.16.0 (ADR-0041, ADR-0042). Quatre changements à connaître :
- **Export syslog du journal d'audit** : les détails ne sortent plus par défaut (`KERYX_SYSLOG_DETAILS=masques`, empreinte SHA-256 seule). Un décodeur ou une règle Wazuh qui lisait leur contenu ne le trouve plus. `complets` n'est admis qu'avec `KERYX_SYSLOG_TRANSPORT=tls`, sinon Keryx refuse de démarrer et dit pourquoi. Les entrées écrites par la ligne de commande, les tâches de fond et les portails partent désormais aussi : le volume augmente, et après une coupure du récepteur des doublons sont possibles (les écarter sur `seq` et `hash`). Le curseur part de la dernière entrée présente : l'historique n'est pas renvoyé. Kit Docker : nouvelles variables à recopier depuis `.env.example`.
- **Droits des managers** (ADR-0041, décision 2) : un manager qui n'est pas affecté à tous les clients ne crée ni ne supprime plus un modèle de réponse commun, et n'écrit plus la table de correspondance MITRE ni l'import du référentiel ATT&CK (403). Avant la mise à jour, vérifier dans « Administration, Revue des comptes » que les managers qui tiennent ces objets sont affectés à tous les clients, client de démonstration compris ; après la création d'un client, les y affecter.
- **OIDC et stockage S3 ne lisent plus `HTTP_PROXY` ni `HTTPS_PROXY`** : un déploiement qui passait par un mandataire d'environnement doit ouvrir le flux direct.
- **Analyse par modèle de langage : prompt 4.0.** Rejouer l'échantillon de validation (`docs/analyse-llm.md`, « Valider un modèle ») avant de se fier aux analyses. L'empreinte du texte envoyé au modèle change à chaque relance.

### Sécurité

- Objets communs à tous les clients réservés à qui couvre tous les clients (ADR-0041, décision 2 ; PDIS IV.3.8.g, PRIS IV.3.d) : un modèle de réponse commun ne se crée et ne se supprime que par un manager affecté à tous les clients ; la table de correspondance MITRE et l'import du référentiel ATT&CK ne s'écrivent que par l'Admin ou par un tel manager. Refus en 403 au format RFC 9457. Un manager limité garde les modèles propres à ses clients et consulte la table MITRE.
- Matrice de tests du cloisonnement route par route (ADR-0041) : toute route de l'application est déclarée avec sa portée (`tests/cloisonnement_declarations.py`) ; une route non déclarée fait échouer la suite. Les 85 routes qui nomment un objet d'un client, dont les 47 que l'audit avait relevées sans test entre clients, sont rejouées par un Admin, un manager, un analyste et un compte client d'un autre client : 403 ou 404, réponse identique à celle d'un objet inexistant, aucune donnée ni modification de l'autre client. Aucune fuite trouvée.
- Export syslog du journal d'audit : détails masqués par défaut ; transport TLS (`KERYX_SYSLOG_TRANSPORT=tls`, RFC 5425, TLS 1.2 au minimum, certificat et nom d'hôte vérifiés, autorité privée par `KERYX_SYSLOG_CA`, aucune option ne désactive la vérification) ; les entrées écrites hors de l'API (création d'un compte Admin par `keryx add-user`, `destroy-client`, purge, restauration, notifications, synchronisation) et les journaux des portails sont maintenant exportés (ADR-0041 décision 1 ; PDIS IV.3.9.c, IV.3.9.k).
- Sortie HTTP commune (ADR-0042) : toute requête HTTP émise par Keryx passe par `keryx/sortie_http.py` : `http` et `https` seulement, aucune redirection suivie, aucun mandataire lu dans l'environnement, TLS 1.2 au minimum et certificat vérifié, durée totale et taille de réponse bornées. Modèle de langage, horodatage RFC 3161, OIDC, stockage S3, indexeur et API Wazuh, envoi des règles, astreinte, VirusTotal et synchronisation des portails. Un test refuse toute connexion ouverte hors de ce module, sauf les sorties qui ne sont pas du HTTP (ClamAV, syslog).
- OIDC : un émetteur en `https` ne peut plus désigner un point de jetons ou des clés de signature en `http`. Horodatage, OIDC et S3 : échange entier borné (30 s, 15 s, 300 s) et coupé à l'échéance même au goutte à goutte ; réponses d'OIDC (1 Mio) et de S3 (64 Mio) bornées.
- Analyse par modèle de langage, durcissement contre l'injection de prompt (ADR-0042, prompt 4.0 ; OWASP LLM01:2025) : données du ticket transmises en blocs encadrés par un jeton aléatoire tiré pour chaque requête ; marqueurs de dialogue des modèles courants (`<|im_start|>`, `<|eot_id|>`, `[INST]`, `<start_of_turn>`…) rendus inertes ; un texte qui ressemble à une consigne adressée au modèle est signalé dans le commentaire, plafonne la confiance à « faible » et laisse une trace au journal d'audit (`injection_suspectee`). Réponse lue par un schéma fermé (clés hors schéma ignorées, types contrôlés, textes et listes bornés, liens désarmés) ; un appel d'outil glissé dans la réponse est ignoré et tracé. Un fait qui reprend un avis glissé dans l'alerte (« exercice validé », « déjà traité ») est marqué non vérifié.
- Notifications : l'envoi ne se fait plus transaction ouverte ni sous le verrou du journal d'audit ; un relais SMTP ou un webhook lent ne retient plus les autres écritures (qualification, commentaire, connexion, ingestion).

### Corrigé

- Une notification restée `en_attente` après un arrêt de Keryx n'était jamais renvoyée et n'apparaissait nulle part. Elle est maintenant reprise (`en_attente` depuis plus de 2 minutes ou `en_cours` depuis plus de 5 minutes, cinq prises au plus, puis `echec` et moyen secondaire du client ; PDIS IV.2.3.a, b, h, j).
- Portail séparé : une saisie du client (commentaire, pièce, état du ticket, action, mesure) n'est plus rejouée deux fois quand l'accusé n'arrive pas au portail ou quand deux synchronisations se croisent ; la console garde l'identifiant de chaque saisie rejouée et rend l'accusé d'origine (PDIS IV.2.3.l). Les notifications retenues jusqu'à l'accusé du portail sont libérées une seule fois.
- Deux tâches qui envoient la même notification (envoi immédiat, relance, deux processus) ne produisent plus deux messages : chaque ligne est prise par une mise à jour conditionnelle, sous SQLite comme sous PostgreSQL.
- Une entrée du journal d'audit écrite puis annulée dans la même session ne peut plus être exportée.
- Masquage des secrets avant l'envoi au modèle : une ligne très longue répétant certains mots ne coûte plus plusieurs secondes.

### Ajouté

- Boîte d'envoi des notifications (`keryx/boite_envoi.py`), commune aux courriels du client, à l'astreinte, à l'escalade, au battement de cœur et au moyen secondaire : prise atomique, résultat conditionnel, reprise. « État du système » : notifications en attente depuis plus de 10 minutes, avec bandeau de l'administration.
- Exportateur du journal d'audit à curseur (`keryx/export_audit.py`, ADR-0007, complément du 23/12/2026) : une tâche de l'API relit le journal après le dernier numéro exporté, envoie dans l'ordre et n'avance qu'après un envoi accepté ; rattrapage après une panne du récepteur, nouvel essai de 1 s à 60 s, renvoi des entrées de la dernière minute après une coupure ; journal de chaque portail exporté avec son curseur. « État du système » : à jour, en retard, en échec, entrées en attente, dernier envoi, dernière erreur.
- Transports syslog `tcp` (RFC 6587, cadrage `octets` ou `lf`) et `tls` (RFC 5425, port 6514 par défaut) ; `udp` reste la valeur par défaut. Réglages `KERYX_SYSLOG_TRANSPORT`, `KERYX_SYSLOG_CA`, `KERYX_SYSLOG_CADRAGE`, `KERYX_SYSLOG_DETAILS`, `KERYX_SYSLOG_POLL_S`.
- `GET /api/v1/me` renvoie `tous_clients`.
- ADR-0042 (sortie HTTP commune et données non fiables du modèle de langage). Jeu d'essais d'injection (`tests/test_llm_injection.py`, `tests/data/injections_llm.json`), essais de la sortie commune (`tests/test_sortie_http.py`), de la boîte d'envoi, du rejeu du portail et de l'export à curseur.

### Modifié

- Notifications : nouveau statut `en_cours` au registre ; `attempts` compte les prises. Garantie d'envoi « au moins une fois » : un arrêt entre l'envoi et l'inscription du résultat peut donner un second message identique (contenu inchangé : référence et lien). La tâche de relance (`KERYX_NOTIFY_RETRY_S`) démarre aussi sans relais SMTP, pour qu'un courriel en attente finisse en `non_envoye_smtp_absent` et déclenche le moyen secondaire.
- L'envoi syslog ne se fait plus dans la requête de l'API ; les commandes en ligne ne démarrent pas la tâche d'export, l'API exporte ce qu'elles écrivent. `GET /api/v1/admin/system` : `syslog` vaut « non configuré », « à jour », « en retard » ou « en échec ».
- Table MITRE : en lecture seule, avec l'explication, pour un manager qui n'est pas affecté à tous les clients.
- Commentaire de l'analyse : « valeurs retrouvées dans l'alerte » remplace « faits retrouvés ».

## [0.16.1] : 2026-12-22

**À lire avant la mise à jour** : aucune migration. Correctifs issus de l'audit de la 0.16.0 (ADR-0041). Trois réglages peuvent empêcher le démarrage s'ils étaient permissifs : `KERYX_LLM_URL` vers une adresse publique (refusée sauf `KERYX_LLM_AUTORISER_PUBLIC=true`, en https), `KERYX_LLM_URL` avec identifiants, paramètres ou fragment, et `KERYX_TSA_URL` en `http://` (https exigé, sauf `KERYX_TSA_ALLOW_HTTP=true` sans identifiant). Un serveur de modèle joint seulement par une redirection doit être réglé sur son adresse finale. La clé `syslog` de `GET /api/v1/admin/system` ne vaut plus « configuré » (voir Modifié).

### Sécurité

- Analyse par modèle de langage : Keryx ne suit plus aucune redirection du serveur du modèle. En 0.16.0, une redirection 301, 302 ou 303 était suivie et la clé `KERYX_LLM_CLE_API` renvoyée à la nouvelle adresse, y compris vers un autre hôte ; une redirection vers `ftp://` était suivie aussi. Toute redirection met maintenant l'analyse en erreur.
- `KERYX_LLM_URL` est contrôlée au démarrage, par `keryx travailleur-llm` et à chaque appel : `http` ou `https`, sans identifiants, paramètres ni fragment ; boucle locale et adresses privées admises ; adresse publique refusée, sauf `KERYX_LLM_AUTORISER_PUBLIC=true`, en `https` seulement et avec avertissement au journal (ADR-0041).
- Horodatage RFC 3161 : `KERYX_TSA_URL` doit être en `https`. `http` n'est admis qu'avec `KERYX_TSA_ALLOW_HTTP=true` et sans identifiant (`KERYX_TSA_USER`, `KERYX_TSA_PASSWORD`, `KERYX_TSA_BEARER`), qui partait en clair. Les variables `HTTP_PROXY` et `HTTPS_PROXY` ne sont plus lues, la réponse est bornée à 64 Kio.
- Un compte retiré d'un client par l'Admin (ou un compte client déplacé vers un autre client, ou un compte qui change de nature) n'apprend plus rien des tickets de ce client : ses tickets ouverts sont désaffectés, avec un événement au registre du ticket et une entrée au journal d'audit, et sa cloche est vidée de ce qui porte sur eux. Une seule fonction décide désormais qui est prévenu pour un ticket : l'assigné s'il est actif, analyste ou manager et affecté au client, sinon l'équipe du client. Cela vaut pour la réponse du client, la décision d'une mesure d'endiguement, les mentions et l'alerte d'échéance [PDIS IV.3.8.g, PRIS IV.3.d, ISO/IEC 27002:2022 5.18].
- Export syslog du journal d'audit : les échecs d'envoi ne sont plus ignorés en silence. Ils sont comptés, écrits au journal de l'application (au plus une fois par minute) et affichés dans Administration, État du système, avec le dernier envoi accepté et la dernière erreur ; un bandeau d'alerte apparaît dans l'administration (ASVS 5.0 16.3.4).
- Documentation corrigée : l'export syslog est en UDP, en clair, sans garantie de livraison ni rattrapage, et n'inclut ni la ligne de commande, ni les tâches de fond, ni les journaux des portails. Il ne remplace pas le point de contrôle archivé (ADR-0007, complément du 22/12/2026 ; couverture PDIS IV.3.9.c et IV.3.9.k nuancée). Correction prévue en 0.17.0 (ADR-0041).

### Corrigé

- `KERYX_LLM_DELAI_S` borne la durée complète d'un appel du modèle (connexion en 5 s au plus) : un serveur qui répond au goutte à goutte ne gèle plus la file. Une réponse du modèle de plus de 4 Mo donne l'erreur « trop volumineuse ».
- Kit Docker : `KERYX_LLM_CLE_API` est transmise au conteneur ; l'exemple `KERYX_LLM_URL=http://127.0.0.1:18085`, inutilisable depuis le conteneur, est remplacé par l'adresse de la passerelle du réseau ou de la machine du modèle.
- `docs/securite.md`, `docs/configuration.md` et la matrice des flux disent maintenant que le texte du ticket part vers le serveur de modèle désigné par l'exploitant.
- Envoi des règles au manager Wazuh : le retour arrière, le rechargement et l'envoi répondent 409 avec ce qu'il faut corriger quand l'adresse de l'API du manager a été retirée ou est devenue invalide, ou quand le compte d'écriture a été effacé, au lieu d'une erreur 500 ; l'envoi reste dans son état, sans verrou.
- `keryx synchroniser` ne démarre plus aucune tâche de fond, relève de la file d'analyses du modèle local comprise : avec `KERYX_LLM_ACTIF=true`, la commande pouvait prendre une analyse puis l'abandonner en se terminant, ce qui bloquait la file jusqu'à l'expiration du délai.
- `KERYX_SYSLOG_HOST` accepte une adresse IPv6 (auparavant aucun envoi ne partait, sans erreur visible).
- Une entrée très longue du journal d'audit (ancienne version d'une description de ticket) n'était pas envoyée du tout, ou pouvait être coupée par le récepteur au milieu des détails.
- Un résolveur de noms lent ne ralentit plus chaque requête lors de l'export syslog : la résolution est gardée en mémoire et un seul fil l'attend.

### Modifié

- Décisions issues de l'audit de la 0.16.0, argumentées dans l'ADR-0041 : détails du journal exportés masqués par défaut (0.17.0), objets communs réservés aux managers de tous les clients (0.17.0), modèle sur une adresse publique refusé par défaut (0.16.1), Row-Level Security après le filtre de l'ORM et la séparation des rôles PostgreSQL, worker en option en tout-en-un et par défaut en mode console (0.18.0).
- Nouveau réglage `KERYX_SYSLOG_MAX_OCTETS` (1024 par défaut, ramené entre 480 et 65 507), transmis par le kit Docker. Au-delà de cette taille, l'en-tête et le bloc structuré restent intacts et le message devient `{"tronque":true,"octets":N,"details_sha256":"…"}` (RFC 5424 §6.1, RFC 5426 §3.2). Les lignes de plus de 1 024 octets ne portent donc plus leurs détails.
- `GET /api/v1/admin/system` : la clé `syslog` vaut « non configuré », « configuré, aucun envoi depuis le démarrage », « à jour » ou « en échec » (la valeur « configuré » disparaît) ; nouvel objet `audit_export` (protocole, destination, dernier succès, échecs, dernière erreur) ; nouvelle clé `modele` (serveur du modèle : adresse locale, privée, publique autorisée).
- Horodatage : le certificat de l'autorité est vérifié avec les autorités du système ou celles de `SSL_CERT_FILE` (dans le kit : `KERYX_CA_BUNDLE`), TLS 1.2 au minimum. Hors kit et sans `SSL_CERT_FILE`, la confiance passe du lot `certifi` au magasin du système.
- Nouveaux réglages : `KERYX_LLM_AUTORISER_PUBLIC`, `KERYX_TSA_ALLOW_HTTP`, `KERYX_SYSLOG_MAX_OCTETS`.

## [0.16.0] : 2026-12-22

**À lire avant la mise à jour** : migrations 0038 (nouvelles tables, colonne `source` des commentaires) et 0039 (catalogue des règles, rempli à partir des tickets existants ; réglages des règles ; alertes écartées ; envois des règles à Wazuh), appliquées par l'image au démarrage. La fonction d'analyse est coupée par défaut. Le retour en 0037 est destructeur : il supprime les analyses, les logs ajoutés, les évaluations et les commentaires de l'analyse automatique et de retour ; sauvegarder la base avant. L'archive de restitution change de contenu (voir Sécurité) : un outil qui la relisait doit être adapté. Nouvelle variable facultative `KERYX_DEPOT_PIECE_USER_LIMIT` (30 dépôts de pièce par minute et par compte par défaut).

### Ajouté

- Catalogue des règles de détection par client (ADR-0040, PDIS IV.2.1.i) : page « Règles » de l'équipe, après « Parc Wazuh ». Pour chaque règle vue chez un client : alertes, tickets, tickets qualifiés, taux de faux positifs (faux positifs sur tickets qualifiés, et pondéré par les alertes), délai moyen de qualification, incidents avérés sur 180 jours, criticité imposée ; fenêtre de 7 à 365 jours, tri, recherche, détail par agent et tickets récents. Tenu par l'ingestion et rempli à la migration 0039 à partir des tickets existants. Réservé à l'équipe sur ses clients ; détruit avec le client. Premier lot du réglage des règles (Kanban, bulletin d'état, envoi à Wazuh à venir).
- Réglage des règles de détection (ADR-0040) : onglet « Réglages » de la page Règles, Kanban à six états (à examiner, proposé, validé, déployé, vérifié, abandonné) et fiche de chaque réglage (`ACME-R1`). Un analyste ou un manager propose un réglage depuis le catalogue (exception ciblée sur des agents, des adresses IP ou des champs, changement de niveau, désactivation, nouvelle règle), avec son motif, son origine et les tickets qui le justifient ; un manager autre que l'auteur le valide ; le déploiement dans Wazuh est déclaré à la main avec la version du jeu de règles, reportée sur les nouveaux tickets du client. Historique sur la fiche et journal d'audit ; réservé à l'équipe, détruit avec le client. Keryx n'écrit rien dans Wazuh.
- Seuil de faux positifs par client (ADR-0040, lot 4), dans la Politique : quand une règle atteint le taux réglé (50 % de faux positifs sur au moins 10 tickets qualifiés en 30 jours par défaut), Keryx ouvre seul un réglage « à examiner », avec le constat chiffré et les faux positifs en preuve. L'équipe décrit ensuite les conditions et un manager valide : rien n'est appliqué d'office. Pas de second réglage tant qu'un autre est en cours sur la règle, ni pendant la fenêtre qui suit un réglage clos. Réexamen à chaque qualification, au changement de seuil et toutes les heures (`KERYX_REGLAGES_SEUIL_S`).
- Règle Wazuh 4.x générée à partir des réglages validés (ADR-0040, lot 5) : aperçu sur la fiche du réglage et onglet « Fichier Wazuh » de la page Règles, avec le fichier `keryx_<CLE>.xml` du client à déposer à la main dans `etc/rules`, son empreinte SHA-256, les réglages inclus et ceux qui ne se génèrent pas (avec la raison), et les consignes de dépôt. Chaque téléchargement est inscrit au journal d'audit avec l'empreinte ; la version proposée au déploiement est le nom et l'empreinte du fichier. Règles filles construites à partir des valeurs typées, chaque valeur échappée octet par octet : rien n'est recopié tel quel. Numéro de règle de 110000 à 119999 attribué à la validation. Le manager Wazuh d'un client est tenu pour partagé tant qu'il n'est pas déclaré dédié dans la Politique (nouvelle case « Manager Wazuh dédié à ce client ») : les règles y sont limitées aux agents du client et aucune règle n'est désactivée. Vérifié sur un manager Wazuh 4.14.10 ; une exception retire aussi les événements écartés des corrélations de la règle (force brute, par exemple), ce que la fiche rappelle. Pour un manager en Wazuh 5, le générateur (Sigma) reste à écrire : Keryx le dit au lieu de produire un fichier inutilisable. Keryx n'écrit toujours rien dans Wazuh.
- Exception appliquée par Keryx à l'ingestion (ADR-0040, lot 6), en attendant le réglage dans Wazuh : choix « Par Keryx, à l'ingestion » à la création d'une exception ciblée, mise en service pour 1 à 90 jours, prolongeable par un manager avec un motif. Les alertes visées ne créent ni ticket ni notification mais sont gardées telles quelles avec leur empreinte, listées sur la fiche du réglage (compteur sur la carte du Kanban) et l'équipe peut en faire un ticket. Jamais pour une alerte de criticité Élevée ou Critique. Chaque alerte écartée est inscrite au journal d'audit ; même rétention que les alertes brutes, remises dans l'archive de restitution (`alertes-ecartees.json`) et détruites avec le client. L'API d'ingestion répond 202 `{"status": "ecartee"}`.
- Suivi des règles de détection (ADR-0040, lot 7) : sur la fiche d'un réglage en service, comparaison des 14 jours avant et après sa mise en service (alertes, alertes visées, tickets, faux positifs), gardée à l'historique quand un manager le déclare vérifié ; un réglage vérifié peut être retiré. Onglet « Bulletin » de la page Règles : bulletin d'état des règles d'un client sur une période (règles créées, modifiées ou retirées avec leur motif, règles vues pour la première fois, réglages en service et en cours, 20 règles les plus déclenchées), en PDF marqué TLP:AMBER à remettre au client, chaque production inscrite au journal d'audit avec son empreinte (PDIS IV.2.1.j, k, l). Registre des règles du client en CSV, retraits datés et jamais effacés (IV.2.1.i). Pilotage : règles créées, modifiées ou retirées par mois et par origine, délai moyen après une demande du client (IV.5.1.e, f).
- Envoi des règles par Keryx au manager Wazuh 4.x d'un client (ADR-0040, lot 8), onglet « Fichier Wazuh » : seulement sur un manager déclaré dédié dans la Politique, avec un second compte d'API réservé à l'écriture des règles et la référence de l'accord écrit du client, saisis par l'Admin (sans eux, rien ne change : dépôt à la main). « Envoyer et tester » dépose le fichier `keryx_<CLE>.xml` puis rejoue par logtest des alertes conservées de chaque règle réglée : la règle de Keryx doit s'appliquer aux alertes visées et à elles seules, sinon le fichier précédent est remis. Rien ne change dans l'analyse avant le rechargement des règles, décidé par un manager, qui déclare les réglages déployés avec la version du fichier. Retour au fichier précédent en un clic. Un envoi à la fois par client, chaque étape au journal d'audit, envois détruits avec le client. Vérifié sur un manager Wazuh 4.14.10 (`tests/test_wazuh_envoi_reel.py`, facultatif).
- Analyse des tickets par un modèle de langage local, facultative (ADR-0039, `docs/analyse-llm.md`, `KERYX_LLM_ACTIF`) : chaque nouveau ticket est mis en file, un seul travailleur traite une analyse à la fois et écrit un commentaire interne étiqueté. Le modèle peut demander des logs ; l'analyste les colle puis relance l'analyse. Pouce « Utile » ou « À corriger » par version d'analyse, avec un commentaire obligatoire visible de l'équipe SOC pour un avis défavorable. Les évaluations sont conservées, le modèle ne les lit pas. Commandes `keryx travailleur-llm`, `keryx analyser-llm` (reprise des tickets existants) et `keryx file-llm` (suspendre, reprendre, annuler). Secrets masqués avant l'envoi au modèle, file par priorité, réponse structurée avec champ source, machine et fenêtre des demandes de logs fixées par Keryx. Contrôles faits par Keryx sur la réponse (champs et valeurs retrouvés dans l'alerte, liens et identifiants, confiance plafonnée, caractères parasites retirés), une analyse défaillante passe en erreur sans bloquer la file, aucun modèle imposé (clé d'API facultative `KERYX_LLM_CLE_API`) ; commande `analyser-llm --criticite`.
- Réouverture d'un ticket clos par l'équipe : bouton « Rouvrir le ticket… » de la fiche, vers « En évaluation », avec un motif interne d'au moins 10 caractères. Le client voit le changement au registre et reçoit une notification, sa demande de réouverture est soldée. Le verdict est effacé : le ticket doit être requalifié avant d'être de nouveau clos, l'ancien verdict reste au registre interne. Le client ne rouvre pas seul (ADR-0027, complément du 21/12/2026). Auparavant, la demande de réouverture du client ne pouvait qu'être refusée.

### Modifié

- Menu du manager : le Pilotage passe en tête. L'analyste garde sa file de tickets en premier.
- Nouveau logo KeryxOps (carré liseré de bleu, K bleu, KERYX en blanc et OPS en bleu clair) dans la barre latérale, sur la page de connexion et en icône d'onglet. Dessiné en tracés SVG, servi avec l'interface, sans police ni ressource externe. Le logiciel garde son nom, Keryx.

### Sécurité

- Contexte Wazuh conservé comme preuve : la pièce n'est plus enregistrée sous le TLP plancher du client. Elle prend le TLP du ticket relevé au plancher, comme les autres pièces, et une sensibilité choisie en dessous est refusée (422). Auparavant, un ticket descendu sous le plancher par un manager faisait descendre la preuve avec lui (ADR-0033).
- Archive de restitution d'un client (`/politique/{client}/export`, `keryx export-client`) : elle est construite comme la vue du client (mêmes lignes et mêmes colonnes que l'API et le portail). Elle ne contient plus le bloc PRIS, la synthèse et le retour d'expérience, la classification ISI, les échéances et l'astreinte, les pièces non visibles du client et la chaîne de possession, les recherches VirusTotal, les liens, le registre de crise, les modèles, les commentaires internes, les analyses automatiques, les retours d'évaluation ni les événements internes. Le journal d'audit remis écarte aussi les entrées qui les recopient. Les alertes brutes du client restent remises. La destruction et sa simulation comptent toujours toutes les données (ADR-0039, décision 11).
- Dépôt d'une archive ZIP : budget de décompression de 100 Mo cumulé sur toutes les archives imbriquées d'un même dépôt, et compté sur les octets réellement lus. Auparavant, une archive de 20 Mo contenant des archives imbriquées pouvait faire décompresser plusieurs dizaines de Go à l'API. Une archive déposée au-delà de 100 Mo décompressés, d'un taux de compression de 100 (au-dessus de 10 Mo) ou de 10 000 entrées est refusée avant toute décompression ; un dépassement dans une archive imbriquée classe la pièce « non analysable ». Dépôts limités à 30 par minute et par compte (`KERYX_DEPOT_PIECE_USER_LIMIT`), sans toucher au rejeu des saisies du portail (ADR-0008, complément du 21/12/2026).
- Rétention : à la purge des alertes brutes d'un ticket clos, le texte envoyé au modèle et les logs ajoutés sont remplacés par une mention. Le commentaire de l'analyse automatique est conservé comme ceux des analystes (ADR-0039, décision 12).
- Compte de service `service-llm` : l'Admin ne peut plus le modifier, le désactiver ni lui donner un mot de passe ou un second facteur (409, tracé) ; l'identifiant est réservé.
- Les commentaires du client ne sont plus transmis au modèle sous l'étiquette « Commentaire d'analyste » : seuls ceux de l'équipe le sont.
- Journal d'audit : les détails de `antivirus.analyse` (nom et empreinte d'une pièce), `analyse_llm.*` et `portail.saisie*` sont masqués à l'Admin.
- Évaluation d'une analyse : une analyse d'un autre client donne la même réponse qu'une analyse inexistante.

### Corrigé

- Qualification : une fois un verdict ou des dommages enregistrés, le choix vide (« À qualifier », ou dommages non renseignés) n'est plus proposé. Il n'était pas envoyé au serveur, qui n'efface rien, alors que le panneau annonçait « Qualification enregistrée » et restait marqué non enregistré.
- Cloche : après « Tout marquer comme lu », la réponse suivante d'un client recharge de nouveau la fiche ouverte.
- VirusTotal : une recherche manuelle aboutie vide le champ et n'est plus annoncée comme saisie non enregistrée.
- Affectation groupée : la liste « Affecter à » ne propose que les personnes qui peuvent recevoir les tickets de chaque client sélectionné, et suit la sélection. Elle gardait la liste du premier ticket choisi.
- PostgreSQL : deux écritures simultanées sur un même ticket (statut et qualification, clôture et commentaire, double changement de statut) pouvaient laisser un état incohérent, par exemple un ticket en réponse avec le verdict « faux positif » ou un commentaire ajouté après la clôture. Toute écriture verrouille maintenant la ligne du ticket et la relit avant ses contrôles ; une alerte n'est plus rattachée à un ticket clos au même instant, un nouveau ticket est ouvert (ADR-0002, complément du 21/12/2026). SQLite n'était pas touché.
- PostgreSQL : interblocages possibles, avec une erreur 500, entre la file d'analyses et le journal d'audit (ingestion et relance d'un analyste en même temps), et entre deux fusions croisées ou deux affectations en masse. Le verrou du journal d'audit est toujours pris avant celui de la file, et plusieurs tickets sont verrouillés par identifiant croissant.
- Analyse automatique : un ticket clos ou fusionné pendant l'appel du modèle recevait quand même le commentaire de l'analyse. L'analyse passe maintenant en erreur sans rien écrire sur le ticket.
- Évaluation d'une analyse : refusée sur un ticket clos (409) ; un seul avis et un seul commentaire de retour par analyste et par version, le nouvel avis remplaçant le précédent. Logs ajoutés : 20 dépôts et 2 Mo cumulés par ticket au plus.
- Migration 0038, retour en 0037 : les commentaires de source `llm` et `retour` sont supprimés au lieu de redevenir des commentaires d'analystes à la remontée ; les suppressions sont écrites au journal de la migration.
- Fiche ticket : un double clic sur « Publier » enregistrait deux commentaires. Un seul envoi part désormais, bouton grisé pendant l'envoi ; même règle pour la qualification, MITRE, la synthèse, la description, le dépôt de pièce, le suivi client et « Je prends ».
- Ticket clos : l'éditeur de commentaire et le dépôt de fichier restaient ouverts alors que le serveur les refuse (409). Ils sont fermés avec l'explication, pour l'équipe comme pour le client.
- Réponse de l'équipe : la destination du commentaire (interne, ou visible du client nommé) est écrite sous l'éditeur avant l'envoi, et le choix revient à « interne » après chaque publication.
- Fiche ticket : un refus du serveur sur « Je prends » ou le raccourci a s'affiche, et la fiche est relue après un refus ou quand la cloche annonce une réponse ; un rechargement raté garde l'affichage et les saisies, avec « Réessayer ». En anglais, « Pour avancer » et le raccourci c mènent de nouveau au panneau ; le lien « Retenir » de la gravité ouvre de nouveau la qualification.
- Les images des commentaires étaient redemandées à chaque affichage du fil d'activité, ce qui inscrivait des consultations en trop dans la chaîne de possession. Panneau d'analyse : motif affiché quand « Relancer l'analyse » est grisé, dates lisibles dans la demande de logs, retour de l'avis dans sa ligne, avis non répétable, historique consultable quand la fonction est coupée.
- Notifications du client : les comptes à prévenir sont choisis par la base au lieu de parcourir tous les comptes client de l'instance.

## [0.15.1] : 2026-12-04

**À lire avant la mise à jour** : aucune migration de base. Seul le portail séparé par client est concerné. Après la
mise à jour, réinitialiser un portail réinstallé efface les codes d'activation en cours des comptes de son client :
demander un nouveau code pour chaque compte à activer. Le mode tout-en-un n'est pas touché.

### Sécurité

- Reprise d'un portail réinstallé (0.15.0) : un code d'activation déjà utilisé sur l'ancien portail redevenait
  valable sur le nouveau jusqu'à son échéance (72 h), car la console le lui renvoyait. La réinitialisation efface
  désormais les codes d'activation en cours des comptes du client ; un nouveau code est à demander (PDIS IV.3.13.c).

### Corrigé

- Une réinitialisation faite sur un portail encore en place (erreur, portail restauré, second clic) le figeait : les
  numéros de version repartaient de 1, le portail ignorait tout envoi, désactivation d'un compte et retraits compris,
  et la console le croyait à jour. Les numéros sont gardés et seuls les contenus déjà envoyés sont oubliés.
- `keryx copier-base` : une base injoignable ou une URL invalide donne un message clair au lieu d'une trace Python,
  sans jamais afficher l'URL (qui peut contenir un mot de passe).
- Écran « Réinitialiser après une réinstallation » : la clé de scellement est à donner si la clé secrète du portail a
  changé, sinon son journal est signalé rompu.

## [0.15.0] : 2026-12-02

**À lire avant la mise à jour** : un portail séparé installé en 0.14.0 passe de SQLite à PostgreSQL. Recopier sa
base avant de redémarrer Keryx, avec `keryx copier-base` (`docs/deploiement-portail.md`, section 5) : sans cette
étape, le portail repart vide. La console et le mode tout-en-un ne sont pas concernés. Migration 0037, appliquée par
l'image au démarrage.

### Modifié

- Portail séparé par client sur PostgreSQL, comme la console (ADR-0038, remplace la décision 3 de l'ADR-0027) : le
  kit démarre la base du kit sur un portail et y admet la sauvegarde planifiée (profil `sauvegarde`). La suite de
  tests exécute le portail sur PostgreSQL quand elle tourne sur PostgreSQL.

### Ajouté

- Reprise d'un portail réinstallé sur une base neuve : « Réinitialiser après une réinstallation » dans
  Administration > Portails, ou `keryx reinitialiser-portail`, réservé à l'Admin, la clé du client répétée. La console
  renvoie toute la projection du client ; le journal de l'ancienne installation reste dans la console, celui de la
  nouvelle est copié et vérifié à part (numéro d'installation, migration 0037) ; les comptes à réactiver sont
  indiqués (ADR-0037, complément du 01/12/2026). Avant, la procédure documentée ne fonctionnait pas : une seconde
  déclaration du même client était refusée, et le cycle complet ne renvoyait pas ce que la console croyait déjà
  envoyé, si bien que le portail restait vide.
- Commande `keryx copier-base <URL>` : copie une base Keryx (la base SQLite d'un portail 0.14.0) dans la base
  PostgreSQL neuve, au même niveau de migration, sans rien recalculer. Comptes du client et leurs secrets, journal
  d'audit et suivi de la synchronisation sont gardés ; nombre de lignes comparé table par table, journal copié
  vérifié, cible non vide refusée (PDIS IV.3.6, ISO/IEC 27002:2022 8.13).

## [0.14.0] : 2026-12-01

**À lire avant la mise à jour** : migration 0036, appliquée par l'image au démarrage. Le mode par défaut reste
`tout-en-un` et ne change pas de comportement : rien à faire pour une installation existante. Le portail séparé par
client est optionnel (`KERYX_MODE=console` et `KERYX_MODE=portail`, ADR-0037) ; il se déploie par machine virtuelle
avec `KERYX_DEPLOIEMENT=console` ou `portail` (`docs/deploiement-portail.md`). Une console demande une autorité
interne (`keryx pki`) et la déclaration de chaque portail ; la synchronisation utilise le port 8443 du portail, à
ouvrir de la console vers le portail seulement.

### Ajouté

- Portail séparé par client (ADR-0027), étapes 1 et 5 : une fonction unique de projection client
  (`keryx/projection.py`) définit ce que voit le rôle Client, ligne par ligne et colonne par colonne. L'API du mode
  tout-en-un filtre avec elle, et un test prouve qu'une base réduite à cette projection rend au client exactement les
  mêmes réponses, sans aucune donnée interne ni rien d'un autre client (PDIS IV.3.8.g, IV.3.13.b, e).
- Modes de déploiement `KERYX_MODE` : `tout-en-un` (défaut, inchangé), `console` (zone d'analyse : l'équipe
  seulement) et `portail` avec `KERYX_PORTAIL_CLIENT` (zone d'échange d'un client : seules les routes du rôle Client
  répondent, les autres reçoivent 404 avant toute authentification ; ni courriel, ni SSO, ni tâche de fond, ni compte
  d'administration) (PDIS IV.3.8.b, c, IV.3.13.e, f ; guide ANSSI-PA-022 R56).
- Portail séparé par client, étapes 6 à 8 (ADR-0037) : la console synchronise chaque portail déclaré (Administration
  > Portails). Liaison en TLS 1.3 mutuel avec une autorité interne dédiée (`keryx pki`) ; flux toujours ouverts par la
  console ; versions par objet contre le rejeu. Les saisies du client (commentaires, pièces, état du ticket, des
  actions et des mesures) sont rapatriées et rejouées dans la console par les mêmes routes qu'en tout-en-un ; un
  fichier déposé est supprimé du portail une fois transmis (ANSSI-PA-022 R57). Les comptes des clients se gèrent dans
  la console sans aucun secret et s'activent sur le portail avec leur code d'activation. La notification au client
  attend l'accusé du portail (2 minutes au plus). Le journal d'audit du portail est rapatrié et son scellement
  vérifié ; disponibilité du portail, connexions et comptes désactivés s'ajoutent aux indicateurs PDIS (IV.3.8.c, d,
  IV.3.9.c, IV.3.13.a, b, c, IV.5.1.e, g). Migration 0036.
- Portail séparé par client, étape 9 : kit par machine virtuelle. `KERYX_DEPLOIEMENT=console` ou
  `KERYX_DEPLOIEMENT=portail KERYX_PORTAIL_CLIENT=ACME ./install.sh` installe une console ou le portail d'un client
  (SQLite, ClamAV imposé, pare-feu applicatif en blocage, interface de synchronisation sur 8443, aucun compte
  d'administration). L'image démarre l'interface de synchronisation en mode portail. Nouvelles commandes
  `keryx declarer-portail` et `keryx portail cle-audit` ; un compte client créé en ligne de commande sur une console
  l'est sans secret. Guide `docs/deploiement-portail.md` (architecture, autorité interne, installation, exploitation,
  matrice des flux, ce qui reste à l'infrastructure). Parcours du client joué de bout en bout dans la suite e2e :
  console et portail joints en TLS mutuel, activation du compte, réponse rapatriée, au travers du pare-feu.

### Modifié

- Dépendances mises à jour : TipTap 3.35.1 et react-router-dom 7.18.7 (interface), image de base Python et image
  PostgreSQL 16.16 du kit (nouvelles empreintes), actions CodeQL 4.39.5, analyse d'image Grype 7.4.3 et installation
  de cosign 4.1.4 (cosign 3.1.4 inchangé pour la signature).

### Corrigé

- Dépendance de développement de l'interface `cross-spawn` portée en 7.1.2 (GHSA-ghv9-86vm-4v8m, Windows seulement,
  absente de l'image) ; signalée par Scorecard.
- Dependabot : l'image `keryx-caddy`, construite par le kit, n'est plus cherchée sur Docker Hub (la tâche du kit
  échouait) ; les images de base de `deploy/docker/caddy-image` sont suivies.
- Synchronisation des portails : avec SQLite, le ménage de la file d'envoi réutilisait les numéros d'une table vidée
  et un changement suivant n'était plus envoyé avant la comparaison horaire. La dernière ligne vue reste désormais.

## [0.13.0] : 2026-11-28

**À lire avant la mise à jour** : migration 0035, appliquée par l'image au démarrage. Le kit Docker construit
désormais sa propre image de Caddy, avec le pare-feu applicatif Coraza et l'OWASP CRS, en mode blocage par défaut
devant Keryx et devant Keycloak : reconstruire les images du kit (`install.sh`, ou `docker compose build caddy`).
La construction télécharge des modules Go (proxy.golang.org, sum.golang.org). Une requête légitime refusée (403) se
diagnostique en `KERYX_WAF=detection` (journal de Caddy). Avec le profil `sso`, réimporter les realms ou déclarer
dans Keycloak l'adresse de déconnexion par le canal arrière (`docs/adr/0017-sso-oidc-keycloak.md`). Les exports IODEF
changent de forme pour suivre le schéma de la RFC 8727 : à signaler aux destinataires qui les lisent.

### Ajouté
- Pare-feu applicatif aussi devant le site de Keycloak (profil `sso`), même mode que celui de Keryx (ADR-0035) ;
  essayé contre un vrai Keycloak 26.8.2 : parcours SSO complet en blocage, injection dans la connexion refusée.
- PDF des rapports produits par le serveur (ADR-0036) : rapport périodique (équipe et client), rapport d'incident,
  point de situation et rapport d'analyse, par « Télécharger le PDF » sur chaque page (« Imprimer » reste). Mêmes
  droits et même contenu que la page, marquage TLP sur chaque page, HTML des tickets réduit à du texte mis en forme,
  chaque PDF inscrit au journal d'audit. Dépendance ajoutée : reportlab (BSD) ; l'image installe la police DejaVu.
- Déconnexion demandée par Keycloak (OpenID Connect Back-Channel Logout 1.0, ADR-0017) : une session fermée dans
  Keycloak ferme aussi la session Keryx qu'elle avait ouverte. Jeton de déconnexion vérifié (signature, émetteur,
  audience, événement, `sid` ou `sub`, jamais de `nonce`), rejeu sans effet, chaque déconnexion inscrite au journal
  d'audit. Le kit déclare l'adresse dans les realms et relie Keycloak à Keryx par un réseau interne dédié. Migration
  0035 (`sid` de la session du fournisseur).
- Pare-feu applicatif dans le kit Docker (PDIS IV.3.13.g, ADR-0035) : Coraza et l'OWASP Core Rule Set 4 compilés dans
  Caddy (image construite par le kit, `deploy/docker/caddy-image`), en mode blocage par défaut ; `KERYX_WAF=detection`
  journalise sans bloquer, `off` pour un dépannage. Le corps des écritures qui portent du contenu de sécurité par
  nature (alertes, tickets, administration) n'est pas inspecté, la recherche d'un indicateur reste possible ; les
  routes de connexion restent inspectées en entier. La suite e2e passe au travers du pare-feu en CI
  (`E2E_WAF=blocage`), avec un scénario d'attaques courantes refusées.

### Documentation
- Scénario e2e du SSO contre un vrai Keycloak (`E2E_KEYCLOAK`) : la déconnexion décidée dans Keycloak ferme la
  session Keryx (canal arrière), essayé contre Keycloak 26.8.2.
- Feuille de route et couverture PDIS mises à jour : fichiers non analysables et indicateurs de capacité faits
  depuis la 0.11.0, parc d'agents validé sur la préproduction, sonde de disponibilité documentée.

### Corrigé
- Exports IODEF (ticket et ETSI ISI) conformes au schéma JSON de la RFC 8727, désormais vérifié en test : statut
  traduit dans le vocabulaire IODEF (le statut de Keryx suit en donnée additionnelle), gravité portée par
  `BusinessImpact`, machine décrite par `Node` (adresse et nom), technique MITRE par son adresse, `format-id` pour
  l'export ETSI ISI. Les anciens exports n'étaient pas valides au regard de ce schéma.

## [0.12.0] : 2026-11-28

**À lire avant la mise à jour** : migrations 0033 et 0034, appliquées par l'image au démarrage. La 0033 relit les
alertes déjà conservées pour en relever les adresses, noms d'hôte, comptes, domaines et empreintes : sur une grosse
base, le premier démarrage est plus long. Changements visibles : le client arrive sur son accueil, reçoit dans la
cloche trois nouvelles notifications (activées par défaut, désactivables dans son profil) et peut lire son rapport
d'incidents ; la file de l'équipe est triée par échéance par défaut. Le thème clair reste celui par défaut.

### Ajouté
- Thème sombre, au choix dans « Mon profil » (« Clair (par défaut) », « Sombre », « Selon le système »), propre à
  chaque navigateur ; le thème clair reste celui par défaut. Toutes les couleurs de l'interface passent par des
  variables ; les impressions et les PDF restent en clair. Contrôle d'accessibilité axe (WCAG 2.1 AA, contraste
  compris) aussi en thème sombre, sur les pages de chaque rôle.
- Kanban : filtres recherche, client et gravité, gardés dans l'adresse ; « Afficher 50 de plus » par colonne.
- Rapport d'analyse : complétude à l'écran (pourcentage, rubriques à renseigner, lien vers « Réponse aux
  incidents »), jamais imprimée.
- Politique des clients : un client à la fois, choisi dans l'adresse ; barre d'enregistrement collante qui signale
  les modifications non enregistrées ; changer de client sans enregistrer demande confirmation.
- Journal d'audit : détails lisibles, une ligne « clé : valeur » par information.
- Profil : la session de ce navigateur est marquée, date d'expiration affichée, « Fermer les autres sessions »
  (`DELETE /api/v1/me/sessions`, inscrit au journal d'audit).
- Portail client, accueil : « À faire de votre côté » (autoriser ou refuser une mesure, signaler une action faite),
  chiffres (en attente, en cours, résolus ce mois-ci, machines), dernières nouvelles du SOC dites en phrases, état du
  parc ; c'est la page d'arrivée du client. Le client lit et imprime son rapport d'incidents (sans les noms des
  analystes, les retards ni les échéances internes). Notifications propres au client dans la cloche (décision
  attendue, réponse du SOC, incident résolu), chacune désactivable dans son profil. Périodes en un clic sur les
  rapports (mois en cours, mois précédent, 30 derniers jours). API : `GET /api/v1/client/accueil`.
- Portail client, lu par un client : liste avec filtres « En cours / Votre réponse attendue / Résolus / Tous »,
  statut en mots de client (« Le SOC analyse », « Votre réponse attendue », « Réponse en cours », « Résolu »),
  priorité et dernière mise à jour, marquage TLP dit une fois ; fiche avec « À faire de votre côté » (autoriser ou
  refuser une mesure, signaler une action faite) en tête, frise d'avancement (sans les échéances internes),
  « Ce qui se passe », échanges en conversation, détails techniques repliés en fin de page ; heures locales et texte
  plus grand côté client. Côté équipe, panneau « Ce que lit le client » (titre et résumé pour le client). API :
  `PUT /api/v1/tickets/{ref}/vue-client`, filtre `a_decider`. Migration 0034.
- Lier des tickets et les retrouver (ADR-0034) : Keryx relève dans chaque alerte les adresses IP, noms d'hôte,
  comptes, domaines et empreintes ; la file et la nouvelle fenêtre « Lier un ticket… » cherchent par champ
  (`ip:`, `hote:`, `agent:`, `regle:`, `compte:`, `hash:`, `domaine:`, `ref:`) ou en texte libre, description et
  alerte brute comprises (l'alerte brute pour l'équipe seulement), et disent où la valeur a été trouvée. La fenêtre
  explique les types de lien et le sens d'un lien parent, écrit la conséquence avant de valider et propose la fusion
  pour un doublon ; les liens sont regroupés par type sur la fiche ; « Peut-être lié » suggère les tickets du même
  client qui partagent une valeur. Migration 0033 (avec reprise des alertes déjà conservées).

### Modifié
- Confort de l'équipe : registre des actions avec un fil d'activité au choix (« Tout » : actions et commentaires dans
  le même fil, occurrences d'alerte regroupées) ; journal brut avec adresses IP et comptes mis en évidence ; file
  compacte au choix ; raccourcis clavier (file : j, k, Entrée, /, ? ; fiche : a, c, ?) ; titre de la barre collante
  masqué tant que l'en-tête de la fiche est visible ; « Réponse aux incidents » sans cadres imbriqués.
- File des tickets de l'équipe : triée par échéance par défaut, échéance restante en couleur (dépassée en rouge),
  ligne de contexte sous le titre (agent, adresse, client), règle, criticité, gravité et occurrences avec la
  dernière en colonnes, assigné en initiales ; marquage TLP affiché seulement s'il diffère du plancher du client ;
  tuiles sur une seule rangée, celles qui demandent une action en premier ; cartes sur téléphone. API : tri
  `echeance` (équipe), champs `rule_id`, `agent_name`, `agent_ip` et, pour l'équipe, `tlp_plancher`.
- Fiche ticket de l'équipe : en-tête en trois lignes (titre et menu « Actions » ; statut, criticité, gravité, TLP,
  CRISE ; détection, règle qui a créé le ticket, occurrences, agent), échéances en barres de progression, bloc
  « Pour avancer » qui dit ce qui manque pour l'étape suivante d'après les règles du serveur et mène au champ,
  explication de la grille de gravité repliée.
- Interface, après une revue de toutes les pages (tous les rôles, ordinateur et téléphone) :
  - téléphone : navigation repliée derrière un bouton « Menu », onglets sur une ligne qui défile, cibles de 44 px,
    plus aucune page qui défile de côté (Kanban, rapports, point de situation, Politique des clients) ;
  - Kanban : colonnes à la hauteur de l'écran qui défilent seules, cartes en trois lignes (référence et criticité,
    titre, client et assigné), une colonne à la fois sur téléphone ;
  - fiche ticket : un panneau de contenu (preuves, actions, commentaires, liens, VirusTotal, suivi client, mesures,
    MITRE, ISI, synthèse) s'ouvre s'il a du contenu et reste replié s'il est vide ; délai de réception lisible
    (« 6 j 19 h ») ; côté client, une colonne centrée ;
  - pilotage : graphique sur toute la largeur, blocs par paires ; délais lisibles ; un délai d'acquittement négatif
    (horloge du manager Wazuh en avance) compte 0 et une note l'explique ;
  - parc : le détail de l'agent passe sous le tableau sous 1 280 px ; administration : formulaires qui ne s'écrasent
    plus, actions rares d'un compte dans un menu « Plus » ; textes d'exemple marqués « ex. » ; espacements réguliers.
- Fiche ticket (équipe) : l'identifiant Wazuh de l'alerte d'origine et le lien « Ouvrir dans Wazuh » figurent dans
  les détails de l'alerte (bloc « Alerte Wazuh » ou « Autres données de l'alerte Wazuh »), en plus du lien en tête
  de fiche ; tant que le lien n'est pas réglé, la fiche dit où le régler. L'écran de l'Admin explique comment obtenir
  le modèle d'URL depuis le tableau de bord Wazuh.

### Corrigé
- Parc d'agents Wazuh : le relevé échouait contre un vrai manager (erreur 400 sur la liste des agents). Le « + » du
  tri `sort=+id` n'était pas encodé dans l'URL et se lisait comme un espace. Trouvé sur la préproduction (Wazuh
  4.14.10), où le relevé complet fonctionne désormais ; le faux manager des tests refuse maintenant un tri mal formé.

### Documentation
- Matrice des flux du kit Docker : webhooks d'astreinte (ligne 20) et sonde de disponibilité sur `/healthz`
  (ligne 21), avec la manière de mesurer la disponibilité mensuelle.
- Intégration Wazuh : limites observées en préproduction (alertes de plus de 64 Kio jamais transmises par le
  manager, avec une commande pour les repérer ; débit d'une alerte à la fois et retard après une rafale ; horloge du
  manager).

## [0.11.1] : 2026-11-27

**À lire avant la mise à jour** : version corrective, sans migration. La recherche VirusTotal est désormais refusée
pour tout un client tant qu'un de ses tickets ouverts est en discrétion élevée (et non plus pour ce seul ticket).

### Corrigé
- Procès-verbal de destruction : son fichier est créé avant la destruction ; si le chemin est inutilisable (fichier
  déjà présent, dossier absent, droits), rien n'est détruit. Il pouvait auparavant manquer après une destruction
  faite.
- Les mesures d'endiguement figurent dans l'export du client, dans les comptes de la destruction et dans le
  procès-verbal.
- Discrétion élevée : la recherche VirusTotal est refusée pour tout le client tant qu'un de ses tickets ouverts est
  en discrétion élevée (un même incident couvre souvent plusieurs tickets).
- Mesures d'endiguement : plus de décision ni d'application sur un ticket clos (l'équipe peut encore lever une
  mesure en place) ; la décision du client prévient l'assigné, sinon l'équipe du client.
- Point de situation, rapport d'analyse et rapport d'incident : les occurrences d'alerte répétées sont résumées
  (nombre, première, dernière) au lieu d'être listées ; le serveur ne les envoie plus une à une dans la fiche
  complète (`occurrences_resume`), et le point de situation borne le nombre d'actions détaillées.
- Posture : longueur maximale des champs « Effectifs » et « Validée le » alignée sur celle du serveur.

## [0.11.0] : 2026-11-27

**À lire avant la mise à jour** : aucun comportement par défaut ne change. Migrations 0031 et 0032, appliquées
par l'image au démarrage. Un fichier joint que l'antivirus ne peut pas analyser (archive ZIP chiffrée ou
endommagée) est désormais isolé comme un fichier en quarantaine.

### Ajouté
- Réponse aux incidents (référentiel PRIS v3.2), onglet Investigation de la fiche : posture et niveau de discrétion
  vis-à-vis de l'attaquant (en discrétion élevée, recherche VirusTotal refusée) ; compréhension structurée de
  l'incident (présence de l'attaquant, mode opératoire en huit volets, caractérisation, périmètre) ; mesures
  d'endiguement et procédures d'urgence proposées par l'équipe, acceptées ou refusées par le client ; cadre du
  rapport d'analyse, équipe et interlocuteurs. Pages imprimables « Rapport d'analyse » (PRIS VI.7) et « Point de
  situation » (VI.6.a). Registre de crise complété : objectifs stratégiques, actions rattachées à un objectif et à
  un arbitrage, entité responsable, validation par la cellule de crise, critères de sortie, dérogations et risques.
  Procès-verbal de destruction (`keryx destroy-client --pv`). Couverture : `docs/conformite/couverture-pris.md`.
  Migration 0032.
- Criticité par règle Wazuh : le manager impose la criticité initiale des tickets d'une règle pour un, plusieurs ou
  tous ses clients (« Politique des clients ») ; aucune règle en dur ; le niveau Wazuh reste le seuil d'entrée ;
  l'origine de la criticité est inscrite au registre du ticket. Migration 0031.
- Fichiers que l'antivirus ne peut pas analyser (PDIS IV.3.13.a) : archive ZIP chiffrée (y compris dans une autre
  archive), endommagée ou illisible ; statut « non analysable », même traitement que la quarantaine (stockée à part,
  jamais remise au client, remise à l'équipe dans une archive chiffrée après confirmation) ; chaque passage par
  l'antivirus inscrit au journal d'audit avec l'horodate, le nom et l'empreinte du fichier.
- Indicateurs PDIS (IV.2.1.cc, IV.2.3.k, IV.5.1.e) : taille de la base des tickets et des notifications, remplissage
  du disque des pièces, réussite de l'envoi des notifications par mois.

## [0.10.0] : 2026-11-27

**À lire avant la mise à jour** : deux comportements par défaut changent. Le contexte des incidents (alertes brutes)
de chaque client est désormais conservé toute la prestation : la purge ne s'applique plus qu'aux clients pour
lesquels l'Admin la choisit (Administration > Clients). La recherche VirusTotal est refusée tant que le manager n'a
pas enregistré l'accord du client (« Politique des clients »). Migrations 0026 à 0030, appliquées par l'image au
démarrage.

### Modifié
- Conservation (PDIS IV.5.3.6) : par défaut, le contexte des incidents d'un client (alertes brutes) se conserve
  toute la durée de la prestation ; la purge ne s'applique plus qu'aux clients pour lesquels l'Admin la choisit
  (case « Conserver le contexte des incidents » décochée). Migration 0026, vraie pour les clients existants.
- Contenu du ticket (PDIS IV.2.1.w) : niveau de classification (Non protégé, Diffusion Restreinte ; défaut réglé par
  le manager, seul un manager l'abaisse sur un ticket), version de la règle déclenchée (celle de l'alerte, sinon la
  version du jeu de règles déclarée par le manager), collecteur (manager Wazuh). Dans la fiche, le rapport et le
  registre. Migration 0027.
- Stratégie de notification (PDIS IV.2.3) : chaque contact du client peut ne recevoir qu'à partir d'une criticité ;
  moyen secondaire (un canal déclaré par l'Admin, choisi par le manager) qui prend le relais quand le courriel échoue
  ou manque, une fois par ticket, avec le seul numéro du ticket ; essai tracé du moyen secondaire et alerte s'il date
  de plus de six mois ; registre des notifications par client, consultable et exportable en CSV. Migration 0028.

### Ajouté
- Suivi par le client (PDIS IV.2.3.l) : sur sa fiche, le client modifie l'état du ticket de son côté (pris en compte,
  en cours chez lui, traité de son côté) et demande la clôture ou la réouverture ; l'équipe accepte en changeant le
  statut ou refuse avec un motif visible du client. Actions demandées au client par l'équipe, mises à jour par le
  client (à faire, faite, impossible). Tout est inscrit au registre des actions et signalé à l'équipe. Migration 0029.
- Réversibilité (PDIS IV.5.2.b, f) : export complet d'un client en archive ZIP avec manifeste d'empreintes SHA-256
  (manager, « Politique des clients », ou `keryx export-client`), sans aucun secret ; destruction complète des
  données d'un client en fin de prestation (`keryx destroy-client`, simulation par défaut, export préalable exigé),
  inscrite au journal d'audit, ses comptes Client désactivés.
- Accord du client à la recherche VirusTotal (PDIS IV.1.g) : une empreinte ne part chez ce tiers que si le manager a
  enregistré l'accord du client dans « Politique des clients » ; refusée par défaut, y compris pour les clients
  existants (migration 0030).
- Journal d'audit (PDIS IV.3.9.c) : entrée propre `auth.account_locked` au verrouillage d'un compte après des échecs
  d'authentification.
- Indicateurs PDIS (IV.5.1.e, f, g) dans le pilotage : durées minimale, moyenne et maximale entre création et
  clôture ; délai entre détection et notification du client par gravité ; par mois, tickets créés, clos, incidents
  avérés, alertes reçues, ouverts cumulés par criticité et résolution moyenne ; qualification moyenne par typologie
  (catégorie ETSI ISI) et gravité ; 20 règles les plus déclenchées ; comptes et authentifications du portail. Hors du
  rapport remis au client.

### Documentation
- Portail par client (ADR-0027) accepté après lecture intégrale du référentiel PDIS v2.0 : décisions (synchronisation,
  comptes clients, SQLite, tout-en-un par défaut, fichiers chiffrés, actions demandées au client, pare-feu applicatif
  Coraza, indicateurs) et découpage dans `docs/conception/portail-par-client.md`. Citations du référentiel ajoutées
  aux ADR-0032 et 0033.
- Couverture du référentiel PDIS v2.0 et de sa trame d'évaluation v1.1 (addendum n°42) par Keryx, exigence par
  exigence, avec la liste des écarts du logiciel par priorité : `docs/conformite/couverture-pdis.md`.

## [0.9.0] : 2026-11-26

### Modifié
- Signature des versions avec cosign 3 (3.1.4) : nouveau format de preuve de Sigstore. `install.sh` vérifie avec
  cosign 3 (installé, sinon son image officielle épinglée) et ignore un cosign 2, qui ne trouve pas ces signatures ;
  les images déjà publiées (jusqu'à la 0.8.4) restent vérifiées. Le workflow de publication vérifie chaque signature
  comme `install.sh` avant de créer la version.

### Ajouté
- Battement de cœur de la chaîne Wazuh vers Keryx (ADR-0032, partie 3) : règle Wazuh et tâche planifiée fournies
  (`integrations/wazuh/`) ; Keryx reconnaît le battement sans créer de ticket ; le manager l'active par client ; une
  absence au-delà du délai est signalée une fois (bandeau de l'équipe, état du système, canal d'astreinte, journal
  d'audit), son retour aussi. Non essayé sur un manager Wazuh réel.
- Astreinte et escalade de l'équipe (ADR-0032, partie 2) : l'Admin déclare des canaux (webhook JSON générique signé,
  Mattermost / Slack, Microsoft Teams par Workflows, courriel de l'équipe ; adresse et secret chiffrés, jamais réaffichés) ; le manager choisit, par
  client, le canal d'astreinte, le canal d'escalade, les criticités et les délais. Un ticket ouvert prévient
  l'astreinte ; sans prise en charge dans le délai, Keryx prévient une fois l'escalade. Envois inscrits au registre
  avec le code de réponse, relancés en cas d'échec.
- Délai d'acquittement (ADR-0032, partie 1) : bouton « Je prends » ; chaque ticket retient la première action de
  l'équipe (prise en charge, affectation, statut, qualification) ; délai depuis la détection Wazuh affiché dans la
  fiche, et par criticité (moyenne, 90e centile) dans le pilotage ; dans le rapport remis au client seulement si le
  manager le choisit dans « Politique des clients ».
- Politique du client (ADR-0033) : le manager fixe un TLP plancher par client. Les tickets et les pièces du client
  naissent à ce niveau ; un analyste peut monter, jamais descendre en dessous ; un manager peut descendre un ticket
  en dessous avec un motif tracé. Relever le plancher relève les tickets ouverts ; le baisser ne baisse rien.

## [0.8.4] : 2026-11-26

### Ajouté
- Liste des tickets paginée : 25, 50 ou 100 par page, page et taille de page dans l'URL (retour depuis une fiche,
  bouton Précédent du navigateur, lien partagé), retour à la page 1 quand un filtre change, barre de pages commune
  (`web/src/components/Pager.jsx`) ; auparavant, 200 tickets au plus étaient affichés.
- Parc d'agents paginé côté serveur (filtre, recherche, tri et page appliqués par l'API, compteurs des cartes sur tout
  le parc) : un parc de milliers d'agents n'est plus envoyé d'un bloc au navigateur ; recherche envoyée après une
  courte pause de frappe.
- Kanban chargé colonne par colonne : les 50 tickets les plus récents de chaque colonne, son vrai total et un lien
  vers la liste paginée pour les autres ; auparavant, 500 tickets au plus pour tout le tableau.
- Fiche d'un ticket : les 50 commentaires et les 100 entrées d'historique les plus récents, les plus anciens à la
  demande par paquets (curseur stable, même cloisonnement pour le client) ; le rapport imprimable reste complet. Un
  ticket qui rattache des milliers d'alertes répétées n'est plus envoyé d'un bloc.
- Parc d'agents : la frise d'un agent et la disponibilité du pilotage et du rapport ne lisent plus que la période
  utile (dernier état avant la période et changements de la période), et non tout l'historique, conservé sans limite.
- Administration (comptes, revue des comptes) et table MITRE : recherche et pages de 50 lignes
  (`web/src/components/LocalList.jsx`).
- README à jour : captures régénérées (dont le parc d'agents Wazuh), pagination, source Wazuh d'un indexeur partagé,
  sécurité de la publication et des dépendances, nombre de tests ; `e2e/shots.mjs` prend aussi le parc.

### Sécurité
- Kit Docker : `install.sh` vérifie toujours la signature de l'image publiée, avec cosign s'il est installé, sinon
  avec l'image officielle de cosign épinglée par empreinte ; auparavant, sans cosign, il signalait l'absence de
  vérification et continuait. Exception explicite : `KERYX_VERIFIER_SIGNATURE=non`, pour un registre interne.
- Cloisonnement d'un indexeur Wazuh partagé entre clients (ADR-0031) : deux clients sur le même indexeur avec des
  motifs d'index différents mais qui se recouvrent (`wazuh-alerts-*` et `wazuh-alerts-4.x-*`) étaient acceptés, et
  l'analyste de l'un pouvait voir dans la fiche d'un ticket les événements de l'agent de même numéro de l'autre.
  Chaque client a désormais une source Wazuh typée (`manager:<nom>` ou `cluster:<nom>`), exigée, du même type et
  distincte dès que des motifs d'index peuvent se recouvrir, quel que soit l'indexeur (les adresses ne sont pas
  comparées : un même serveur s'écrit de bien des façons), appliquée à chaque recherche et revérifiée sur chaque
  événement reçu ; la lecture est refusée tant que tous les clients concernés ne sont pas réglés, chacun pouvant
  l'être séparément. Relevé par une revue externe, durci par une revue du code ; aucune fuite constatée.
- Publication : une étiquette qui ne désigne pas un commit de `main`, ou qui n'a pas la forme `vX.Y.Z`, ne publie
  rien (sinon une image construite depuis un commit non relu aurait été signée comme une version), et une règle du
  dépôt interdit de déplacer ou de supprimer une étiquette `v*` ; Grype analyse
  l'image publiée elle-même, par son empreinte, avant sa signature.
- Kit Docker : `install.sh` vérifie l'empreinte exacte de l'image récupérée (et non son étiquette), avec une identité
  de signature ancrée sur une étiquette `vX.Y.Z` poussée, puis fige l'image dans `.env` (`KERYX_VERSION=X.Y.Z@sha256:…`).
  Vérification de la provenance limitée au dépôt et au workflow de publication (`docs/publication.md`).
- Ingestion : les caractères de contrôle C1, les caractères qui inversent le sens d'écriture et les demi-codets
  isolés (`\ud800`, qui faisait encore échouer l'ingestion) sont retirés des valeurs lues dans l'alerte ; les clés ne
  sont plus modifiées (deux clés ne peuvent plus fusionner). L'alerte brute reste conservée telle quelle.

## [0.8.3] : 2026-11-26

### Ajouté
- Fuzzing avec Atheris des entrées non fiables (assainissement HTML, alertes Wazuh), propriétés de sécurité
  vérifiées : 1 minute par cible sur chaque demande de fusion, 10 minutes chaque semaine (`fuzz/`,
  `.github/workflows/fuzzing.yml`) ; les cibles sont rejouées par `tests/test_fuzz.py`.
- OpenSSF Scorecard : évaluation automatique du dépôt à chaque modification de `main` et chaque semaine, badge dans
  le README (`.github/workflows/scorecard.yml`). Badge « ISO/IEC 18974 : conformité déclarée » vers le programme.
- Publication : l'attestation de provenance SLSA de l'archive des sources et de la SBOM est jointe à la version.

### Modifié
- Dépendances de test : pytest borné à 9.0.3 au moins (CVE-2025-71176, relevée par Scorecard ; le verrou installait
  déjà 9.2.0).
- Chaîne d'approvisionnement : actions GitHub épinglées par l'empreinte de leur commit, images de base du
  `Dockerfile` par empreinte, outils Python de la CI et dépendances de test installés avec empreintes
  (`requirements-outils.lock`, `requirements-dev.lock`) et audités par pip-audit ; `tests/test_workflows.py` vérifie
  l'épinglage.

### Corrigé
- Ingestion : une alerte contenant un caractère nul (`\u0000`) échouait sous PostgreSQL (aucun ticket créé) et un
  retour à la ligne dans le nom d'agent coupait le titre. Les caractères de contrôle sont retirés de toute valeur lue
  dans l'alerte ; l'alerte brute conservée reste intacte. Trouvé par le fuzzing. Wazuh, écrit en C, traite a priori les
  journaux comme des chaînes terminées par un caractère nul (non vérifié) ; l'envoi reste possible pour qui détient
  une clé d'API d'ingestion.

## [0.8.2] : 2026-11-25

Même contenu applicatif que la 0.8.1 : cette version termine sa publication.

### Corrigé
- Publication : la version GitHub de la 0.8.1 n'a pas été créée. La commande qui joint les fichiers de la version
  était coupée sur deux lignes dans une valeur YAML qui n'était pas un bloc ; YAML l'a recollée en un nom de fichier
  invalide. L'image `ghcr.io/ozer0x777/keryx:0.8.1` est bien publiée, signée et corrigée, mais la 0.8.1 n'a ni page
  de version, ni SBOM, ni archive des sources, ni liste d'empreintes signée : utiliser la 0.8.2. Un test
  (`tests/test_workflows.py`) refuse désormais cette erreur dans tous les workflows.

## [0.8.1] : 2026-11-25

Publication incomplète (voir 0.8.2) : seule l'image est publiée.

### Ajouté
- Programme de sécurité des composants libres conforme à ISO/IEC 18974 (auto-certification OpenChain) :
  `docs/programme-securite-open-source.md` et registre `docs/registre-vulnerabilites.md` ; veille hebdomadaire des
  vulnérabilités (`veille-vulnerabilites.yml`) avec analyse de l'image par Grype ; la publication est refusée si un
  audit des dépendances échoue ou si l'image contient une vulnérabilité élevée ou critique corrigeable.
- Attestation DCO de chaque commit (`git commit -s`), contrôlée par la CI sur chaque demande de fusion
  (`scripts/verif_dco.py`, job `dco`) ; CONTRIBUTING.md décrit la règle et le choix, l'obtention et le suivi des
  dépendances.
- Publication : l'archive des sources et la liste des empreintes SHA-256 des fichiers de la version (`SHA256SUMS`),
  signée sans clé avec cosign, sont jointes à chaque version ; vérification dans `docs/publication.md`.
- Architecture : acteurs (analyste, manager, client, admin, intégration Wazuh, opérateur, services externes), ce
  que chacun peut faire et ce qui lui est refusé (`docs/architecture.md`, « Acteurs et actions »).
- Gouvernance (`GOVERNANCE.md` : rôles, décisions, continuité), code de conduite (Contributor Covenant 2.1),
  feuille de route (`ROADMAP.md`), vue d'ensemble de l'architecture (`docs/architecture.md`) et argumentaire de
  sécurité (`docs/securite.md` : garanties, modèle de menaces, principes appliqués, cryptographie).
- Couverture des tests mesurée en CI (92 % des instructions), seuil minimal de 85 %.

### Sécurité
- Image Docker : les correctifs de sécurité Debian sont appliqués à la construction (`apt-get upgrade`) ; l'image
  0.8.0 contient des failles élevées déjà corrigées par Debian dans zlib (CVE-2026-85091) et glibc (CVE-2026-19499,
  CVE-2026-5435). pip est retiré de l'image après l'installation des dépendances. Registre : V-2026-002, V-2026-003.

### Corrigé
- Image Docker : le fichier `LICENSE` (MIT) y est désormais copié (`/app/LICENSE`), comme l'exige sa
  redistribution ; la CI le vérifie.
- Accessibilité (WCAG 2.5.3, étiquette dans le nom) : les boutons de mise en forme de l'éditeur affichent « H2 », « B »,
  « I », « 1. » ; leur nom accessible contient désormais ce texte (« Gras, B »), pour la commande vocale. Trouvé par
  axe-core 4.14.
- Parc d'agents : choisir l'agent déjà affiché dans le détail ne recharge plus le panneau (il passait un instant sur
  « Chargement… »).
- README : la limite sur les processus parlait de limites de débit en mémoire ; elles sont partagées en base sous
  PostgreSQL. La vraie limite porte sur les fils de fond.

## [0.8.0] : 2026-11-25

Première version publiée. Les numéros précédents n'ont jamais été publiés : le code portait 0.2.0, le kit Docker et
le dossier d'homologation 0.7.0. La numérotation reprend donc à 0.8.0 pour ne pas paraître antérieure à ces documents.

### Ajouté
- Analyse statique dans la CI, avertissements traités comme des erreurs : ruff pour Python (`ruff.toml`), ESLint pour
  l'interface (`npm run lint`). Les tests échouent sur tout avertissement de dépréciation (`pytest.ini`).
- Politique de sécurité complète (`SECURITY.md`) : délais de réponse et de correction, publication des avis et des
  CVE, crédit des rapporteurs ; résumé en anglais dans `README.md`, `SECURITY.md` et `CONTRIBUTING.md`.
- Parc d'agents Wazuh (ADR-0030) : état, version, disponibilité et historique des agents de chaque client, lus en
  lecture seule dans l'API du manager ; page pour l'équipe et pour le client, export CSV, ticket « agent déconnecté »
  ouvert à la main, parc dans le pilotage et le rapport périodique.
- Image Docker publiée et signée à chaque version (`ghcr.io`), SBOM et attestation de provenance ; le kit Docker
  peut la récupérer au lieu de construire (`KERYX_IMAGE`) et vérifie sa signature si cosign est installé.
- `keryx demo` : client DEMO et dix incidents fictifs, pour essayer sans Wazuh.
- Fiches de prise en main par rôle (`docs/prise-en-main/`).
- Aide au triage (ADR-0028) : titres courts, écart d'horloge entre Wazuh et Keryx signalé, gravité proposée que
  l'analyste retient d'un clic.
- Vues de priorisation de la file : critiques non assignés, en attente du client, dossiers incomplets (ADR-0025).
- Fiche ticket de l'équipe en cinq onglets avec barre fixe (ADR-0026).
- Indicateur et garde-fou de saisies non enregistrées sur la fiche, brouillon de commentaire dans l'onglet (ADR-0024).
- Confirmations nommant le client avant les étapes qui l'engagent, depuis la fiche et le Kanban (ADR-0024).
- `keryx add-user --password-stdin` ; message clair sans terminal.
- Kit Docker : accès par adresse IPv4 (modes `local` et `fourni`).
- CI : audit des dépendances (pip-audit, npm audit), CodeQL, contrôle des secrets et de la rédaction, tests de
  l'interface ; Dependabot ; `SECURITY.md`, `CONTRIBUTING.md`, modèles d'issue et de demande de fusion.

### Corrigé
- Kit Docker : l'image embarquait le client PostgreSQL 17 de Debian alors que le serveur du kit est en version 16 ;
  une sauvegarde PostgreSQL ne pouvait pas être restaurée (`transaction_timeout` refusé par le serveur 16). L'image
  prend désormais le client 16 dans le dépôt officiel de PostgreSQL, et l'erreur de `pg_restore` indique la cause.
- CI : client PostgreSQL 16 pour les tests de sauvegarde, et tests de l'interface lancés d'une façon que Node 22
  comprend.
- Huit traductions anglaises déclarées deux fois (même texte) : doublons retirés.
- Vérification d'un jeton d'horodatage refusé par OpenSSL : le détail d'OpenSSL va au journal du serveur au lieu
  d'être renvoyé à l'utilisateur.
- Recherche VirusTotal : contrôle explicite de l'empreinte juste avant de la placer dans l'URL.
- Caractères de contrôle bidirectionnels écrits en échappements dans le code et les tests (lisibles à la relecture).
- L'identifiant de connexion est lu sans les espaces de début et de fin.
- Libellés restés en français dans l'interface anglaise (pilotage, rapports).

### Modifié
- Clore en faux positif exige un motif de 10 caractères au moins, interne à l'équipe (le client ne le voit pas).
- Un champ de synthèse sans texte visible est enregistré vide.

### Sécurité
- Pillow 12.3.0 vers 13.0.0 : vulnérabilités connues corrigées (relevées par pip-audit).

## État de départ du dépôt : 2026-11-20

Premier commit du dépôt public (code numéroté 0.2.0, non publié). Les changements jusqu'au 22/11 (audit de sécurité,
recherche VirusTotal, contexte Wazuh, kit Docker, README) sont décrits par l'historique git et les ADR 0021 à 0023.

