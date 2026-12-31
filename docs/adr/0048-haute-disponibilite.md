# ADR-0048 : Haute disponibilité, étude et proposition par niveaux

- **Statut** : proposé le 24/12/2026 ; décisions du mainteneur du même jour en section 14 (lots 1, 2 et 4 et
  rattrapage Wazuh 4 engagés). **Lots 1, 2 et 4 livrés dans la version 0.21.0** : constats A2, A3 et A4 traités, ce
  qui a été fait et essayé est en section 15. **Tous les lots sont codés au 01/01/2027** : 3 (section 18), 7 (20 à 23), 8 (24),
  5 (25), 6 (26), 9 (27) ; le lot 10 est la documentation. Non essayé : plusieurs machines réelles, coupure réseau, charge.
  Les sections 1 à 13 décrivent l'état du code au moment de l'étude. Guide associé : `docs/guide-haute-disponibilite.md`.
- **Versions** : Keryx 0.20.0 (main `815fd35`). Kit : PostgreSQL 16.16, Caddy 2.11.9, Keycloak 26.8.2, Garage 1.3.1.

## 1. Contexte

La haute disponibilité n'est ni conçue ni testée (`docs/architecture.md`, « Limite » ; `docs/securite.md` ;
ADR-0023 ; ADR-0043). Aujourd'hui une installation tient sur une machine : si elle tombe, le service s'arrête
jusqu'à sa réparation ou jusqu'à la restauration de la dernière sauvegarde, qui est par défaut quotidienne et rangée
sur la même machine (`deploy/docker/sauvegarde.sh`).

Le mainteneur a reçu une proposition en trois niveaux (redémarrer vite sans rien perdre ; base redondante ;
plusieurs instances actives) et demande : une étude fondée sur le code, un fichier de configuration qui décrive le
déploiement et protège un client ou un serveur de la surcharge, et la façon de répartir les rôles sur des serveurs
physiques ou des machines virtuelles Proxmox VE.

Chaque affirmation de cet ADR porte sa source :

- **[lu]** : lu dans le code ou la documentation du dépôt, avec le fichier et la ligne ;
- **[essayé]** : constaté par un essai fait pour cette étude (section 4) ;
- **[doc]** : lu dans une documentation officielle externe le 24/12/2026 (section 12) ;
- **[supposé]** : raisonnement non vérifié, à confirmer par un essai.

## 2. Exigences

Texte du référentiel PDIS (version 2.0 du 21/12/2017) : les exigences IV.3.6, IV.3.8.a et IV.5.1.e ont été relues
le 24/12/2026 dans une copie du référentiel gardée hors du dépôt. Les autres sont reprises de ce que le dépôt en
cite déjà, sans relecture.

| Exigence | Ce qu'elle demande | Où le dépôt la cite | Lien avec cet ADR |
|---|---|---|---|
| PDIS IV.3.6.a | Plan de sauvegarde et de restauration, en trois volets au moins : systèmes, configurations, données | `docs/conformite/couverture-pdis.md` (IV.3.6, « Partiel ») | Niveau 1 : les trois volets sont listés dans le guide |
| PDIS IV.3.6.b | Tester le plan au minimum une fois par an | `docs/deploiement-docker.md`, profil sauvegarde | Niveau 1 : exercice de restauration chronométré |
| PDIS IV.3.6.c | Confidentialité et intégrité des sauvegardes ; dispositif de sauvegarde dédié, dans une zone d'administration | `docs/matrice-tracabilite.md` (écart noté : volume sur la même machine) | Niveau 1 : dépôt de sauvegarde sur une autre machine, en zone d'administration |
| PDIS IV.5.1.e, g | Indicateurs, dont le taux de disponibilité du portail web de la zone d'échange, du système d'envoi des notifications et des outils techniques d'analyse | `docs/conformite/couverture-pdis.md` | Les portails et l'envoi des notifications ont une disponibilité mesurée : c'est elle que la redondance améliore |
| PDIS IV.3.8.b, c | Zones de confiance cloisonnées par filtrage, authentification et contrôle d'accès | `docs/deploiement-docker.md` section 6 | Topologies : une zone ne se mélange pas à une autre pour gagner de la redondance |
| PDIS IV.3.8.d | Matrice des flux, flux strictement nécessaires | ADR-0043 | Tout nouveau flux (réplication, archivage, quorum) s'ajoute à la matrice |
| PDIS IV.3.13.b | Une machine physique ou virtuelle par commanditaire pour le portail et son stockage | `docs/deploiement-portail.md` | Portails : redondance par machine virtuelle, pas par mutualisation |
| PDIS IV.3.9.l | Serveur de temps de référence | `docs/deploiement-docker.md` section 6 | Les baux des tâches et le TOTP dépendent de l'heure |
| OWASP ASVS 5.0.0 15.4.1 à 15.4.3, 16.5.2 | Accès sûrs aux objets partagés, opérations atomiques, fonctionnement sûr quand une ressource ne répond pas | ADR-0043 (texte non relu ici) | Audit « plusieurs instances » |

Constat : dans les passages relus, le référentiel PDIS ne fixe aucun taux de disponibilité ni aucun délai de reprise
pour l'outil de tickets. Il exige un plan de sauvegarde testé et des indicateurs de disponibilité, et il demande que
la convention de service fixe la fréquence des tests de restauration. Les objectifs chiffrés de cet ADR sont donc
des propositions, à inscrire dans cette convention.

**Textes non consultés** : ISO/IEC 27001:2022 et 27002:2022 sont payantes et n'ont pas été lues. Les mesures que le
mainteneur a en vue (5.29, 5.30, 8.13, 8.14) sont à confronter à la norme avant d'être citées comme couvertes. Le
référentiel PRIS et les guides de l'ANSSI sur la virtualisation et sur l'administration sécurisée n'ont pas été
relus pour cette étude. `docs/conformite/couverture-pris.md` ne cite aucune exigence de disponibilité.

## 3. Audit « plusieurs instances »

Question posée : que se passe-t-il si deux processus de l'API, ou deux workers, tournent en même temps sur la même
base PostgreSQL, sur une ou sur deux machines ?

Gravité : **bloquant** (interdit le cas), **élevée** (panne ou erreur visible), **moyenne**, **faible**, **aucune**
(déjà sûr). Taille du correctif : S (moins d'une journée), M (quelques jours), L (plus d'une semaine).

### 3.1 Ce qui pose problème

| N° | Fichier et ligne | Constat | Effet avec deux instances | Gravité | Correctif proposé | Taille |
|---|---|---|---|---|---|---|
| A1 | `keryx/attachments.py:264`, `:302`, `:318` ; `keryx/config.py:135` | Pièces écrites sur le disque local quand `KERYX_STORAGE=disk` (valeur par défaut) [lu] | Sur une même machine : aucun, l'API et le worker montent le même volume. Sur deux machines : une pièce déposée sur l'une est introuvable sur l'autre, et le worker ne peut pas rejouer les dépôts venus des portails | Bloquant pour deux machines | Imposer `KERYX_STORAGE=s3` dès que deux machines portent l'API ou le worker (contrôle au démarrage et dans le fichier de déploiement). `keryx migrate-attachments` existe déjà | S |
| A2 | `keryx/db.py:15` | Moteur SQLAlchemy sans `pool_pre_ping`, sans délai de connexion, sans réglage de keepalive, taille de pool fixe (5 connexions plus 10 de débordement, valeurs par défaut de SQLAlchemy [doc]) | Après un redémarrage ou une bascule de la base, la première requête de chaque instance échoue en erreur 500, puis le pool se renouvelle [essayé, rejoué à la relecture ; aucune erreur avec `pool_pre_ping=True`, essayé]. Au-delà de 15 requêtes simultanées par processus, les suivantes attendent une connexion libre [lu]. Si l'hôte de la base disparaît sans fermer les connexions, les fils attendent les délais TCP du système [supposé] | Élevée | `pool_pre_ping=True`, `connect_timeout`, keepalives et `tcp_user_timeout` de libpq, taille du pool réglable. **Traité en 0.21.0** (lot 1, section 15) | S |
| A3 | `keryx/api.py:408` | `/healthz` répond toujours « ok », sans interroger la base [lu] | Base arrêtée : `/healthz` répond toujours 200 [essayé]. Un répartiteur garde une instance inutilisable, et une surveillance externe de `/healthz` ne voit pas la panne la plus probable | Élevée | Ajouter `/readyz` : base joignable, schéma au bon niveau. Garder `/healthz` comme simple signe de vie. **Traité en 0.21.0** (lot 2, section 15) | S |
| A4 | `Dockerfile:56` ; `migrations/env.py:21` | Hors du kit, chaque conteneur de l'API lance `alembic upgrade head` à son démarrage, sans verrou [lu] | Deux migrations simultanées sur une base vide : l'une échoue (`UniqueViolation` sur `pg_type`), l'autre réussit, le schéma final est correct [essayé]. Même résultat pour une mise à jour de la révision 0045 vers 0046 (`DuplicateColumn`) [essayé à la relecture]. Kit sur une machine : le service `migrations` passe seul, avant `keryx`, qui relance ensuite la même commande avec le rôle applicatif, sans effet sur un schéma à jour [lu]. Kit sur plusieurs machines : chaque machine a son service `migrations` (migration et `keryx roles-base`), donc le cas se produit, et le mot de passe du rôle propriétaire est sur chaque machine. Aucune règle n'existe pour mettre à jour une instance pendant que l'autre sert encore l'ancienne version | Moyenne | Verrou consultatif de session autour de la migration ; règle écrite : arrêt de toutes les instances pendant une migration. **Traité en 0.21.0** (lot 4, section 15 ; le verrou retenu est de transaction, pas de session) | S |
| A5 | `keryx/routes_oidc.py:146`, `:171` | Les jetons de déconnexion déjà reçus (`jti`) sont gardés dix minutes dans la mémoire du processus [lu] | Un jeton de déconnexion valide, rejoué vers l'autre instance, est accepté une seconde fois : il ferme une session rouverte entre-temps. Il faut avoir capté un jeton signé par le fournisseur d'identité | Faible | Table des jetons vus, contrainte d'unicité, purge à dix minutes | S |
| A6 | `keryx/synchro.py:72`, `:301`, `:304` | Le délai de 24 h du rejeu d'une saisie de portail part d'un instant gardé en mémoire (`_reports`) [lu] | Deux workers qui se relaient comptent chacun leur propre début : le délai s'allonge, il ne raccourcit jamais. L'entrée d'audit `portail.saisie_reportee` peut être écrite une fois par processus. Un redémarrage remet le délai à zéro | Faible | Garder le premier report en base (une ligne par saisie reportée) | S |
| A7 | `keryx/routes_parc.py:42`, `:125`, `:326` | Verrou par client du relevé du parc Wazuh, local au processus [lu ; point ouvert de l'ADR-0043]. Existe déjà sur une seule machine avec le profil `worker` : l'API et le worker sont deux processus | Un relevé demandé sur une instance pendant la tâche sur une autre : deux relevés du même client en même temps, donc deux appels à l'API Wazuh et deux écritures du parc. Erreur possible sur la contrainte `uq_wazuh_agent` [supposé] | Faible | Passer le relevé à la demande sous le bail de la tâche | S |
| A8 | `keryx/export_audit.py:287` à `:303` | L'état du curseur « confirmé » de l'export syslog et la connexion au récepteur sont dans la mémoire du processus [lu] | La tâche est sous bail : un seul processus exporte à la fois. Chaque processus renvoie ce qui n'est pas confirmé à son premier passage, puis après chaque coupure de sa connexion (`:416` à `:420`) : doublons, reconnaissables au même numéro et au même sceau, que le récepteur doit écarter lui-même. Deux workers qui alternent ont chacun leur connexion : l'un peut confirmer des entrées que l'autre a remises sur une connexion coupée depuis, donc perdues pour le récepteur [supposé, lu dans le code, non essayé] | Faible | Le documenter ; garder la sémantique « au moins une fois » ; essayer deux exportateurs avec un récepteur coupé | S |
| A9 | `keryx/controle_audit.py:196`, `:221` ; `KERYX_AUDIT_CONTROLE_DIR` | Le fichier des points de contrôle du journal est écrit dans un répertoire monté sur la machine du worker [lu] | Deux workers sur deux machines : chaque machine garde une partie des points. La vérification reste juste, mais la copie externe est incomplète sur chaque machine. Sur un partage commun, l'écriture en ajout (`O_APPEND`, une seule écriture par passage) est sûre | Moyenne | Monter le même partage sur tous les workers, ou n'écrire le fichier que sur un worker désigné | S |
| A10 | `keryx/taches.py:112` | L'échéance d'un bail se compare à l'horloge du processus (`utcnow()`), pas à celle de la base [lu ; noté dans l'ADR-0043] | Le bail est renouvelé au tiers de sa durée (`:287`) : il lui reste toujours 80 s au moins. Une machine en avance de plus de 80 s environ (et non 120 s) reprend une tâche encore en cours ailleurs | Moyenne sans synchronisation de l'heure | Comparer avec l'heure de la base dans la mise à jour conditionnelle ; synchronisation de l'heure obligatoire | S |
| A11 | `keryx/api.py:117` ; `keryx/debit.py:22` | `KERYX_RATE_LIMIT_BACKEND=memory` reste possible sous PostgreSQL [lu] | Chaque instance compte de son côté : la limite réelle est multipliée par le nombre d'instances | Moyenne si mal réglé | Refuser `memory` quand le déploiement déclare plusieurs instances | S |
| A12 | `keryx/config.py:45` ; `Dockerfile` (`FORWARDED_ALLOW_IPS`) | La clé maîtresse et l'adresse du reverse proxy sont des réglages de chaque instance [lu] | Deux instances avec deux clés : sceaux du journal invérifiables, pièces et secrets TOTP illisibles. Un répartiteur absent de `FORWARDED_ALLOW_IPS` : toutes les requêtes ont la même adresse, les limites par adresse deviennent communes | Élevée si mal réglé | Contrôle de cohérence par le fichier de déploiement (section 7) ; empreinte de la clé comparée au démarrage à une valeur gardée en base | S |
| A13 | `Dockerfile:56` ; `deploy/docker/docker-compose.yml:211`, `:240`, `:290` et suivantes | Un seul processus uvicorn ; limites de mémoire, de processeur et de processus écrites en dur dans le fichier Compose [lu] | Pas de défaut de cohérence. Le dimensionnement ne se règle qu'en modifiant le kit | Moyenne | Fichier de dimensionnement (section 7) | M |
| A14 | `keryx/db.py:21` à `:35` | SQLite : un fichier, une écriture à la fois (`BEGIN IMMEDIATE`) [lu] | SQLite ne permet aucun des niveaux 2 et 3. Niveau 1 : `keryx backup` seulement | Sans objet | Écrire que la haute disponibilité suppose PostgreSQL | S |
| A15 | `keryx/config.py:219`, `:266` | Commentaires « avec plusieurs processus, un seul doit l'avoir non nul » : périmés depuis les baux de l'ADR-0043 [lu] | Aucun, sinon une consigne fausse | Faible | Corriger les deux commentaires | S |
| A16 | `keryx/s3store.py:60` ; `keryx/config.py:136` | Un seul point d'accès au stockage objet (`KERYX_S3_ENDPOINT`) [lu ; ajouté à la relecture] | Si Keryx pointe sur un nœud Garage et que ce nœud tombe, les pièces sont inaccessibles alors que la grappe Garage fonctionne encore | Élevée aux niveaux 2 et 3 | Une adresse qui suit les nœuds vivants (répartiteur, ou nœud Garage passerelle sur chaque machine applicative), à essayer ; ou une liste de points d'accès dans Keryx | S à M |
| A17 | `keryx/debit.py:114` ; `keryx/api.py:234` ; `keryx/audit.py:124` ; `keryx/taches.py:544` ; `keryx/security.py:79` | Toutes les échéances se comparent à l'horloge du processus, pas seulement les baux : fenêtres de débit, expiration et inactivité des sessions, pas TOTP, fenêtre de dédoublonnage, dates du journal, péremption des demandes de l'API [lu ; ajouté à la relecture] | Deux machines décalées : limites de débit plus larges ou plus étroites, dates du journal qui reculent d'une entrée à la suivante, code TOTP accepté sur une machine et refusé sur l'autre. La chaîne du journal reste intègre | Faible avec synchronisation de l'heure, moyenne sans | Synchronisation de l'heure obligatoire ; écart entre l'horloge du processus et celle de la base affiché dans « État du système » | S |
| A18 | `keryx/config.py:68` à `:70` ; `deploy/docker/docker-compose.console.yml:29` à `:34` ; `deploy/docker/docker-compose.yml` (`./confiance`) | Fichiers locaux lus par chaque instance : certificat et clé de la console pour les portails, autorités de confiance, autorité du récepteur syslog, certificat de l'horodatage [lu ; ajouté à la relecture] | Une machine sans ces fichiers, ou avec d'autres : synchronisation, export ou horodatage échouent quand la tâche tourne sur elle. Chaque machine est aussi une adresse source de plus à ouvrir chez les tiers (managers et indexeurs Wazuh, portails, relais de messagerie, récepteur syslog) | Moyenne si mal réglé | Liste des fichiers à recopier, dans le guide ; contrôle par le fichier de déploiement ; matrice des flux mise à jour | S |

### 3.2 Ce qui est déjà sûr

| N° | Fichier et ligne | Mécanisme | Vérification |
|---|---|---|---|
| B1 | `keryx/audit.py:118` ; `keryx/db.py:75` ; `keryx/models.py:758` | Journal d'audit chaîné : verrou consultatif de transaction (`pg_advisory_xact_lock`) avant de lire la dernière entrée, tenu jusqu'à la validation ; le numéro est la clé primaire | [essayé] 2753 entrées écrites par deux instances, arrêt brutal d'une instance et bascule de la base compris : chaîne linéaire, aucun trou, `keryx verify-audit` : « Chaîne d'audit intègre » |
| B2 | `keryx/ingest.py:133`, `:163` à `:178` | Ingestion : verrou de la ligne du client, puis idempotence sur l'identifiant Wazuh, puis dédoublonnage sur 15 minutes | [essayé] plus de 2700 alertes envoyées à deux instances, 20 couples règle et agent par client : 20 tickets par client, aucun doublon, aucune alerte comptée deux fois |
| B3 | `keryx/debit.py:63` à `:130` | Limites de débit en base, verrou consultatif par clé | [essayé] 700 alertes d'une même clé en 7 s sur deux instances : 600 acceptées, 100 refusées (429), exactement la limite |
| B4 | `keryx/api.py:229` à `:262` | Sessions et jeton CSRF dans la table des sessions : aucune affinité de session n'est nécessaire | [lu] |
| B5 | `keryx/routes_oidc.py:67` à `:73` | État, nonce et vérificateur PKCE d'une connexion SSO dans la table `OidcFlow` | [lu] |
| B6 | `keryx/routes_webauthn.py:69`, `:130` | Défi WebAuthn gardé dans la ligne de la session | [lu] |
| B7 | `keryx/routes_auth.py:246` à `:272` ; `keryx/security.py:79` | Anti-rejeu TOTP : dernier pas utilisé en base, relu sous verrou de la ligne du compte | [lu] |
| B8 | `keryx/taches.py:109` à `:159` | Baux des tâches de fond : mise à jour conditionnelle, jeton, reprise à l'échéance | [lu] `tests/test_taches.py` (deux exécuteurs, une seule exécution). [essayé] deux instances en mode `api` sur la même base, sans anomalie relevée ; la double exécution n'a pas été mesurée finement |
| B9 | `keryx/boite_envoi.py:66` ; `keryx/notify.py:93` | Boîte d'envoi des notifications : prise atomique de chaque ligne | [lu] |
| B10 | `keryx/analyse_llm.py:221`, `:1507` à `:1516` | File d'analyses : une seule analyse « en cours » pour toute l'instance, sous verrou | [lu] |
| B11 | `keryx/synchro.py:84`, `:889` ; `keryx/taches.py:171` | Synchronisation des portails : file d'envoi en base, réveil local après validation, sonde de la tête de file toutes les 2 s pour les autres processus | [lu] |
| B12 | `keryx/wazuh_findings.py:203` à `:300` | Lecture des findings Wazuh 5 : curseur et position de reprise dans la ligne du client, tâche sous bail, idempotence sur l'identifiant | [lu] |
| B13 | `keryx/portee.py:39` ; `keryx/rls.py` | Portée de la session annoncée à PostgreSQL par un réglage de transaction : rien ne reste sur la connexion | [essayé] avec un rôle applicatif sans `BYPASSRLS` : ingestion et vérification du journal après renouvellement des connexions et après promotion du réplica |
| B14 | `keryx/oidc.py:112` ; `keryx/export_audit.py:105` ; `keryx/pdf.py:35` | Caches par processus (métadonnées OIDC dix minutes, résolution de nom du récepteur syslog, polices) | [lu] sans effet sur la cohérence |

### 3.3 Base : réplica en lecture, bascule, rôles et Row-Level Security

- **Réplica en lecture.** Keryx n'a pas de routage des lectures, et beaucoup de requêtes écrivent : la lecture d'un
  ticket est inscrite au journal (`keryx/routes_tickets.py:361`), les compteurs de débit sont en base, la date de
  dernière activité de la session est écrite une fois par minute au plus (`keryx/api.py:240`). Un réplica ne
  décharge donc pas l'API. Il sert à
  la bascule, aux sauvegardes et aux contrôles : `keryx verify-audit` fonctionne sur un réplica en lecture seule,
  et toute écriture y est refusée [essayé].
- **Verrous consultatifs.** Ils sont de transaction : ils disparaissent avec elle. Une bascule annule les
  transactions en cours, donc aucun verrou ne reste [lu pour la portée des verrous ; essayé pour le résultat].
- **Séquences.** Les seules séquences sont celles des identifiants automatiques (`rate_hits`, file d'envoi). Les
  numéros de ticket et du journal ne sont pas des séquences : ils sont calculés sous verrou (`keryx/ingest.py:75`,
  `keryx/audit.py:123`) [lu]. Aucune erreur de numérotation après promotion [essayé].
- **Rôles (ADR-0045).** Les rôles et les politiques sont répliqués par la réplication physique [supposé, conforme à
  l'essai E7 où le rôle applicatif a servi sur le réplica promu]. Ils ne sont pas dans un `pg_dump` : après une
  restauration logique, `keryx roles-base` est à relancer (déjà écrit dans `docs/exploitation.md`) [lu].
- **Adresse qui suit le primaire.** Une URL à plusieurs hôtes avec `target_session_attrs=read-write` suffit : libpq
  essaie les hôtes dans l'ordre et ne garde que celui qui accepte les écritures [doc]. Les deux instances se sont
  reconnectées seules au réplica promu, sans redémarrage [essayé]. Relecture : SQLAlchemy 2 lit bien la forme
  `hôte1,hôte2:port` (un port pour tous les hôtes) et refuse la forme `hôte1:port1,hôte2:port2` (`ValueError`)
  [essayé, analyse de l'URL seulement].
- **Perte de transactions validées.** La réplication en flux est asynchrone par défaut : des transactions validées
  peuvent manquer sur le réplica au moment de la bascule [doc]. Pour Keryx, perdre des transactions déjà acquittées
  aurait quatre effets [supposé] : une notification partie pour un ticket qui n'existe plus, et dont le numéro sera
  réattribué ; des entrées du journal déjà exportées en syslog ou couvertes par un point de contrôle externe, puis
  remplacées par d'autres de même numéro (le contrôle automatique ne signale la rupture que si `KERYX_AUDIT_CONTROLE_DIR` est réglé et qu'un point du fichier
  externe tombe dans les entrées perdues, `keryx/controle_audit.py:152` à `:165` [lu] ; les points sont quotidiens
  par défaut : le plus souvent rien ne la signale, et seule la comparaison avec le récepteur syslog la montre) ; une saisie
  de portail acquittée puis perdue ; des alertes Wazuh 4 acquittées puis perdues. D'où la recommandation de
  réplication synchrone au niveau 2. Dans l'essai E7, aucune des 560 alertes acquittées n'a été perdue, mais
  l'essai ne prouve rien sur ce point : le réplica était sur la même machine, sans retard.
- **Coût de la réplication synchrone** [supposé, ajouté à la relecture]. Chaque écriture au journal tient un verrou
  consultatif unique jusqu'à la validation (`keryx/audit.py:118`). En réplication synchrone, la validation attend la
  réponse du réplica, verrou tenu : toutes les écritures journalisées de l'instance passent une par une, au rythme
  du réplica. Le débit de 100 alertes par seconde de l'essai E2 baissera donc. À mesurer avant de recommander le
  mode synchrone (question 4).

## 4. Essais faits pour cette étude

Le 24/12/2026, sur un poste, hors de toute préproduction. Scripts gardés hors du dépôt. Limites à garder en tête :
PostgreSQL 18.7 et Python 3.14 du poste (le kit emploie PostgreSQL 16 et Python 3.12) ; connexions par socket Unix ;
tout sur une seule machine ; ni Caddy, ni worker séparé, ni export syslog, ni portail.

| N° | Essai | Résultat |
|---|---|---|
| E1 | Deux `alembic upgrade head` lancés ensemble sur une base vide | Un échec (`UniqueViolation` sur `pg_type`), une réussite ; schéma à la révision 0046, 54 tables |
| E2 | Deux processus uvicorn (mode `api`), une base, rôle applicatif sans `BYPASSRLS` ; 500 alertes pour chacun de deux clients, en parallèle | 20 tickets par client, 500 occurrences chacun, 0 doublon, journal sans trou, chaîne intègre. Environ 55 alertes par seconde et par client, 110 au total |
| E3 | 700 alertes d'une seule clé d'API en 7 s, réparties sur les deux instances | 600 acceptées, 100 refusées (429) : la limite de 600 par minute est bien commune |
| E4 | Arrêt brutal (`kill -9`) d'une instance pendant 550 alertes, le client renvoyant vers l'autre | 550 acceptées, 168 renvoyées, aucune perte, aucun doublon, chaîne intègre |
| E5 | Base arrêtée, puis redémarrée pendant que les instances sont au repos | `/healthz` répond 200 base arrêtée. Après redémarrage : une erreur 500 par instance, puis retour à la normale |
| E6 | Réplica en flux (asynchrone), lecture seule | `keryx verify-audit` : intègre. `keryx add-client` : refusé |
| E7 | URL à deux hôtes et `target_session_attrs=read-write` ; arrêt immédiat du primaire pendant 560 alertes, promotion du réplica 1,2 s plus tard | Les deux instances se reconnectent seules. 560 alertes acquittées, 560 présentes après bascule, 32 renvoyées, 0 doublon, chaîne intègre (2753 entrées) |
| E9 | `keryx backup`, puis `keryx restore --pg-url` dans une base vide avec le rôle propriétaire, `keryx roles-base`, démarrage d'une instance sur la base restaurée | Empreintes vérifiées, chaîne intègre, rôle applicatif sans `BYPASSRLS` recréé, nouvelle alerte acceptée. La restauration avertit qu'elle n'a pas pu s'inscrire au journal de l'instance courante |
| E8 | `docker compose config` sur un fichier d'essai dont `mem_limit`, `cpus` et `pids_limit` viennent de variables | Les trois valeurs sont bien remplacées (Compose 5.8.1) |

Débit observé : de l'ordre de 100 alertes par seconde au total, qu'elles viennent d'un client ou de deux. Le
facteur limitant n'a pas été isolé (verrou du journal, validation sur disque, ou le générateur de charge lui-même).

Essais rejoués à la relecture du 24/12/2026, sur une autre grappe PostgreSQL 18.7, avec une seule instance, par
prise Unix :

| N° | Essai | Résultat |
|---|---|---|
| R1 | E5 rejoué : base arrêtée, puis redémarrée | `/healthz` : 200 base arrêtée ; alertes : 500. Après redémarrage : une erreur 500 puis retour à la normale. Aucune erreur 500 si une requête a déjà échoué pendant la coupure (le pool est alors déjà renouvelé) |
| R2 | Même essai, moteur créé avec `pool_pre_ping=True` (sans modifier le produit : lanceur d'essai) | Aucune erreur 500 après deux redémarrages de la base, au repos et sous 8 requêtes simultanées |
| R3 | Deux `alembic upgrade head` lancés ensemble sur une base à la révision 0045 | Un échec (`DuplicateColumn` sur `tickets.rule_niveau`), une réussite ; schéma à la révision 0046 |
| R4 | URL `…@bd-1,bd-2:5432/keryx?target_session_attrs=read-write&connect_timeout=3` | Lue par SQLAlchemy 2 (hôtes `bd-1,bd-2`, port 5432). `pg_dump` accepte l'URL à plusieurs hôtes rendue par `keryx/backup.py` (essai avec deux fois la même prise Unix). Aucun essai sur le réseau |
| R5 | `keryx checkpoint` | Affiche `NUMÉRO:SCEAU` de la dernière entrée, sans heure ; n'écrit rien au journal |

## 5. Décision proposée, par niveau

Chaque niveau contient le précédent. Les objectifs sont des propositions (question 1).

### Niveau 1 : repartir vite, en perdant peu

Objectif proposé : perte de données (RPO) de 5 minutes au plus, reprise (RTO) de 4 heures au plus, à mesurer.

Ce qui a été proposé au mainteneur est juste dans l'ensemble. Quatre précisions :

1. **L'archivage des WAL ne se branche pas sur le kit tel qu'il est.** PostgreSQL y tourne dans l'image officielle,
   en lecture seule, sans pgBackRest. Il faut une image du kit (comme pour Caddy, Keycloak et Garage) qui ajoute
   pgBackRest, et un profil `archivage`. D'ici là, le niveau 1 se fait avec ce qui existe : sauvegarde horaire au
   lieu de quotidienne, copiée hors de la machine (RPO d'une heure).
2. **Les WAL ne couvrent que la base.** Restent à sauvegarder : les pièces (volume ou Garage), `.env` et surtout
   `KERYX_SECRET_KEY`, les certificats et l'autorité de synchronisation, la base de Keycloak, les données de Caddy,
   le fichier des points de contrôle. Ce sont les trois volets de PDIS IV.3.6.a.
3. **`/healthz` ne suffit pas pour la surveillance externe** (constat A3). Tant que `/readyz` n'existe pas,
   surveiller aussi l'état des conteneurs, `keryx worker --etat` et le battement de cœur d'un client d'essai.
4. **Garder `keryx backup` en plus des WAL.** L'export logique ne dépend pas de la version de PostgreSQL et
   contient les pièces sur disque : c'est une seconde ligne, pas un doublon.

Une restauration à un instant passé a des effets propres à Keryx, à écrire dans la procédure : le journal d'audit
recule (les entrées exportées en syslog après cet instant n'existent plus en base ; le contrôle automatique
ne signale la rupture que si un point du fichier externe est postérieur à cet instant, section 3.3) ; les portails sont en avance sur la console (la synchronisation renvoie alors les objets avec
un numéro supérieur) ; les alertes Wazuh 4 reçues entre-temps sont perdues, alors que celles émises pendant la panne
attendent en file sur le manager (`integrations/wazuh/custom-keryx.py:81`) ; les findings Wazuh 5 sont relus depuis
le curseur restauré [lu, non essayé].

### Niveau 2 : base redondante

Objectif proposé : RPO nul tant qu'un réplica synchrone est en place (ce n'est pas une garantie : point 4), RTO de
5 minutes au plus pour une panne de la base ou d'un hôte. Aucune de ces durées n'a été mesurée.

1. **PostgreSQL hors du kit.** Un primaire et un réplica en flux sur deux machines virtuelles dédiées, sur deux
   hôtes. Le kit reçoit une option « base externe » (aujourd'hui le service `postgres` démarre toujours).
2. **Bascule.** Patroni s'appuie sur un magasin de consensus (etcd, Consul, ZooKeeper ou Kubernetes). Pour que ce
   magasin survive à une panne, il lui faut un nombre impair de membres, trois au moins [doc : Patroni, etcd] : la
   bascule automatique demande donc trois machines. Avec deux machines seulement, la bascule reste manuelle et écrite. Dans
   les deux cas l'ancien primaire ne doit jamais revenir comme primaire, et PostgreSQL ne fournit pas ce mécanisme
   [doc] : Patroni et son chien de garde s'en chargent ; en manuel, la procédure commence par l'arrêter.
3. **Adresse.** URL à plusieurs hôtes et `target_session_attrs=read-write` dans `KERYX_DATABASE_URL` : ni
   répartiteur ni adresse flottante à ajouter [essayé, E7]. `keryx backup` passe l'URL à `pg_dump`
   (`keryx/backup.py:103`), qui l'accepte [essayé à la relecture, R4]. Alembic emploie le même moteur [lu]. Reste à
   essayer avec deux serveurs sur le réseau.
4. **Réplication synchrone.** Mode synchrone de Patroni, non strict : sans réplica synchrone disponible, le primaire
   continue d'accepter les écritures, sans garantie de réplication [doc]. Le mode strict bloquerait les écritures :
   non retenu. Conséquence : le RPO nul n'est pas garanti. Tant qu'aucun réplica synchrone n'est en place, une panne
   du primaire perd des transactions ; avec deux serveurs seulement, c'est l'état normal entre la panne de l'un et sa
   reconstruction. La documentation de Patroni dit elle-même que le mode synchrone ne garantit pas la durabilité sur
   plusieurs nœuds dans tous les cas [doc]. Voir aussi son coût (section 3.3).
5. **Pièces sur Garage à 3 nœuds**, facteur de réplication 3 : lecture et écriture continuent avec un nœud ou une
   zone en panne [doc]. La réplication n'est pas une sauvegarde : les métadonnées et les données de Garage se
   sauvegardent aussi. Keryx ne connaît qu'un point d'accès (constat A16) : il lui faut une adresse qui suive les
   nœuds vivants, sinon la panne du nœud désigné coupe l'accès aux pièces.
6. **Keycloak.** « Sur la même base redondante » est à nuancer. Techniquement, une base et un rôle à part dans la
   même grappe PostgreSQL conviennent. Mais dans l'architecture cible de `docs/deploiement-docker.md`, l'annuaire
   des opérateurs est en zone d'administration et la console en zone d'analyse : partager la grappe crée un flux
   entre ces zones. Proposition : même grappe pour une équipe qui ne vise pas la qualification ; base à part en
   zone d'administration sinon (question 8). Keycloak garde ses sessions en base par défaut [doc] : un seul
   Keycloak redémarré par l'hyperviseur suffit à ce niveau. Si le SSO est imposé, l'Admin garde la connexion locale
   (`keryx/api.py:356`) : c'est l'accès de secours.
7. **Reverse proxy.** Deux Caddy et une adresse flottante, ou un seul Caddy redémarré par l'hyperviseur. Avec deux
   Caddy, employer le mode de certificat « fourni » : des Caddy ne partagent leurs certificats que s'ils ont le même
   stockage [doc], et le kit donne à chacun son volume.

### Niveau 3 : plusieurs instances actives

Objectif proposé : aucune interruption visible pour la perte d'une machine applicative ; RTO d'une minute, non
mesuré.

L'audit montre que le cœur est prêt : journal, ingestion, limites, sessions et tâches tiennent à deux instances
[essayé ou lu]. Restent à faire avant de l'annoncer : A1 (pièces), A2 (connexions), A3 (`/readyz`), A4
(migrations), A5 à A7 (états en mémoire), A9 à A12 (réglages), A16 à A18 (point d'accès au stockage objet, horloges, fichiers
locaux), puis un test en intégration continue avec deux API
et deux workers, dont un arrêté en plein travail.

Trois limites restent après ces lots :

- la base reste le seul point d'écriture : le niveau 3 ne vaut rien sans le niveau 2 ;
- une mise à jour qui change le schéma arrête toutes les instances (question 10) ;
- quand le worker qui tient un bail tombe, l'autre reprend à l'échéance du bail : 120 s au plus
  (`KERYX_TACHES_BAIL_S`). Les notifications et la synchronisation attendent ce délai.

Avis : pour un outil de tickets employé par quelques dizaines d'analystes, le niveau 3 ne répond pas à un besoin de
capacité. Il sert à entretenir un hôte sans arrêt de service et à gagner les deux minutes d'un redémarrage par
l'hyperviseur. Il est à réserver au prestataire qualifié.

### Portails des clients : après

D'accord avec la proposition. Un portail arrêté ne perd rien de ce que détient la console
(`docs/deploiement-portail.md`, section 5). Le référentiel impose une machine par commanditaire (IV.3.13.b) : la
réponse simple est le redémarrage de la machine virtuelle par l'hyperviseur, plus la sauvegarde du portail. La
sauvegarde compte : sans elle, les comptes du client sont à réactiver et les saisies non rapatriées sont perdues.
La disponibilité de chaque portail est déjà mesurée (IV.5.1.e).

## 6. Ce que la haute disponibilité de Proxmox VE fait, et ne fait pas

- Elle redémarre une machine virtuelle sur un autre nœud quand le sien tombe, en deux minutes environ [doc]. Ce
  chiffre couvre la détection et la bascule. Le démarrage de la machine et de ses conteneurs s'y ajoute (ClamAV met
  plusieurs minutes à charger ses signatures) : non mesuré. Ce
  n'est pas une migration à chaud : la machine redémarre comme après une coupure de courant.
- Elle demande au moins trois nœuds pour un quorum fiable, ou deux nœuds et un vote externe (QDevice) [doc].
- Avec un stockage partagé (Ceph : trois nœuds, réseau réservé de 10 Gbit/s au moins [doc]), le disque redémarré est
  à jour : rien n'est perdu de ce qui était écrit sur disque.
- Avec la réplication ZFS (par intervalles, une minute au mieux, quinze par défaut [doc]), la machine redémarre sur
  une copie plus ancienne : ce qui a été écrit depuis la dernière réplication est perdu [doc].
- Elle ne remplace pas la réplication de PostgreSQL : pas de RPO nul sans stockage partagé, deux minutes d'arrêt à
  chaque panne d'hôte, aucune protection contre une base corrompue ou une erreur humaine (la copie est corrompue
  aussi), aucune bascule pendant une mise à jour de PostgreSQL.
- Piège [supposé, à essayer] : une base redémarrée sur une copie ZFS plus ancienne écrit une histoire différente de
  celle déjà archivée. L'archivage des WAL peut alors refuser des segments de même nom et de contenu différent.
  La documentation de PostgreSQL demande qu'une commande d'archivage refuse d'écraser un fichier existant [doc] ;
  le comportement exact de pgBackRest n'a pas été trouvé dans sa documentation.
  Après un tel redémarrage, restaurer depuis le dépôt de sauvegarde plutôt que continuer. Pour la machine de la
  base, préférer un stockage partagé ou la réplication de PostgreSQL à la réplication ZFS.

Les topologies chiffrées et le coût de chaque panne sont dans le guide.

## 7. Fichier de configuration du déploiement

### 7.1 Principe

Deux sens ont été demandés. Ils reçoivent deux réponses.

- **(a) Topologie et dimensionnement** : un fichier `deploiement.toml`, lu par une commande du kit, qui le contrôle
  et produit ce que Docker Compose sait lire.
- **(b) Limites par client** : des valeurs par défaut et des plafonds dans ce même fichier ; la valeur de chaque
  client en base, réglée par l'Admin dans l'interface.

L'application continue de ne lire que des variables d'environnement (`keryx/config.py`, ADR-0023). Le fichier
décrit ; les variables appliquent.

### 7.2 Pourquoi TOML

| Format | Pour | Contre |
|---|---|---|
| `.env` étendu | Déjà lu par Compose et par `install.sh` | Plat : ni machines, ni rôles, ni tableaux. Mélangerait les secrets et la description |
| YAML | Familier aux exploitants de Compose | Une dépendance de plus à l'exécution (PyYAML n'est qu'une dépendance de test, `requirements-dev.txt`) ; conversions implicites des valeurs |
| **TOML** | Lu par la bibliothèque standard de Python 3.12 (`tomllib`) : aucune dépendance ; types explicites ; commentaires ; déjà employé par le kit pour Garage | Moins connu ; l'écriture n'est pas dans la bibliothèque standard (inutile ici : le fichier est écrit à la main) |

### 7.3 Secrets

Le fichier ne contient aucun secret et peut être versionné par l'exploitant. Les secrets restent dans `.env` (écrit
une fois par `install.sh`, jamais remplacé), à recopier par un canal sûr sur les autres machines. Le contrôle refuse
toute clé dont le nom contient le mot `password`, `secret`, `cle`, `key` ou `token` (en mot entier, séparé par `_` :
une recherche de sous-chaîne refuserait « cycle »), et toute valeur qui a la forme d'un
secret (mêmes motifs que `scripts/verif_depot.py`). Une URL de base ne s'y écrit pas : le fichier donne les hôtes,
la commande rend l'URL avec la référence `${POSTGRES_APP_PASSWORD}`, que Compose remplace au démarrage. La commande
ne lit jamais `.env` et n'écrit jamais la valeur d'un secret dans ce qu'elle produit.

Sans secret, le fichier reste sensible : il décrit l'architecture (adresses, zones, rôles). À garder dans un dépôt
privé, avec la description d'architecture du service (PDIS IV.3.8.f).

### 7.4 Exemple commenté

```toml
# deploiement.toml : topologie et dimensionnement d'un déploiement Keryx. AUCUN SECRET ICI.
version = 1
niveau = 2                      # 1, 2 ou 3 : règle les contrôles de cohérence

# ---------------------------------------------------------------- machines
[machines.an-1]
adresse = "10.10.20.11"
zone = "analyse"                # analyse, echange, administration, notification, mise-a-jour
hote = "pve-a"                  # hôte physique ou nœud Proxmox : sert à contrôler l'anti-affinité
memoire = "16g"
processeurs = 8
roles = ["proxy", "api", "worker", "antivirus"]

[machines.bd-1]
adresse = "10.10.20.21"
zone = "analyse"
hote = "pve-a"
memoire = "8g"
processeurs = 4
roles = ["postgres"]

[machines.bd-2]
adresse = "10.10.20.22"
zone = "analyse"
hote = "pve-b"
memoire = "8g"
processeurs = 4
roles = ["postgres"]

[machines.sv-1]
adresse = "10.10.90.5"
zone = "administration"
hote = "srv-sauvegarde"
roles = ["sauvegarde"]

# ---------------------------------------------------------------- base
[base]
hotes = ["bd-1", "bd-2"]        # rend une URL à plusieurs hôtes, target_session_attrs=read-write
port = 5432
replication = "synchrone"       # aucune, asynchrone, synchrone
connexions_max = 200            # max_connections du serveur

# ---------------------------------------------------------------- services
[services.api]
processus = 2                   # processus uvicorn
fils = 40                       # fils de traitement par processus
pool = 10                       # connexions gardées par processus
pool_debordement = 10
memoire = "1g"
processeurs = 2.0
processus_max = 256             # pids_limit du conteneur

[services.worker]
pool = 5
pool_debordement = 5
memoire = "1g"
processeurs = 2.0

[services.postgres]
memoire = "6g"
processeurs = 4.0

[services.antivirus]
memoire = "3g"

[taches]
bail_s = 120                    # KERYX_TACHES_BAIL_S
arret_s = 25                    # KERYX_TACHES_ARRET_S

# ---------------------------------------------------------------- sauvegarde
[sauvegarde]
archivage_wal = true
depot = "sv-1"
rpo_s = 300                     # objectif : règle archive_timeout et le seuil d'alerte
rto_s = 14400
completes_gardees = 4

# ---------------------------------------------------------------- limites (section 8)
[limites.instance]              # tous clients confondus : protège le serveur
ingestion_par_minute = 3000

[limites.defaut]                # valeur d'un client sans réglage propre
ingestion_par_minute = 600
tickets_crees_par_heure = 300
findings_par_passage = 5000
analyses_en_attente = 50
pieces_octets = "20g"
exports_par_heure = 30

[limites.plafond]               # ce qu'un Admin peut accorder au plus à un client
ingestion_par_minute = 2000
pieces_octets = "200g"
```

Les valeurs de cet exemple illustrent la forme du fichier. Elles ne sont pas des recommandations mesurées.

### 7.5 Commande et sorties

`keryx deploiement verifier deploiement.toml` : contrôle, sans rien écrire.

`keryx deploiement rendre deploiement.toml --machine an-1` : écrit `docker-compose.deploiement.yml`, un fichier de
surcharge qui s'ajoute à `COMPOSE_FILE` comme le font déjà `docker-compose.console.yml` et
`docker-compose.portail.yml`. Il porte, pour cette machine : les services à démarrer, leurs limites de mémoire, de
processeur et de processus, et les variables non secrètes. Le remplacement des limites par des variables a été
essayé (E8). La commande n'a besoin que de Python et tourne dans l'image de Keryx.

### 7.6 Contrôles de validation

- version connue ; clé inconnue refusée (une faute de frappe ne passe pas en silence) ;
- chaque rôle obligatoire présent une fois au moins ; `sauvegarde` jamais sur l'hôte qui porte la base ;
- niveau 2 : deux machines `postgres` sur deux hôtes différents ; niveau 3 : deux machines `api` sur deux hôtes
  différents, stockage objet obligatoire (constat A1), limites de débit en base (A11) ;
- trois nœuds Garage sur trois hôtes si le rôle `objets` est réparti ;
- somme des connexions (processus × (pool + débordement), pour l'API et les workers, plus une marge pour les
  migrations, la sauvegarde et l'administration) inférieure à `connexions_max` ;
- somme des mémoires des services d'une machine inférieure à sa mémoire, avec une marge pour le système ;
- un portail seul dans sa machine, en zone d'échange ; aucune machine dans deux zones ;
- `arret_s` inférieur au délai d'arrêt du conteneur ; bail des tâches dans ses bornes (15 à 3600 s) ;
- aucun secret (7.3) ; chaque plafond supérieur ou égal à la valeur par défaut.

### 7.7 Ce qui reste en variables d'environnement

Tout ce que lit `keryx/config.py` aujourd'hui, les secrets, et les réglages fonctionnels (seuils, SMTP, SSO,
horodatage, modèle). Variables nouvelles à créer, rendues par la commande : taille du pool, délai de connexion à la
base, nombre de processus et de fils de l'API, valeurs par défaut et plafonds des limites. Le fichier reste
facultatif : sans lui, le kit se comporte comme aujourd'hui.

### 7.8 Points ajoutés à la relecture

- **Deux sources pour un même réglage.** Une variable rendue par la commande et écrite aussi dans `.env`
  (`KERYX_TACHES_BAIL_S`, par exemple) aurait deux valeurs. Règle proposée : `verifier` reçoit la liste des noms
  présents dans `.env` (les noms, pas les valeurs) et refuse tout nom rendu par le fichier.
- **`install.sh` ne modifie jamais un `.env` existant** (`deploy/docker/install.sh:133`). L'ajout du fichier de
  surcharge à `COMPOSE_FILE` se fait donc à la main sur un déploiement en place : à écrire dans la procédure.
- **Divergence entre machines.** Rien n'empêche deux machines de rendre deux versions du fichier. Proposé : la
  commande calcule une empreinte du fichier ; chaque instance l'inscrit en base à son démarrage ; « État du
  système » signale deux empreintes différentes. Même principe pour l'empreinte de la clé maîtresse (A12).
- **`processus` supérieur à 1.** Deux processus uvicorn sur une machine sont deux instances : les constats A5 et
  A7 s'appliquent aussitôt. Le contrôle doit refuser cette valeur tant que le lot 5 n'est pas livré.
- **Fils et pool.** L'exemple donne 40 fils et 20 connexions par processus : 20 requêtes attendraient une
  connexion. Le contrôle doit comparer les deux valeurs.
- **Sortie.** La commande tourne dans un conteneur en lecture seule : elle écrit sa sortie sur la sortie standard,
  et l'exploitant la redirige vers le fichier.

## 8. Limites par client

### 8.1 Ce qui existe

| Ressource | Limite actuelle | Où | Réglable |
|---|---|---|---|
| Ingestion Wazuh 4 | 600 alertes par minute et par clé d'API (pas par client : un client à trois clés a trois fois la limite) | `keryx/routes_ingestion.py:31` | Non (constante) |
| Clé d'API refusée | 20 par minute et par adresse | `keryx/routes_ingestion.py:30` | Non |
| Findings Wazuh 5 | 5000 par client et par passage, un passage par minute ; les clients sont lus l'un après l'autre | `keryx/config.py:227` ; `keryx/wazuh_findings.py:233`, `:390` | Oui, pour toute l'instance |
| Alertes gardées par ticket | 500, puis l'empreinte seule | `keryx/ingest.py:84` | Non |
| Contexte Wazuh | 60 lectures par minute et par client | `keryx/routes_wazuh.py:52` | Oui, pour toute l'instance |
| VirusTotal | 20 recherches par minute et par client | `keryx/routes_virustotal.py:118` | Oui, pour toute l'instance |
| Relevé du parc | 2 par minute et par client | `keryx/routes_parc.py:150` | Non |
| Dépôt de pièces | 30 par minute et par utilisateur ; 20 Mio par pièce | `keryx/routes_pieces.py:53` ; `keryx/config.py:128` | Le débit, pour toute l'instance |
| Journaux joints pour l'analyse | 20 dépôts et 2 Mo par ticket | `keryx/routes_llm.py:28` | Non |
| Analyse par le modèle | Une analyse à la fois pour toute l'instance ; ordre : origine, criticité, ticket récent | `keryx/analyse_llm.py:1499`, `:1513` | Non |
| Rapports | 366 jours et 20 000 tickets par export | `keryx/routes_reports.py:23` | Non |
| Synchronisation d'un portail | 50 saisies par cycle, 1000 entrées de journal par appel, un portail après l'autre | `keryx/synchro.py:60` | Non |

### 8.2 Ce qui manque

1. **Ingestion par client**, somme de ses clés, réglable par client, plus un budget pour toute l'instance. Le débit
   total observé est de l'ordre de 100 alertes par seconde, commun à tous les clients (E2) : dix clients à leur
   limite de 600 par minute suffisent à l'atteindre sur une machine comme celle de l'essai. À ajouter aussi : un
   en-tête `Retry-After` sur la réponse 429 (aucune réponse de Keryx n'en porte aujourd'hui, et le script
   Wazuh 4 ne le lit pas).
2. **Tempête de tickets** : aucun plafond de tickets créés par client et par heure. Le dédoublonnage ne regroupe que
   la même règle sur le même agent ; une rafale sur mille agents crée mille tickets et autant de notifications
   (aucun plafond trouvé dans `keryx/notify.py`, recherche par motifs). Question 6.
3. **Analyse par le modèle** : aucun partage entre clients. Un client qui remplit la file de tickets critiques
   passe devant tous les autres. Proposé : à priorité égale, servir les clients à tour de rôle, et borner les
   analyses en attente par client.
4. **Volume des pièces par client** : aucun quota en octets.
5. **Exports et PDF** : aucune limite de débit par utilisateur ni par client.
6. **Findings Wazuh 5** : plafond réglable par client, budget de temps par client et par passage, ordre de lecture
   tournant, pour qu'un client lent ou bruyant ne retarde pas toujours les mêmes.
7. **Protection du serveur** : délai maximal d'une requête SQL pour le rôle applicatif (`statement_timeout`),
   taille du pool (A2).

### 8.3 Où ranger les valeurs

Valeurs par défaut et plafonds : dans `deploiement.toml`, rendus en variables d'environnement. Valeur d'un client :
en base, modifiée par l'Admin dans Administration > Clients, avec une entrée au journal d'audit à chaque changement,
bornée par le plafond. Raisons : les clients se créent déjà dans l'interface ; une liste de clients dans un fichier
serait une seconde source de vérité, demanderait un redémarrage, et écrirait le nom des commanditaires dans un
fichier de configuration.

## 9. Alternatives écartées

| Alternative | Pourquoi elle est écartée |
|---|---|
| Ne compter que sur la haute disponibilité de Proxmox VE | Section 6 : RPO non nul sans stockage partagé, aucune protection contre la corruption ni l'erreur humaine |
| Stockage Ceph pour tout | Trois nœuds, réseau réservé de 10 Gbit/s [doc] : hors de portée d'une petite équipe. Proposé seulement comme option de la topologie moyenne |
| PostgreSQL à plusieurs primaires | Le journal d'audit et les numéros de ticket supposent un seul point d'écriture (`keryx/audit.py:118`) |
| Routage des lectures vers un réplica | Presque toute requête écrit (section 3.3) ; gain nul, lectures périmées |
| Répartiteur ou adresse flottante devant PostgreSQL | L'URL à plusieurs hôtes fait le même travail sans composant de plus (E7). À reprendre seulement si un outil ne lit pas ces URL |
| Mode synchrone strict | Une panne du réplica bloquerait toutes les écritures [doc] |
| Redis pour les verrous, les limites et les sessions | Tout cela est déjà en base et tient à deux instances (B1 à B10) ; un composant de plus à rendre redondant |
| Kubernetes | Contredit l'ADR-0023 (un kit simple, un fichier) ; ne résout pas la redondance de la base |
| Limites par client dans le fichier | Section 8.3 |
| YAML ou `.env` étendu | Section 7.2 |
| Mise à jour sans arrêt (deux versions sur un schéma) | Chaque migration devrait rester compatible avec la version précédente : coût permanent. Question 10 |
| Deux sites actifs | Latence de la réplication synchrone, Garage et quorum sur trois sites : hors du périmètre proposé (question 13) |

## 10. Questions ouvertes pour le mainteneur

1. Quels objectifs par offre ? Proposition : niveau 1, RPO 5 min et RTO 4 h ; niveau 2, RPO nul visé, non garanti (section 5), et RTO
   5 min ; niveau 3, RPO nul visé et RTO 1 min. Aucun RTO n'a été mesuré.
2. Au niveau 2, PostgreSQL sort-il du kit (machines dédiées, kit avec une option « base externe ») ? Recommandé.
3. Archivage des WAL : pgBackRest dans une image du kit (recommandé), ou `pg_receivewal`, ou Barman ?
4. Niveau 2 : réplication synchrone par défaut (recommandé), ou asynchrone ? Le mode synchrone ralentit toutes les
   écritures journalisées (section 3.3) : à mesurer avant de trancher.
5. Limite d'ingestion dépassée : refuser (429 ; le script Wazuh 4 garde alors l'alerte en file sur le manager et
   réessaie), ou accepter et mettre en file dans Keryx ?
6. Tempête de tickets : faut-il un plafond de tickets créés par client et par heure, et que faire au-delà (un
   ticket « rafale », un refus, une simple alerte à l'équipe) ?
7. Limites par client en base avec défauts et plafonds dans le fichier : d'accord, ou tout dans le fichier ?
8. Keycloak : même grappe PostgreSQL que Keryx, ou base à part en zone d'administration ?
9. Zones PDIS sur des hyperviseurs communs : la topologie « qualifié » du guide prend le choix prudent (grappes
   séparées). Faut-il l'avis d'un auditeur avant de la publier ?
10. Mise à jour sans arrêt de service : est-ce une exigence ? Recommandation : non, arrêt court et annoncé.
    Depuis la 0.21.0, c'est la règle écrite dans `docs/exploitation.md` (« Mise à jour et migrations »).
11. `/readyz` : public comme `/healthz`, avec une réponse réduite à un état, les détails restant dans « État du
    système » ? Livré ainsi en 0.21.0 (section 15) : la cause d'une indisponibilité va au journal du serveur.
12. La mention « une seule instance de l'API » du site est-elle levée après les lots 1, 2, 4, 5 et le test à deux
    instances, ou seulement avec le niveau 3 complet ?
13. Deux sites : hors périmètre, ou à étudier ?
14. Portails : le redémarrage par l'hyperviseur et une sauvegarde quotidienne suffisent-ils ?

## 11. Plan de lots

| Lot | Contenu | Taille | Tests à écrire |
|---|---|---|---|
| 1 | **Livré en 0.21.0** (section 15). Connexions robustes (A2) : `pool_pre_ping`, délais, keepalives, taille du pool réglable ; URL à plusieurs hôtes documentée | S | Options du moteur ; sous PostgreSQL embarqué (`scripts/pg_tests.py`) : redémarrage de la base sans erreur 500 ; bascule vers un réplica promu pendant une charge (essai E7 repris) |
| 2 | **Livré en 0.21.0** (section 15). `/readyz` (A3), sonde du kit et du reverse proxy | S | 503 base arrêtée, 200 sinon ; aucune donnée dans la réponse ; référence OpenAPI |
| 3 | Niveau 1 dans le kit : image PostgreSQL avec pgBackRest, profil `archivage`, sauvegarde des configurations, script d'exercice qui mesure RPO et RTO | M à L | En intégration continue : sauvegarde, écriture d'un repère, arrêt, restauration à un instant, `verify-audit`, repère présent ; `sh -n` et `docker compose config` |
| 4 | **Livré en 0.21.0** (section 15). Migrations sous verrou (A4) ; règle de mise à jour écrite | S | Deux migrations simultanées : deux réussites (aujourd'hui une échoue, E1) |
| 5 | États en mémoire passés en base (A5, A6, A7) ; heure de la base pour les baux (A10) ; écart d'horloge affiché (A17) ; commentaires (A15) | M | Deux applications sur une base : jeton de déconnexion rejoué refusé par la seconde ; délai de report conservé après redémarrage ; deux relevés du parc simultanés, un seul exécuté ; bail non repris par une horloge en avance |
| 6 | Fichier `deploiement.toml`, commande `keryx deploiement`, limites du kit en variables (A11, A12, A13) | M | Chaque contrôle de 7.6 (cas refusé et cas accepté) ; rendu comparé à une référence ; `docker compose config` sur chaque exemple |
| 7 | Limites par client (section 8) : table, interface, application | M à L | Client bruyant : les alertes d'un second client passent dans leur délai habituel ; file du modèle servie à tour de rôle ; 429 avec `Retry-After` ; changement de limite journalisé ; cloisonnement (`tests/cloisonnement_declarations.py`) |
| 8 | Niveau 2 : option « base externe » du kit, guide Patroni et etcd, Garage à 3 nœuds essayé, adresse du stockage objet qui suit les nœuds (A16) | L | Primaire et réplica en intégration continue, promotion sous charge, chaîne intègre, aucun doublon ; `keryx backup` avec une URL à plusieurs hôtes |
| 9 | Niveau 3 : kit sur plusieurs machines, répartition par Caddy, contrôle du stockage objet (A1), fichier des points de contrôle (A9), fichiers locaux et adresses sources (A18) | L | Deux API et deux workers, arrêt brutal d'un de chaque pendant une charge (essai E4 repris) ; export syslog sans trou ; synchronisation d'un portail sans doublon |
| 10 | Documentation : objectifs dans la convention, matrice de traçabilité, site | S | `scripts/verif_depot.py` |

Ordre conseillé : 1, 2, 4 (petits, utiles à tous), puis 3 (niveau 1), puis 6 et 5, puis 7, 8, 9.

Relecture : les lots 3 et 8 sont revus à la hausse. Le lot 3 ajoute une image à maintenir et un essai de
restauration en intégration continue. Le lot 8 demande deux serveurs PostgreSQL et trois nœuds Garage en
intégration continue, plus le constat A16. Les lots 1, 2 et 4 restent petits : l'effet du lot 1 a été essayé (R2).

## 12. Sources externes

Consultées le 24/12/2026.

- Proxmox VE 9.3.1, « High Availability » : https://pve.proxmox.com/pve-docs/chapter-ha-manager.html (trois nœuds
  pour le quorum, stockage partagé, redondance matérielle ; détection et bascule en deux minutes environ ; les
  groupes HA sont remplacés par des règles d'affinité depuis la version 9.0 ; un nœud isolé est redémarré par son
  chien de garde après 60 secondes ; le chien de garde logiciel est moins sûr qu'un chien de garde matériel).
- Proxmox VE 9.3.1, « Cluster Manager » : https://pve.proxmox.com/pve-docs/chapter-pvecm.html (trois nœuds pour un
  quorum fiable ; QDevice comme troisième vote d'une grappe de deux nœuds ; réseau Corosync à faible latence, second
  lien sur un autre réseau). Section sur le QDevice relue le 24/12/2026 : prévu pour les
  grappes à nombre pair de nœuds, recommandé à deux nœuds, déconseillé à nombre impair ; son démon tourne sur une
  machine hors de la grappe ; Corosync demande moins de 5 ms de latence entre nœuds.
- Proxmox VE 9.3.1, « Storage Replication » : https://pve.proxmox.com/pve-docs/chapter-pvesr.html (ZFS local ;
  intervalle d'une minute au mieux, quinze par défaut ; perte possible entre la dernière réplication et la panne).
- Proxmox VE 9.3.1, « Deploy Hyper-Converged Ceph Cluster » : https://pve.proxmox.com/pve-docs/chapter-pveceph.html
  (trois serveurs, trois moniteurs, 10 Gbit/s réservés à Ceph, trois copies dont deux au minimum).
- pgBackRest 2.60.2, guide de l'utilisateur : https://pgbackrest.org/user-guide.html (`archive-push`, restauration à
  un instant, chiffrement du dépôt, archivage asynchrone, sauvegarde depuis un réplica, commande `check`). Relecture,
  d'après https://pgbackrest.org/configuration.html : `repo-host-user` vaut `pgbackrest` par défaut ;
  `repo-cipher-type` admet `none` et `aes-256-cbc` ; `spool-path` vaut `/var/spool/pgbackrest` par défaut ; le dépôt
  peut être un stockage compatible S3. Les exemples du guide emploient PostgreSQL 18.
- PostgreSQL 16, « Continuous Archiving and Point-in-Time Recovery » :
  https://www.postgresql.org/docs/16/continuous-archiving.html (`archive_timeout` ; les fichiers de configuration
  ne sont pas restaurés par les WAL).
- PostgreSQL 16, « Log-Shipping Standby Servers » et « Failover » :
  https://www.postgresql.org/docs/16/warm-standby.html et
  https://www.postgresql.org/docs/16/warm-standby-failover.html (asynchrone par défaut ; réplication synchrone ;
  aucun mécanisme fourni pour détecter la panne ni pour écarter l'ancien primaire).
- PostgreSQL 16, libpq : https://www.postgresql.org/docs/16/libpq-connect.html (plusieurs hôtes,
  `target_session_attrs`, `connect_timeout` par hôte, keepalives).
- Patroni 5.0.0 : https://patroni.github.io/latest/ (magasin de consensus : etcd, Consul, ZooKeeper ou
  Kubernetes ; un magasin de trois nœuds y est le cas décrit, sans être une exigence écrite de Patroni ; modes de
  réplication : en mode synchrone non strict le primaire continue d'écrire sans réplica, et « le mode synchrone ne
  garantit pas la durabilité sur plusieurs nœuds dans tous les cas » ; points de contrôle HTTP `/primary` et
  `/replica` ; chien de garde). PostgreSQL 9.3 à 19 pris en charge, d'après la page d'accueil.
- etcd 3.6, questions fréquentes : https://etcd.io/docs/v3.6/faq/ (nombre impair de membres ; trois membres
  tolèrent une panne).
- Garage, référence de configuration : https://garagehq.deuxfleurs.fr/documentation/reference-manual/configuration/
  (facteur de réplication 3 : écriture et lecture continuent avec un nœud ou une zone en panne ; le changer après
  coup est déconseillé). La version de la page n'est pas affichée : elle décrit des options
  jusqu'à la version 2.5.0, et le kit emploie Garage 1.3.1 ; `replication_factor` y est noté « depuis v1.0.0 ».
- Keycloak (pages des versions 26.6 à 26.8), « Configuring distributed caches » et « High availability » :
  https://www.keycloak.org/server/caching et https://www.keycloak.org/high-availability/introduction (découverte
  des nœuds par la base ; sessions en base par défaut ; base répliquée de façon synchrone).
- Caddy, directive `reverse_proxy` : https://caddyserver.com/docs/caddyfile/directives/reverse_proxy (politiques de
  répartition ; sondes actives `health_uri` ; seules les requêtes `GET` sont réessayées par défaut, sauf échec de
  connexion). Rien n'y est dit sur deux Caddy côte à côte. La page « Automatic HTTPS »
  (https://caddyserver.com/docs/automatic-https) dit que des Caddy réglés sur le même stockage partagent leurs
  certificats et se coordonnent.
- SQLAlchemy 2.0, « Connection Pooling » : https://docs.sqlalchemy.org/en/20/core/pooling.html (pool de 5 plus 10 ;
  `pool_pre_ping` ; invalidation du pool après une déconnexion).

**Non vérifié** : keepalived et les adresses flottantes ; le comportement de pgBackRest quand un segment de même nom
et de contenu différent lui est présenté ; Patroni en conteneur ; Garage réellement réparti sur trois machines ;
Keycloak à deux nœuds ; le partage du stockage de certificats entre deux Caddy (lu, non essayé) ; une adresse unique devant trois nœuds
Garage ; le nombre de fils de traitement par défaut du serveur et le délai d'attente du pool de SQLAlchemy ; le
coût de la réplication synchrone sur le débit d'écriture de Keryx.

## 13. Relecture du 24/12/2026

Relecture indépendante de l'étude, le jour de sa rédaction : chaque référence au code rouverte, les sources
externes relues, cinq essais faits (section 4, R1 à R5). Les 87 références « fichier et ligne » de l'étude
existent. Une seule désignait la mauvaise ligne (A1). Les mécanismes B1 à B14 ont été relus aux lignes citées :
rien à corriger.

**Corrigé**

- Niveau 2 : le RPO nul n'est pas garanti par le mode synchrone non strict de Patroni (section 5, question 1).
- Après une restauration ou une bascule avec perte, le contrôle automatique du journal ne signale la rupture que
  si un point du fichier externe tombe dans les entrées perdues (sections 3.3 et 5).
- A10 : le seuil d'écart d'horloge est de 80 s environ, pas 120 s (le bail est renouvelé au tiers).
- A8 : les doublons ne sont pas écartés par le récepteur, ils sont reconnaissables ; « aucune entrée perdue » est
  nuancé pour deux exportateurs qui alternent.
- A4 : le kit lance aussi la migration depuis le service `keryx` ; sur plusieurs machines le cas se produit.
- A1 : référence `keryx/config.py:135` au lieu de `:127`.
- Section 3.3 : « presque toute requête écrit » remplacé par ce que le code fait.
- Patroni n'« exige » pas trois ou cinq nœuds de consensus : c'est la tolérance de panne du magasin qui le demande.
- Section 7.3 : la commande ne compose jamais une URL avec un mot de passe ; filtre de noms en mots entiers.
- Section 8.2 : l'en-tête `Retry-After` n'existe pas aujourd'hui.
- Les « deux minutes » de Proxmox VE couvrent la détection et la bascule, pas le retour du service.
- Tailles des lots 3 et 8 revues à la hausse.

**Ajouté**

- Constats A16 (un seul point d'accès au stockage objet), A17 (toutes les échéances suivent l'horloge du
  processus), A18 (fichiers locaux et adresses sources par machine).
- Coût de la réplication synchrone sur le verrou du journal (section 3.3).
- Section 7.8 : double source avec `.env`, divergence entre machines, `processus` supérieur à 1, fils et pool.
- Exigence PDIS IV.5.1.e : les outils techniques d'analyse font partie des dispositifs dont la disponibilité se
  mesure.
- Essais R1 à R5, dont l'effet de `pool_pre_ping` (lot 1) et la forme de l'URL à plusieurs hôtes.

**Laissé non vérifié**

- Tout ce que la section 12 liste déjà sous « Non vérifié ».
- Les exigences OWASP ASVS citées (texte non relu) ; ISO/IEC 27001 et 27002, le référentiel PRIS et les guides de
  l'ANSSI (non consultés). Les exigences PDIS IV.3.6, IV.3.8.b à d, IV.3.9.l, IV.3.13.b et IV.5.1.e ont été relues
  dans la copie du référentiel : elles disent ce que la section 2 en rapporte.
- Les essais E2 à E4, E6, E7 et E9 de l'auteur n'ont pas été rejoués : leurs scripts de charge et de bilan ont été
  relus, pas leurs résultats. E8 non rejoué.
- Aucun RTO, aucune durée de bascule, aucun débit en réplication synchrone n'a été mesuré.
- La perte d'entrées de l'export syslog avec deux exportateurs (A8) et l'erreur sur `uq_wazuh_agent` (A7) restent
  des suppositions.

## 14. Décisions du mainteneur (24/12/2026)

Les quatre questions principales ont été instruites par une note de recommandations (recherche en ligne, lecture du
code, mesures de la réplication synchrone), puis par une revue externe qui a recontrôlé les chiffres clés (à 10 %
près) et corrigé deux recommandations. Le mainteneur a retenu ce qui suit.

1. **Délais (questions 1 et 12).** Keryx ne promet rien : il publie des objectifs mesurés par topologie, et le
   prestataire choisit sa promesse avec une marge. La première promesse à tenir est le délai de notification
   mesuré, que le PDIS demande déjà (IV.5.1.f), plutôt qu'un taux de disponibilité. Objectifs publiés : aujourd'hui,
   perte de 2 h au plus (sauvegarde horaire plus la copie hors machine) et reprise en un jour ouvré ; après le lot 3,
   perte de 15 min et reprise en 4 h. Aucun taux du type 99,9 % n'est affiché tant que des mesures ne le portent pas.
   Un RTO de 4 h est incompatible avec 99,5 % par mois (3,65 h) : les deux ne s'affichent jamais ensemble.
   La mention « une seule instance de l'API » reste sur le site jusqu'au test à deux instances (lot 9).
2. **PostgreSQL au niveau 2 (question 2).** Sorti du kit, sur des machines dédiées, avec une option « base
   externe » du kit. Deux variantes : deux machines, réplication **asynchrone** et bascule manuelle documentée (en
   synchrone, la perte de l'unique réplica bloquerait toutes les écritures) ; ou Patroni et etcd sur trois machines,
   pour une équipe qui a la compétence. Patroni n'entre pas dans le kit.
3. **Réplication synchrone (question 4).** Seulement avec trois serveurs sur un même site (quorum, un réplica sur
   deux suffit), asynchrone sinon et toujours vers un autre site. Mesure de la note (primaire et réplica sur une
   machine, latence ajoutée par un relais, une seule mesure par case), ingestion séquentielle : 166 alertes/s sans
   latence en asynchrone, 157 en synchrone ; 107 à 2,5 ms d'aller-retour ; 32 à 21 ms. La décision finale suit une
   mesure de capacité sur les machines réelles (scripts gardés hors du dépôt).
4. **Dépassement de limite (questions 5 et 6).** Refuser (429 avec `Retry-After`, 503 quand le serveur entier est
   saturé) plutôt que mettre en file dans Keryx, mais pas seul. La note et sa revue ont établi, dans le code source de
   Wazuh 4.14.12 (non essayé sur un manager), qu'`integratord` lance un processus par alerte et reprend la lecture
   de `alerts.json` à la fin du fichier quand le manager redémarre : au-delà de son débit (10 à 15 alertes/s, valeur
   déduite), l'arriéré s'accumule et il est perdu à un redémarrage, même sans aucun refus de Keryx. L'affirmation
   « aucune alerte perdue en Wazuh 4 » était donc fausse en rafale. Décidé :
   - **rattrapage Wazuh 4** : Keryx relit aussi les alertes 4.x dans l'indexeur du client et ingère celles que
     l'envoi n'a pas apportées (même mécanisme que la lecture des findings de Wazuh 5, ADR-0047) ; livré avec les
     lots 1, 2 et 4. **Livré en 0.21.0 (ADR-0049)** : actif par défaut pour un client en Wazuh 4 dont l'indexeur est
     réglé, délai de grâce de cinq minutes, dédoublonnage sur l'identifiant de l'alerte et son manager, compteur
     d'alertes rattrapées par client. Essayé sur un Wazuh 4.14.10 jetable hors cluster ; la perte d'un arriéré par
     `integratord` au redémarrage du manager reste établie dans le code seulement ;
   - plus tard (lot 7) : limite par client et non plus par clé, route d'ingestion par lots, plafond propre aux
     alertes critiques et au battement de cœur (les exempter sans limite permettrait à une clé volée d'inonder
     Keryx), alerte à l'équipe après cinq minutes de limitation ;
   - le ticket « rafale » est une décision séparée, non prise : il peut cacher l'alerte d'un serveur vital.

Ordre retenu : lots 1, 2 et 4 avec le rattrapage Wazuh 4 (version 0.21.0), puis le lot 3. Les autres questions de
la section 10 restent ouvertes.

## 15. Lots 1, 2 et 4 livrés (0.21.0)

Trois constats de l'audit sont traités : A2, A3 et A4. Essais du 24/12/2026 sur un poste : Python 3.12, PostgreSQL
18.7 par prise Unix (le kit emploie PostgreSQL 16). Les essais de cette section sont dans la suite de tests du
dépôt, et non plus dans des scripts gardés à part.

### 15.1 Lot 1 : connexions robustes (A2)

Exigences (section 2) : PDIS IV.5.1.e (disponibilité mesurée des dispositifs) ; OWASP ASVS 5.0.0 16.5.2
(fonctionnement sûr quand une ressource ne répond pas, texte non relu ici).

- `keryx/db.py`, `make_engine` : sous PostgreSQL, chaque connexion est contrôlée avant d'être prêtée
  (`pool_pre_ping`) ; délai de connexion par hôte, keepalives TCP et `tcp_user_timeout` de libpq ; taille du pool,
  dépassement et attente réglables. Variables `KERYX_DB_*` (`docs/configuration.md`). Un paramètre de même nom
  écrit dans l'URL l'emporte. Rien ne change sous SQLite. Ces réglages valent pour tous les moteurs : API, worker,
  migrations, commandes en ligne.
- **Durée maximale d'une requête** (`statement_timeout`). L'étude ne la demande pas au lot 1 : elle la range dans la
  protection du serveur (section 8.2, point 7, lot 7). Elle est livrée comme un réglage coupé par défaut,
  `KERYX_DB_STATEMENT_TIMEOUT_MS`, posé sur le seul moteur de l'API et du worker. Les migrations, `keryx backup`
  (`pg_dump`), `keryx restore`, `keryx copier-base`, `keryx roles-base` et les autres commandes en ligne ne le
  reçoivent jamais : une migration de données ou un export long ne doit pas être coupé. Deux effets à connaître avant
  de l'activer : l'attente d'un verrou compte dans la durée (le verrou du journal d'audit, en réplication synchrone
  surtout, section 3.3), et le worker y est soumis (contrôle du journal, exports). Aucune valeur n'est recommandée
  tant qu'une mesure sur une base de taille réelle ne l'appuie pas.
- **Base indisponible : 503 et non 500.** Une erreur de connexion, un pool épuisé ou une requête annulée par le
  serveur donnent une réponse 503 avec `Retry-After`, sans détail (`keryx/api.py`). Le message du pilote, qui peut
  nommer l'hôte ou le rôle, ne va qu'au journal du serveur, réduit au nom de l'erreur.
- **URL à plusieurs hôtes.** Deux formes sont lues par SQLAlchemy : `…@bd-1,bd-2:5432/keryx?target_session_attrs=read-write`
  (un port pour tous) et `…@/keryx?host=bd-1:5432&host=bd-2:5433&target_session_attrs=read-write` (un port par hôte).
  Vérifié à chaque endroit où l'URL sert : moteur de l'API et du worker, Alembic, `keryx roles-base` (rôle
  propriétaire), `keryx copier-base`, `keryx restore --pg-url` : tous passent par `make_engine` [lu].
  `keryx backup` et `keryx restore` appellent `pg_dump` et `pg_restore` : `keryx/backup.py` leur rendait l'URL telle
  quelle, et la seconde forme n'était pas comprise de libpq (`pg_dump` cherchait un hôte nommé `bd-1:5432`)
  [essayé]. La chaîne de connexion est maintenant bâtie avec les paramètres que le moteur tire de l'URL : les deux
  formes passent [essayé, deux fois le même serveur, sans réseau].
- **Défaut corrigé au passage.** `keryx/backup.py` annonçait que le mot de passe de la base ne passait jamais en
  argument. C'était faux : il restait dans l'argument `--dbname` de `pg_dump` et de `pg_restore`, lisible dans la
  liste des processus de la machine le temps de la commande [essayé]. Il ne passe plus que par `PGPASSWORD`.

Essais (`tests/test_connexions_base.py`) : options du moteur ; les deux formes d'URL ; sous PostgreSQL, toutes les
connexions de l'application fermées par le serveur, puis trois requêtes sans erreur ; essai R2 repris sur une grappe
jetable que le test arrête et redémarre : aucune erreur après un redémarrage au repos, ni après un redémarrage qui
suit huit requêtes simultanées ; base arrêtée : 503. Les deux essais de reprise échouent si l'on retire
`pool_pre_ping` [essayé]. Le test de redémarrage demande `initdb` et `pg_ctl` (dans le `PATH`, ou `KERYX_PG_BIN`) :
il est sauté quand ils manquent, ce qui est le cas de l'intégration continue actuelle, où seul l'essai des
connexions fermées tourne.

**Non fait** : la bascule vers un réplica promu pendant une charge (essai E7), que le plan de lots rangeait dans les
tests du lot 1. Elle demande deux serveurs : elle reste à écrire avec le lot 8. Aucun essai sur le réseau ; la
disparition d'un hôte sans fermeture des connexions (keepalives, `tcp_user_timeout`) n'a pas été essayée.

### 15.2 Lot 2 : `/readyz` (A3)

Exigences (section 2) : PDIS IV.5.1.e et g (taux de disponibilité du portail web, de l'envoi des notifications et
des outils d'analyse : la sonde extérieure qui le mesure doit voir la panne de la base) ; OWASP ASVS 5.0.0 16.5.2
(texte non relu ici).

- `GET /readyz`, publique comme `/healthz` (question 11) : 200 et `{"status": "ok"}` quand la base répond et que
  son schéma est à la révision des migrations livrées avec le code ; 503 et `{"status": "indisponible"}` sinon.
  Rien d'autre dans la réponse. La cause (nom de l'erreur, ou niveau du schéma trouvé) est écrite au journal du
  serveur à chaque changement d'état. `/healthz` ne change pas : signe de vie du processus.
- **Niveau du schéma.** Une instance dont le code n'est pas à la révision de la base n'est pas prête : c'est le cas
  d'une ancienne version encore en service après une migration, ou d'une base pas encore migrée. Un répartiteur
  la retire alors de lui-même.
- **La route ne sert pas à charger la base** (`keryx/pret.py`) : le résultat est gardé 2 secondes, donc un contrôle
  au plus par processus dans cet intervalle, quel que soit le nombre de requêtes ; un seul contrôle tourne à la
  fois, dans un fil à lui ; une requête attend son résultat 3 secondes au plus, sans retenir de fil du serveur,
  puis répond 503. Un cache court a été préféré à une limite de débit : une limite compterait par adresse, en base
  sous PostgreSQL, donc avec une écriture par requête, et elle refuserait la sonde d'un répartiteur placé derrière
  la même adresse.
- **Sonde du conteneur `keryx` : elle reste sur `/healthz`.** Cet état sert à `depends_on: service_healthy`
  (worker) et à `install.sh`. Sur `/readyz`, une base absente un instant ferait passer `keryx` pour malade, et avec
  lui ce qui l'attend ; or le conteneur n'a rien à réparer, il se reconnecte seul (lot 1). Au premier démarrage, la
  commande du conteneur migre avant de lancer le serveur : `healthy` suppose déjà une base jointe.
- **`install.sh`** : la dernière attente interroge `/readyz` à travers le reverse proxy, au lieu de `/healthz`. Elle
  prouve d'un coup que Caddy relaie, que Keryx répond, que la base est jointe et le schéma à jour.
- **Caddy** : pas de sonde active (`health_uri`). Avec un seul Keryx derrière lui, elle ne ferait que retirer
  l'unique amont quand la base seule est en panne, et couper `/healthz` et l'interface avec. Elle prendra son sens
  au lot 9, avec plusieurs Keryx. En revanche, quand Keryx est injoignable (conteneur arrêté, mise à jour), Caddy
  répond maintenant 503 avec `Retry-After` et un corps `application/problem+json`, au lieu d'une page 502 vide.

Essais (`tests/test_readyz.py`) : 200 ; 503 base injoignable, réponse comparée à l'octet près ; vingt requêtes, un
seul contrôle ; base qui ne répond pas : 503 dans le délai, un seul contrôle en cours pour six requêtes ; schéma à
une autre révision ou jamais migré : 503 ; mode portail ; route déclarée dans `tests/cloisonnement_declarations.py`,
référence OpenAPI régénérée. Sur la grappe jetable : 503 base arrêtée, 200 après son retour.

### 15.3 Lot 4 : migrations sous verrou (A4)

Exigences (section 2) : OWASP ASVS 5.0.0 15.4.1 à 15.4.3 (accès sûrs aux objets partagés, opérations atomiques,
texte non relu ici).

- `migrations/env.py` prend un verrou consultatif au début de la transaction d'Alembic, avant que le niveau du
  schéma soit lu (`keryx/db.py`, `verrou_migrations`). Un second lancement sur la même base attend, puis lit le
  niveau : il ne trouve plus rien à faire. Le verrou couvre les droits accordés au rôle applicatif dans la même
  transaction. `keryx roles-base` prend le même verrou.
- **Verrou de transaction, et non de session** comme le proposait le constat A4 : PostgreSQL le rend seul à la
  validation, à l'annulation ou à la perte de la connexion, il n'y a rien à libérer dans le code, et il passe à
  travers un répartiteur de connexions en mode transaction. Alembic mène toutes les migrations dans une seule
  transaction sous PostgreSQL : le verrou tient donc pour toute la montée de version.
- Qui le prend : le rôle qui migre, donc le rôle propriétaire dans le service `migrations` du kit. Le service
  `keryx`, qui relance `alembic upgrade head` avec le rôle applicatif, le prend aussi : il attend ainsi la fin d'une
  migration lancée par une autre machine.
- Attente bornée : `KERYX_MIGRATIONS_ATTENTE_S`, 600 secondes par défaut. Au-delà, échec avec un message clair, sans
  rien modifier. Sans effet sous SQLite.
- **Règle de mise à jour** écrite dans `docs/exploitation.md` (« Mise à jour et migrations ») : une seule version
  du schéma à la fois, arrêt court et annoncé, ordre des étapes. Le verrou empêche deux migrations de se marcher
  dessus ; il ne rend pas une ancienne version du code compatible avec le nouveau schéma.

Essais (`tests/test_migrations_verrou.py`, sous PostgreSQL) : trois `alembic upgrade head` lancés ensemble sur une
base vide (essai E1), trois réussites ; deux mises à jour ensemble depuis la révision précédente (essai R3), deux
réussites ; la commande du service `migrations` du kit lancée deux fois ensemble sur une base neuve à rôles séparés,
puis celle du service `keryx` ; attente puis passage ; délai dépassé. Ces essais échouent si l'on retire le verrou
[essayé].

### 15.4 Ce qui reste vrai après ces lots

- La haute disponibilité n'est toujours ni conçue ni testée comme un tout : ces lots retirent trois défauts, utiles
  aussi sur une seule machine. La mention « une seule instance de l'API » reste (section 14, décision 1).
- Aucune durée de reprise n'a été mesurée. Aucun essai n'a eu lieu sur le réseau, ni avec PostgreSQL 16 hors du kit.
- Le kit a été monté une fois avec ces changements, le 24/12/2026, sur un poste (mode HTTPS local, sans profil,
  image construite sur place) [essayé] : `install.sh` finit sur `/readyz` à travers Caddy ; base arrêtée,
  `/readyz` rend 503 et `/healthz` 200, une connexion rend 503 avec `Retry-After`, et le conteneur `keryx` reste
  `healthy` ; base relancée, `/readyz` revient à 200 sans redémarrage de Keryx ; conteneur `keryx` arrêté, Caddy
  rend 503 avec `Retry-After` ; deux `docker compose run migrations` lancés ensemble réussissent, le second
  annonçant son attente. Base arrêtée, les tâches de fond écrivent encore une trace d'appel par passage au journal
  du conteneur : comportement antérieur à ces lots, non modifié.

## 16. Décisions du mainteneur, second tour (24/12/2026)

Les six questions laissées ouvertes en section 14 (rafale, base de Keycloak, zones sur des hyperviseurs communs, deux
sites, portails séparés, réplication) ont été instruites par trois recherches indépendantes (code et sources en
ligne), puis un débat contradictoire en deux tours entre une position « sécurité, conformité et preuve » et une
position « pragmatisme et coût d'exploitation », puis un arbitrage qui a revérifié les faits où les deux positions
divergeaient. Le mainteneur a retenu l'arbitrage et répondu oui aux quatre questions qu'il posait. Les faits marqués
[lu] ont été relus dans le code ou le texte cité ; rien de cette section n'a encore été essayé.

### 16.1 Les six décisions

1. **Ticket « rafale » (D1).** Pas de ticket rafale dans la prochaine version.
   - En 0.22 : au-delà de 20 nouveaux tickets d'une même règle chez un client en 10 minutes, un seul message à
     l'équipe et un bandeau dans la console, rien ne change pour le client ; une requête qui compte les rafales
     réelles ; un avertissement sur la fiche du client pour chaque contact sans seuil de criticité.
   - Avec le lot 7 : clôture et qualification en lot, par tranches de 200, une entrée d'audit par ticket avec la
     qualification et son motif, refus en lot des tickets protégés (équipement vital ou sensible, criticité Élevée
     ou Critique, `CRITICITES_PROTEGEES`, `keryx/reglages.py`) [lu].
   - La forme est fixée : un ticket parent porte le numéro notifié (PDIS IV.2.3.g, une notification ne porte que le
     numéro du ticket [lu]), des tickets enfants par règle et par agent sans notification propre, la criticité du
     parent est la plus haute de ses enfants et jamais le nombre (section 14). Elle n'est construite que si la
     mesure le justifie, et elle est désactivée par défaut pour toutes les offres, activée client par client après
     inscription dans la stratégie de notification. Reste à l'appréciation de l'auditeur : des enfants sans
     notification propre face à IV.2.1.w.
2. **Base de Keycloak (D2).** À part, à côté de Keycloak, dans toutes les topologies ; le kit le fait déjà
   (service `keycloak-db`). Aucune variante « même grappe que Keryx » n'est documentée : les rôles PostgreSQL valent
   pour toute la grappe, et la clé privée qui signe les jetons du realm est stockée en clair dans cette base (code
   source de Keycloak, fournisseur de clés RSA générées ; demande d'évolution 39933 ouverte) [lu en ligne]. La
   sauvegarde de cette base est un secret du même rang que `KERYX_SECRET_KEY` : chiffrée à la source, gardée en zone
   d'administration. Pas de Keycloak redondant. Prestataire qualifié : Keycloak et sa base en zone d'administration,
   reprise à froid sur une machine de cette zone autre que la machine de sauvegarde, que IV.3.6.c veut dédiée [lu].
3. **Zones PDIS et hyperviseurs (D3).** La topologie qualifiée prudente est publiée sans attendre d'avis : des
   hyperviseurs dédiés par zone, aucun schéma mutualisé. Le PDIS n'impose pas cette séparation (IV.3.8.c : zones
   cloisonnées « notamment » par filtrage, authentification et contrôle d'accès ; IV.3.13.b admet une machine
   virtuelle par commanditaire) [lu] ; les guides de l'ANSSI la recommandent par défaut (administration sécurisée
   PA-022 § 3.4 et R7, virtualisation BP-103 R8) [lu en ligne], et une grappe Proxmox forme un seul domaine
   d'administration [lu en ligne]. Le guide le dit comme une recommandation, pas comme une exigence ; un partage
   relève de l'analyse de risque et de l'auditeur. Zone d'analyse : niveau 2, deux instances de l'API deviennent
   une cible après le lot 9 et non une condition. Zone d'échange : deux hôtes sans grappe Proxmox. Six ou sept
   machines au lieu de sept à neuf.
4. **Deux sites (D4).** La perte d'un site est hors de la haute disponibilité et relève du plan de reprise : aucune
   bascule de site automatique, aucune procédure de réplique continue sur un second site. Si le site tombe, le
   manager et l'indexeur Wazuh du prestataire tombent aussi : un Keryx de secours n'aurait rien à ingérer. En 0.22,
   pour toutes les offres : sauvegarde horaire par défaut, 48 archives (oui du mainteneur) ; `install.sh` demande une
   destination hors machine et dit clairement à la fin s'il n'y en a pas ; une page « reprise sur un autre site »
   avec une copie que le site principal ne peut pas effacer (copie tirée par la machine de sauvegarde, ou stockage à
   verrouillage d'objet). Avec le lot 3 : second dépôt distant pour les journaux de transactions et exercice annuel
   chronométré sur l'autre site. Qualifié : récepteur syslog et horodatage hors du site principal (documentation).
5. **Portails séparés (D5).** Le redémarrage par l'hyperviseur et une sauvegarde quotidienne suffisent, une fois
   corrigé le défaut de retour en arrière (16.2, défaut 1). Ni Ceph, ni deux portails par client. Le lot « portail
   restauré » passe avant le lot 3 (oui du mainteneur) ; il est livré en 0.21.1 (16.4).
6. **Réplication (D6).** Au lot 8, **barrière de sortie** (oui du mainteneur, à confirmer par un essai) : avant
   chaque lot d'envois vers l'extérieur (notifications, astreinte, export syslog, horodatage RFC 3161, envoi aux
   portails), le worker valide une petite écriture dans une table dédiée, hors du verrou du journal d'audit, avec
   `SET LOCAL synchronous_commit = on` et un délai borné. Seules les validations qui écrivent attendent le réplica
   (PostgreSQL 16, 27.2.8, et `xact.c`) [lu en ligne] ; une lecture de `pg_stat_replication` demanderait un droit
   que le rôle applicatif n'a pas. Délai dépassé : on envoie quand même et l'on écrit « envoyé sans réplica » au
   journal. S'y ajoute `keryx apres-bascule`, qui avance la numérotation des tickets de chaque client et écrit une
   entrée « bascule ».
   - Topologie B (deux PostgreSQL) : réplica déclaré dans `synchronous_standby_names` et `synchronous_commit =
     local` partout ; seule la barrière attend, bornée : aucune écriture ne bloque à la perte du réplica (décision 2
     de la section 14 tenue).
   - Topologie C (trois nœuds sur un site) : Patroni `synchronous_mode: quorum`, un réplica sur deux, non strict,
     par défaut ; ingestion en `local`, actions humaines en `on`. Recette chez le prestataire : réplica arrêté,
     aucune écriture bloquée plus d'une seconde ; primaire coupé, aucune action humaine acquittée absente après la
     promotion.
   - Vers un autre site : asynchrone. Mode strict écarté.
   - À essayer au lot 8 : que le délai borne bien l'attente (une annulation de l'attente laisse la transaction
     validée localement, avec un avertissement).

### 16.2 Défauts trouvés pendant l'instruction, hors haute disponibilité

Lus dans le code ou les textes, non reproduits par un essai.

| # | Gravité | Défaut | Correction | Version |
|---|---|---|---|---|
| 1 | Élevée | Un portail restauré d'une sauvegarde, ou redémarré sur une copie répliquée, n'est pas rattrapé : la console saute un objet dont l'empreinte égale celle de son dernier envoi, sans lire ce que le portail détient (`keryx/synchro.py`, `_envoyer`) ; `reinitialiser` ne relève pas `activation_gen`. Un compte désactivé peut redevenir actif et d'anciens secrets rester valables. `docs/deploiement-portail.md` dit « rien d'autre à faire » | Documentation corrigée ; puis lot « portail restauré » : détection par la tête du journal rendue par `/sync/v1/etat` et par le sceau, renvoi complet, `activation_gen` relevé pour les comptes dont un secret a changé depuis la tête restaurée, entrée d'audit, essai en intégration continue | 0.21.1 |
| 2 | Élevée | Le guide fait écrire la sauvegarde de Keycloak en clair (clé de signature du realm, secrets TOTP) | Sauvegarde chiffrée à la source, rangée en zone d'administration | 0.21.1 |
| 3 | Moyenne à élevée | Après toute restauration, des numéros de ticket déjà notifiés sont réattribués : rien n'avance `next_seq` | `keryx restore` avance la numérotation et écrit une entrée « restauration » ; même code que `keryx apres-bascule` | 0.22 |
| 4 | Moyenne | Sauvegarde du kit quotidienne, sur la machine qu'elle protège, alors que les objectifs publiés disent 1 h ou 2 h ; objectifs différents entre l'ADR et le guide | Guide aligné sur la décision 1 de la section 14 ; sauvegarde horaire et destination hors machine | 0.21.1 et 0.22 |
| 5 | Moyenne | Un contact sans seuil reçoit toutes les criticités (`keryx/notify.py`) : une rafale envoie un courriel par ticket et par contact | Avertissement sur la fiche du client, seuil proposé dans le modèle de convention ; le défaut n'est pas changé en silence | 0.22 |
| 6 | Moyenne | Le guide contredit la section 14 : synchrone recommandé, « rien de perdu » en topologie B, vote externe sur la machine de sauvegarde, « guides de l'ANSSI non relus » | Réécriture selon 16.1 | 0.21.1 |
| 7 | Moyenne à basse | La disponibilité du portail du rapport mensuel mesure la synchronisation, pas le chemin du client | Libellé précisé, sonde externe sur le port 443 documentée | 0.22 |
| 8 | Basse | Pendant une panne du portail, le courriel renvoie vers un portail qui ne répond pas | Clause type de conduite par le moyen de notification secondaire (IV.2.3.b) | 0.22 |
| 9 | Basse | La sonde du conteneur `sauvegarde` ne regarde pas l'âge de la dernière sauvegarde | Tester l'âge du témoin | 0.22 |

### 16.3 Ordre des lots révisé

| Version | Contenu |
|---|---|
| 0.21.1 | Documentation : défauts 2, 4 (objectifs), 6 ; textes de D2 et D3 dans le guide ; lot « portail restauré » (défaut 1), livré avec elle plutôt que dans une 0.21.2 |
| 0.22 | Défauts 3, 4, 5, 7, 8, 9 ; garde-fou rafale et requête de mesure ; pages de reprise |
| 0.23 | Lot 3 (sauvegarde continue, second dépôt distant, exercice sur l'autre site) |
| 0.24 | Lot 7, avec la clôture en lot encadrée |
| 0.25 | Lot 8, avec la barrière de sortie et `keryx apres-bascule` |
| ensuite | Lot 6 (il décrit des topologies réparties qui n'existent qu'après le lot 8) |
| sur déclencheur | Ticket rafale |
| en continu | Lot 10 |
| en dernier | Lots 5 et 9 |

Écarté parce que personne ne l'essaiera : Keycloak redondant dans le kit, variante « Keycloak sur la grappe de
Keryx », schéma d'hyperviseurs mutualisés, procédure de réplique continue sur un second site, fonction privilégiée
pour lire l'état du réplica (repli seulement si l'essai de la barrière échoue), deux instances de l'API comme
condition de la topologie qualifiée.

### 16.4 Lot « portail restauré » livré (0.21.1)

Exigences : PDIS IV.3.6 (sauvegarde et restauration), IV.3.13.c (comptes des commanditaires), IV.3.9.c (journal du
portail copié et vérifié) [lu].

- **Détection, à chaque cycle, avant tout rapatriement et tout envoi** (`keryx/synchro.py`, `detecter_recul`). La
  référence est la plus haute entrée connue de la chaîne de l'installation en cours : la dernière copiée, ou la plus
  haute tête vue par `/sync/v1/etat` quand la copie du journal est en retard (`tete_vue_seq`, `tete_vue_hash`). Le
  portail doit encore avoir cette entrée, avec le même sceau ; sinon il est revenu en arrière. La tête annoncée seule
  ne suffit pas à conclure : deux cycles qui se croisent après la perte du bail ne font pas de faux retour en
  arrière. Le point commun est le dernier numéro où les deux chaînes portent le même sceau, trouvé par dichotomie
  (chaque sceau couvre le précédent). Aucun changement du protocole `/sync/v1` : un portail de la version
  précédente est rattrapé de même.
- **Traitement.** Toute la projection du client est renvoyée, retraits compris (la marque « retiré » est oubliée
  comme les empreintes : un compte rattaché à un autre client depuis la sauvegarde est de nouveau retiré). Les
  comptes du client qui ont, dans la copie du journal, une entrée `auth.password_changed`, `auth.enroll_done`,
  `auth.webauthn_registered`, `auth.webauthn_removed`, `auth.recovery_codes_regenerated`,
  `auth.sessions_revoked_others` ou une connexion par code de secours après le point commun reçoivent une nouvelle
  génération d'activation : le portail efface leurs secrets et leurs sessions, ils se réactivent avec un nouveau
  code. Copie du journal en retard sur la référence : tous les comptes du client sont remis à zéro (les changements
  de la partie non copiée ne sont pas connus). Les saisies de ces comptes faites après le point commun sont
  refusées (faites avec un ancien secret), jusqu'à leur réactivation. Entrée d'audit `portail.recul` ; date et
  comptes à réactiver affichés dans Administration > Portails et dans les alertes de l'administration ; un compte
  à réactiver n'apparaît plus « activé » dans Administration > Comptes (migration 0048).
- **Journal.** La copie de l'installation est gardée telle quelle, partie perdue par le portail comprise (preuve). La
  suite est copiée sous le numéro d'installation suivant, à partir du point commun et enchaînée sur son sceau : rien
  n'est copié ni exporté en syslog deux fois.
- **Retours en arrière répétés** (bascules successives, portail défaillant ou compromis). Un second retour en arrière
  en moins d'une heure remet à zéro tous les comptes du client (`portail.recul_repete`) et signale le portail à
  examiner (alerte dans l'administration). Au plus un renvoi complet toutes les cinq minutes : un retour en arrière
  plus rapproché arrête seulement le cycle en cours, le suivant après l'intervalle rattrape. Sinon un portail qui
  reviendrait en arrière à chaque cycle ferait tout renvoyer sans fin. Les envois continuent entre-temps (une
  désactivation part). « Réinitialiser » clôt l'examen ; depuis la 0.21.1, elle remet à zéro tous les comptes du
  client, pour qu'un portail restauré ne garde aucun ancien secret. Une rupture du scellement en cours d'examen
  n'est pas traitée : l'Admin reprend d'abord la copie.
- **Reste perdu** : les saisies faites après le dernier cycle et les changements de secret faits depuis la dernière
  copie du journal (un cycle, 15 s par défaut). Les sessions ouvertes avant le point commun et fermées depuis
  redeviennent valables sur le portail, sauf pour les comptes remis à zéro : écart accepté (la fermeture de toutes
  les sessions d'un portail demanderait un nouveau message du protocole).

Revue indépendante du premier jet (24/12/2026) : neuf défauts, tous corrigés avant la publication. Retraits non
renvoyés (compte rattaché à un autre client resté sur le portail) ; saisies faites avec un ancien secret rejouées ;
boucle sans fin sur un portail qui revient en arrière à chaque cycle ; codes de secours et fermeture des autres
sessions non suivis ; retour en arrière non vu quand la copie du journal est en retard ; faux retour en arrière
possible entre deux cycles croisés ; compte à réactiver affiché « activé » ; alerte absente ; affichage jamais effacé.
Contre-revue des corrections : quatre défauts de plus, corrigés. Portail mis en examen qui ne recevait plus rien ;
réinitialisation qui laissait valables les anciens secrets d'un portail restauré ; liste des comptes à réactiver
remplacée au lieu d'être complétée ; compte désactivé resté dans la liste.

Essais (`tests/test_portail_synchro.py`, base SQLite du portail sauvegardée puis restaurée par l'API de sauvegarde
de SQLite) [essayé] : mot de passe changé, compte désactivé et réponse de l'analyste après la sauvegarde, puis
restauration ; compte rattaché à un autre client après la sauvegarde ; session d'avant la sauvegarde qui commente
sur le portail restauré ; deux retours en arrière rapprochés ; copie du journal en retard ; portail restauré qui a
écrit au-delà du numéro copié ; portail à jour sans faux retour en arrière ; portail réinstallé sur une base neuve
sans réinitialisation. Non essayé : la même chose sous PostgreSQL (l'instantané de la base du portail n'est fait que
sous SQLite dans les essais) et sur un kit réel.

## 17. Petits correctifs (28/12/2026, version 0.22)

Livrés, selon les sections 16.1 et 16.2 :

- **Numérotation après une restauration** (défaut 3) : `keryx restore` avance la numérotation de chaque client de 1000
  (`--marge`) et l'inscrit au journal de la base restaurée, une fois sa chaîne vérifiée. `keryx apres-restauration` fait
  de même pour une base restaurée sans cette commande. Rien n'est avancé sur un journal rompu, ni sur un portail. Marge
  fixe : le nombre de tickets perdus n'est pas connu ; une rafale de plus de 1000 tickets chez un client entre
  l'archive et la panne la dépasserait.
- **Sauvegarde** (défauts 4 et 9) : une par heure, 48 archives ; copie relue vers un partage monté, avec un témoin qui
  empêche d'écrire sur le disque local quand le partage est démonté ; sonde sur l'âge de la sauvegarde et de sa copie.
  En plus, la dernière archive de chacun des 14 derniers jours, pour garder l'historique d'avant ; `KERYX_BACKUP_KEEP` écrit
  dans `.env` reste un maximum. Disque plein : les plus vieilles cèdent la place, jamais les trois dernières.
- **Garde-fou rafale** (décision 1, défaut 5) : `keryx/rafales.py`. Au 21e ticket d'une règle chez un client en 10
  minutes, un seul message à l'équipe, répété chaque heure tant que la rafale dure, et un bandeau pendant une heure. Choix fait ici : pendant la rafale, l'astreinte
  n'est plus appelée ticket par ticket, sauf criticité Élevée ou Critique, équipement sensible ou vital. Un ticket
  retenu n'est donc pas escaladé ; il reste dans la file, et appelle l'astreinte s'il devient Élevé ou Critique. Aucun réglage. Mesure : `keryx rafales`.
- **Contacts sans seuil** (défaut 5) : avertissement sur la fiche du client, seuils proposés dans
  `docs/clauses-convention.md`.
- **Disponibilité du portail** (défaut 7) : libellé corrigé, sonde extérieure documentée. **Panne du portail**
  (défaut 8) : clause type. **Reprise** : `docs/reprise-autre-site.md`.

Essais (`tests/test_reprise_sauvegarde.py`, `tests/test_rafales.py`) [essayé] : numéros après restauration, script de
sauvegarde avec un partage monté, démonté et une sauvegarde trop vieille, rafale de trente machines. Non essayé :
`install.sh` avec un partage NFS ou SMB réel, reprise complète sur une seconde machine.

## 18. Lot 3 livré : archivage continu (28/12/2026)

- **Forme** : un fichier compose en option (`docker-compose.archivage.yml`) plutôt qu'un profil, car il change le service
  `postgres` lui-même (image, commande). Sans lui, l'image officielle et rien d'autre.
- **Image** `keryx-postgres` : la même image PostgreSQL épinglée, plus pgBackRest 2.60 du dépôt PGDG qu'elle déclare déjà.
  La version de pgBackRest n'est pas épinglée : elle suit le dépôt à la construction.
- **Dépôt** : répertoire monté d'une autre machine, chiffré, avec un témoin comme pour la copie des sauvegardes. Un dépôt
  par SSH, TLS ou S3 aurait demandé un réseau au conteneur et une machine pgBackRest : laissé au PostgreSQL hors du kit.
- **Reste dû** : second dépôt distant et exercice annuel sur l'autre site (section 16.1, décision 4) ; essai en intégration
  continue ; sauvegarde des configurations, qui reste manuelle (`docs/reprise-autre-site.md`, section 1).

Mode d'emploi, mesures et ce qui n'a pas été essayé : `docs/archivage-continu.md`.

## 19. Revue indépendante avant la 0.22 (28/12/2026)

Trois relectures séparées (serveur, exploitation, interface). Défauts des sections 17 et 18 corrigés avant publication :

- **Rafale** : une rafale au débit constant n'était annoncée qu'une fois ; un ticket retenu qui devenait Critique
  n'appelait jamais l'astreinte. Corollaire de la correction, hors rafale aussi : un ticket jamais signalé à l'astreinte et
  non pris en charge la prévient quand une nouvelle alerte le rend Élevé ou Critique, si le manager a choisi cette criticité.
- **Partage démonté** : `archiver-pgbackrest.sh` sortait avant d'appeler pgBackRest, qui seul applique la limite des
  journaux en attente ; le disque de la base se serait rempli. Constaté sur l'image du kit : appelé sur un dépôt absent,
  pgBackRest échoue sous la limite, abandonne au-delà, et n'écrit rien en local.
- **Trou dans l'archive** : signalé par `/prise/.journaux-abandonnes`, sauvegarde immédiate, sonde rouge jusque-là.
- **Témoin** : il pouvait être déposé sur une autre partition de la machine. Partage réseau exigé, ou accord explicite.
- **Copies** : un sous-répertoire par installation ; deux installations sur un même partage se purgeaient l'une l'autre.
- **Export du client** : le journal remis portait l'existence du contexte client et des rafales, et l'astreinte retenue.
- **Recherche** : la palette mettait la valeur d'un client dans le lien Wazuh d'un autre.

**Essayé le 28/12/2026** sur un kit complet et jetable (Docker, limite des journaux abaissée à 32 Mio, partage simulé par un
répertoire local) : partage retiré, sondes rouges, journaux abandonnés au-delà de la limite ; partage revenu, sauvegarde
et sonde verte en 36 s ; exercice réussi au-delà du trou ; restauration réelle à un instant, chaîne d'audit intègre ; purge
complète. **Non essayé** : partage NFS ou SMB réel, seconde machine, base volumineuse.

**Complété le 30/12/2026** : la numérotation des réglages (`ACME-R3`) et des règles Wazuh (110000 et suivants) saute elle
aussi 100 numéros après une restauration ; temps de la recherche libre : ADR-0052, complément.

## 20. Lot 7, première tranche : débit d'ingestion par client (31/12/2026)

Exigences : PDIS IV.3.8.g (cloisonnement : un client bruyant ne prend pas la place d'un autre) ; RFC 6585 §4 (429). Choix
déjà pris en sections 8.2, 8.3 et 14, point 4.

- **Limite par client** et non plus par clé : 600 alertes par minute, toutes ses clés confondues. L'Admin règle la valeur d'un
  client (`tenants.ingestion_limite`, 60 au moins), bornée par le plafond de l'instance ; changement inscrit au journal.
- **Part réservée** : limite atteinte, les alertes de criticité Élevée ou Critique (criticité imposée par le manager comprise) et
  le battement de cœur passent encore, 120 par minute au plus. Il faut lire l'alerte pour le savoir : le corps est donc lu avant
  le refus. Au-delà de deux fois le plafond de l'instance en refus par minute et par processus, il ne l'est plus, et une alerte
  critique est refusée comme les autres.
- **`Retry-After`** sur toutes les réponses 429. Le script Wazuh 4 ne le lit pas : il garde l'alerte refusée dans sa file et
  la renvoie plus tard ; le rattrapage dans l'indexeur (ADR-0049) couvre le reste quand il est réglé pour le client.
- **Équipe prévenue** quand la limitation dure cinq minutes : journal, message sur le canal d'astreinte du client (une fois par
  heure), bandeau dans la console. Deux minutes sans refus terminent la limitation.
- **Effet à la mise à jour** : un client qui a plusieurs managers, donc plusieurs clés, partage maintenant une seule limite. Au
  besoin, relever sa valeur avant la mise à niveau.

Aucune mesure de charge n'a été refaite pour cette tranche. La suite du lot 7 est en sections 21 à 23.

## 21. Lot 7, deuxième tranche : ingestion par lots (31/12/2026)

- **Route** `POST /api/v1/ingest/wazuh/lot`, même clé d'API : `{"alertes": [...]}`, 100 alertes au plus, dans la taille maximale
  d'une requête ordinaire (2 Mio). La réponse 200 donne un résultat par alerte, dans l'ordre, avec le code de l'envoi seul.
- **Une transaction par alerte** : le verrou du client reste court, une alerte refusée ou en erreur n'annule pas les autres.
  Le gain porte sur les connexions, pas sur le travail en base, inchangé. Écarté : une seule transaction pour le lot, qui
  bloquerait les autres envois du client et perdrait tout sur une erreur.
- **Débit** : chaque alerte du lot compte dans la limite du client ; la part réservée s'applique alerte par alerte.
- **Base indisponible en cours de lot** : 503 pour tout le lot. Au renvoi, les alertes déjà prises sont reconnues à leur
  identifiant ; une alerte sans identifiant serait comptée deux fois, comme à l'envoi seul.
- **Script du manager** : il vide sa file par lots de 50 (20 envois auparavant) et ne garde que les alertes à renvoyer. Face à
  un Keryx plus ancien, il revient à l'envoi un par un. L'alerte du moment part toujours seule, sans attendre.

Non essayé : sur un manager Wazuh réel. Débit non mesuré.

## 22. Lot 7, troisième tranche : clôture en lot (31/12/2026)

Forme décidée en section 16.1, décision 1.

- **Route** `POST /api/v1/tickets/bulk-false-positive` : 200 tickets au plus, un motif de 10 caractères au moins. Chaque ticket est
  qualifié faux positif et clos. L'interface découpe une sélection plus grande.
- **Faux positif seulement.** Un vrai positif demande des dommages, une gravité et une réponse propres à chaque ticket : il ne
  se clôt pas en lot.
- **Refusés, sans bloquer les autres** : criticité ou gravité Élevée ou Critique, équipement sensible ou vital, crise, ticket en
  réponse, ticket déjà qualifié vrai positif, ticket d'un autre client. Ils restent sélectionnés dans la file, avec la raison.
- **Trace** : une entrée d'audit par ticket (`ticket.motif_faux_positif` : verdict, motif, statut d'avant, taille du lot). Le client
  voit le changement de statut et reçoit sa notification habituelle, jamais le motif.
- **Seuil de faux positifs** (ADR-0040, lot 4) examiné ensuite pour les règles touchées, comme après une qualification.

Une seule transaction pour les 200 tickets : le verrou du journal est tenu pendant ce temps, durée non mesurée.

## 23. Lot 7, dernière tranche : partage de l'instance entre clients (31/12/2026)

Exigence : PDIS IV.3.8.g (un client bruyant ne prend pas la place d'un autre) ; RFC 6585 §4 (429). Points 1, 3, 4, 5 et 6 de la
section 8.2.

- **Analyses par le modèle** : à origine et criticité égales, le client servi il y a le plus longtemps passe en premier. Au plus 200
  analyses automatiques en attente par client (`KERYX_LLM_ATTENTE_CLIENT`) ; au-delà, seuls les tickets protégés en ajoutent. Le
  ticket sans analyse est créé comme les autres, et l'analyste peut la demander.
- **Budget de l'instance** : 6000 alertes par minute (`KERYX_INGEST_INSTANCE_LIMIT`). Épuisé, un client passe encore jusqu'à sa part,
  c'est-à-dire le budget divisé par le nombre de clients qui envoient ; au-dessus, il reçoit 429 et garde la part réservée de la
  section 20. Le compte est en mémoire, par processus : en base, toutes les alertes attendraient le même verrou. Avec deux
  instances de l'API, le budget réel est donc doublé.
- **Pièces** : volume total par client, réglé par l'Admin (`tenants.pieces_max_mo`, migration 0055), sans quota par défaut pour ne
  bloquer aucun dépôt à la mise à jour. Une pièce détruite rend sa place, une preuve externe n'en prend pas. Un portail séparé reçoit
  ce quota et l'applique au dépôt, sur les pièces qu'il connaît : celles que l'équipe garde internes n'y comptent pas. Une pièce
  qu'il a acceptée n'est jamais refusée à son rejeu. L'Admin voit le volume utilisé, sans aucun contenu.
- **Exports** : 30 PDF, CSV ou archives par utilisateur et par minute (`KERYX_EXPORT_USER_LIMIT`).
- **Lecture des indexeurs** (Wazuh 5 et rattrapage de Wazuh 4) : 120 secondes par client et par passage (`KERYX_LECTURE_BUDGET_S`),
  comptées après la première réponse, la suite au passage suivant depuis la position exacte ; le premier client lu change à chaque passage. Écarté : un plafond de
  findings réglable par client, que le budget de temps rend inutile.
- **Déjà livré** : le délai maximal d'une requête SQL et la taille du pool (point 7), réglages du lot 1 ; le délai est coupé par défaut.

Deux dépôts simultanés peuvent dépasser le quota de la taille d'une pièce : aucun verrou n'est pris pour cela. Aucune mesure de charge
n'a été faite ; 6000 par minute est l'ordre de grandeur observé à la section 4, pas une capacité garantie.

## 24. Lot 8, première tranche : base redondante (31/12/2026)

Exigence : PDIS IV.2.3.g et IV.2.3.j (numéro de ticket notifié, registre), IV.5.1.e. Mode d'emploi : `docs/base-externe.md`.

- **Barrière de sortie** (`keryx/barriere.py`), avant chaque courriel, message d'astreinte, lot d'export syslog, horodatage RFC 3161 et
  envoi à un portail. Un message est posé dans le journal de transactions (`pg_logical_emit_message`) avec `synchronous_commit = on` :
  **aucune table dédiée**, contrairement à ce que prévoyait la section 16.1. Le rôle applicatif y suffit.
- **Essai demandé en 16.1 : `statement_timeout` ne borne pas l'attente** (PostgreSQL 16.16 et 18.7) ; la validation restait bloquée. Keryx
  annule donc l'attente lui-même au bout du délai. La transaction reste validée, PostgreSQL le dit par un avertissement.
- **Réplica absent** : l'envoi part, l'absence et le retour sont inscrits au journal, et l'attente n'est refaite qu'une fois par minute.
  Écarté : une entrée par envoi, qui noierait le journal pendant une longue panne ; le retour en donne le nombre.
- **`keryx apres-bascule`** : numérotation avancée de 100 par client et bascule inscrite. Refusé sur un serveur encore en lecture seule.
  Le service étant ouvert, les verrous sont pris dans l'ordre de l'ingestion.
- **Option « base externe » du kit** : `docker-compose.base-externe.yml`, TLS avec contrôle du nom par défaut.

Essayé : bascule sous charge avec deux serveurs (`tests/test_bascule.py`) ; puis le kit en conteneurs, primaire tué, réplica promu,
service revenu en 3 secondes. **Pas essayé** : deux machines et une vraie coupure de réseau, Patroni, la durée d'une bascule automatique.


**Stockage objet (constat A16)** : `KERYX_S3_ENDPOINT` accepte plusieurs adresses. Un nœud injoignable, figé (20 secondes) ou en erreur
interne laisse la place au suivant, qui reste choisi. Un refus ou une absence est la réponse de la grappe et n'est pas redemandé.
Écarté : un répartiteur, qui serait un nouveau point de panne. L'essai sur trois vrais nœuds a montré qu'un nœud vivant peut attendre
le nœud mort plusieurs minutes : sans le délai de 20 secondes, la première lecture prenait 300 secondes.

## 25. Lot 5 : états partagés entre instances (31/12/2026)

Constats A5, A6, A7, A10, A15 et A17 de la section 3.1.

- **A5, A6** : table `reperes_instance` (migration 0056), un usage, une clé, une date, sans contenu. Un jeton de déconnexion déjà reçu est
  gardé dix minutes sous forme d'empreinte ; son inscription est validée avec la fermeture des sessions. Le premier report d'une saisie
  de portail y est daté : le délai de 24 heures est commun aux workers et survit à un redémarrage.
- **A7** : le relevé du parc d'un client prend un verrou consultatif de transaction. Une demande faite pendant un relevé sur une autre
  instance reçoit 409. Écarté : le bail de la tâche, qui vaudrait pour tous les clients à la fois.
- **A10** : les baux des tâches se comparent à l'heure de PostgreSQL. Une machine en avance de dix minutes ne reprend plus un bail tenu.
- **A17** : « État du système » affiche l'écart entre l'horloge de l'instance qui répond et celle de la base, en rouge au-delà de deux
  secondes. L'heure des machines reste à synchroniser (NTP) : sessions, codes TOTP et dates du journal suivent celle du processus.
- **Limitation du débit** (section 23) : le refus garde sa cause (`tenants.limitation_instance`, migration 0056). Quand c'est le budget
  de l'instance qui est épuisé, l'astreinte, le bandeau et le journal citent ce budget, pas la limite du client.
- **Barrière de sortie** (section 24), après relecture : l'attente d'un envoi derrière un autre est bornée elle aussi ; une barrière
  impossible (base injoignable, plus de connexion libre) n'est pas retentée pendant dix secondes. `apres-bascule` refait sa
  transaction si PostgreSQL l'annule pour un interblocage, cinq fois au plus.
- **A15** : consignes périmées retirées de `keryx/config.py`.

## 26. Lot 6 : fichier de déploiement (31/12/2026)

Exigences : PDIS IV.3.8.f (description de l'architecture), IV.5.1.e. Mode d'emploi : `docs/deploiement-fichier.md`. Constats A11 et A13.

- `keryx deploiement verifier` et `rendre` (`keryx/deploiement.py`), exemple dans `deploy/docker/deploiement.exemple.toml`. Le fichier
  reste facultatif ; l'application ne le lit pas.
- **Écarts avec la section 7.** Seules les clés qui ont un effet sont admises : `rpo_s`, `rto_s`, `archivage_wal`,
  `tickets_crees_par_heure` et `findings_par_passage` ne sont pas reprises. `[stockage] type` s'ajoute. La règle « sauvegarde jamais sur
  l'hôte de la base » devient « au moins une sauvegarde hors des hôtes de la base » : refus au niveau 2, avertissement au niveau 1, où
  une machine unique ne peut pas la tenir.
- **Processus et fils** : `WEB_CONCURRENCY` (lue aussi par uvicorn) et `KERYX_API_FILS`. Avec plusieurs processus, des limites de débit
  en mémoire empêchent le démarrage (A11) ; le budget d'ingestion de l'instance est divisé entre eux.
- **Reporté au lot 9** : l'empreinte du fichier et celle de la clé maîtresse (A12), qui demandent un registre des instances en marche.

Essai : deux processus uvicorn sur un PostgreSQL local, 300 alertes identiques en 20 envois simultanés, un seul ticket et 300
occurrences, chaîne d'audit intègre. Ce n'est pas une mesure de charge.

## 27. Lot 9 : plusieurs instances (01/01/2027)

Exigences : PDIS IV.5.1.e, IV.3.9. Mode d'emploi : `docs/plusieurs-instances.md`. Constats A1, A9, A12 et A18.

- **Une adresse virtuelle, pas un Caddy commun.** Le plan prévoyait une répartition par Caddy. Un Caddy unique serait un point de panne,
  et il faudrait publier l'API sur le réseau et protéger ce lien. Chaque machine garde donc le kit complet, et l'adresse virtuelle suit
  `/readyz`. L'adresse de l'utilisateur arrive intacte jusqu'à Keryx.
- **Registre des instances** (table `instances`, migration 0057, `keryx/instances.py`) : signe de vie toutes les trente secondes, à
  l'heure de la base. Chaque processus y inscrit des empreintes, jamais des valeurs : clé maîtresse, stockage, version, fichier de
  déploiement, certificats et autorités. « État du système » montre ce qui diffère.
- **Stockage (A1)** : le répertoire des pièces porte un témoin. Deux machines qui ont chacune leur disque ont deux témoins, donc un
  écart. Le fichier de déploiement refuse le disque dès qu'il y a deux API.
- **Clé maîtresse (A12)** : son empreinte est gardée en base au premier démarrage. Une instance qui a une autre clé refuse de démarrer,
  car elle écrirait un journal invérifiable. `keryx cle-acceptee` déclare un changement voulu.
- **Points de contrôle (A9)** : le même partage sur chaque worker, comparé par un témoin lui aussi.
- **Fichier de déploiement** : le niveau 3 est admis, avec deux machines API sur deux hôtes, une base répliquée et un stockage objet.

Essai, rejoué par l'intégration continue : deux API et deux workers en processus réels sur un PostgreSQL, 300 alertes, une API et le
worker qui exporte le journal tués par SIGKILL. 300 occurrences sur 20 tickets, chaîne intègre, aucun trou dans l'export. Non essayé :
deux machines, l'adresse virtuelle, un portail synchronisé par deux workers, la charge.
