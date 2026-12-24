# Architecture

*In English: Keryx is a single FastAPI application that also serves its React interface, backed by PostgreSQL (SQLite
for tests). Wazuh pushes alerts over HTTPS; every other external service is optional and off by default.*

Vue d'ensemble. Les choix et leurs raisons sont dans les ADR (`docs/adr/`), le schéma de la base dans
`docs/modele-donnees.md`, le lien exigence, code et test dans `docs/matrice-tracabilite.md`.

## Composants

```
                         HTTPS (TLS 1.2+)
  Navigateurs  ───────────────────────────►  Caddy (proxy TLS)  ──►  Keryx (FastAPI + interface React)
  (équipe, clients)                                                    │      │
                                                                       │      ├─► PostgreSQL 16 (base)
  Manager Wazuh ── intégration keryx (HTTPS, clé d'API par client) ───►│      ├─► disque ou stockage objet S3 (pièces)
                                                                       │      │
                                         sorties facultatives, désactivées par défaut :
                                         SMTP, ClamAV, Keycloak (OIDC), autorité d'horodatage RFC 3161,
                                         syslog RFC 5424, indexeur et API du manager Wazuh d'un client (lecture
                                         seule), VirusTotal (recherche d'empreinte)
```

| Composant | Rôle | Code |
|---|---|---|
| API | Routes REST `/api/v1/*`, sessions, contrôle d'accès, description OpenAPI sur `/api/openapi.json` | `keryx/api.py` (construction et socle commun), `keryx/routes_*.py` (voir « Modules de l'API ») |
| Interface | Application React construite par Vite, servie par l'API, sans ressource externe (CSP stricte) | `web/src/` |
| Ingestion | Alerte Wazuh vers ticket pré-rempli, ou rattachement à un ticket ouvert (déduplication) | `keryx/ingest.py`, `integrations/wazuh/` |
| Modèle et base | SQLAlchemy 2, migrations Alembic versionnées | `keryx/models.py`, `keryx/db.py`, `migrations/` |
| Sécurité | Argon2id, TOTP, WebAuthn, OIDC, clés d'API, chiffrement des secrets au repos (AES-256-GCM) | `keryx/security.py`, `keryx/oidc.py`, `keryx/routes_webauthn.py` |
| Audit | Journal chaîné et scellé (HMAC-SHA256), points de contrôle ; export syslog par un exportateur à curseur (UDP, TCP, TLS) | `keryx/audit.py`, `keryx/export_audit.py` |
| Preuves | Pièces jointes, empreintes SHA-256, chaîne de possession, quarantaine, horodatage | `keryx/attachments.py`, `keryx/s3store.py`, `keryx/timestamping.py` |
| Référentiels | Cycle de vie ISO/IEC 27035, MITRE ATT&CK, ETSI ISI, IODEF | `keryx/workflow.py`, `keryx/mitre*.py`, `keryx/isi.py`, `keryx/iodef.py` |
| Connecteurs Wazuh | Contexte d'un ticket dans l'indexeur, parc d'agents dans l'API du manager, en lecture seule | `keryx/wazuh_context.py`, `keryx/wazuh_agents.py` |
| Tâches de fond | Registre des tâches périodiques (ADR-0043) : envoi, relance et reprise des notifications, astreinte et escalade, seuil des réglages, relevé du parc d'agents, analyse par le modèle local, synchronisation des portails (console), export du journal d'audit. Un bail par tâche en base, arrêt propre, état dans « État du système ». Exécutées par l'API (`KERYX_TACHES=api`) ou par `keryx worker` (`KERYX_TACHES=worker`, défaut en console) | `keryx/taches.py`, `keryx/cli.py` (`worker`), `keryx/models.py` (`TacheFond`, `TacheDemande`) |
| Boîte d'envoi | Notifications inscrites au registre par la transaction métier, envoyées ensuite : prise atomique, envoi hors transaction, reprise après un arrêt | `keryx/boite_envoi.py`, `keryx/notify.py`, `keryx/astreinte.py` |
| Administration | Ligne de commande tracée au journal d'audit : comptes, clients, clés, sauvegarde | `keryx/cli.py`, `keryx/backup.py` |

## Modules de l'API

`keryx/api.py` ne contient plus de route métier (ADR-0041, complément du 23/12/2026). `create_app` y reste le point
d'entrée (uvicorn, ligne de commande, tests, kit Docker) : il contrôle les réglages, ouvre la base, pose les
gestionnaires d'erreurs (RFC 9457) et les intergiciels (en-têtes de sécurité, taille des corps, filtre du portail),
définit les dépendances communes et inscrit les modules de routes. Les dépendances communes sont : la session de base
(`get_db`, `commit`), la session de l'utilisateur (`current_user`, jeton CSRF, portée de l'ORM), le contrôle de rôle
(`require_role`, `admin_guard`, `require_objets_communs`), l'accès à un ticket ou à une pièce dans le périmètre du
compte (`load_ticket`, `verrouiller_ticket`, `load_attachment`) et l'inscription d'une action au registre du ticket
et au journal d'audit (`event`).

Chaque module de routes expose `register(app, ctx)` et reçoit ces dépendances par le contexte `ctx` : aucun
n'importe `keryx.api`, il n'y a donc pas d'import circulaire. Les modules sont inscrits dans l'ordre du tableau, qui
est l'ordre de résolution des routes : un chemin fixe (`/api/v1/tickets/counts`) est déclaré avant le chemin à
paramètre qui le recouvre (`/api/v1/tickets/{ref}`), et la route de l'interface, qui attrape tout chemin restant,
vient en dernier.

| Ordre | Module | Routes |
|---|---|---|
| 1 | `keryx/api.py` | `/healthz` (signe de vie), `/readyz` (base joignable et schéma au niveau attendu, `keryx/pret.py`) |
| 2 | `keryx/routes_auth.py` | Connexion par mot de passe, enrôlement, code TOTP, déconnexion, profil de la session (`/api/v1/auth/*`, `/api/v1/me`) |
| 3 | `keryx/routes_ingestion.py` | Ingestion des alertes Wazuh (`/api/v1/ingest/wazuh`) |
| 4 | `keryx/routes_tickets.py` | File, compteurs et fiche des tickets, commentaires et historique plus anciens (lecture) |
| 5 | `keryx/routes_traitement.py` | Qualification, statut, affectation, commentaires, description, synthèse, techniques MITRE, export IODEF |
| 6 | `keryx/routes_pieces.py` | Pièces jointes et preuves : dépôt, preuve externe, téléchargement, chaîne de possession, cycle de vie |
| 7 | `keryx/routes_admin.py` | Vérification de la chaîne d'audit, revue des comptes, comptes, clients, clés d'API, table MITRE, profil, état du système |
| 8 | `keryx/routes_work.py` | Liens entre tickets, fusion, modèles de réponse, notifications, filtres, affectation en masse |
| 9 | `keryx/routes_reports.py` | Tableau de bord, registre chronologique, rapport périodique |
| 10 | `keryx/routes_ops.py` | Mode crise, visionneuse du journal d'audit, référentiel MITRE (STIX), rétention |
| 11 | `keryx/routes_webauthn.py` | Clés de sécurité WebAuthn |
| 12 | `keryx/routes_oidc.py` | Authentification unique OIDC |
| 13 | `keryx/routes_timestamp.py` | Horodatage RFC 3161 des pièces et des points de contrôle |
| 14 | `keryx/routes_isi.py` | Classification ETSI ISI et export IODEF recommandé par l'ETSI |
| 15 | `keryx/routes_wazuh.py` | Contexte Wazuh d'un ticket |
| 16 | `keryx/routes_parc.py` | Parc d'agents Wazuh |
| 17 | `keryx/routes_virustotal.py` | Recherche d'empreinte sur VirusTotal |
| 18 | `keryx/routes_llm.py` | Analyse assistée par le modèle local |
| 19 | `keryx/routes_politique.py` | Politique du client (TLP plancher, criticité par règle, astreinte) |
| 20 | `keryx/routes_regles.py` | Règles de détection Wazuh et leurs réglages |
| 21 | `keryx/routes_astreinte.py` | Canaux d'astreinte |
| 22 | `keryx/routes_suivi_client.py` | Suivi d'un ticket par le client |
| 23 | `keryx/pris.py` | Réponse aux incidents (PRIS) |
| 24 | `keryx/routes_pdf.py` | Rapports en PDF, après les routes JSON dont il reprend les réponses |
| 25 | `keryx/routes_portails.py` | Portails des clients vus de la console |
| 26 | `keryx/routes_interface.py` | Fichiers de l'interface web, icône, page d'accueil pour tout chemin restant |

La limitation de débit (fenêtre glissante en mémoire ou en base) est dans `keryx/debit.py`.

Ce que l'API expose est figé par `tests/data/openapi-reference.json` : description OpenAPI complète, liste ordonnée
des routes, dépendances de chaque route, intergiciels, gestionnaires d'exceptions et cycle de vie, dans les trois
modes de déploiement. `tests/test_openapi_reference.py` compare l'application à ce fichier, à l'octet près. Une
route ajoutée ou modifiée demande donc deux gestes volontaires : régénérer la référence
(`python scripts/reference_openapi.py --ecrire`, puis relire `git diff`) et déclarer la route dans
`tests/cloisonnement_declarations.py`.

## Acteurs et actions

Les droits sont vérifiés par le serveur, route par route (`require_role`, défini dans `keryx/api.py` et appelé par chaque route de `keryx/routes_*.py`),
et le cloisonnement par client deux fois : dans la route, par ses fonctions d'accès, puis sous elle par le filtre de
l'ORM, qui borne toute requête aux clients du compte (`keryx/portee.py`, ADR-0044). Le détail du quotidien de chaque rôle est dans
`docs/prise-en-main/`.

| Acteur | Comment il agit | Ce qu'il peut faire | Ce qu'il ne peut pas faire |
|---|---|---|---|
| Analyste | Interface web (mot de passe et second facteur, ou SSO OIDC) | Sur les tickets de ses clients : qualifier (gravité, verdict, MITRE ATT&CK, ETSI ISI), changer le statut, affecter, rédiger le corps et la synthèse, commenter (interne ou visible du client), lier et fusionner des tickets, déposer et suivre les pièces (chaîne de possession, restitution, horodatage), exporter en IODEF ; consulter le contexte Wazuh, chercher une empreinte sur VirusTotal et relever le parc d'agents quand ces connecteurs sont activés ; ouvrir le mode crise et tenir son registre | Lire les tickets d'un client qui ne lui est pas rattaché ; détruire une pièce ; clore le mode crise ; administrer les comptes |
| Manager | Interface web | Tout ce que fait l'analyste, plus : détruire une pièce, clore le mode crise, consulter la table MITRE, consulter et exporter le journal d'audit, piloter l'équipe (tableau de bord, rapports périodiques, registre, affectation en masse, modèles de réponse de ses clients). S'il est affecté à tous les clients : écrire les objets communs à tous les clients (modèles de réponse communs, table MITRE et ses imports ; ADR-0041) | Administrer les comptes, clients et clés d'API ; écrire un objet commun à tous les clients s'il n'est affecté qu'à certains |
| Client | Portail web, cloisonné à son client | Suivre ses incidents (statut, gravité, éléments marqués visibles), répondre au SOC, déposer un fichier, consulter son parc d'agents | Voir les commentaires internes, les motifs de faux positif, les recherches VirusTotal, le contexte Wazuh, les données d'un autre client |
| Admin | Interface web et ligne de commande | Comptes (création, rôle, rattachement aux clients, réinitialisation du mot de passe et du second facteur, revue des comptes), clients, clés d'API Wazuh, accès d'un client à son indexeur et à son API Wazuh, table MITRE, rétention, état du système, journal d'audit (vérification, points de contrôle) | Lire le contenu des tickets, le parc d'agents des clients ou le détail des actions sur les tickets dans le journal |
| Intégration Wazuh d'un client | Requête HTTPS avec la clé d'API de ce client | Envoyer une alerte : ouverture d'un ticket pré-rempli ou rattachement à un ticket ouvert | Toute autre route ; écrire pour un autre client que celui de sa clé |
| Opérateur du serveur | Ligne de commande `keryx` sur l'hôte, chaque action tracée au journal | Créer le premier compte, les clients et les clés, sauvegarder et restaurer, vérifier la chaîne d'audit, charger un jeu de démonstration | (accès à l'hôte : hors du contrôle de l'application, voir `docs/securite.md`) |
| Services externes | Appelés par Keryx seulement, jamais l'inverse (sauf le retour OIDC) | Messagerie, antivirus, fournisseur d'identité, autorité d'horodatage, syslog, indexeur et API du manager Wazuh d'un client (lecture seule), VirusTotal | Recevoir autre chose que ce que leur fonction exige (VirusTotal ne reçoit qu'une empreinte, jamais un fichier) |

## Flux principal

1. Wazuh déclenche l'intégration pour une alerte au-dessus du seuil ; le script envoie l'alerte en HTTPS avec la clé
   d'API du client.
2. Keryx identifie le client par la clé, ouvre un ticket pré-rempli (règle, équipement, criticité initiale, MITRE)
   ou incrémente les occurrences d'un ticket ouvert pour la même règle et le même équipement.
3. L'équipe qualifie (gravité, verdict), traite, documente (preuves, commentaires), clôt ; chaque action est écrite
   au journal d'audit.
4. Le client suit ses tickets sur son portail, cloisonné : il ne voit que les données de son client marquées
   visibles.

## Boîte d'envoi des notifications

Depuis la 0.17.0 (ADR-0041), aucune notification n'est envoyée pendant une transaction (PDIS IV.2.3.a, b, h, j ; OWASP
ASVS 5.0.0 15.4.2, 15.4.3, 16.5.2). Courriels au client, messages d'astreinte, d'escalade, de battement de cœur et
moyen secondaire suivent le même chemin :

1. La transaction métier (ingestion d'une alerte, escalade) inscrit la notification au registre, statut
   `en_attente`, et n'ouvre aucune connexion vers le relais de messagerie ou un webhook. Règle inchangée : le message
   ne contient que la référence du ticket et un lien (PDIS IV.2.3.g).
2. Après la validation, l'envoi prend chaque ligne par une mise à jour conditionnelle (`en_attente` vers
   `en_cours`, avec la date de prise `pris_at` et le nombre de prises `attempts`). Une seule tâche obtient la
   ligne, sous SQLite comme sous PostgreSQL ; les autres ne modifient rien et passent.
3. L'envoi se fait sans transaction ouverte ni verrou du journal d'audit : un relais lent ou injoignable ne retient
   plus les autres écritures.
4. Le résultat (`envoye`, `echec`, `canal_inactif`) est inscrit dans une transaction courte, avec son entrée au
   journal d'audit, seulement si la ligne est encore la prise de cette tâche.

Reprise après un arrêt. La tâche de relance des courriels (`KERYX_NOTIFY_RETRY_S`) et la tâche d'astreinte
(`KERYX_ASTREINTE_TICK_S`) reprennent une ligne restée `en_attente` depuis plus de 2 minutes (arrêt avant l'envoi)
ou `en_cours` depuis plus de 5 minutes (arrêt pendant l'envoi). Chaque prise compte : à la cinquième prise sans
résultat, la ligne passe en `echec` (erreur « interrompu » au journal d'audit) et n'est plus reprise ; pour un
courriel au client, le moyen secondaire prend alors le relais. Sans relais SMTP réglé, un courriel resté
`en_attente` finit en `non_envoye_smtp_absent`, comme à l'envoi immédiat. La relance des envois en échec garde son
délai croissant (2, 4, 8, 16 minutes) et son plafond de cinq essais.

Garantie : au moins une fois. Un arrêt entre l'envoi et l'inscription du résultat peut produire un second message
identique (référence et lien), jamais une notification perdue. « État du système » compte les notifications ni
envoyées ni reprises depuis plus de 10 minutes : un nombre non nul signale une tâche de relance ou une
synchronisation des portails arrêtée.

## Tâches de fond et worker

Décision : ADR-0043. Code : `keryx/taches.py`.

| Tâche | Rôle | Intervalle (réglage) | Active quand |
|---|---|---|---|
| `notifications-envoi` | Envoie ce que la boîte d'envoi tient `en_attente` | 2 s (`KERYX_NOTIFY_ENVOI_S`) | mode worker seulement (sinon l'API envoie après la requête) |
| `notifications-relance` | Relance des courriels en échec, reprise après un arrêt | 300 s (`KERYX_NOTIFY_RETRY_S`) | toujours |
| `astreinte` | Escalade, battement de cœur manquant, relance des canaux | 60 s (`KERYX_ASTREINTE_TICK_S`) | hors portail |
| `reglages-seuils` | Seuils de faux positifs des règles | 3 600 s (`KERYX_REGLAGES_SEUIL_S`) | hors portail |
| `parc-wazuh` | Relevé des agents de chaque manager | 300 s (`KERYX_WAZUH_AGENTS_POLL_S`) | hors portail |
| `findings-wazuh5` | Lecture des alertes de Wazuh 5 (findings) dans l'indexeur de chaque client qui l'a activée (ADR-0047) | 60 s (`KERYX_WAZUH5_POLL_S`) | hors portail |
| `rattrapage-wazuh4` | Rattrapage des alertes de Wazuh 4.x : relecture de `wazuh-alerts-*` dans l'indexeur de chaque client en Wazuh 4 dont l'indexeur est réglé, pour ingérer les alertes que l'envoi par le manager n'a pas apportées (ADR-0049) | 60 s (`KERYX_RATTRAPAGE_W4_POLL_S`) | hors portail |
| `analyse-llm` | File d'analyses du modèle local, une à la fois | 5 s (`KERYX_LLM_POLL_S`) | `KERYX_LLM_ACTIF`, hors portail |
| `synchro-portails` | Cycle de chaque portail actif (chacun traité à part : l'erreur d'un portail n'arrête pas les autres), nettoyage de la file d'envoi | 15 s au plus (`KERYX_SYNC_INTERVAL_S`), aussitôt après un changement | console |
| `export-audit` | Export syslog du journal d'audit | 2 s (`KERYX_SYSLOG_POLL_S`), aussitôt après une écriture de ce processus | `KERYX_SYSLOG_HOST` |
| `controle-journal` | Vérification du journal d'audit et point de contrôle automatique (ADR-0007) | réveil toutes les 5 min, passage toutes les 24 h (`KERYX_AUDIT_CONTROLE_S`, échéance lue en base) | sauf portail |
| `demandes-api` | Actions que l'API confie au worker : synchronisation immédiate, messages d'essai | 1 s | mode worker seulement |

Qui les exécute (`KERYX_TACHES`) :

- `api` (défaut en tout-en-un et sur un portail) : le serveur de l'API les démarre avec son cycle de vie et les arrête
  avec lui.
- `worker` (défaut en console) : l'API n'en démarre aucune ; la commande `keryx worker` les porte, dans un processus
  sans port d'écoute. L'API n'ouvre alors plus de connexion vers le relais de messagerie, les portails ni le modèle
  (PDIS IV.3.8.d) : elle inscrit les notifications et les demandes en base, le worker les traite.
- `aucune` : personne. Les commandes en ligne ne démarrent jamais de tâche, quel que soit le réglage.

Exécution unique. Avant chaque passage, l'exécuteur prend le bail de la tâche (table `taches_fond`) par une mise à
jour conditionnelle : une seule transaction l'obtient, sous SQLite comme sous PostgreSQL. Le bail a une échéance
(`KERYX_TACHES_BAIL_S`, 120 s), repoussée tant que le passage dure, et il est rendu à la fin. Bail tenu ailleurs : le
passage est sauté. Processus tué : le bail expire, un autre processus le reprend. Le bouton « Synchroniser
maintenant » et la commande `keryx synchroniser` prennent le bail de la tâche de synchronisation : un seul cycle à
la fois.

Arrêt propre. À l'arrêt du serveur ou sur SIGTERM, plus aucun passage ne commence ; les passages en cours se
terminent et rendent leur bail, dans la limite de `KERYX_TACHES_ARRET_S` (25 s). Un passage encore en cours à
l'échéance garde son bail jusqu'à son expiration.

État. « État du système » affiche pour chaque tâche active le dernier passage, sa durée, le processus, la dernière
erreur (le nom de l'exception seulement), et signale une tâche en retard (aucun passage depuis trois intervalles)
ou en échec.

## Frontières de confiance

| Frontière | Ce qui la traverse | Contrôle |
|---|---|---|
| Internet ou réseau client vers Caddy | Navigateurs, alertes Wazuh | TLS 1.2 minimum, 1.3 préféré |
| Caddy vers Keryx | Requêtes HTTP | Adresse du proxy seule de confiance (`FORWARDED_ALLOW_IPS`), taille des corps bornée avant l'application |
| Utilisateur vers données | Lecture et écriture des tickets | Session, double authentification, rôle, cloisonnement par client dans la route, puis par le filtre de l'ORM (ADR-0044), puis par la base : Row-Level Security de PostgreSQL, SQL brut et tables filles compris (ADR-0045) |
| Keryx vers PostgreSQL | Requêtes SQL | Rôle applicatif sans droit sur le schéma ni sur les politiques ; rôle propriétaire réservé aux migrations (ADR-0045) ; portée de la session annoncée à chaque transaction |
| Keryx vers services externes | Requêtes sortantes | TLS vérifié par défaut, aucune redirection suivie, délais bornés, secrets chiffrés au repos |
| Contenu fourni (alertes, pièces, HTML) | Données non fiables | HTML assaini côté serveur, images ré-encodées, archives jamais extraites sur disque (lues en mémoire avec un budget de décompression), antivirus, échappement à l'affichage |

L'argumentaire de sécurité complet est dans `docs/securite.md`.

## Déploiement

Kit Docker (`deploy/docker/`, ADR-0023) : Caddy, Keryx et PostgreSQL au minimum ; profils facultatifs ClamAV,
Keycloak (avec sa base), Garage (stockage objet) et sauvegarde planifiée. Conteneurs sans capability, en lecture
seule, sans root. Image publiée et signée à chaque version (`docs/publication.md`).

Profil `worker` : les tâches de fond dans un conteneur à part de l'API (imposé pour une console, ADR-0043).

Limite : la haute disponibilité n'a pas été conçue ni testée. Les limites de débit sont partagées en base sous
PostgreSQL (en mémoire sous SQLite, ADR-0010), et chaque tâche de fond tient un bail en base : plusieurs processus
de l'API, ou un worker à côté d'elle, n'exécutent jamais deux fois la même tâche en même temps. La redondance de la
base, du reverse proxy et de l'hôte reste à la charge de l'exploitant.

Une étude (ADR-0048, statut proposé, 24/12/2026) a audité le code pour le cas « plusieurs instances » et l'a essayé
sur un poste, hors du kit. Trois de ses lots sont livrés en 0.21.0 (connexions robustes, `/readyz`, migrations sous
verrou : ADR-0048, section 15) ; ils ne lèvent pas la limite ci-dessus. Ce qu'elle constate :

- **Déjà sûr à deux instances de l'API sur une même base PostgreSQL** (essayé) : le journal d'audit reste une chaîne
  unique, l'ingestion ne crée ni doublon ni numéro en double, les limites de débit sont communes, l'arrêt brutal
  d'une instance ne perd aucune alerte acquittée si l'émetteur renvoie. Sessions, connexion SSO, WebAuthn et TOTP
  gardent leur état en base (lu dans le code).
- **Ce qui empêche de répartir sur deux machines** : les pièces sur disque local (il faut le stockage objet), le
  fichier des points de contrôle du journal, écrit sur la machine du worker, et les fichiers locaux à recopier à
  l'identique (`.env`, autorités de confiance, certificat et clé de la console pour les portails). Keryx ne connaît
  aussi qu'un point d'accès au stockage objet : s'il désigne un nœud qui tombe, les pièces sont inaccessibles.
- **Coupure de la base : traité en 0.21.0** (lots 1 et 2). Le moteur contrôle chaque connexion avant de la prêter :
  après un redémarrage de la base, la requête suivante passe (essayé). Base arrêtée, l'API répond 503 avec
  `Retry-After` et non 500. `/readyz` interroge la base et le niveau du schéma (200 ou 503, un état sans détail) ;
  `/healthz` reste le signe de vie et répond 200 même base arrêtée. Non essayé : une bascule vers un réplica sur le
  réseau, un hôte qui disparaît sans fermer ses connexions.
- **États gardés dans la mémoire d'un processus**, à faible effet : jetons de déconnexion SSO déjà vus, délai de
  24 h du rejeu des saisies de portail, verrou du relevé du parc, état de confirmation de l'export syslog.
- **À la charge de l'exploitant, sans outil du kit** : archivage continu de la base, base redondante et bascule,
  mise à jour de plusieurs instances (depuis la 0.21.0, deux migrations lancées ensemble passent l'une après
  l'autre sous un verrou, lot 4 ; la règle reste une seule version du schéma à la fois, avec un arrêt court,
  `docs/exploitation.md`), synchronisation de l'heure entre machines (les baux, les limites de débit, les sessions et les dates du journal
  se comparent à l'horloge du processus).

L'étude a été relue le jour même (ADR-0048, section 13) : une base redondante ne garantit pas une perte nulle, et
aucune durée de reprise n'a été mesurée.

Le détail, les essais et leurs limites, les lots proposés : `docs/adr/0048-haute-disponibilite.md`. Ce qu'un
exploitant peut faire dès aujourd'hui pour repartir vite : `docs/guide-haute-disponibilite.md`.
