# Couverture du référentiel PDIS par Keryx

État au 01/12/2026 (portail séparé par client : ADR-0027, ADR-0037) ; première version le 26/11/2026. Sources lues en entier : le référentiel « Prestataires de détection des incidents
de sécurité » v2.0 du 21/12/2017, et la trame d'évaluation PDIS v1.1 du 17/03/2025, qui intègre l'addendum
n°42/ANSSI/SDE/NP (options A et B). Ces documents ne sont pas dans le dépôt ; le texte du référentiel fait foi, les
résumés ci-dessous ne le remplacent pas.

## Ce que l'on évalue ici

La qualification porte sur un **prestataire** : son organisation, son personnel, ses locaux, son infrastructure, ses
contrats, et les outils qu'il exploite. Keryx n'est qu'un de ces outils : l'outil de gestion des tickets d'incident
(zone d'analyse), l'émission des notifications (par un relais de la zone de notification) et, en mode tout-en-un, le
portail des clients. La collecte, le stockage et l'indexation des évènements, et les règles de détection, sont dans
Wazuh. Le reste relève de l'infrastructure et de l'organisation du prestataire.

Statuts :

- **Couvert** : Keryx fournit ce que l'évaluateur vérifiera, preuve indiquée ;
- **Partiel** : Keryx fournit une partie ; le manque est décrit ;
- **Écart** : Keryx devrait le fournir et ne le fait pas : correction listée en fin de document ;
- **Wazuh**, **Infrastructure**, **Organisation** : hors du logiciel Keryx, à la charge du prestataire.

## Exigences où Keryx intervient

| Exigence | Ce que l'évaluateur vérifie (résumé) | Statut | Preuve, ou manque |
|---|---|---|---|
| IV.1.g | Consentement du client avant toute communication d'informations | Couvert | Recherche VirusTotal refusée tant que le manager n'a pas enregistré l'accord du client (« Politique des clients »), `test_virustotal.py` |
| IV.2.1.b, c | Catégories d'incidents redoutés ; recommandé : ETSI GS ISI | Partiel | Classification ETSI GS ISI sur le ticket (`routes_isi.py`) ; la liste des incidents redoutés est un document du prestataire |
| IV.2.1.g à p | Règles de détection : marquage, liste versionnée, bulletin mensuel, registre des ajouts | Partiel | Catalogue des règles par client tenu par l'ingestion, avec indicateurs par règle (`routes_regles.py`, ADR-0040, `test_regles.py`) ; le marquage (h), les dates d'introduction et de retrait (i) et le bulletin d'état (j) viennent avec les lots suivants de l'ADR-0040 ; l'écriture des règles reste dans Wazuh |
| IV.2.1.q, r | Qualification (véracité, gravité) selon une échelle établie avec le client | Couvert | Verdict, dommages et importance, grille de gravité par client (`severity.py`), gravité proposée (ADR-0028) |
| IV.2.1.s | Recommandé : échelle de gravité de l'annexe C d'ISO/IEC 27035 | Partiel | Échelle à quatre niveaux propre à Keryx, réglable par client ; non alignée mot pour mot sur l'annexe C |
| IV.2.1.t, u | Recherche en sources ouvertes : méthode, marquage, prudence | Partiel | Recherches VirusTotal tracées au journal d'audit ; le marquage des règles n'est pas consulté ; la requête part du serveur (voir IV.3.10.a) |
| IV.2.1.w | Contenu minimal du ticket | Couvert | Création et registre des actions, date de détection, description, niveau de classification (Non protégé, Diffusion Restreinte), gravité, impact, risque induit, identifiant et version de la règle (celle de l'alerte, sinon le jeu de règles déclaré), équipement source, collecteur, identifiants des évènements ; `test_contenu_ticket.py` |
| IV.2.1.x, y | Format des tickets défini avec le client ; recommandé : ETSI GS ISI | Partiel | Export IODEF (RFC 7970) ; classification ETSI GS ISI ; format à fixer dans la convention |
| IV.2.1.z | Outil de gestion des tickets dans la zone d'analyse | Couvert | Keryx |
| IV.2.1.aa | Contexte stocké avec le ticket, quel que soit son état | Couvert | Alertes brutes avec empreinte, pièces, synthèse, retour d'expérience ; conservés toute la prestation par défaut (IV.5.3.6) |
| IV.2.1.bb | Registre centralisé et chronologique par client | Couvert | `GET /api/v1/registre` (CSV), `test_reports.py` |
| IV.2.1.cc | Capacité de stockage des tickets suivie | Couvert | Taille de la base et remplissage du disque des pièces dans le pilotage ; stockage objet : suivi par son outil |
| IV.2.1.dd, ee | Analyse a posteriori, recherche d'indicateurs sur 6 mois | Wazuh | Indexeur Wazuh ; Keryx lit le contexte d'un agent (ADR-0021), il ne cherche pas dans tout l'historique |
| IV.2.2 (sauf r, s) | Stratégie et capacité de collecte, collecteurs, indexation | Wazuh | |
| IV.2.2.r | Le collecteur détecte une perte de communication | Partiel | Battement de cœur de la chaîne (ADR-0032) : complément de bout en bout, la détection au collecteur reste à Wazuh |
| IV.2.2.s | Chaque évènement associé à son collecteur | Wazuh | Keryx conserve `manager.name` dans l'alerte brute |
| IV.2.3.a, b | Canal de notification et canal sécurisé ; deux moyens de notification, le secondaire testé tous les six mois | Couvert | Courriel aux contacts ; moyen secondaire (canal déclaré par l'Admin, par exemple un service de SMS) quand le courriel échoue ; essai tracé, alerte au-delà de six mois ; `test_strategie_notification.py`. Une notification interrompue par un arrêt est reprise (boîte d'envoi, ADR-0041), `test_boite_envoi.py` |
| IV.2.3.c à f | Stratégie de notification : incidents à notifier, délai, personnes selon la gravité | Partiel | Criticité minimale par contact ; la stratégie elle-même (délais, revue en comité) est un document du prestataire |
| IV.2.3.g (option A) | La notification ne contient que le numéro du ticket | Couvert | Objet et corps : référence et lien authentifié (`notify.message_for`), `test_notifications.py` |
| IV.2.3.h, j | Registre centralisé et chronologique des notifications par client | Couvert | Registre des notifications par client (date, mode, destinataire, objet, statut, tentatives, code de réponse), JSON et CSV (« Rapports ») ; une ligne ne reste pas « en attente » après un arrêt : elle est reprise, puis finit envoyée ou en échec (ADR-0041) |
| IV.2.3.i | Remonter d'une notification au ticket et à son contexte | Couvert | Référence du ticket dans chaque ligne du registre |
| IV.2.3.k | Capacité de stockage des notifications | Couvert | Conservées sans purge ; taille de la base dans le pilotage |
| IV.2.3.l | Portail : voir les tickets et leur statut, suivre et modifier leur état, voir les actions ; récupérer le contexte, déposer des informations | Couvert | État du ticket côté client et demande de clôture ou de réouverture, actions demandées au client, pièces, commentaires ; `test_suivi_client.py`, `99-suivi-client.mjs`. Portail séparé : une saisie présentée deux fois à la console n'est appliquée qu'une fois (ADR-0041), `test_portail_rejeu.py` |
| IV.3.6 | Plan de sauvegarde et de restauration testé | Partiel | Sauvegarde chiffrée et restauration vérifiée (`keryx backup`, `keryx restore`) ; dans le kit : archive chaque heure, copie relue sur une autre machine, archivage continu en option, exercice mesuré (`exercice-archivage.sh`), plan de reprise (`docs/reprise-autre-site.md`) ; dispositif dédié en zone d'administration (IV.3.6.c) et exercice annuel : organisation |
| IV.3.7.k | Analyses utilisant Internet faites hors du SI du service | Couvert | Keryx n'envoie jamais de fichier à un service en ligne (VirusTotal : empreintes seulement) |
| IV.3.8.g | Cloisonnement entre clients, au minimum logique | Couvert | Contrôle d'accès par client sur chaque requête et chaque export ; toute route déclarée avec sa portée et rejouée entre deux clients par un compte de chaque rôle (`test_cloisonnement_matrice.py`) ; objets communs à tous les clients écrits seulement par qui couvre tous les clients (ADR-0041, `test_objets_communs.py`) ; défense complémentaire sous les routes : portée de session et filtre de l'ORM, qui borne toute requête aux clients du compte et lève une erreur si la portée n'est pas déclarée (ADR-0044, `test_portee_orm.py`, `test_portee_mutation.py`) ; sous PostgreSQL, Row-Level Security activée et forcée sur les tables à client et leurs tables filles, qui couvre le SQL brut, avec un rôle applicatif sans droit sur le schéma ni sur les politiques (ADR-0045, proposé, `test_rls.py` ; la portée est annoncée par l'application : défense contre l'erreur de programmation, pas contre l'exécution de SQL arbitraire) ; tests de cloisonnement par fonction (`test_access.py`, `test_wazuh_context.py`, ADR-0031) |
| IV.3.9.c | Journalisation des accès et actions | Couvert (journal en base) ; copie externe avec rattrapage, sans accusé de réception | Journal d'audit chaîné et scellé (connexions, échecs, verrouillages, déconnexions, actions). Contrôle automatique (24 h par défaut) : vérification de la chaîne depuis le dernier point vérifié, complète tous les 7 jours, rupture signalée avec le numéro de la première entrée en défaut (entrée d'audit, « État du système », bandeau de l'administration), puis point de contrôle conservé en base, exporté en syslog et, en option, écrit dans un fichier d'un répertoire monté et horodaté RFC 3161 (ADR-0007, complément du 23/12/2026 sur les points de contrôle automatiques). `verify-audit` et point de contrôle manuel restent disponibles. Limites : pas de notification de l'Admin ; sans export syslog, fichier externe ni horodatage, les points ne sortent pas de la base et doivent être archivés à la main. Export syslog RFC 5424 par un exportateur à curseur : toutes les entrées (API, ligne de commande, tâches de fond, journaux rapatriés des portails), dans l'ordre, avec rattrapage après une panne ; retard, dernier envoi et dernière erreur dans « État du système ». Limites : syslog n'accuse pas réception (RFC 5424 §8.5), l'historique antérieur à la mise à jour n'est pas renvoyé, la réception par un manager Wazuh réel n'a pas été essayée ; le point de contrôle sorti de Keryx reste la parade à la troncature (ADR-0007, compléments du 23/12/2026). Flux bloqués : infrastructure |
| IV.3.9.d | Annuaire des administrateurs et opérateurs, populations séparées | Partiel | Rôles distincts dans Keryx, realm Keycloak `soc` ; séparation stricte dans l'annuaire : infrastructure |
| IV.3.9.e, g, h | Comptes d'administration dédiés ; moindre privilège ; opérateurs sans droits d'administration | Couvert | Le rôle Admin ne lit aucun ticket ; analyste et manager sans droit d'administration ; accès par client (`test_admin.py`) |
| IV.3.9.k | Échanges chiffrés et authentifiés | Couvert ; export syslog selon le transport choisi | HTTPS, cookies sécurisés, connecteurs en TLS vérifié. Export syslog facultatif du journal d'audit (`KERYX_SYSLOG_HOST`, désactivé par défaut) : `KERYX_SYSLOG_TRANSPORT=tls` chiffre le flux et authentifie le récepteur (RFC 5425, TLS 1.2 au minimum, certificat et nom d'hôte vérifiés) ; `udp` (valeur par défaut, pour la compatibilité) et `tcp` partent en clair et sont à réserver à un réseau d'administration maîtrisé. Dans tous les cas les détails des entrées sont masqués par défaut (empreinte seule) et ne sortent en entier qu'en `tls` (ADR-0041 décision 1). Keryx ne présente pas de certificat client au récepteur. Conformité aux règles cryptographiques de l'ANSSI : à vérifier sur l'infrastructure |
| IV.3.9.o | Écart entre sources de temps connu | Couvert | Écart d'horloge entre manager Wazuh et Keryx affiché (ADR-0028) |
| IV.3.10.a | Seules les interconnexions listées sont permises | Partiel | VirusTotal et les webhooks d'astreinte vers un service hébergé chez un tiers ne sont pas des interconnexions permises : à laisser désactivés dans une architecture qui vise le référentiel (ils le sont par défaut) |
| IV.3.12 | Messagerie de notification dans la zone de notification | Infrastructure | Keryx envoie en SMTP chiffré vers le relais désigné |
| IV.3.13.a | Antivirus dans la zone d'échange, traitement des fichiers chiffrés ou non analysables, journal horodate, nom, empreinte | Couvert | ClamAV et quarantaine chiffrée ; archive chiffrée, endommagée ou illisible classée « non analysable » et isolée ; chaque passage journalisé (`antivirus.analyse`) ; `test_fichiers_non_analysables.py`. Portail séparé : ClamAV imposé sur chaque portail, analyse aux deux bouts, dépôt isolé transmis chiffré, dépôt supprimé du portail une fois transmis (ANSSI-PA-022 R57, ADR-0037) |
| IV.3.13.b | Une machine par client pour le portail, le stockage des incidents et des notifications | Couvert | Déploiement à portails séparés : console en zone d'analyse, un portail par client sur sa machine virtuelle, qui ne détient que la projection de son client, notifications comprises (`docs/deploiement-portail.md`, ADR-0027, ADR-0037 ; `test_projection.py`, `test_portail_synchro.py`, `97-portail-separe.mjs`). En mode tout-en-un : écart publié (`docs/deploiement-docker.md`, section 6) |
| IV.3.13.c | Annuaire dédié aux clients ; comptes nominatifs, deux facteurs ; authentification mutuelle entre machines | Couvert | Portails séparés : comptes du client et secrets sur son seul portail, la console n'en garde aucun ; second facteur obligatoire ; authentification mutuelle console et portail en TLS 1.3 avec une autorité dédiée (ADR-0037, `test_portail_synchro.py`). Tout-en-un : realm Keycloak `clients` |
| IV.3.13.e, f | Le client n'accède qu'au nécessaire, sans droit d'administration | Couvert | Rôle Client limité à ses tickets (`test_access.py`) |
| IV.3.13.g | Pare-feu applicatif devant le portail | Couvert | Coraza et l'OWASP CRS 4 dans le Caddy du kit, en blocage par défaut ; suite e2e jouée au travers en CI, attaques courantes refusées (`99-pare-feu.mjs`) ; ADR-0035. Devant chaque portail séparé : même kit, parcours du client joué au travers (`97-portail-separe.mjs`) |
| IV.3.16.f | Recherches en sources ouvertes horodatées et journalisées | Partiel | Recherches VirusTotal journalisées avec l'heure ; elles devraient partir de la zone internet, pas du serveur |
| IV.4.2.f | Recommandé : astreintes | Couvert | Astreinte et escalade (ADR-0032) |
| IV.4.3 | Comités opérationnels et stratégiques | Organisation | Rapports périodiques et pilotage de Keryx comme supports |
| IV.5.1.b | Capitalisation sur les incidents | Partiel | Retour d'expérience obligatoire pour les incidents graves, synthèse (mode opératoire, périmètre) ; le processus est un document du prestataire |
| IV.5.1.e, f, g | Indicateurs opérationnels et stratégiques minimaux | Couvert | Ceux des tickets, des notifications et du portail, disponibilité des portails séparés comprise (pilotage) ; ceux des évènements et des collecteurs relèvent de Wazuh ; voir le détail ci-dessous |
| IV.5.2.b | Restituer au client ses données sur demande | Couvert | Export d'un client en ZIP avec manifeste d'empreintes (manager, `keryx export-client`) : ce que le client voit dans l'API et sur son portail (projection client), ses alertes brutes et son journal d'audit filtré ; ni secret, ni écrit de travail de l'équipe (ADR-0039, décision 11) ; `test_restitution.py`, `test_revue5_restitution.py` |
| IV.5.2.f | Détruire les informations du client à la fin | Couvert | `keryx destroy-client` : simulation par défaut, export préalable exigé, fichiers et données supprimés, comptes Client désactivés, journal d'audit |
| IV.5.3.6 | Conservation : 6 mois pour les évènements ; toute la durée de la prestation pour les incidents, leur contexte et les notifications | Couvert | Contexte conservé toute la prestation par défaut ; la purge ne s'applique qu'aux clients pour lesquels l'Admin la choisit ; `test_ops.py` |

### Indicateurs (IV.5.1.e, f, g)

Fournis par Keryx : tickets créés et clos par période, ouverts à ce jour, ouverts par gravité, délais moyens de
qualification et de résolution, respect des échéances, délai d'acquittement par criticité (moyenne et 90e centile),
charge par analyste, disponibilité du parc d'agents, sources muettes, battement de cœur.

Ajoutés le 26/11/2026 (bloc « Indicateurs PDIS » du pilotage) : durées minimale, moyenne et maximale entre création
et clôture ; délai entre détection et notification par gravité ; par mois, créés, clos, incidents avérés, alertes
reçues, ouverts cumulés par criticité et résolution moyenne ; qualification moyenne par typologie et gravité ; 20
règles les plus déclenchées ; comptes et authentifications du portail.

Ajoutés le 27/11/2026 : taille de la base et remplissage du disque des pièces ; réussite de l'envoi des notifications
par mois (disponibilité du système d'envoi). La disponibilité du portail lui-même se mesure hors de Keryx, par une
sonde extérieure sur `/readyz` chaque minute (`docs/deploiement-docker.md`, matrice des flux, ligne 21 ; depuis la
0.21.0 cette route contrôle aussi la base, ADR-0048, lot 2).

Ajoutés le 30/11/2026 pour les portails séparés (ADR-0037) : disponibilité de chaque portail vue par la console
(part des cycles de synchronisation réussis, heure par heure), connexions réussies et échouées lues dans le journal
rapatrié de chaque portail, comptes du portail créés et désactivés par mois.

Les indicateurs d'évènements, de collecteurs et de règles relèvent de Wazuh.

## Chapitres hors du logiciel

| Chapitres | Portent sur | Statut |
|---|---|---|
| IV.1 (sauf g) | Personnalité morale, assurance, convention, devoir de conseil | Organisation |
| IV.2.1.a, d, e, f | Incidents redoutés, stratégie d'analyse, règles de classification | Organisation |
| IV.3.1 à IV.3.5 | Appréciation des risques, PSSI, homologation, territorialité, plan de contrôle, sécurité physique | Organisation, Infrastructure |
| IV.3.7 (sauf k) | Service de détection du service lui-même | Organisation, Infrastructure (Keryx peut y être supervisé : journal d'audit en syslog, toutes les entrées avec rattrapage après panne, voir IV.3.9.c) |
| IV.3.8.a à f | Zones de confiance, matrice des flux, chiffrement IP entre zones | Infrastructure (déploiement de référence : `docs/deploiement-docker.md`). Keryx fournit la séparation console et portails, des flux toujours ouverts depuis la zone d'analyse, l'authentification mutuelle des machines et la matrice des flux du portail (`docs/deploiement-portail.md`, section 6) ; IPsec agréé et filtrage restent à l'infrastructure |
| IV.3.9.a, b, f, i, j, l, m | Postes et zones d'administration, zones d'échange, serveur de temps | Infrastructure |
| IV.3.10.b à e, IV.3.11 | Filtrage qualifié, IPsec agréé, zone de mise à jour | Infrastructure |
| IV.3.14, IV.3.15, IV.3.16 (sauf f), IV.3.17 | Enclaves chez le client, zone internet, accès nomades | Infrastructure |
| IV.4.1, IV.4.2 (sauf f), IV.4.3 | Éthique, recrutement, compétences, comités | Organisation |
| IV.5.3 (sauf 6) | Convention de service | Organisation |

Les grilles « guide d'hygiène » et « II 901 » de la trame portent sur l'organisation et l'infrastructure du
prestataire ; Keryx y contribue par sa journalisation, ses comptes nominatifs à second facteur et la séparation des
rôles.

## Écarts du logiciel

Corrigés le 27/11/2026 : fichiers chiffrés ou non analysables (IV.3.13.a), capacité du stockage et envoi des
notifications (IV.2.1.cc, IV.2.3.k). Corrigés le 26/11/2026 : conservation du contexte (IV.5.3.6), contenu du ticket (IV.2.1.w), stratégie, moyen
secondaire et registre des notifications (IV.2.3), état du ticket modifiable par le client (IV.2.3.l), réversibilité
(IV.5.2.b, f), accord du client pour VirusTotal (IV.1.g), verrouillage journalisé (IV.3.9.c), indicateurs de tickets,
de notifications et du portail (IV.5.1).

Corrigés du 28/11 au 01/12/2026, dans l'ordre du découpage de l'ADR-0027 :

1. **Portail par client (IV.3.13.b, c)** : déploiement à portails séparés, une machine par client, authentification
   mutuelle console et portail (ADR-0037, `docs/deploiement-portail.md`).
2. **Pare-feu applicatif (IV.3.13.g)** : dans le kit (ADR-0035), devant Keryx et devant chaque portail séparé.
3. **Disponibilité du portail** (IV.5.1.e, g) : mesurée par la console pour chaque portail séparé.

Aucun écart du logiciel ne reste ouvert. Le mode tout-en-un, qui reste le mode par défaut, ne réalise pas le
cloisonnement en zones : la liste des exigences qu'il ne couvre pas est publiée (`docs/deploiement-docker.md`,
section 6).
