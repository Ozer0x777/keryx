# Modèle de données (v0.2)

Source de vérité : `keryx/models.py` ; évolutions uniquement par migration Alembic (ADR-0005).
Identifiants UUIDv7 (RFC 9562), dates en UTC (RFC 3339).

Toute table qui porte un `tenant_id` est bornée aux clients de la session par le filtre de l'ORM
(`keryx/portee.py`, ADR-0044), sauf `user_tenants`, la table des droits. Une table nouvelle à `tenant_id` est
filtrée d'office et s'inscrit dans `tests/test_portee_orm.py` ; les tables filles sans `tenant_id` (commentaires,
événements) restent protégées par le chargement de leur ticket.

Sous PostgreSQL, les mêmes tables et six tables filles (`comments`, `ticket_events`, `custody_events`,
`evaluations_llm`, `reglage_events`, `reglage_preuves`) portent en plus une politique de Row-Level Security
(`keryx/rls.py`, migration 0044, ADR-0045). Une table nouvelle se classe dans `keryx/rls.py` (à client, fille ou
sans politique, avec la raison) et, si elle est à client ou fille, reçoit sa politique dans sa migration :
`tests/test_rls.py` échoue sinon.

| Table | Rôle | Exigences |
|---|---|---|
| `tenants` | Client / commanditaire, compteur des références (`ACME-12`, incrément atomique), grille de gravité, contacts de notification | PDIS IV.3.8.g, IV.2.1.bb, IV.2.1.e/r/s, IV.2.3.g |
| `users` | Comptes, rôle, Argon2id, secret TOTP chiffré AES-256-GCM, codes de secours hachés, verrouillage (échecs TOTP), anti-rejeu, dernière connexion | PDIS IV.3.9, RFC 9106, RFC 6238, ADR-0006, ADR-0010 |
| `user_tenants` | Affectation utilisateur ↔ client (besoin d'en connaître) | PDIS IV.3.9.g, PRIS IV.3.d |
| `sessions` | Sessions en 2 étapes, jeton CSRF, expiration absolue et d'inactivité | RFC 6265, ASVS chap. 7 |
| `api_keys` | Clés d'ingestion Wazuh hachées, une par manager et par client | PDIS IV.3.10.e |
| `serveurs_partages` | Clés d'ingestion hachées d'un manager Wazuh qui sert plusieurs clients (migration 0054) ; ses clients sont ceux qui ont cette adresse d'API, et ceux que la clé a connus (`clients`) | PDIS IV.3.10.e, IV.3.8.g ; ADR-0056 |
| `alertes_a_attribuer` | Alertes d'un serveur partagé sans client certain : alerte brute et empreinte, raison, mise à l'écart et motif. Fermée à toute portée sauf celle du système (ORM et RLS) | PDIS IV.3.8.g, IV.2.1.aa ; ADR-0056 |
| `tickets` | Contenu minimal PDIS, criticité/gravité, verdict, TLP, MITRE + provenance, statut ISO 27035, synthèse (compromission initiale, chronologie, mode opératoire, périmètre, REX), « à approfondir » (depuis quand, par qui, note interne ; ADR-0055) | PDIS IV.2.1.w, q ; PRIS VI.5.3.e ; ISO/IEC 27035 |
| `raw_alerts` | Alertes Wazuh brutes, empreinte SHA-256, identifiant Wazuh et manager d'origine (idempotence) | PDIS IV.2.1.aa, IV.2.2.s |
| `comments` | Commentaires internes ou visibles client | PDIS IV.2.3.l |
| `ticket_events` | Registre horodaté des actions du ticket (dont versions précédentes de la description) | PRIS VI.5.3.d |
| `notifications` | Registre des notifications (référence seule) et boîte d'envoi : statut (`en_attente`, `en_cours`, `envoye`, `echec`, `non_envoye_smtp_absent`, `sans_destinataire`, `canal_inactif`, `attente_portail`), nombre de prises (`attempts`), date de la prise en cours (`pris_at`) | PDIS IV.2.3.a, b, g, h, j ; ADR-0009, ADR-0041 |
| `saisies_rejouees` | Console : saisies d'un portail déjà rejouées (clé primaire client et identifiant de la saisie), réponse rendue, pièce créée ; empêche un second rejeu | PDIS IV.2.3.l ; ADR-0037, ADR-0041 |
| `mitre_mappings` | Table de correspondance règle/groupe → technique, commune à tous les clients : écrite par l'Admin ou par un manager affecté à tous les clients | Décision projet ; PDIS IV.3.8.g, PRIS IV.3.d (ADR-0041) |
| `attachments` | Fichiers, images et preuves externes : SHA-256, registre de collecte, statut antivirus, cycle de vie, visibilité client | PRIS VI.5.3.c, VI.2.4 ; ISO/IEC 27037 ; ADR-0008 |
| `custody_events` | Chaîne de possession (dépôt, téléchargement + motif, restitution, destruction, recherche VirusTotal de l'empreinte) | ISO/IEC 27037 ; RFC 3227 |
| `hash_lookups` | Recherches d'empreinte sur VirusTotal d'un ticket : empreinte et son type, type et identifiant de la source (pièce, preuve externe, alerte, saisie), statut (trouvé, inconnu), résumé JSON borné, auteur, date UTC. Interne : jamais montré au client ; supprimé avec le ticket | PRIS VI.5.3.d ; PDIS IV.3.8.g ; ADR-0022 |
| `audit_log` | Journal d'audit en ajout seul, séquence continue, scellement HMAC | PDIS IV.3.9.c ; ISO 27002 8.15 ; ADR-0007 |
| `audit_controles` | Points de contrôle automatiques du journal d'audit : numéro et sceau de l'entrée `audit.point_controle`, sceau de tête, date, vérification, écriture au fichier externe, jeton d'horodatage. L'état du dernier contrôle est dans `system_settings` (clé `audit.controle`) | PDIS IV.3.9.c ; RFC 3161 ; ADR-0007 (complément du 23/12/2026 sur les points de contrôle automatiques) |
| `audit_export` | Curseur de l'export syslog du journal d'audit : dernier numéro remis au récepteur, par journal exporté (console, chaque portail), et état de l'envoi | PDIS IV.3.9.c ; ADR-0007 (complément du 23/12/2026) |
| `taches_fond` | Tâches de fond : une ligne par tâche du registre. Bail (jeton du passage, processus qui le tient, échéance, nombre de reprises d'un bail expiré) et état du dernier passage (début, fin, durée, dernier succès, nom de la dernière erreur, nombre de passages et d'échecs) | PDIS IV.3.8.d, IV.5.1.e ; ADR-0043 |
| `taches_demandes` | Mode worker : action que l'API confie au worker (synchronisation immédiate d'un portail, message d'essai d'un canal), avec ses paramètres (des identifiants), son état et son résultat ; lignes supprimées après un jour | PDIS IV.3.8.d ; ADR-0043 |
| `ticket_links` | Liens parent / lié / doublon entre tickets d'un même client | ISO/IEC 27035 (regroupement d'incidents) ; ADR-0012 |
| `contextes_client` | Contexte d'un client en Markdown, une ligne par version, jamais modifiée (migration 0050) | Interne au SOC, politique RLS par client ; PDIS IV.3.8.g (ADR-0053) |
| `templates` | Modèles de commentaire et de synthèse (communs ou par client) ; un modèle commun n'est écrit que par un manager affecté à tous les clients | Confort d'analyste ; HTML assaini comme tout contenu ; PDIS IV.3.8.g, PRIS IV.3.d (ADR-0041) |
| `inbox` | Notifications dans l'interface : référence et nature de l'événement, sans détail ; lecture et suppression par leur destinataire (`read_at`, `supprimee_at`, migration 0051, ADR-0054) | PDIS IV.2.3.g (par analogie, pas de détail) ; ADR-0012 |
| `saved_filters` | Filtres de liste enregistrés par utilisateur | Confort d'analyste |
| `crisis_entries` | Registre de crise : décisions, plan d'action, synthèse de crise | PRIS VI.5.5.1 ; ADR-0013 |
| `mitre_techniques` | Référentiel ATT&CK importé (STIX 2.1) : nom et tactiques | MITRE ATT&CK ; ADR-0014 |
Table `system_settings` (migration 0016 : réglages globaux modifiables par l'Admin, dont la rétention par défaut). Migration 0017 (contexte Wazuh, ADR-0021) : `tenants.wazuh_dashboard_url` (modèle d'URL de l'alerte ; `tenants.wazuh_recherche_url`, migration 0049, ADR-0052 : modèle d'URL d'une recherche de valeur), `tenants.wazuh_indexer_url`, `tenants.wazuh_index_pattern`, `tenants.wazuh_indexer_user` et `tenants.wazuh_indexer_password` (chiffrés AES-256-GCM, contexte propre au client et au champ, jamais renvoyés par l'API), `tenants.wazuh_tls_verify`, `tenants.wazuh_ca_pem`. Toutes vides par défaut : fonction masquée. Aucune table nouvelle : un jeu de contexte lu n'est pas stocké ; s'il est conservé, c'est une ligne de `attachments` (`kind` « fichier », `content_type` « application/json », `visible_client` faux) avec sa chaîne de possession dans `custody_events`. Migration 0018 (recherche VirusTotal, ADR-0022) : `users.vt_api_key` (clé d'API VirusTotal de l'utilisateur, chiffrée AES-256-GCM, contexte « vt_api_key:<id du compte> », jamais renvoyée par l'API, vide par défaut) et la table `hash_lookups` ci-dessus (`ticket_id` avec suppression en cascade, `tenant_id`, `hash`, `hash_type`, `source_type`, `source_id`, `status`, `summary`, `actor`, `created_at`). Un échec de recherche n'y écrit rien. Colonnes ajoutées : `tenants.retention_months`, `tenants.sla`, `api_keys.last_used_at`, `users.notif_prefs`, `tickets.crisis`, `tickets.crisis_started_at`, `notifications.attempts`.

Migration 0046 (alertes de Wazuh 5, ADR-0047) : identifiants de règle portés à 64 caractères (`tickets.rule_id`, `regles_client.rule_id`, `alertes_ecartees.rule_id`, `mitre_mappings.rule_id`) ; `tickets.rule_niveau` (niveau d'origine en texte : « 10 », « high ») et `tickets.format_alerte` (« 4 » ou « 5 ») ; `regles_client.niveau_texte`, `espace`, `cm_id` ; `tenants.wazuh_version_forcee` (choix du manager d'équipe), `wazuh_format_vu` (format de la dernière alerte), `wazuh5_ingestion`, `wazuh5_curseur`, `wazuh5_reprise`, `wazuh5_lu_at`, `wazuh5_erreur` (lecture des findings : activation, curseur, position de reprise, dernière lecture, dernier échec) et `importance_equipements` (importance par nom d'agent). Aucune table nouvelle.

Migration 0047 (rattrapage des alertes de Wazuh 4.x, ADR-0049) : `raw_alerts.origine` et `alertes_ecartees.origine` (manager qui a écrit une alerte 4.x : nom, cluster, nœud ; avec l'identifiant Wazuh, la clé de dédoublonnage ; vide pour les lignes antérieures, les findings de Wazuh 5 et les alertes sans nom de manager, qui se comparent sur l'identifiant seul) ; `tenants.rattrapage_actif` (vrai par défaut, coupé par un Admin), `rattrapage_depuis` (date avant laquelle rien n'est relu), `rattrapage_curseur`, `rattrapage_reprise`, `rattrapage_lu_at`, `rattrapage_erreur` (mêmes rôles que les colonnes `wazuh5_*`), `rattrapage_compteurs` (alertes rattrapées par heure, 25 dernières heures) et `rattrapage_total`. Aucune table nouvelle.

Migration 0057 (registre des instances, ADR-0048 section 27) : `instances` (machine, rôle, dernier signe de vie, empreintes) ; `system_settings.cle_maitresse` : empreinte de la clé maîtresse, pour refuser une instance qui en a une autre.

Migration 0058 (ADR-0056, complément du 02/01/2027) : `tenants.wazuh_api_conflit`, autre client relevé sur le même manager Wazuh sous une autre adresse, et `tenants.wazuh_api_preuves`, empreintes des agents vus au constat ; vides en temps normal.

Migration 0056 (états partagés entre instances, ADR-0048 section 25) : `reperes_instance` (usage, clé, date) : jetons de déconnexion déjà reçus, sous forme d'empreinte, et premier report d'une saisie de portail. Aucun contenu. `tenants.limitation_instance` : l'alerte refusée l'a été par le budget de l'instance.

Migration 0055 (quota de pièces, ADR-0048 section 23) : `tenants.pieces_max_mo`, volume des pièces gardées en Mo, vide = valeur de l'instance.

Migration 0052 (débit d'ingestion par client, ADR-0048 section 20) : `tenants.ingestion_limite` (alertes par minute, vide = valeur de l'instance), `tenants.limitation_depuis`, `limitation_at` et `limitation_annoncee_at` (limitation en cours, dernier refus, dernière annonce à l'équipe).
