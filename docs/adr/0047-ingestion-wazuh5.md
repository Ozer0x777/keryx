# ADR-0047 : Recevoir les alertes de Wazuh 5 en gardant Wazuh 4

- **Complément du 24/12/2026** : le mécanisme de lecture (curseur, fenêtre, reprise, cloisonnement) est devenu un
  moteur commun, `keryx/lecture_indexeur.py`, qui sert aussi au rattrapage des alertes de Wazuh 4.x (ADR-0049). Le
  comportement décrit ici ne change pas.
- **Statut** : accepté le 23/12/2026 (décisions du mainteneur A à F du même jour, sur la base de
  `docs/memo-wazuh5.md`). Codé le 23/12/2026. Essayé le même jour sur un Wazuh 5.0.0 jetable (indexeur avec son moteur
  de détection et manager), voir « Essais ». Complète les ADR-0003 (importance), 0021 et 0031 (indexeur), 0030 (parc),
  0032 (battement de cœur), 0040 (catalogue des règles) et 0043 (tâches de fond).
- **Contexte** : Wazuh 5.0.0 déplace la détection du manager vers l'indexeur. Le bloc `<integration>` qui poussait
  les alertes vers Keryx n'existe plus ; les alertes deviennent des « findings » au Wazuh Common Schema, écrits dans
  l'indexeur ; l'identifiant de règle est un UUID, le niveau un mot (`informational`, `low`, `medium`, `high`,
  `critical`) ; les labels d'agent, l'agent `000` et le champ `node_name` de l'API disparaissent. En l'état, Keryx
  ne recevait plus rien d'un client passé en Wazuh 5. Les managers des clients sont en 4.14 et basculeront un par un :
  les deux versions doivent fonctionner en même temps, sans réglage à refaire côté 4.x.
- **Décision** :
  1. **Une seule lecture pour les deux formats** (`keryx/alerte_wazuh.py`). Le module traduit une alerte 4.x ou un
     finding 5.x en une structure interne unique (`Alerte`), seule lue par l'ingestion, l'enrichissement MITRE,
     l'astreinte et le corps du ticket ; les éléments relevés et l'analyse par le modèle local lisent le document
     sans son enveloppe. **Le format de l'alerte fait foi** : un document qui porte `wazuh.rule` est un finding,
     sinon c'est une alerte 4.x. Aucun réglage, y compris pendant la bascule d'un client. L'alerte brute est
     conservée telle qu'elle a été reçue ; pour un finding lu dans l'indexeur, c'est le résultat de recherche
     (`_index`, `_id`, `_source`), dont `_id` est l'identifiant du finding (un finding n'a pas de champ
     d'identifiant).
  2. **Deux échelles de niveau** (décision B). Wazuh 5 : `critical` donne Critique, `high` Moyenne, `medium` Faible ;
     `low` et `informational` n'ouvrent pas de ticket. Le seuil d'entrée se règle (`KERYX_MIN_NIVEAU_WAZUH5`,
     `medium` par défaut) ; un niveau admis sous `medium` donne Faible. Les règles importantes de niveau `high` se
     relèvent en Élevée par la criticité imposée par règle, qui existe déjà. Le niveau d'origine est gardé en texte
     sur le ticket (`rule_niveau` : « 10 », « high ») et affiché tel quel ; `rule_level` garde un nombre, pour les
     tris et les rapports : en Wazuh 5, le bas de la bande de la correspondance officielle (1, 4, 7, 10, 14). Le
     ticket retient aussi le format de son alerte (`format_alerte`).
  3. **Pas d'élévation automatique par le nombre d'occurrences** (décision D). Le regroupement des alertes d'une même
     règle et d'un même agent reste celui de Keryx (compteur d'occurrences), sans effet sur la criticité.
  4. **Keryx lit lui-même les findings** (décision A, `keryx/wazuh_findings.py`). Tâche de fond `findings-wazuh5`
     du registre (ADR-0043 : un seul processus à la fois, par bail ; jamais sur un portail), toutes les
     `KERYX_WAZUH5_POLL_S` secondes (60 par défaut, 0 : coupée). Pour chaque client dont un Admin a activé la lecture,
     elle interroge `wazuh-findings-v5-*` dans l'indexeur du client, avec le compte de lecture déjà réglé pour le
     contexte Wazuh (ADR-0021 : adresse contrôlée, TLS, aucune redirection suivie, réponse bornée), et passe chaque
     finding à l'ingestion ordinaire. Le webhook du tableau de bord n'est pas retenu.
     - **Curseur par client, en base** : la date du finding le plus récent traité. Chaque passage relit depuis le
       curseur moins une fenêtre (`KERYX_WAZUH5_FENETRE_S`, 900 s par défaut) : la date d'un finding est celle de son
       événement, et il est écrit une à deux minutes plus tard (constaté) ; un journal peut aussi arriver en retard.
     - **Dédoublonnage sur l'identifiant du finding**, celui des alertes brutes et des alertes écartées : un finding
       relu n'ouvre ni ticket ni occurrence.
     - **Rien n'est perdu pendant une panne** de Keryx ou de l'indexeur : le curseur n'avance que sur ce qui a été
       traité ; à la reprise, tout ce qui a été écrit depuis est lu, par pages triées (date puis identifiant,
       `search_after`). Un passage coupé (arrêt, panne, plafond `KERYX_WAZUH5_MAX_PAR_PASSAGE`) reprend à la position
       exacte, gardée en base après chaque finding.
     - **Rien n'est ignoré en silence** : un finding que Keryx ne sait pas lire est compté et inscrit au journal
       d'audit (`wazuh5.finding_rejete`) ; un finding qui fait échouer l'ingestion arrête le passage, est réessayé,
       puis abandonné au troisième échec avec une trace (`wazuh5.finding_abandonne`) pour ne pas bloquer les
       suivants. Un échec de lecture est gardé sur le client, montré à l'Admin et au manager d'équipe, et inscrit au
       journal à chaque changement d'état (`wazuh5.lecture_echec`, `wazuh5.lecture_retablie`), pas à chaque passage.
     - **Activation par l'Admin**, client par client (`PATCH /api/v1/admin/clients/{key}`, champ `wazuh5_ingestion`,
       tracée). La lecture commence à l'activation, fenêtre comprise. Elle ne dépend pas de la version détectée :
       pendant une bascule, les alertes 4.x continuent d'arriver par la clé d'API et les findings sont lus en même
       temps.
  5. **Cloisonnement** [PDIS IV.3.8.g]. Un finding lu par la connexion d'un client n'est rattaché qu'à ce client.
     - Quand un autre client de Keryx peut lire les mêmes index, la lecture est **refusée** tant que chacun n'a pas
       sa source, du même type et de nom différent (règle de l'ADR-0031, étendue aux index de Wazuh 5, de nom fixe).
     - La source d'un client borne la requête, puis **chaque finding reçu est revérifié** : un finding hors source,
       même renvoyé par un indexeur défaillant, est écarté, compté et tracé (`wazuh5.findings_hors_source`).
     - En Wazuh 5 la source est `cluster:<nom>` (champ `wazuh.cluster.name`) ou, nouveau, `groupe:<nom>` (champ
       `wazuh.agent.groups`). Le groupe est le choix pour un manager partagé entre clients : c'est déjà lui qui borne
       le parc (ADR-0030), et il est porté par chaque finding et chaque événement. Le cluster est le choix pour un
       manager par client. Un finding dont l'agent porte aussi le groupe d'un autre client n'est rattaché à aucun des
       deux, comme pour le parc. Le groupe `default` est refusé. Une source `manager:<nom>` ne borne rien en Wazuh 5
       (le nom du nœud n'est unique que dans son cluster) : la lecture est refusée avec ce type.
     - Le compte de lecture reste celui de l'indexeur du client. Recommandé : un compte limité à la lecture de
       `wazuh-findings-v5-*` et `wazuh-events-v5-*` et, sur un indexeur partagé, une sécurité au niveau du document
       sur `wazuh.agent.groups` (essayé). Le contrôle de Keryx ne dépend pas de cette restriction.
  6. **Version de Wazuh d'un client** (`wazuh_context.version_wazuh`), pour ce qui ne reçoit pas d'alerte
     (générateur de règles, index et champs du parc, contrôle des réglages) : le choix « Wazuh 4 / Wazuh 5 » du
     manager d'équipe dans la Politique prime ; sinon la version lue sur l'API du manager par le relevé du parc ;
     sinon le format de la dernière alerte reçue ; sinon 4.
  7. **Contexte et parc selon la version.** Le contexte d'un ticket né d'un finding lit `wazuh-events-v5-*`
     (champs `wazuh.agent.id`, `@timestamp`), borné à l'agent et à la source ; l'événement d'origine du finding
     (`event.doc_id`) est montré à part. Un ticket ancien lit toujours le motif d'index 4.x du client : les anciens
     index restent consultables. Le parc ne demande plus `node_name` à un manager 5 (refus 400, erreur 1724,
     constaté) ; si la version n'a pas pu être lue, la demande est refaite sans ce champ. Le dernier événement par
     agent se lit dans `wazuh-events-v5-*`.
  8. **Importance des équipements tenue dans Keryx** (décision C). Le manager d'équipe la règle sur la fiche de
     l'agent, dans le parc, par client (`PUT /api/v1/parc/{client}/agents/{agent_id}/importance`, tracée :
     `parc.importance`). Ordre retenu à la création d'un ticket : **la fiche**, sinon **le label d'agent Wazuh 4.x**
     `importance` porté par l'alerte (ADR-0003), sinon **standard**. La fiche prime parce qu'elle est réglée avec le
     client, tracée, et indépendante de la version de Wazuh. Elle est tenue par **nom d'agent** : les numéros
     d'agent sont redistribués quand un client change de manager, ce que fait une bascule vers Wazuh 5. Elle vaut
     pour les tickets suivants ; les tickets existants ne changent pas (leur gravité a pu être qualifiée).
  9. **Clé du catalogue des règles** (décision E) : l'identifiant de règle tel qu'il arrive dans l'alerte
     (`wazuh.rule.id`), 64 caractères au plus (migration `0046`). La criticité imposée par règle et la table MITRE
     portent sur cette clé. Le catalogue garde en plus l'identifiant Content Manager de la règle (`cm_id`) : le même
     pour une règle standard ; pour une règle personnalisée promue, celui que l'indexeur donne pour sa copie dans
     Security Analytics (`.opensearch-sap-custom-rules-config`, `rule.document.id`), lu quand le compte en a le
     droit. Le réglage des règles (ADR-0040, lot 9) fait déjà cette correspondance de son côté.
  10. **Battement de cœur en Wazuh 5.** Il n'y a plus d'agent `000` ni de règle XML : la ligne de journal du manager
      ne produit plus d'alerte. Retenu : à chaque passage complet de la lecture des findings, si le battement du
      client est activé, Keryx cherche dans `wazuh-events-v5-*` un événement de la source du client écrit depuis
      moins que la période du battement ; s'il y en a un, le battement est noté (source « indexeur:<adresse> »). La
      « chaîne muette » (ADR-0032) se déclenche donc quand Keryx ne lit plus l'indexeur ou quand plus aucun événement
      du client n'y est écrit pendant le délai réglé : agents, manager, indexeur et lecture par Keryx sont couverts,
      sans rien installer chez le client. Écarté : une règle Sigma personnalisée sur une ligne périodique, par
      client (une règle de plus à créer, promouvoir et tenir dans chaque indexeur, un niveau sous le seuil d'entrée
      à traiter à part) ; l'état du manager par son API (il ne prouve rien de l'indexeur). Le battement 4.x est
      inchangé.
- **Corrélation** : Wazuh 5 n'a plus de corrélation dans les règles (`frequency`, `if_matched_sid`). Une force brute
  n'est plus une alerte de niveau élevé mais une série de findings, souvent `low`, donc sous le seuil d'entrée.
  **Keryx n'invente pas de corrélation** (décision D). Ce que l'équipe peut faire : imposer la criticité d'une règle
  précise (Politique) ; abaisser le seuil d'entrée de l'instance (`KERYX_MIN_NIVEAU_WAZUH5=low`), au prix de tickets
  Faible en plus, regroupés par règle et par agent ; écrire dans Wazuh une règle qui agrège, si Wazuh 5 en offre une.
  Ce dernier point n'est pas établi : l'indexeur 5.0.0 porte un index `.opensearch-sap-correlation-alerts`
  (corrélation de Security Analytics), mais ni une règle Sigma d'agrégation ni cette corrélation n'ont été essayées.
- **Exigences** (relues dans `docs/conformite/couverture-pdis.md` le 23/12/2026) : PDIS IV.2.1.w (contenu du ticket
  repris de l'alerte), IV.2.1.aa (contexte conservé avec le ticket : le finding brut, avec son empreinte), IV.2.1.bb
  (registre par client), IV.2.1.q, r (qualification selon une échelle établie avec le client : l'importance de
  l'équipement entre dans la grille de gravité), IV.3.8.g (cloisonnement entre clients), IV.3.9.c (journalisation
  des actions), IV.2.2.r (perte de communication, à laquelle répond le battement ; l'ADR-0032 cite aussi IV.3.1.b,
  qui n'a pas été relue ici). ISO/IEC 27035 (détection et signalement) : texte non consulté.
- **Essais** (23/12/2026, conteneurs jetables `wazuh/wazuh-indexer:5.0.0` et `wazuh/wazuh-manager:5.0.0`, supprimés
  ensuite ; événements écrits à la main dans `wazuh-events-v5-*`, findings produits par les détecteurs de l'indexeur) :
  - les findings sont dans des flux de données `wazuh-findings-v5-<catégorie>`, les événements dans
    `wazuh-events-v5-<catégorie>` ; un événement sans `wazuh.integration.category` valide ne produit pas de finding ;
  - un finding est l'événement, plus `wazuh.rule` (`id`, `level`, `title`, `tags`, `mitre`, `compliance`) et
    `event.doc_id` ; il n'a pas de champ d'identifiant ; son `@timestamp` est celui de l'événement ;
  - les détecteurs passent toutes les une à deux minutes : un finding a paru au plus 110 s après son événement ;
  - le tri par `@timestamp` puis `_id` et la reprise par `search_after` fonctionnent ; un `format` dans le tri est
    refusé (400) ;
  - le code de Keryx a lu de vrais findings de bout en bout (réglage par l'Admin, tickets, criticités, second
    passage sans doublon, contexte d'un ticket dans `wazuh-events-v5-*`) avec un compte restreint à la lecture de
    `wazuh-findings-v5-*` et `wazuh-events-v5-*`, puis avec un compte limité au groupe du client par une sécurité au
    niveau du document ; ce second compte, réglé sur la source d'un autre groupe, ne lit rien ;
  - manager 5.0.0 : `GET /` rend `api_version` « 5.0.0 » ; `GET /agents` avec `node_name` rend 400, erreur 1724
    (« Not a valid select field ») ; sans ce champ, 200 ; aucun agent `000` dans la liste. Le relevé de Keryx y
    réussit.
  - `tests/test_wazuh5_reel_findings.py` rejoue ces essais (variables `KERYX_TEST_WAZUH5*`).
- **Limites** :
  - **non essayé** : des findings produits par de vrais agents (les événements de l'essai ont été écrits à la main),
    le volume, un indexeur en grappe, le finding d'une règle personnalisée lu par la tâche, l'adresse d'un finding
    dans le tableau de bord (le modèle d'URL du client reçoit l'identifiant du finding et le motif
    `wazuh-findings-v5-*`), le battement sur un parc réel ;
  - un journal arrivé avec plus de retard que la fenêtre n'est pas lu : la fenêtre se règle jusqu'à 24 h ;
  - le battement ne prouve pas que les détecteurs de l'indexeur tournent : des événements arrivent, mais aucun
    finding n'est exigé. Un parc qui n'écrit aucun événement pendant le délai réglé déclenche « chaîne muette » à
    tort : régler le délai en conséquence ;
  - le seuil d'entrée de Wazuh 5 vaut pour toute l'instance, comme celui de la 4.x ;
  - un finding dont la réponse dépasse 8 Mio est lu sans ses champs volumineux (marqué `_tronque` dans l'alerte
    brute) ;
  - l'importance tenue par nom d'agent suit un agent renommé seulement si la fiche est réglée de nouveau ;
  - sur un portail séparé, la fiche d'importance est copiée avec le client (projection) ; le portail ne lit aucun
    indexeur.
- **Conséquences** : migration `0046` (colonnes du client, du ticket et du catalogue ; identifiants de règle à 64
  caractères ; aucune table nouvelle, donc aucune politique de Row-Level Security à ajouter) ; quatre réglages
  (`docs/configuration.md`) ; une tâche de fond de plus ; une route de plus. Rien n'est retiré du support de la 4.x.
- **Tests** : `tests/test_wazuh5_findings.py` (normalisation, niveaux, lecture, panne, reprise, cloisonnement par
  groupe et par cluster, battement, importance, version, contexte), `tests/test_reglages_wazuh5.py` (parc sur un
  manager 5), `tests/test_fuzz.py` et `fuzz/fuzz_alerte_wazuh.py` (findings), `tests/test_migrations.py`,
  `tests/test_cloisonnement_matrice.py` (route d'importance), `tests/test_wazuh5_reel_findings.py` (facultatif, vrai
  Wazuh 5), `e2e/scenarios/99-wazuh5.mjs`. Faux Wazuh : `tests/fake_indexer.py` (findings, événements, tri et
  reprise comme le vrai indexeur), `tests/fake_wazuh_api.py` (manager 5).
