# ADR-0049 : Rattrapage des alertes de Wazuh 4.x dans l'indexeur du client

- **Statut** : accepté le 24/12/2026 (décision 4 du mainteneur, ADR-0048 section 14). Codé le 24/12/2026. Essayé le
  même jour sur un Wazuh 4.14.10 jetable (indexeur et manager), voir « Essais ». Complète les ADR-0021 et 0031
  (indexeur), 0032 (battement de cœur), 0040 (alertes écartées), 0043 (tâches de fond) et 0047 (lecture des findings
  de Wazuh 5, dont il reprend le mécanisme).
- **Contexte** : en Wazuh 4, les alertes arrivent à Keryx par le script `integrations/wazuh/custom-keryx.py`, que le
  manager lance pour chaque alerte. Cette chaîne peut en perdre sans que Keryx refuse quoi que ce soit :
  - `integratord` lance un processus par alerte et, quand le manager redémarre, reprend la lecture de `alerts.json`
    à la fin du fichier. Au-delà de son débit (10 à 15 alertes par seconde, valeur déduite), l'arriéré s'accumule et
    il est perdu au redémarrage. Établi dans le code source de Wazuh 4.14.12 pour l'ADR-0048, non essayé sur un
    manager ;
  - une panne de Keryx plus longue que la file sur disque du script (50 000 fichiers) perd des alertes, et une file
    pleine écarte les suivantes avec une simple ligne dans le journal du manager ;
  - les alertes de plus de 64 Kio n'ont été transmises à aucune intégration pendant l'essai du 27/11/2026
    (`integrations/wazuh/README.md`).

  Toutes ces alertes sont pourtant dans l'indexeur Wazuh du client (`wazuh-alerts-*`), où Filebeat les écrit depuis le
  même fichier `alerts.json`, sans passer par `integratord`.
- **Décision** : Keryx relit aussi les alertes 4.x dans l'indexeur du client et ingère celles que l'envoi n'a pas
  apportées. L'envoi par le manager reste la voie normale (il apporte l'alerte en moins d'une seconde) ; la relecture
  est un filet.
  1. **Un moteur de lecture commun** (`keryx/lecture_indexeur.py`). La lecture des findings de Wazuh 5 (ADR-0047) a
     été séparée en deux : le moteur (curseur, fenêtre relue, pages triées, reprise exacte, abandon au troisième
     échec, contrôle de la source, état et journal) et une « voie » qui dit ce qui est propre à une lecture (colonnes
     d'état du client, acteur, actions d'audit, filtres, ce qui est fait d'un document). `keryx/wazuh_findings.py`
     est la voie de Wazuh 5, inchangée dans son comportement (ses tests n'ont pas été modifiés) ;
     `keryx/wazuh_rattrapage.py` est la voie du rattrapage. Tâche de fond `rattrapage-wazuh4` du registre
     (ADR-0043 : un seul processus à la fois, par bail ; jamais sur un portail), toutes les
     `KERYX_RATTRAPAGE_W4_POLL_S` secondes (60 par défaut, 0 : coupée pour toute l'instance).
  2. **Aucun doublon : la clé d'une alerte 4.x est son identifiant et son manager.**
     - Avant ce lot, une alerte se reconnaissait à son seul champ `id` (« 1703012345.123456 »), par client. Ce champ
       n'est unique que dans le fichier d'alertes d'un manager. Deux managers d'un même client (plusieurs sites,
       nœuds d'un cluster) peuvent écrire le même : la seconde alerte était alors prise pour un renvoi de la première
       et perdue. Le défaut existait déjà pour l'envoi ; la relecture d'un indexeur qui reçoit plusieurs managers
       l'aurait rendu plus fréquent.
     - Le `_id` du document dans l'indexeur ne peut pas servir : l'alerte envoyée par le manager ne le porte pas.
       L'empreinte de l'alerte non plus : le document de l'indexeur porte trois champs de plus que l'alerte envoyée
       (`@timestamp`, `GeoLocation`, `input` ; constaté).
     - Retenu : `id` **et l'origine**, c'est-à-dire `manager.name`, `cluster.name` et `cluster.node`. Ces champs
       sont écrits par le manager dans `alerts.json` ; le script d'envoi et Filebeat lisent tous deux cette ligne, et
       l'essai a constaté qu'ils arrivent identiques par les deux voies. L'origine est gardée dans une colonne
       `origine` des alertes brutes et des alertes écartées (migration `0047`).
     - Dans le doute, l'alerte est tenue pour déjà reçue : une ligne sans origine (alerte reçue avant la 0.21.0) ou
       une alerte sans nom de manager se comparent sur l'identifiant seul, comme avant. La mise à jour ne crée donc
       aucun doublon. Limite : deux managers de même nom, hors cluster ou avec le même nom de cluster et de nœud,
       restent confondus (voir « Limites »).
     - Le contrôle est fait par l'ingestion ordinaire, sous le verrou du client : l'ordre d'arrivée ne compte pas.
       Une alerte envoyée puis relue est un doublon ; une alerte rattrapée puis envoyée (file du script vidée au
       retour de Keryx) est un doublon ordinaire de l'envoi (réponse `duplicate`).
     - Une alerte **écartée par un réglage** (ADR-0040) est gardée avec sa clé : relue, elle n'est pas écartée une
       seconde fois. Une alerte jamais envoyée que le réglage vise est écartée par le rattrapage comme elle l'aurait
       été par l'envoi, et comptée comme rattrapée.
     - Une alerte **sous le seuil** n'est gardée nulle part par l'envoi. La relecture ne la demande pas à l'indexeur
       (filtre `rule.level` au seuil `KERYX_MIN_RULE_LEVEL`, le même que l'ingestion) : il n'y a rien à dédoublonner.
     - Les alertes déjà reçues d'une page sont reconnues par une seule requête en base avant l'ingestion : relire la
       fenêtre à chaque passage ne coûte pas une transaction par alerte. L'ingestion refait le contrôle sous le
       verrou : c'est lui qui fait foi.
     - Un **battement de cœur** (ADR-0032) n'est jamais rattrapé : relu avec plusieurs minutes de retard, il
       masquerait une chaîne muette.
     - Une alerte sans champ `id` est refusée avec une trace : rien ne dirait à la relecture suivante qu'elle est
       déjà là.
  3. **Délai de grâce.** Seules les alertes plus vieilles que `KERYX_RATTRAPAGE_W4_DELAI_S` (300 s par défaut) sont
     relues : l'envoi normal arrive d'abord, même après une rafale courte. Une alerte ingérée par le rattrapage est
     donc une alerte que l'envoi n'a pas apportée à temps. Elle est marquée : acteur `wazuh4:rattrapage` sur le
     ticket, ses occurrences et leurs entrées d'audit ; compteur par client (par heure sur un jour, et total).
     Le compteur est le signal que la chaîne d'envoi a un problème : il est montré à l'Admin (administration du
     client, État du système) et au manager d'équipe (Politique).
  4. **Rien ne se perd** (moteur de l'ADR-0047). Curseur par client, en base : la date de la dernière alerte vue.
     Chaque passage relit depuis le curseur moins une fenêtre (`KERYX_RATTRAPAGE_W4_FENETRE_S`, 900 s) jusqu'à
     maintenant moins le délai de grâce : une alerte peut être indexée en retard. Pages triées par date puis par
     `_id`, reprise par `search_after` ; un passage coupé (arrêt, panne de l'indexeur, plafond
     `KERYX_RATTRAPAGE_W4_MAX_PAR_PASSAGE`) reprend à la position exacte. Après une panne de Keryx ou de l'indexeur,
     tout ce qui a été écrit depuis le curseur est relu. Une alerte qui fait échouer l'ingestion est réessayée, puis
     abandonnée au troisième échec avec une trace.
  5. **Cloisonnement** [PDIS IV.3.8.g]. Un document lu par la connexion d'un client n'est rattaché qu'à ce client.
     - Quand un autre client de Keryx peut lire les mêmes index, la relecture est **refusée** tant que chacun n'a
       pas sa source, du même type et de nom différent (règle de l'ADR-0031, la même que pour le contexte d'un
       ticket). Aucune requête ne part.
     - En Wazuh 4 la source est `manager:<nom>` (`manager.name`) ou `cluster:<nom>` (`cluster.name`). Une source
       de type groupe d'agents ne borne rien (une alerte 4.x ne porte pas les groupes) : la relecture est refusée.
     - La source borne la requête, puis **chaque document reçu est revérifié** : un document hors source, même
       renvoyé par un indexeur défaillant, est écarté, compté et tracé.
     - La clé de dédoublonnage est propre au client : la même alerte chez deux clients fait deux alertes.
     - Aucune route nouvelle. Les routes modifiées (`PATCH /api/v1/admin/clients/{key}`, `GET /api/v1/admin/clients`,
       `GET /api/v1/admin/system`, `GET /api/v1/politique`) gardent leur portée.
  6. **Activation : par défaut.** Le rattrapage est actif pour tout client en Wazuh 4 dont l'indexeur est réglé
     (adresse et compte de lecture), sans geste de l'exploitant. Le premier passage pose le début du rattrapage :
     **rien d'antérieur n'est relu**, ni l'historique de l'indexeur à la mise à jour, ni ce qui a précédé le réglage
     de l'indexeur. Un Admin peut le couper, client par client (`PATCH /api/v1/admin/clients/{key}`, champ
     `rattrapage_wazuh4`) ; la coupure est tracée et l'interface avertit, sur le client et dans État du système. À
     la reprise, le rattrapage repart de maintenant : ce qui a été écrit pendant la coupure n'est pas relu.
     - **Client en Wazuh 5** : non concerné, ses alertes sont lues par la lecture des findings.
     - **Client en bascule de 4 vers 5.** Le rattrapage suit la version de Wazuh du client
       (`wazuh_context.version_wazuh` : choix du manager d'équipe, sinon version du manager relevée, sinon format de
       la dernière alerte). Tant que le client est tenu pour un Wazuh 4, ses alertes 4.x sont rattrapées, et ses
       findings sont lus en même temps si l'Admin a activé leur lecture, qui ne dépend pas de la version. Dès qu'il
       est tenu pour un Wazuh 5, le rattrapage s'arrête : les alertes des managers 4.x restants n'arrivent plus que
       par l'envoi. Le curseur est gardé : si le client redevient un Wazuh 4, la relecture reprend où elle
       s'était arrêtée, sans rien perdre. Pour garder le filet pendant toute la bascule, le manager d'équipe laisse
       la version sur « Wazuh 4 » jusqu'à l'arrêt du dernier manager 4.x. Sans choix, la détection par le format de
       la dernière alerte peut alterner pendant la bascule : le rattrapage alterne alors aussi, sans perte, mais
       son état affiché change. Une source de type groupe (faite pour Wazuh 5) refuse la relecture des alertes 4.x.
  7. **Journalisation** [PDIS IV.3.9.c]. `rattrapage.debut` (premier passage, avec la date de début),
     `rattrapage.coupure` et `rattrapage.reprise` (par l'Admin, en plus de `client.update`),
     `rattrapage.lecture_echec` et `rattrapage.lecture_retablie` (à chaque changement d'état, pas à chaque passage),
     `rattrapage.alertes` (nombre d'alertes rattrapées par un passage, s'il est non nul : tickets, occurrences,
     écartées), `rattrapage.alertes_hors_source`, `rattrapage.alerte_rejetee`, `rattrapage.alerte_abandonnee`.
     Chaque ticket ou occurrence né du rattrapage garde ses entrées ordinaires (`ticket.create`,
     `ticket.merge_alert`) avec l'acteur `wazuh4:rattrapage`.
  8. **Alerte brute conservée** : le `_source` du document, c'est-à-dire l'alerte telle que le manager l'a écrite
     plus les champs ajoutés par Filebeat. Le reste de Keryx la lit comme une alerte envoyée. Son empreinte diffère
     de celle de la même alerte reçue par l'envoi (trois champs de plus) : l'empreinte atteste ce que Keryx a reçu,
     pas l'identité de l'alerte.
- **Écarté** :
  - compléter la clé par la date de l'alerte : elle ne distingue pas mieux deux managers que leur nom, et une
    alerte reçue avant la mise à jour n'aurait plus été reconnue ;
  - une clé faite de l'empreinte de l'alerte : les deux voies ne donnent pas le même document ;
  - relire sans délai de grâce : la relecture devancerait souvent l'envoi, et le compteur ne dirait plus rien de la
    chaîne d'envoi ;
  - faire de la relecture la seule réception en Wazuh 4 : l'envoi apporte l'alerte tout de suite, et tous les
    clients n'ont pas ouvert leur indexeur à Keryx ;
  - une table des passages pour le compteur : une colonne par client, tenue par heure, suffit et n'ajoute ni table
    ni politique de Row-Level Security.
- **Exigences** (relues dans `docs/conformite/couverture-pdis.md` le 24/12/2026) : PDIS IV.2.1.w (contenu du ticket
  repris de l'alerte), IV.2.1.aa (contexte conservé avec le ticket : l'alerte brute, avec son empreinte), IV.2.1.bb
  (registre par client), IV.2.2.s (chaque événement associé à son collecteur : le nom du manager entre dans la clé),
  IV.3.8.g (cloisonnement entre clients), IV.3.9.c (journalisation des actions).
- **Essais** (24/12/2026, conteneurs jetables `wazuh/wazuh-indexer:4.14.10` et `wazuh/wazuh-manager:4.14.10`, hors
  cluster, supprimés ensuite ; alertes produites par le manager à partir de lignes `sshd` injectées dans sa file
  d'analyse : règles 5710, niveau 5, et 5712, niveau 10) :
  - l'alerte que `integratord` remet à un script d'intégration est, mot pour mot, la ligne d'`alerts.json` (24 sur
    24) ;
  - le document de `wazuh-alerts-4.x-<date>` porte les mêmes champs avec les mêmes valeurs, plus `@timestamp`,
    `GeoLocation` et `input` ; `id`, `manager.name` et `timestamp` sont identiques ; hors cluster, il n'y a pas de
    bloc `cluster` ; le `_id` du document est sans rapport avec `id` ;
  - `id`, `manager.name` et `cluster.name` sont de type `keyword`, `rule.level` de type `long`, `timestamp` et
    `@timestamp` de type `date` ; le tri par date puis par `_id` et la reprise par `search_after` fonctionnent
    (valeur de tri de la date en millisecondes) ;
  - le code de Keryx a relu ces alertes de bout en bout (`tests/test_wazuh4_reel_rattrapage.py`) avec un compte
    limité à l'action `read` sur `wazuh-alerts-*`, certificat contrôlé, source `manager:<nom>`, par pages de sept :
    la moitié des alertes envoyée avant la relecture (doublons), l'autre moitié jamais envoyée (rattrapée), puis
    envoyée après coup (doublons de l'envoi), second passage sans rien de plus ; même résultat avec le champ de date
    `timestamp` ;
  - une requête bornée par un autre nom de manager ne rend rien.
- **Limites** :
  - **non essayé** : un cluster de managers (bloc `cluster` de l'alerte, nœuds de même nom d'hôte), plusieurs
    managers dans un même indexeur, de vrais agents, le volume (coût de la fenêtre relue sur un client bavard), un
    indexeur en grappe, la perte réelle d'un arriéré par `integratord` au redémarrage du manager, une alerte de
    plus de 64 Kio ;
  - une alerte indexée avec plus de retard que le délai de grâce plus la fenêtre, alors que le curseur a avancé,
    n'est pas relue : la fenêtre se règle jusqu'à 24 h ;
  - deux managers d'un même client qui portent le même nom, hors cluster ou avec les mêmes noms de cluster et de
    nœud, et qui écrivent le même `id`, restent confondus : donner un nom d'hôte propre à chaque manager ;
  - le rattrapage ne couvre que les clients dont l'indexeur est réglé dans Keryx, et seulement ce que Filebeat a
    indexé ; il ne remplace pas le battement de cœur, qui dit qu'aucune alerte n'arrive plus du tout ;
  - une alerte rattrapée arrive avec au moins le délai de grâce de retard : les délais mesurés sur son ticket
    partent de sa réception par Keryx, comme pour toute alerte ;
  - le compteur sur 24 h est tenu par heure (précision d'une heure) ;
  - le seuil de niveau vaut pour toute l'instance ; il doit rester celui du bloc `<integration>` des managers ;
  - sur un portail séparé, rien n'est relu : le portail ne lit aucun indexeur.
- **Conséquences** : migration `0047` (colonne `origine` de `raw_alerts` et `alertes_ecartees`, colonnes du
  rattrapage sur `tenants` ; aucune table nouvelle, donc aucune politique de Row-Level Security à ajouter) ; quatre
  réglages (`docs/configuration.md`) ; une tâche de fond de plus ; aucune route de plus, un champ de plus dans
  quatre réponses et dans le corps de `PATCH /api/v1/admin/clients/{key}` ; le compte de lecture de l'indexeur doit
  pouvoir lire `wazuh-alerts-*`, ce que le contexte d'un ticket demandait déjà. La charge sur l'indexeur du client
  augmente : une recherche par page de cent alertes au-dessus du seuil, sur la fenêtre relue, à chaque passage.
- **Tests** : `tests/test_rattrapage_wazuh4.py` (clé, deux managers, alerte d'avant la mise à jour, rattrapage,
  doublons dans les deux ordres, alerte écartée, seuil, battement, délai de grâce, début, panne et reprise,
  indexeur partagé, document d'un autre client, coupure, Wazuh 5, compteur, tâche), `tests/test_wazuh5_findings.py`
  (inchangé : le moteur commun garde le comportement de la lecture des findings), `tests/test_taches.py`,
  `tests/test_migrations.py`, `tests/test_wazuh4_reel_rattrapage.py` (facultatif, vrai Wazuh 4),
  `web/tests/rattrapage.test.mjs`, `e2e/scenarios/99-rattrapage-w4.mjs`. Faux Wazuh : `tests/fake_indexer.py`
  (alertes 4.x telles qu'elles sont dans l'indexeur, filtre de niveau, tri en millisecondes).
