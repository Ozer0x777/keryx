# ADR-0044 : Portée de session et filtre de l'ORM

- **Statut** : accepté le 23/12/2026, publié dans la 0.18.0 ; met en œuvre la première étape de la décision 4 de l'ADR-0041
  (« portée de session et filtre de l'ORM, puis séparation des rôles PostgreSQL, puis Row-Level Security »).
- **Contexte** : le cloisonnement par client est écrit à la main dans chaque route, par une dizaine de fonctions
  d'accès (`load_ticket`, `load_attachment`, `visible_tenant_ids` et leurs équivalentes par famille). L'audit de
  la 0.16.0 n'y a trouvé aucune fuite, mais aucun filet ne rattrapait un oubli : une route nouvelle qui lirait un
  ticket par son identifiant sans contrôler son client le rendrait à tout compte connecté. La matrice de tests de la
  0.17.0 détecte cet oubli sur les routes qu'elle rejoue ; elle ne l'empêche pas.
- **Décision** :
  1. **Chaque session SQLAlchemy annonce sa portée**, rangée dans `session.info` (`keryx/portee.py`). Trois genres :
     - `clients` : les clients auxquels le compte est affecté, posée par `current_user` dès que la session du
       navigateur est reconnue ;
     - `admin` : le rôle Admin. Tous les clients pour les tables qu'il administre (clés d'ingestion, portails et leur
       suivi, journal d'audit et copie du journal des portails), aucun pour le reste : il ne lit pas le contenu des
       tickets (PDIS IV.3.9.d à h), et une table ajoutée au modèle lui est fermée par défaut ;
     - `systeme` : tâches de fond, commandes en ligne, ingestion, synchronisation des portails. Elles l'annoncent
       avec un motif (`portee.session_systeme(fabrique, "relevé du parc d'agents")`) ; aucun filtre.
  2. **Un écouteur `do_orm_execute` borne toute requête de l'ORM.** Il relève les tables à client que la requête lit
     ou modifie, sous-requêtes et relations comprises, et ajoute pour chacune
     `with_loader_criteria(Modèle, tenant_id dans la portée, include_aliases=True)`. Sont ainsi bornés : lectures
     d'objets et de colonnes, `Session.get`, comptages et agrégats, sous-requêtes, `EXISTS`, jointures, unions,
     chargements de relation (différé, `selectinload`, `joinedload`), UPDATE et DELETE en masse. Les tables
     filtrées sont toutes celles du modèle qui portent un `tenant_id` (27 à ce jour), recensées à la volée : une
     table nouvelle est filtrée d'office.
  3. **Une session sans portée ne touche aucune table à client** : la requête lève `PorteeAbsente`. Un oubli de
     déclaration se voit au premier test, par une erreur, au lieu de devenir une lecture sans filtre. Les tables
     sans client (comptes, sessions, clients, limites de débit, référentiel MITRE) restent lisibles sans portée : la
     connexion en a besoin avant de savoir qui parle.
  4. **Les écritures sont contrôlées aussi** (écouteur `before_flush`) : créer, modifier ou supprimer un objet d'un
     client hors de la portée lève `HorsPortee`. Une insertion en masse et une requête écrite hors de l'ORM sur une
     table à client (`select(Modèle.__table__)`) sont refusées hors de la portée système : le filtre ne saurait pas
     les borner.
  5. **Lignes communes.** Trois tables ont des lignes sans client, lisibles dans toute portée déclarée en plus des
     lignes des clients de la portée : modèles de réponse communs (`templates`), jetons d'horodatage des points de
     contrôle du journal (`timestamps`), entrées du journal sans client (`audit_log`). Qui peut les écrire ou les
     lire reste décidé par la route (ADR-0041, décision 2). La table des droits `user_tenants` n'est pas filtrée :
     elle sert à calculer la portée et ne contient aucune donnée de client. Le journal d'audit n'est pas contrôlé à
     l'écriture : c'est une chaîne unique, écrite par toute session, y compris pour tracer un refus.
  6. **Un dépassement voulu se déclare**, avec son motif, le temps d'un bloc : `with portee.systeme(db, motif)`. Par
     défaut seules les lectures sont élargies ; `ecriture=True` élargit aussi les écritures du bloc, après avoir
     envoyé à la base, sous la portée d'origine, ce qui attendait dans la session. Les emplois, tous relevés en
     comparant sur la suite complète chaque requête avec et sans filtre :
     - numérotation des règles Wazuh, commune à l'instance (plus grand numéro attribué, tous clients) ;
     - chaîne du journal d'audit : dernière entrée lue à chaque écriture, vérification, point de contrôle ;
     - évaluation d'une analyse désignée par son seul identifiant : la référence de son ticket est lue hors portée,
       puis le contrôle de client de la route refuse et trace la tentative comme avant (`ticket.access_denied`) ;
       sans cela le refus entre clients ne laisserait plus de trace au journal ;
     - Admin : nombre de tickets par client, décompte des notifications en échec ou en souffrance, propositions
       MITRE (identifiant de règle et compteur, sans contenu), désaffectation des tickets d'un compte retiré d'un
       client, état du parc effacé quand l'adresse de l'API Wazuh change, purge de rétention, notifications en
       attente d'un portail. Ces opérations existaient ; aucune ne rend de contenu de ticket.
  7. **Les filtres des routes restent.** Le filtre de l'ORM est une seconde barrière, pas un remplacement : la portée
     se lit sur le compte, sans passer par la fonction d'accès des routes, pour qu'une erreur dans l'une n'emporte pas
     l'autre. Les réponses ne changent pas : un objet d'un autre client était refusé par la route, il n'est maintenant
     plus chargé du tout, et la route répond le même 404.
- **Limites** :
  - **SQL brut non couvert.** Une requête `text()` ou passée directement à une connexion ne traverse pas l'ORM. Les
    requêtes des utilisateurs n'en ont aucune sur des données de client (seulement des verrous consultatifs et la
    taille de la base) ; la sauvegarde et la copie de base, lancées en ligne de commande, travaillent sur la base
    entière. Seule la Row-Level Security de PostgreSQL couvrira ce cas : elle reste prévue en dernier (ADR-0041,
    décision 4).
  - **Tables filles sans `tenant_id`** : commentaires, événements d'un ticket, chaîne de possession, évaluations des
    analyses, événements et preuves d'un réglage, cloche, saisies du portail. Elles ne sont pas filtrées ; leur
    cloisonnement tient au chargement de leur ticket ou de leur réglage, lui filtré. Une requête qui les lirait par un
    identifiant de ticket reçu de l'extérieur, sans charger le ticket, ne serait pas arrêtée. Leur donner un
    `tenant_id` demande une migration, à faire avec la RLS, qui en a besoin aussi.
    Complément du 23/12/2026 (revue de la 0.19.0) : les six tables filles protégées par la Row-Level Security
    (`rls.FILLES` : commentaires, événements d'un ticket, chaîne de possession, évaluations des analyses,
    événements et preuves d'un réglage) sont maintenant filtrées par l'ORM aussi, sous SQLite comme sous
    PostgreSQL : une requête de l'ORM qui en lit ou en modifie une reçoit la condition « ligne parente dans la
    portée » ; sans portée déclarée elle ne rend aucune ligne, comme sous la RLS. Restent hors du filtre : le SQL
    brut (borné par la RLS sous PostgreSQL seulement, par rien sous SQLite), les objets ajoutés un à un à la session
    (contrôlés par la route), la cloche et les saisies du portail.
  - **Relecture d'un objet déjà en session** (`refresh`, attribut expiré) : non filtrée, l'objet a passé le filtre à
    son chargement.
  - **Portée système** : une tâche de fond voit tous les clients, comme avant. Le filtre ne protège pas d'une erreur
    dans une tâche de fond ; il garantit qu'elle s'est annoncée.
  - **Même processus, même base** : le filtre vit dans l'application. Il ne protège ni d'un accès direct à la base, ni
    d'un code qui retirerait l'écouteur. C'est une défense contre l'erreur de programmation, pas contre un attaquant
    qui exécute du code dans Keryx.
  - Coût : un parcours de la requête et une condition `IN` par table à client, à chaque exécution hors portée
    système. Mesuré sur une base SQLite locale de 900 tickets : environ 0,15 ms de plus par requête de l'ORM (0,12 ms
    sans filtre, 0,27 ms avec), soit quelques millisecondes pour une page. Non mesuré sur une base volumineuse ni sur
    PostgreSQL, où le temps du réseau et du plan domine.
- **Conséquences** :
  - Toute fabrique de sessions créée par `make_session_factory` porte le filtre. Un code nouveau qui ouvre une
    session hors d'une requête authentifiée doit annoncer la portée système avec un motif, sinon sa première requête
    sur une table à client lève.
  - Les tests qui ouvrent leurs propres sessions pour semer ou relire des données s'annoncent en portée système
    (`session_de_test` dans `tests/conftest.py`), comme une commande en ligne.
  - `visible_tenant_ids` délègue à `portee.clients_visibles`, ce qui permet de la priver de son filtre dans un test
    (contrôle par mutation).
  - Aucune migration, aucun réglage nouveau, aucune réponse d'API modifiée.
  - Étapes suivantes, sur décision (ADR-0041) : rôles PostgreSQL séparés, puis RLS, avec le `tenant_id` des tables
    filles. La portée de la session donnera alors la valeur passée à la base à chaque transaction.
- **Exigences** :
  - PDIS IV.3.8.g (cloisonnement entre clients, au minimum logique) et PRIS IV.3.d (moindre privilège, besoin d'en
    connaître), d'après `docs/conformite/couverture-pdis.md` et `docs/conformite/couverture-pris.md` ; le texte des
    référentiels n'a pas été relu pour cet ADR. Le cloisonnement logique était déjà assuré : cette décision ajoute
    une défense complémentaire.
  - PDIS IV.3.9.d à h (séparation de l'administrateur et des opérateurs), même source : portée de l'Admin.
  - OWASP ASVS 5.0.0, texte consulté le 23/12/2026 (dépôt OWASP/ASVS, étiquette v5.0.0, chapitre V8) : 8.2.2
    (niveau 1, accès à chaque donnée réservé à qui en a la permission explicite, contre les références directes
    d'objet) ; 8.3.1 (niveau 1, règles d'autorisation appliquées par une couche de service de confiance) ; 8.4.1
    (niveau 2, contrôles entre locataires d'une application partagée).
- **Tests** : `tests/test_portee_orm.py` (session sans portée, lectures, comptages, sous-requêtes, chargements de
  relation, modifications en masse, écritures hors portée, lignes communes, élargissement déclaré, recensement des
  tables, portée posée par l'authentification, tâches de fond en portée système, numérotation et chaîne du journal
  malgré la portée) ; `tests/test_portee_mutation.py` (la fonction d'accès des routes privée de son filtre : la
  matrice de cloisonnement passe toujours pour un manager, un analyste et un compte client ; le filtre de l'ORM
  neutralisé à son tour, la même mutation laisse lire le ticket et la pièce d'un autre client) ; toute la suite
  existante, inchangée dans ses assertions, sur SQLite et sur PostgreSQL 18 (`KERYX_TEST_PG_URL`).
