# ADR-0045 : Rôles PostgreSQL séparés et Row-Level Security

- **Statut** : accepté le 23/12/2026, publié dans la 0.19.0 ; met en œuvre les deux dernières étapes de la décision 4 de
  l'ADR-0041 (« portée de session et filtre de l'ORM, puis séparation des rôles PostgreSQL, puis Row-Level Security »).
- **Contexte** : le filtre de l'ORM (ADR-0044) borne toute requête de l'ORM aux clients du compte. Il laisse deux
  angles morts, écrits dans ses limites : le SQL brut (`text()`, requête passée à la connexion) et les tables filles
  sans `tenant_id` (commentaires, événements d'un ticket, chaîne de possession, évaluations des analyses, événements
  et preuves d'un réglage). Il vit dans l'application : il ne protège pas d'un code qui retirerait l'écouteur. Par
  ailleurs l'application se connecte avec le rôle propriétaire des tables, superutilisateur dans le kit Docker : une
  erreur ou une injection peut supprimer une table, et ce rôle contourne toute politique de la base.
- **Décision** :
  1. **Deux rôles PostgreSQL.** Le rôle **propriétaire** possède le schéma et applique les migrations (Alembic). Le
     rôle **applicatif** sert l'API, le worker, la sauvegarde et les commandes en ligne : lecture et écriture des
     lignes (`SELECT`, `INSERT`, `UPDATE`, `DELETE`), usage des séquences, lecture seule du niveau de migration.
     Il ne possède aucun objet, n'a aucun droit de création dans le schéma `public` ni de table temporaire, n'est
     membre d'aucun rôle, n'a ni `SUPERUSER`, ni `CREATEDB`, ni `CREATEROLE`, ni `BYPASSRLS`. Il ne peut donc ni
     créer, modifier, vider ou supprimer une table, ni activer, désactiver ou réécrire une politique.
  2. **Un réglage de plus, facultatif** : `KERYX_DATABASE_URL_MIGRATIONS`, URL du rôle propriétaire, lue par Alembic
     (`migrations/env.py`), par `keryx roles-base` et par `keryx copier-base`. `KERYX_DATABASE_URL` désigne alors le
     rôle applicatif. Absente : un seul rôle fait tout, comme avant ; aucune installation n'est cassée. Sans effet
     sous SQLite.
  3. **`keryx roles-base`** (`keryx/roles_pg.py`) crée le rôle applicatif nommé par `KERYX_DATABASE_URL` s'il manque,
     règle son mot de passe (empreinte SCRAM-SHA-256 calculée par le client : le mot de passe ne passe pas en clair
     dans l'instruction ni dans les journaux du serveur), retire les attributs dangereux, accorde les droits sur les
     tables présentes et, par droits par défaut, sur celles que le propriétaire créera. Rejouable : base neuve et
     base existante suivent le même chemin. `--etat` contrôle sans rien modifier. Après chaque migration, Alembic
     repose les droits dans la même transaction.
  4. **Kit Docker** : un service `migrations`, lancé à chaque `docker compose up` puis arrêté, exécute
     `keryx roles-base` puis `alembic upgrade head`. Il est le seul à recevoir le mot de passe du rôle propriétaire
     (`POSTGRES_PASSWORD`), sur un réseau qui lui est réservé. `keryx`, `worker` et `sauvegarde` attendent sa
     réussite et ne reçoivent que le mot de passe du rôle applicatif `keryx_app` (`POSTGRES_APP_PASSWORD`, produit
     par `install.sh` comme les autres secrets, ajouté à un `.env` existant). Le rôle n'est pas créé par le dossier
     d'initialisation de l'image de PostgreSQL : il ne joue que sur une base neuve.
  5. **Row-Level Security** (migration 0044, `keryx/rls.py`) : activée et **forcée** sur les 27 tables à client
     (celles du filtre de l'ORM) et sur 6 tables filles. Forcée, pour qu'elle vaille aussi pour un rôle propriétaire
     dans une installation à un seul rôle. Une politique par table :
     - portée `clients` : les lignes dont le `tenant_id` est un des clients de la portée ;
     - portée `systeme` : toutes les lignes ;
     - portée `admin` : toutes les lignes des tables que l'Admin administre (`ADMIN_TOUS_CLIENTS` de l'ADR-0044 :
       clés d'ingestion, portails et leur suivi, journal d'audit et copie du journal des portails), aucune ailleurs ;
     - lignes sans client des tables communes (`COMMUNES` : modèles de réponse, jetons d'horodatage, journal) :
       lisibles dans une portée `clients` ou `admin` ;
     - aucune portée : aucune ligne ;
     - table fille : la ligne suit sa ligne parente, par un `EXISTS` sur la table parente avec la même condition
       (`comments` et `ticket_events` par `tickets`, `custody_events` par `attachments`, `evaluations_llm` par
       `analyses_llm`, `reglage_events` et `reglage_preuves` par `reglages`).
     La même condition vaut pour lire et pour écrire (`USING` et `WITH CHECK`). Le journal d'audit a en plus une
     politique d'insertion sans condition : c'est une chaîne unique, écrite par toute session, y compris sans portée
     pour tracer un refus (ADR-0044, point 5). Les droits de l'Admin sont exactement ceux du filtre de l'ORM : les
     deux lisent les mêmes tables de `keryx/portee.py`.
  6. **La portée de la session est transmise à chaque transaction** par deux réglages de transaction,
     `keryx.portee` (`clients`, `admin`, `systeme`) et `keryx.clients` (identifiants séparés par des virgules),
     posés par `set_config(..., true)`, c'est-à-dire `SET LOCAL` : ils disparaissent à la fin de la transaction, et
     une connexion rendue au pool ne porte jamais la portée de la requête précédente. `keryx/portee.py` les envoie à
     l'ouverture de la transaction, à la déclaration de la portée, à l'entrée et à la sortie d'un élargissement
     (`portee.systeme`), et les renvoie avant une requête quand un point de reprise a pu les ramener en arrière.
  7. **Ce qui travaille sur la base entière l'annonce** : migrations et copie de base (`db.annoncer_systeme`),
     sauvegarde (`pg_dump --enable-row-security` avec `keryx.portee=systeme`, donc toutes les lignes quel que soit
     le rôle ; sans cela `pg_dump` s'arrête à la première table protégée), restauration. Tâches de fond, commandes
     en ligne, ingestion, synchronisation et purge de rétention s'annonçaient déjà en portée système (ADR-0044).
  8. **Tables sans politique**, chacune avec sa raison dans `rls.SANS_RLS` : celles lues avant que la portée soit
     connue (comptes, sessions, table des droits `user_tenants`, liste des clients `tenants`, limites de débit),
     les référentiels et réglages communs à l'instance, la cloche et les filtres d'un compte (bornés par le compte),
     les tables de suivi d'un portail, qui ne sert qu'un client. Un test classe toute table du modèle : une table
     nouvelle oblige à choisir, et une table à client nouvelle sans migration fait échouer la suite.
- **Limites** :
  - **La portée est annoncée par l'application.** Le rôle applicatif peut poser lui-même `keryx.portee=systeme` :
    les tâches de fond en ont besoin. La RLS arrête donc l'erreur de programmation (filtre oublié, SQL brut, table
    fille lue par un identifiant reçu de l'extérieur), pas un attaquant qui fait exécuter du SQL de son choix dans
    Keryx. Fermer ce cas demanderait un rôle par usage (requêtes des comptes, tâches de fond) ou une portée signée
    vérifiée par la base : non fait.
  - **Élargissement d'un bloc** (`portee.systeme`) : la base ne distingue pas lectures et écritures. Pendant un bloc
    élargi en lecture seule, les écritures restent jugées par le filtre de l'ORM, pas par la base.
  - **Kit Docker : le rôle propriétaire reste superutilisateur.** C'est le rôle créé par l'image de PostgreSQL
    (`POSTGRES_USER`), qu'on ne peut pas rétrograder. Il n'est plus employé que par le service `migrations`. Une
    installation hors du kit peut avoir un propriétaire sans droit de superutilisateur : la suite de tests tourne
    ainsi.
  - **Tables sans politique** : `tenants` (réglages par client, dont des secrets chiffrés), `inbox` (référence d'un
    ticket), `saisies` et `sync_recus` (portail) restent bornées par les routes seulement.
  - **Contraintes d'unicité et clés étrangères** : PostgreSQL les contrôle sans la RLS. Une insertion peut donc
    échouer sur une ligne qu'elle ne voit pas, ce qui révèle qu'une valeur existe.
  - **Coût** non mesuré sur une base volumineuse : une instruction `set_config` par transaction, deux de plus par
    élargissement, une condition de plus par table lue, un `EXISTS` par ligne des tables filles. La condition
    comporte un `OR` sur la portée : elle sert de filtre, pas de critère d'index ; les requêtes de l'application
    gardent leurs propres conditions sur le client ou la clé.
  - **Sauvegarde** : l'export ne contient plus les droits accordés (`--no-privileges`) ; après une restauration,
    `keryx roles-base` les repose (le kit le fait à chaque démarrage). Restaurer demande le rôle propriétaire.
  - **Installation à un seul rôle** : la RLS s'applique (elle est forcée), mais ce rôle peut la retirer. Un
    superutilisateur la contourne toujours.
- **Conséquences** :
  - Mise à jour d'une base existante : migration 0044, sans effet sur les données. Kit Docker : relancer
    `./install.sh`, qui ajoute `POSTGRES_APP_PASSWORD` à `.env` ; l'API, le worker et la sauvegarde passent au rôle
    `keryx_app`. Hors du kit : rien n'est imposé ; pour séparer les rôles, régler `KERYX_DATABASE_URL_MIGRATIONS`
    et lancer `keryx roles-base` (`docs/exploitation.md`, « Rôles PostgreSQL »).
  - `keryx restore --pg-url` et `keryx copier-base` demandent le rôle propriétaire de la base cible.
  - Un accès direct à la base avec le rôle applicatif (`psql`) ne voit aucune ligne des tables protégées sans
    `SET keryx.portee = 'systeme'`.
  - Un code nouveau qui ouvre une connexion sans session doit annoncer sa portée, sinon il ne lit rien.
  - Une table à client ou fille ajoutée au modèle demande une migration qui pose sa politique ;
    `tests/test_rls.py` le rappelle.
  - `keryx/api.py` n'est pas modifié. Aucune réponse d'API ne change.
- **Exigences** :
  - PDIS IV.3.8.g (cloisonnement entre clients, au minimum logique) et PRIS IV.3.d (moindre privilège, besoin d'en
    connaître), d'après `docs/conformite/couverture-pdis.md`, `docs/conformite/couverture-pris.md` et l'ADR-0044 ; le
    texte des référentiels n'a pas été relu pour cet ADR. Le cloisonnement logique était déjà assuré : cette
    décision ajoute une défense appliquée par la base.
  - PDIS IV.3.9.d à h (séparation de l'administrateur et des opérateurs), même source : portée de l'Admin.
  - OWASP ASVS 5.0.0, texte consulté le 23/12/2026 (dépôt OWASP/ASVS, étiquette v5.0.0) : 8.2.2 (niveau 1, accès à
    chaque donnée réservé à qui en a la permission explicite), 8.3.1 (niveau 1, règles d'autorisation appliquées
    par une couche de service de confiance), 8.4.1 (niveau 2, contrôles entre locataires) ; 13.2.2 (niveau 2,
    chapitre V13 : les échanges entre composants, couche de données comprise, se font avec des comptes dotés des
    seuls privilèges nécessaires) pour la séparation des rôles.
  - Documentation de PostgreSQL 16, section 5.8 « Row Security Policies », consultée le 23/12/2026 : les
    superutilisateurs et les rôles `BYPASSRLS` contournent toujours la RLS ; le propriétaire d'une table aussi, sauf
    `FORCE ROW LEVEL SECURITY` ; sans politique, tout est refusé ; les contrôles d'intégrité référentielle la
    contournent ; `row_security = off` ne la désactive pas mais fait échouer la requête qu'elle filtrerait.
  - ANSSI : aucune recommandation propre à PostgreSQL n'a été trouvée. Une fiche générale existe (« Back to basics :
    Relational databases », v1.0, publiée le 31/01/2025) ; son texte n'a pas été consulté, elle n'est donc pas
    citée comme exigence.
- **Tests** : `tests/test_rls.py`. SQL brut borné aux clients de la portée, table par table et tables filles
  comprises ; aucune ligne sans portée ; portée Admin ; écritures en SQL brut refusées hors portée ; journal écrit
  sans portée mais pas lu ; portée absente d'une connexion reprise au pool ; portée suivie après une déclaration
  tardive, un élargissement, un point de reprise annulé, une erreur ; rôle applicatif refusé sur dix-sept
  instructions de schéma, de politique et de rôle, et sur `row_security = off` ; contrôle par mutation (filtre des
  routes et filtre de l'ORM retirés ensemble : la matrice de cloisonnement passe encore pour un manager, un analyste
  et un compte client ; politiques retirées à leur tour, la même mutation fuit, sous PostgreSQL comme sous SQLite) ;
  politiques de la migration 0044 identiques, mot pour mot, à celles calculées d'après le modèle ; toute table
  classée ; installation à un seul rôle ; parcours `keryx roles-base`, migrations, application ; absence d'effet
  sous SQLite. Toute la suite existante tourne sous PostgreSQL avec le rôle applicatif (base de test à rôles séparés,
  `tests/conftest.py`) et sous SQLite.
- **Complément du 23/12/2026 : journal d'audit en ajout seul, rôle qui contourne la RLS (revue de la 0.19.0).**
  - **Constat.** Le rôle applicatif gardait `UPDATE` et `DELETE` sur `audit_log` et `audit_portails`. Une
    injection SQL ou un rôle applicatif compromis pouvait donc réécrire ou effacer le journal, puis l'état du
    contrôle automatique (ligne `audit.controle` des réglages), sans détenir la clé de scellement pour le
    second geste.
  - **Décision.** Migration `0045`. (1) Un déclencheur par instruction, `keryx_journal_ajout_seul`, refuse
    `UPDATE`, `DELETE` et `TRUNCATE` sur `audit_log`, `UPDATE` et `TRUNCATE` sur `audit_portails`, pour
    tout rôle, propriétaire compris. (2) `roles_pg.accorder` retire ces mêmes droits au rôle applicatif après chaque
    migration ; `keryx roles-base --etat` signale un droit resté, un déclencheur absent ou désactivé. Les deux
    listes viennent de `rls.JOURNAUX`. Le rôle applicatif ne possède pas les tables : il ne peut ni désactiver
    le déclencheur ni se rendre le droit.
  - **Ce qui reste permis, et pourquoi.** `DELETE` sur `audit_portails` : la destruction des données d'un client
    (PDIS IV.5.2.f, `keryx/restitution.py`) efface la copie du journal de son portail avec le rôle applicatif, et
    l'API du kit ne détient pas le rôle propriétaire. Cette copie reste bornée par la RLS au client de la portée.
    Aucune purge de rétention ne touche `audit_log` ; `keryx restore` et `keryx copier-base` n'y font que des
    insertions, dans une base vide. Une intervention voulue du propriétaire passe par
    `ALTER TABLE audit_log DISABLE TRIGGER USER` (procédure dans `docs/exploitation.md`).
  - **Contrôle automatique.** Le socle lu dans l'état n'est suivi que s'il désigne une entrée
    `audit.controle_reprise` du journal dont le sceau se recalcule ; une date de vérification complète dans le
    futur est ignorée ; l'état est relu sous le verrou du journal avant d'être réécrit (une reprise faite pendant
    un passage n'est plus écrasée).
  - **Rôle unique superutilisateur ou `BYPASSRLS`.** Il contourne la RLS : l'API et le worker l'écrivent en
    erreur au démarrage, `keryx roles-base --etat` rend le code 1. Le démarrage n'est pas refusé, pour ne pas
    arrêter une installation existante à la mise à jour.
  - **Limites.** L'indication « rompu » reste une ligne que le rôle applicatif peut écrire : la rupture reste
    inscrite au journal et exportée. Le rôle applicatif peut toujours ajouter des entrées : sans la clé de
    scellement, elles rompent la chaîne. SQLite n'a ni rôle ni déclencheur. Le rôle propriétaire du kit reste
    superutilisateur : le déclencheur le freine, il peut le désactiver.
  - **Exigences.** OWASP ASVS 5.0.0 16.4.2 (journaux protégés contre l'accès et la modification non autorisés) et
    13.2.2 (comptes de service au moindre privilège) ; PDIS IV.3.9.k d'après `docs/conformite/couverture-pdis.md`.
  - **Tests.** `tests/test_revue6_journal.py`, `tests/test_revue6_divers.py`.
