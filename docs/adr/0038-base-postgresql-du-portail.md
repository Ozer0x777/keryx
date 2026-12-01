# ADR-0038 : Base PostgreSQL pour le portail d'un client

- **Statut** : accepté (01/12/2026), décision du mainteneur. Remplace la décision 3 de l'ADR-0027 (SQLite pour le
  portail).
- **Contexte** : la 0.14.0 a livré le portail séparé par client (ADR-0027, ADR-0037) avec une base SQLite, pour
  réduire les composants de chaque machine virtuelle. À l'usage :
  - la synchronisation écrit sur le portail pendant que les clients le consultent. Avec SQLite, deux défauts sont
    apparus et ont dû être contournés : les numéros d'une table vidée sont réutilisés (file d'envoi, corrigé dans la
    0.14.0), et une transaction différée lit une vue périmée de la base ;
  - la sauvegarde planifiée du kit ne servait pas sur un portail : la base SQLite se sauvegardait à la main ;
  - la console et les portails tournaient sur deux bases différentes, donc deux exploitations.
- **Décision** :
  1. **Le portail utilise la base PostgreSQL du kit**, comme la console et le mode tout-en-un (ADR-0002). Le fichier
     `deploy/docker/docker-compose.portail.yml` ne change plus la base ; `install.sh` démarre `postgres` sur un
     portail et y admet le profil `sauvegarde`. Le kit ne propose plus SQLite pour un portail.
  2. **Passage d'un portail 0.14.0** : la commande `keryx copier-base <URL de la base SQLite>` recopie la base du
     portail, table par table, dans la base PostgreSQL neuve et migrée au même niveau. Rien n'est recalculé : comptes
     du client et leurs secrets (qui n'existent que sur le portail), journal d'audit chaîné et scellé, versions reçues
     de la console, saisies en attente. Elle refuse une cible non vide ou un niveau de migration différent, compare
     le nombre de lignes de chaque table et vérifie la chaîne du journal copié. La synchronisation reprend ensuite sans
     renvoi complet.
  3. **Le code garde SQLite** pour les essais et la suite de tests ; la suite exécute le portail sur PostgreSQL quand
     elle tourne sur PostgreSQL (CI, `tests-postgres`).
- **Conséquences** : un conteneur de plus par machine virtuelle de portail (34 Mio de mémoire au repos, mesurés sur le kit) ; un
  composant de plus à mettre à jour, déjà suivi par Dependabot et par l'analyse de l'image du kit. En échange : même
  moteur partout, sauvegarde planifiée chiffrée sur le portail, concurrence gérée par la base.
- **Exigences** : PDIS IV.3.6 (sauvegarde) ; ISO/IEC 27002:2022 8.13 (sauvegarde des informations) ; PDIS
  IV.3.13.b (une machine par commanditaire, inchangé).
- **Tests** : `tests/test_copie_base.py` (copie complète, numéros automatiques, journal vérifié, refus),
  `tests/test_portail_synchro.py` (portail SQLite copié vers PostgreSQL : le client se reconnecte avec son mot de
  passe, rien à renvoyer), `tests/test_portail_kit.py` (kit du portail sur PostgreSQL).
