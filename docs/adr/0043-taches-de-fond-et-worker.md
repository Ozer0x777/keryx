# ADR-0043 : Tâches de fond, bail par tâche et processus worker

- **Statut** : accepté le 23/12/2026, pour la version 0.18.0 ; met en œuvre la décision 5 de l'ADR-0041 (« processus
  `keryx worker` : en option en tout-en-un, par défaut en mode console »). Les points laissés ouverts sont listés à
  la fin.
- **Contexte** : l'audit de la 0.16.0 (constat 14) a relevé que les tâches périodiques de Keryx étaient des fils
  démarrés par la construction de l'application, dans le processus de l'API :
  - sept boucles écrites une à une, dans `keryx/api.py`, `keryx/synchro.py` et `keryx/export_audit.py` : relance des
    notifications, astreinte, seuils des réglages, parc Wazuh, analyse par le modèle, synchronisation des portails,
    export du journal d'audit ;
  - chaque application construite en démarrait un jeu complet : deux processus du serveur, ou une réplique, doublaient
    chaque tâche. La consigne « avec plusieurs processus, un seul doit l'avoir non nul » était inapplicable, tous les
    processus lisant le même environnement ;
  - aucun arrêt propre : les fils mouraient avec le processus, au milieu d'un envoi ou d'une analyse ;
  - aucune trace : un fil bloqué ou mort ne se voyait nulle part ;
  - en mode console, l'API à laquelle l'équipe se connecte ouvrait elle-même les connexions vers le relais de
    messagerie, les portails et le modèle.
  Les défauts de fond de chaque tâche (notification restée en attente, saisie rejouée deux fois, ordre des verrous)
  ont été corrigés dans la 0.17.0 (ADR-0041, boîte d'envoi et rejeu idempotent). Restait la structure.
- **Décision** :
  1. **Un registre.** Chaque tâche périodique est déclarée une fois dans `keryx/taches.py` (`registre()`) : son nom,
     son intervalle (le réglage existant, 0 la coupe toujours), sa fonction, la condition qui la rend possible. Dix
     tâches : `notifications-envoi`, `notifications-relance`, `astreinte`, `reglages-seuils`, `parc-wazuh`,
     `analyse-llm`, `synchro-portails`, `export-audit`, `controle-journal` (contrôle automatique du journal, même
     version), `demandes-api`. Construire l'application ne démarre plus aucun fil : un `Executeur` fait tourner le registre, un fil par tâche, et n'est démarré que par le cycle de vie
     du serveur de l'API ou par la commande `keryx worker`. La purge de rétention n'est pas une tâche de fond : elle
     reste une action de l'Admin, simulée avant d'être lancée.
  2. **Un bail par tâche, en base.** Avant chaque passage, l'exécuteur prend le bail de la tâche dans la table
     `taches_fond` par une mise à jour conditionnelle (« libre, ou échéance passée ») : une seule transaction
     l'obtient, sous SQLite comme sous PostgreSQL, que les concurrents soient des fils ou des processus. Le bail
     porte un jeton propre au passage, le nom du processus et une échéance (`KERYX_TACHES_BAIL_S`, 120 s), repoussée
     au tiers de sa durée tant que le passage dure. Il est rendu à la fin du passage. Bail non obtenu : le passage
     est sauté, sans attente. Processus tué : le bail expire et un autre le reprend (compteur `reprises`).
     Le verrou consultatif de PostgreSQL proposé par l'audit n'a pas été retenu : il n'existe pas sous SQLite, il
     demande une connexion tenue pendant tout le passage, et il ne dit pas qui travaille. La table de baux vaut pour
     les deux bases et porte aussi l'état de la tâche.
  3. **Arrêt propre.** À l'arrêt (cycle de vie FastAPI pour l'API, SIGTERM ou SIGINT pour le worker) : plus aucun
     passage ne commence ; les passages en cours se terminent et rendent leur bail, dans la limite de
     `KERYX_TACHES_ARRET_S` (25 s) ; les tâches à plusieurs unités de travail (file d'analyses, portails, demandes)
     s'arrêtent entre deux unités. Un passage encore en cours à l'échéance garde son bail, qui expire seul : le
     rendre laisserait un autre processus commencer pendant que celui-ci travaille encore. Le kit laisse 40 s aux
     conteneurs (`stop_grace_period`).
  4. **État visible.** La ligne de chaque tâche garde le début, la fin et la durée du dernier passage, le dernier
     succès, la dernière erreur, le nombre de passages et d'échecs, et le processus qui tient le bail. « État du
     système » les affiche, avec deux alertes : « en retard » (aucun passage commencé depuis trois intervalles et une minute) et
     « en échec » (le dernier passage a échoué). L'erreur gardée est le nom de l'exception, jamais son texte, qui
     peut contenir une donnée de client que l'Admin n'a pas à lire (ADR-0014).
  5. **Un réglage, `KERYX_TACHES`.** `api` : les tâches tournent dans l'API, comme avant ; c'est le défaut du
     tout-en-un et d'un portail. `worker` : l'API n'en exécute aucune, la commande `keryx worker` les porte ; c'est
     le défaut du mode console. `aucune` : personne (maintenance, essais). Les commandes en ligne ne démarrent
     toujours aucune tâche.
  6. **Mode worker : l'API n'a plus les sorties vers le relais, les portails et le modèle.**
     - Notifications : l'API inscrit la ligne `en_attente` et n'envoie rien ; la tâche `notifications-envoi` du
       worker relève la boîte d'envoi toutes les `KERYX_NOTIFY_ENVOI_S` secondes (2), par les mêmes prises atomiques.
     - Actions immédiates demandées par un utilisateur (bouton « Synchroniser maintenant », réinitialisation d'un
       portail, message d'essai d'un canal ou du moyen secondaire) : l'API inscrit une demande dans la table
       `taches_demandes` (des identifiants, aucun contenu de ticket), la tâche `demandes-api` du worker la fait, l'API
       rend son résultat. Sans worker, la demande est abandonnée après 15 s et l'utilisateur reçoit une erreur 503 :
       elle n'est pas faite plus tard.
     - Code d'activation d'un compte : il n'est pas écrit en clair dans une file. En mode worker il est rendu une
       fois à l'Admin, comme sans relais de messagerie.
     - Le modèle n'était déjà appelé que par la tâche d'analyse.
     L'API garde ses autres sorties, à la demande d'un utilisateur : indexeur et API Wazuh, horodatage, VirusTotal,
     OIDC.
  7. **Synchronisation : un seul cycle à la fois.** La tâche, le bouton de l'Admin et la commande
     `keryx synchroniser` prennent le même bail. Dans le worker, la tâche est réveillée par la tête de la file
     d'envoi, lue toutes les deux secondes : un changement validé par l'API part aussi vite qu'avant.
  8. **`keryx travailleur-llm` reste**, comme un worker limité à la tâche `analyse-llm` : même bail, même arrêt
     propre. Il tourne toujours avec `KERYX_LLM_POLL_S=0`.
  9. **Kit Docker.** Service `worker` (profil `worker`) : même image, commande `keryx worker`, aucun port, aucun
     réseau commun avec le reverse proxy ni avec Keycloak ; sonde `keryx worker --etat`. Console : le profil est
     imposé par `install.sh`, et les certificats de synchronisation comme le réseau `synchro-sortie` passent du
     service `keryx` au service `worker`.
- **Conséquences** :
  - Tout-en-un : rien ne change sans action de l'exploitant. Les tâches sont désormais protégées par leur bail :
    plusieurs processus du serveur deviennent sûrs pour les tâches de fond.
  - Console : **le déploiement change.** Sans service worker, plus aucune tâche ne tourne (notifications,
    synchronisation). « État du système » le signale (tâches en retard) et `install.sh` refuse de continuer tant que
    le profil manque. `KERYX_TACHES=api` garde l'ancien comportement, hors du kit.
  - Chaque passage coûte deux écritures courtes (prise et rendu du bail). Sous SQLite, où une seule écriture passe à
    la fois, les tâches à deux secondes d'intervalle ajoutent environ une écriture par seconde.
  - Les échéances se comparent à l'horloge du processus : les machines qui partagent une base doivent être à l'heure.
  - Une analyse du modèle dure plus que le délai d'arrêt : arrêtée en route, elle reste « en cours » puis est reprise
    par le mécanisme existant (deux fois `KERYX_LLM_DELAI_S`), comme avant.
  - Le relevé du parc par la route « Relever maintenant » garde son verrou local au processus ; seule la tâche
    périodique est sous bail.
- **Points ouverts** : faire porter le code d'activation par le worker (chiffré dans la demande) ; passer sous bail
  le relevé du parc à la demande ; retirer du service `keryx` d'une console le réseau `keryx-sortie` quand les
  sorties restantes (indexeur Wazuh, horodatage) auront leur propre réseau (lot « réseau Docker dédié ») ; essai du
  kit console avec worker sur de vraies machines.
- **Exigences** :
  - PDIS IV.3.8.d : « matrice des flux de référence » et filtrage « n'autorisant que les flux strictement
    nécessaires » (citations reprises de `docs/deploiement-docker.md`, texte du référentiel non reconsulté pour cet
    ADR). En mode worker, l'API à laquelle les utilisateurs se connectent n'a plus les flux vers le relais de
    messagerie, les portails ni le modèle : ils partent du seul worker, que personne ne joint.
  - PDIS IV.3.12 (messagerie dans la zone de notification) et IV.5.1.e (indicateurs, dont la disponibilité) :
    d'après `docs/conformite/couverture-pdis.md`, texte non reconsulté.
  - OWASP ASVS 5.0.0, texte consulté le 23/12/2026 : 15.4.1 (objets partagés entre fils accédés de façon sûre),
    15.4.2 (contrôle d'un état et action qui en dépend en une opération atomique : la prise du bail), 15.4.3
    (verrous employés de façon cohérente, logique de verrou gardée dans le code qui gère la ressource), 16.3.4
    (échec d'un contrôle journalisé), 16.5.2 (fonctionnement sûr quand une ressource externe ne répond pas : un
    relais ou un modèle en panne ne retient plus l'API en mode worker).
- **Tests** : `tests/test_taches.py` (deux exécuteurs et une seule exécution, bail expiré repris, bail renouvelé,
  arrêt propre et arrêt borné, mode console sans tâche dans l'API, boîte d'envoi relevée par le worker, demandes de
  l'API, `keryx worker --une-fois`, `--etat`, arrêt sur SIGTERM d'un processus réel, état du système),
  `tests/test_cli_sans_tache.py`, `tests/test_audit_export.py`, `tests/test_migrations.py` (migration `0042`),
  `web/tests/taches.test.mjs`.
- **Complément du 23/12/2026 (ADR-0047)** : une tâche de plus au registre, `findings-wazuh5` (lecture des alertes
  de Wazuh 5 dans l'indexeur des clients, `KERYX_WAZUH5_POLL_S`), hors portail, sous bail comme les autres.
