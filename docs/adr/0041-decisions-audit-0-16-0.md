# ADR-0041 : Décisions issues de l'audit de la 0.16.0

- **Statut** : accepté (22/12/2026), décision du mainteneur, sur proposition argumentée après l'audit de la 0.16.0
  (journal d'audit, analyse par modèle local et appels sortants, cloisonnement, tâches de fond).
- **Contexte** : l'audit de la 0.16.0 a confirmé cinq faiblesses : export du journal d'audit sans garantie, contrôle
  insuffisant de la destination du modèle local, cloisonnement sans défense complémentaire, tâches de fond dans le
  processus de l'API, fichier `keryx/api.py` trop gros. Cinq points demandaient une décision ; les corrections suivent
  en trois versions (0.16.1, 0.17.0, 0.18.0).
- **Décision** :
  1. **Détails du journal d'audit exportés masqués par défaut** (0.17.0). Le réglage `KERYX_SYSLOG_DETAILS` vaut
     `masques` par défaut : la copie externe garde le numéro, l'acteur, l'action, l'objet, le sceau et une empreinte
     SHA-256 des détails, sans le contenu des tickets. `complets` n'est admis qu'avec un transport chiffré (TLS).
     Raisons : l'interface masque déjà ces détails à l'Admin (ADR-0014), et les administrateurs du manager Wazuh n'ont
     pas à les connaître ; la copie externe sert à prouver l'intégrité, pas à refaire l'enquête, et l'empreinte suffit
     à montrer que la base n'a pas été modifiée ; l'envoi actuel en UDP est en clair (PDIS IV.3.9.k). Les lignes
     courtes règlent aussi les dépassements de taille relevés par l'audit. Contrepartie acceptée : le texte modifié
     ne se relit que dans la base et ses sauvegardes.
  2. **Objets communs à tous les clients réservés à qui couvre tous les clients** (0.17.0). Un modèle de réponse
     commun ne se crée, ne se modifie et ne se supprime que par un manager affecté à tous les clients ; un manager
     limité à certains clients garde ses modèles propres à ces clients. Même règle pour la table de correspondance
     MITRE, en plus de l'Admin (référentiel sans donnée de client). Raisons : un texte recopié d'un ticket dans un
     modèle commun atteint l'équipe d'un autre client, et une correspondance MITRE change l'enrichissement des tickets
     de tous les clients ; cloisonnement (PDIS IV.3.8.g) et moindre privilège (PRIS IV.3.d). Une équipe dont les
     managers couvrent tous les clients ne voit aucun changement.
  3. **Serveur du modèle de langage sur une adresse publique refusé par défaut** (0.16.1). Adresses de la machine et
     du réseau privé admises, en HTTP ou HTTPS ; adresse publique seulement avec `KERYX_LLM_AUTORISER_PUBLIC=true`,
     en HTTPS, avec un avertissement au démarrage. Aucune redirection n'est suivie. Raisons : l'ADR-0039 et la
     documentation promettent qu'aucune donnée ne quitte la machine, le prompt contient les alertes du client, et
     l'hébergement doit rester en UE sans service externe ; un serveur public serait une communication à un tiers sans
     accord du client. La dérogation existe pour un serveur mutualisé et contractualisé, déclaré explicitement.
  4. **Row-Level Security de PostgreSQL : prévue, en dernier** (après la 0.18.0). Ordre : portée de session et filtre
     de l'ORM, puis séparation des rôles PostgreSQL (propriétaire des tables, application), puis RLS. Raisons :
     l'application se connecte aujourd'hui avec un rôle superutilisateur et propriétaire, qui contourne toute
     politique : RLS seule ne protégerait rien ; le filtre de l'ORM couvre l'erreur réaliste (un filtre oublié dans
     une route), échoue de façon visible et fonctionne sous SQLite, donc dans toute la suite de tests ; seul RLS couvre
     le SQL brut, qui n'est employé à aucun endroit sur des données de client. PDIS IV.3.8.g demande un cloisonnement
     au minimum logique, déjà assuré : RLS est une défense complémentaire. La séparation des rôles vaut pour elle-même
     (l'application ne peut plus supprimer de table).
  5. **Processus `keryx worker` : en option en tout-en-un, par défaut en mode console** (0.18.0). Raisons : les
     défauts réels des tâches de fond (notification restée en attente, saisie du portail rejouée deux fois, ordre des
     verrous) se corrigent dans la 0.17.0 quel que soit le mode, et un verrou par tâche rend les deux modes sûrs ; en
     tout-en-un, souvent une petite équipe sur une machine, un conteneur de plus coûte de la mémoire et de
     l'exploitation pour un gain faible ; en mode console, qui vise la qualification, seul le worker parle au relais
     de messagerie, aux portails et au modèle, et l'API exposée n'a plus ces sorties (PDIS IV.3.8.d).
- **Conséquences** : la 0.16.1 corrige les points rapides (appel du modèle, horodatage, notifications après retrait
  d'un client, commandes en ligne sans tâche de fond, export du journal rendu visible) ; la 0.17.0 la fiabilité
  (boîte d'envoi des notifications, rejeu idempotent, exportateur d'audit à curseur puis TLS, matrice de tests du
  cloisonnement, sortie HTTP commune, injection de prompt) ; la 0.18.0 l'architecture (worker, points de contrôle
  automatiques, réseau dédié au modèle, filtre de l'ORM). Le découpage de `keryx/api.py` suit, protégé par un test
  qui fige la description OpenAPI.
- **Exigences** : PDIS IV.3.8.d, IV.3.8.g, IV.3.9.c, IV.3.9.k ; PRIS IV.3.d ; ISO/IEC 27002:2022 8.15 (texte non
  consulté, cité par l'ADR-0007) ; OWASP ASVS 5.0.0 1.3.6, 16.2.5, 16.4.3 ; RFC 5425.
- **Tests** : décision 2, `tests/test_objets_communs.py` (l'import du référentiel ATT&CK suit la règle de la table
  de correspondance ; « tous les clients » se lit au moment de l'action) ; matrice du cloisonnement,
  `tests/test_cloisonnement_matrice.py` et `tests/cloisonnement_declarations.py`.
