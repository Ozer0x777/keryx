# ADR-0046 : Intégration de Velociraptor (investigation et réponse sur les postes depuis un ticket)

- **Statut** : **proposé** (23/12/2026). Étude de conception, sans code. Rien n'est décidé : chaque point de la
  « Décision proposée » attend l'avis du mainteneur, et les questions ouvertes sont listées à la fin. Aucune partie
  n'a été essayée sur une instance Velociraptor : les faits cités viennent de la lecture des sources (voir
  « Faits vérifiés »).
- **Contexte** : Keryx reçoit les alertes de Wazuh et suit l'incident, mais l'analyste qui veut regarder le poste
  (processus, connexions, fichier suspect) ou l'isoler du réseau doit passer par un autre outil, et ce qu'il y fait
  n'est rattaché au ticket que s'il le recopie. Le mainteneur propose de relier Keryx à Velociraptor (outil libre de
  collecte et de réponse sur les postes, déjà pourvu d'un agent, d'un serveur et d'une API) pour déclencher depuis un
  ticket une collecte, puis une action de réponse. L'idée d'un pilote noyau ou d'un mécanisme anti-altération propre
  à Keryx a été évoquée en même temps : elle est écartée ici, avec ses raisons.
  Ce que Keryx fait déjà et que cette étude réutilise : registre des preuves avec empreinte et chaîne de possession
  (ADR-0008, ADR-0018), mesures d'endiguement proposées par l'équipe et décidées par le commanditaire (PRIS VI.5.4),
  parc d'agents Wazuh en lecture seule (ADR-0030), battement de cœur (ADR-0032), écriture vers un outil du client
  seulement avec un accord écrit et une validation par un second manager (ADR-0040), sorties réseau portées par le
  worker en mode console (ADR-0043), cloisonnement par la route puis par le filtre de l'ORM (ADR-0044).

## Exigences

Références reprises des documents du dépôt (`docs/conformite/couverture-pris.md`, `couverture-pdis.md`, ADR cités).
Les référentiels ne sont pas dans le dépôt et n'ont pas été relus pour cette étude : chaque numéro est à contrôler
sur le texte avant d'accepter l'ADR.

- **PRIS VI.5.3.d** (registre des actions : date et heure, description, objet, dont une ressource du SI cible) :
  aujourd'hui « Partiel », faute d'inscription structurée d'une action sur une ressource du SI cible. Une collecte ou
  une isolation lancée depuis Keryx est exactement une telle action : l'intégration donne l'objet logiciel qui
  manquait. Le sous-numérotage plus fin (« VI.5.3.x ») n'apparaît pas dans le dépôt : non vérifié.
- **PRIS VI.5.3.c** (registre des informations et supports collectés : description, date et heure, méthode,
  sensibilité) : chaque résultat de collecte devient une pièce du registre des preuves.
- **PRIS VI.5.4.a, b** (mesures d'endiguement proposées et réévaluées, procédures d'urgence) : une isolation est une
  mesure d'endiguement ; elle se rattache à une mesure acceptée par le commanditaire.
- **PRIS VI.3.b, c, d** (posture et niveau de discrétion vis-à-vis de l'attaquant) : une collecte ou une isolation
  se voit depuis le poste. En discrétion élevée, l'action doit être refusée ou confirmée explicitement, comme la
  recherche VirusTotal l'est déjà (VI.5.2.4).
- **PRIS IV.3.d** (moindre privilège) et **IV.1.d** (consentement avant communication à un tiers).
- **PDIS IV.3.8.g** (cloisonnement entre clients, au minimum logique), **IV.3.8.d** (sorties de l'API exposée),
  **IV.3.9.c** (journalisation), **IV.3.10.a** (seules les interconnexions listées sont permises : le lien de Keryx
  vers un serveur Velociraptor en est une nouvelle, **à vérifier** sur le texte), **IV.2.2.r** et **IV.3.1.b** (perte
  de communication avec un équipement du service), auxquels répond la surveillance croisée des capteurs.
- **ISO/IEC 27037** (identification, collecte, acquisition et préservation des preuves numériques) et **RFC 3227**
  (collecte et archivage des preuves, ordre de volatilité, chaîne de possession) : cités par l'ADR-0008 ; textes non
  consultés pour cette étude. **ISO/IEC 27035** (gestion des incidents, phase de réponse) : citée par le README et
  `docs/fonctions-et-exigences.md` ; texte non consulté.

## Faits vérifiés sur Velociraptor

Sources lues le 23/12/2026, sans rien exécuter : dépôt `github.com/Velocidex/velociraptor`, branche principale,
commit `562dc32` (version déclarée 0.77.6 dans `constants/constants.go`), noté **[code]** ; dépôt
`github.com/Velocidex/velociraptor-docs`, commit `235622c`, source du site docs.velociraptor.app, noté **[docs]**.
Le site lui-même n'a pas été consulté : l'identité entre le site publié et ce commit n'est pas vérifiée.

1. **API.** gRPC en flux, chiffrée, à authentification mutuelle par certificat : l'appelant présente un certificat
   émis par l'autorité interne du serveur Velociraptor. Seules les méthodes `Query`, `VFSGetBuffer` et `PushEvents`
   sont prises en charge pour un programme externe ; les autres servent à l'interface et peuvent changer d'une
   version à l'autre. L'API REST de l'interface n'est ni publique ni stable. Par défaut l'API n'écoute que sur
   127.0.0.1 (`API.bind_address`, port 8001 dans l'exemple).
   [docs `content/docs/server_automation/server_api/index.md`]
2. **Fichier « api client ».** `velociraptor config api_client --name N --role R fichier.yaml` produit un fichier
   YAML qui contient la clé privée, le certificat, le certificat de l'autorité et l'adresse de connexion. Le
   certificat vaut **un an**. La clé y est en clair (une phrase de passe existe mais ne convient pas à un programme
   sans opérateur). Révocation : retirer tous les rôles du compte (`acl grant N --role ""`), sans liste de
   révocation. [docs, même page, et `content/docs/deployment/security/index.md`, « API client security »]
3. **Rôles et permissions.** Rôles : `reader`, `analyst`, `investigator`, `artifact_writer`, `administrator`,
   `org_admin`, `api`. Le rôle `api` donne `ANY_QUERY` et `READ_RESULTS` ; sans `ANY_QUERY`, `Query` est refusée
   même à un administrateur. `investigator` ajoute `COLLECT_CLIENT` et `START_HUNT` (entre autres).
   `ARTIFACT_WRITER` et `EXECVE` équivalent à un contrôle complet des postes. Les droits se donnent par
   organisation, pas par poste ni par collecte. [code `acls/roles.go`, `acls/acls.go`, `api/api.go` ; docs
   `deployment/security/index.md`, « Roles and permissions »]
4. **Artefacts « basic ».** Un compte qui n'a que `COLLECT_BASIC` ne lance que les artefacts marqués `basic` par
   l'administrateur (`artifact_set_metadata(basic=...)`). Pour un artefact `basic`, le serveur **ne contrôle pas**
   les `required_permissions` de l'artefact. `COLLECT_BASIC` est une permission unique par organisation : on ne
   peut pas donner un jeu d'artefacts `basic` à un compte et un autre jeu à un autre compte. Sur le poste, un
   artefact s'exécute sans aucun contrôle de droits : c'est au lancement, sur le serveur, que tout se joue.
   [code `services/launcher/acls.go` ; docs `content/docs/artifacts/security/_index.md`]
5. **Collecte et suivi.** `collect_client(client_id, artifacts, env ou spec, timeout, max_rows, max_bytes,
   cpu_limit, urgent, org_id)` planifie une collecte et rend aussitôt un identifiant de « flow » ; permissions
   admises : `COLLECT_CLIENT`, `COLLECT_SERVER` ou `COLLECT_BASIC`. La collecte est **asynchrone** : un poste hors
   ligne la reçoit à sa reconnexion, des jours plus tard s'il le faut. États d'un flow : `RUNNING` (planifié), `WAITING`
   (remis au poste, en attente), `IN_PROGRESS`, `UNRESPONSIVE`, `FINISHED`, `ERROR`. La fin d'un flow est publiée
   sur la file `System.Flow.Completion` (`watch_monitoring`, `READ_RESULTS`). `flows()`, `flow_results()`,
   `source()` et `uploads()` demandent `READ_RESULTS`. **`cancel_flow()` et `get_flow()` demandent
   `COLLECT_CLIENT`** : `COLLECT_BASIC` ne suffit pas. Aucune date d'expiration d'une collecte non remise n'a été
   trouvée dans la définition du flow. [code `flows/proto/artifact_collector.proto`, `vql/server/flows/*.go` ; docs
   `content/vql_reference/server/collect_client`, `flows`, `cancel_flow`, `get_flow`, `uploads`]
6. **Fichiers collectés.** Un fichier envoyé par le poste porte une empreinte SHA-256 calculée à l'envoi (champ
   `sha256` de la réponse d'envoi). `VFSGetBuffer` rend le contenu d'un fichier du serveur à un compte qui a
   `READ_RESULTS`. `create_flow_download()` fabrique l'archive ZIP d'un flow (mot de passe possible) et demande
   `PREPARE_RESULTS`. Artefact de collecte de fichiers fourni : `Generic.Collectors.File`.
   [code `uploads/api.go`, `uploads/client_uploader.go`, `api/filestore.go`, `api/proto/api.proto`,
   `artifacts/definitions/Generic/Collectors/File.yaml` ; docs `vql_reference/server/create_flow_download`]
7. **Requêtes.** Les valeurs ne doivent jamais être insérées dans le texte d'une requête VQL (injection, comme en
   SQL) : la requête reste constante et les valeurs passent par les variables d'environnement de l'appel (`env`).
   [docs `server_api/index.md`, « Passing data to API calls »]
8. **Organisations.** Un serveur peut porter plusieurs organisations (« orgs ») : postes, stockage, droits, artefacts
   personnalisés et journal d'audit séparés par organisation. Un poste est rattaché à une organisation par un secret
   partagé de sa configuration (`Client.nonce`) ; **l'autorité et les clés sont communes à toutes les
   organisations**. L'appel d'API choisit l'organisation par `org_id`, et le droit `ANY_QUERY` est contrôlé dans
   cette organisation. La documentation qualifie elle-même cette séparation de **souple** (« soft separation ») :
   elle déconseille d'y donner accès à des utilisateurs non fiables, signale que l'organisation racine agit sur les
   autres (ses artefacts personnalisés sont visibles partout, un administrateur de la racine est un administrateur
   global), que les rôles attribués par SAML ou OIDC valent dans toutes les organisations, et recommande **une
   instance par client quand une vraie isolation des données est exigée**.
   [docs `content/docs/deployment/orgs/index.md`, `deployment/security/index.md`, « Managing org access » et « The
   root org » ; code `api/api.go`, méthode `Query`]
9. **Isolation réseau.** Trois artefacts fournis, que l'interface appelle par le bouton « Quarantine host » en
   posant l'étiquette `Quarantine` : `Windows.Remediation.Quarantine` (politique IPsec par `netsh ipsec`),
   `Linux.Remediation.Quarantine` (table nftables, exige `nft`), `MacOS.Remediation.Quarantine` (ancre Packet
   Filter). Tous bloquent le trafic sauf DNS, DHCP et le serveur Velociraptor, vérifient après application que le
   serveur reste joignable et **retirent la politique sinon**, et se lèvent par le paramètre `RemovePolicy`.
   Différences relevées :
   - Windows : destinations supplémentaires par `RuleLookupTable` ; pas d'essai d'une destination interdite ; ne
     s'applique pas quand une politique IPsec de domaine est en vigueur ; `Windows.Remediation.QuarantineMonitor`
     réapplique la politique toutes les 10 minutes et la retire quand la requête s'arrête.
   - Linux : essai d'une destination interdite (`ForbiddenTestURL`, par défaut `https://www.google.com`) et retrait
     si elle reste joignable ; **aucun paramètre pour autoriser une destination de plus** ; le chemin de `nft`
     (`pathToNFT`) est un paramètre passé tel quel à l'exécution.
   - macOS : même essai d'une destination interdite ; destinations supplémentaires par
     `AdditionalAllowedDestinations` ; chemins de `pfctl` et de `curl` en paramètres ; **la politique ne survit ni
     à un redémarrage ni à un rechargement de Packet Filter** ; une procédure de levée manuelle est documentée.
   - Permissions déclarées : `EXECVE` et `NETWORK` (plus `FILESYSTEM_WRITE` sur macOS).
   [code `artifacts/definitions/Windows/Remediation/Quarantine.yaml`, `QuarantineMonitor.yaml`,
   `Linux/Remediation/Quarantine.yaml`, `MacOS/Remediation/Quarantine.yaml`,
   `gui/velociraptor/src/components/clients/host-info.jsx`]
10. **Parc.** `clients()` et `client_info()` (`READ_RESULTS`) rendent pour chaque poste son identifiant, la version
    et le nom de l'agent, la première et la dernière fois qu'il a été vu, sa dernière adresse, ses étiquettes.
    [code `api/proto/clients.proto`, `vql/server/clients/clients.go`]
11. **Mode verrouillé.** Un serveur en `lockdown: true` refuse à tous `EXECVE`, `FILESYSTEM_WRITE`,
    `ARTIFACT_WRITER` et d'autres permissions, pour ne servir qu'à la lecture hors incident.
    [docs `deployment/security/index.md`, « Lockdown mode »]

**Non vérifié** (à établir sur l'instance de test, ou sur un texte non consulté) :

- le comportement réel de tout ce qui précède : rien n'a été exécuté ;
- si un compte limité à `api` et `COLLECT_BASIC` suffit à tout le parcours (collecte, suivi par `flows()`,
  lecture des fichiers par `VFSGetBuffer`), et ce que `collect_client` rend quand le poste est inconnu ou d'une
  autre organisation ;
- si un artefact `basic` se lance encore sur un serveur en mode verrouillé ;
- la persistance de l'isolation après redémarrage sous Windows et sous Linux (seul le cas de macOS est écrit) ;
- le délai au bout duquel un flow passe `UNRESPONSIVE`, et l'absence d'expiration d'une collecte non remise ;
- les versions de Velociraptor où les trois artefacts d'isolation existent (celui de macOS porte la révision
  1.0.9) et la compatibilité de l'API entre versions ;
- la bibliothèque gRPC pour Python (`grpcio`) : prise en compte ou non d'un mandataire lu dans l'environnement,
  bornes de taille et de durée réglables (affirmations de mémoire, non relues) ;
- les exigences de signature d'un pilote noyau Windows et les conditions d'accès à ELAM et aux processus protégés
  (voir « Ce qui est écarté » : de mémoire) ;
- tous les numéros d'exigences PDIS et PRIS, ISO/IEC 27035 et 27037, RFC 3227 : repris du dépôt, textes non relus.

## Options comparées

1. **Un serveur Velociraptor par client, ou les organisations d'un serveur commun.**
   - *Instance par client* : cloisonnement par construction (autorité, clés, stockage et comptes distincts), une
     compromission ou une erreur ne touche qu'un client ; coût : un serveur à tenir par client.
   - *Organisations d'une instance commune* : économique pour de petits parcs ; mais séparation « souple » selon la
     documentation elle-même, autorité commune, organisation racine qui agit sur toutes les autres (fait 8).
   - Proposition : Keryx accepte les deux, déclarés par client comme le manager Wazuh (« instance dédiée » ou
     « organisation d'une instance partagée », **partagée par défaut**), avec la même prudence que l'ADR-0040 :
     la **collecte** est admise dans les deux cas ; la **réponse** (étape 2) n'est proposée que sur une instance
     déclarée dédiée, ou avec une acceptation écrite du risque par le client (question 2). Jamais de compte de
     l'organisation racine dans Keryx. Un compte d'API par client, donc un certificat par client : Keryx ne tient
     aucun secret qui ouvre deux clients.
2. **D'où part la connexion.**
   - *Depuis l'API de Keryx*, à la demande de l'utilisateur, comme l'indexeur et l'API Wazuh aujourd'hui : simple,
     mais l'API exposée aux navigateurs porterait la sortie la plus dangereuse de Keryx (PDIS IV.3.8.d).
   - *Depuis le worker seulement*, comme le relais de messagerie, les portails et le modèle de langage (ADR-0043) :
     l'API inscrit la demande en base, le worker la porte. Proposition retenue. La table des actions sert elle-même
     de file durable (prise atomique, comme la boîte d'envoi des notifications) : une action de réponse ne doit ni
     se perdre ni partir deux fois, ce que la table `taches_demandes`, abandonnée après 15 s, ne garantit pas.
     En tout-en-un sans worker (`KERYX_TACHES=api`), la tâche tourne dans le processus de l'API, comme les autres.
   - *Protocole* : gRPC est la seule voie prise en charge (fait 1). `keryx/sortie_http.py` (ADR-0042) ne couvre pas
     gRPC : il faut un module frère (`keryx/sortie_grpc.py`) qui tienne les mêmes règles (adresse résolue et
     contrôlée, TLS vérifié contre l'autorité du fichier d'API, aucun mandataire lu dans l'environnement, durée et
     taille bornées) et reste le seul endroit du code qui ouvre un canal gRPC. C'est une **dépendance nouvelle**
     (`grpcio`, `protobuf`, verrouillées avec empreintes) : à décider (question 5). Écartés : lancer le binaire
     `velociraptor` en sous-processus (un exécutable tiers de plus dans l'image), l'API REST de l'interface (ni
     stable ni prévue pour cela).
3. **Collecte seule, ou collecte et réponse.**
   - *Collecte seule* : lecture du poste, risque borné (charge, discrétion, données sensibles rapatriées), utile
     tout de suite pour la qualification et le registre des preuves.
   - *Réponse* : agit sur le SI du client ; une erreur coupe un service. Elle exige un accord, une validation et une
     vérification que la collecte n'exige pas.
   - Proposition : deux étapes livrées séparément, la seconde seulement après l'usage réel de la première.

## Décision proposée

### Étape 0 : connecteur, parc Velociraptor et surveillance croisée des capteurs

1. **Connecteur par client**, désactivé par défaut, réglé par l'Admin (une adresse appelée par le serveur est un
   réglage de sécurité) : adresse de l'API, identifiant d'organisation, fichier d'API déposé une fois, chiffré au
   repos (ADR-0006), jamais renvoyé ; changer l'adresse l'efface. Keryx affiche le nom du compte, l'échéance du
   certificat (un an, fait 2) et prévient 30 jours avant dans « État du système ». À l'essai de connexion, Keryx lit
   les droits effectifs du compte et **refuse un compte trop puissant** (`administrator`, `artifact_writer`,
   `org_admin`, permissions `EXECVE`, `ARTIFACT_WRITER`, `SERVER_ADMIN`, `IMPERSONATION`), comme il refuse un
   manager Wazuh partagé pour l'écriture des règles.
2. **Compte d'API minimal** : rôle `api` et permission `COLLECT_BASIC`, rien d'autre. L'administrateur Velociraptor
   du client marque `basic` les seuls artefacts du catalogue de Keryx (fait 4). C'est lui, donc le client, qui tient
   la liste de ce que Keryx peut lancer : Keryx ne peut pas l'étendre. Limite connue : sans `COLLECT_CLIENT`, Keryx
   ne peut pas annuler une collecte (fait 5) ; l'étape 2 revient sur ce point.
3. **Relevé du parc Velociraptor** par une tâche du registre (`parc-velociraptor`, même cadence que
   `parc-wazuh`) : poste, système, version de l'agent, dernière vue, étiquettes. Données internes, cloisonnées par
   client, effacées quand l'adresse change (les identifiants ne sont uniques que par serveur).
4. **Rapprochement des postes.** Un agent Wazuh et un poste Velociraptor sont rapprochés par leur nom d'hôte. Le
   rapprochement est une proposition : un nom absent, en double ou ambigu n'est jamais résolu d'office, et aucune
   action ne part sur un rapprochement que personne n'a confirmé.
5. **Surveillance croisée des capteurs**, côté serveur, sans rien installer sur les postes. Constats :
   - poste vu par Wazuh et pas par Velociraptor, ou l'inverse, au-delà d'un délai réglé par client ;
   - agent Wazuh ou Velociraptor arrêté **hors d'une fenêtre de maintenance** déclarée (objet nouveau : fenêtres
     par client, saisies par le manager) ;
   - version d'un agent changée **sans mise à jour déclarée** (version attendue par client, déclarée par le manager) ;
   - poste isolé par Keryx : attendu, donc pas un constat (voir l'étape 2).
   Chaque constat ouvre un ticket par l'ingestion ordinaire (dédoublonnage, criticité, notifications, audit), un
   seul par poste et par motif tant qu'il reste ouvert. Cela **revient sur la décision 7 de l'ADR-0030** (« pas de
   ticket automatique », décision du mainteneur) : à trancher (question 4). C'est la réponse proposée au besoin
   « anti-altération » : on ne peut pas empêcher un administrateur local d'arrêter un agent, mais on peut le voir
   depuis le serveur, par deux capteurs indépendants.

### Étape 1 : collecte en lecture depuis un ticket

1. **Catalogue fermé.** Keryx propose une liste d'artefacts de lecture, écrite dans le code avec, pour chacun, le
   système visé, les paramètres admis et leur type, les plafonds (durée, lignes, octets, processeur). Jamais de nom
   d'artefact ni de VQL libres. Premier catalogue visé (noms à confirmer sur l'instance de test) : informations du
   poste, processus, connexions réseau, persistance, collecte de fichiers nommés (`Generic.Collectors.File`).
   La collecte de fichiers rapatrie des données du client : elle est réglée à part dans la politique.
2. **Requêtes constantes**, valeurs passées par `env` (fait 7), `org_id` toujours fourni, identifiant du poste
   toujours repris du parc relevé pour ce client (jamais saisi).
3. **Parcours** : l'analyste demande une collecte sur le poste du ticket (poste rapproché et confirmé), avec un
   motif ; l'action suit la machine à états de l'étape 2 (la politique par défaut d'une collecte est « autorisée ») ;
   le worker l'envoie, suit le flow, puis rapatrie les résultats.
4. **Preuves.** Les résultats (lignes et fichiers) sont déposés comme une pièce **interne** du ticket, dans une
   archive ZIP construite par Keryx : empreinte SHA-256 calculée par Keryx à la réception, comparée pour chaque
   fichier à l'empreinte annoncée par Velociraptor (fait 6) ; registre de collecte rempli d'office (description,
   date et heure UTC, méthode « Velociraptor, artefact, identifiant du flow et du poste, version de l'agent »,
   sensibilité au plancher TLP du client) ; première ligne de la chaîne de possession ; horodatage qualifié si
   réglé (ADR-0018) ; analyse antivirus et quarantaine ordinaires (un fichier collecté sur un poste compromis est
   souvent malveillant : ADR-0008, ADR-0019). Au-delà des plafonds de l'ADR-0008 (20 Mo, 100 Mo décompressés) : la
   pièce devient une **preuve externe** (empreinte, lieu de conservation : le serveur Velociraptor, identifiant du
   flow), sans fichier dans Keryx. Jamais montré au client sans décision de l'équipe.
5. **Discrétion** (PRIS VI.3) : en discrétion élevée, la collecte demande une confirmation explicite qui rappelle
   qu'elle se voit depuis le poste ; le refus pur est une option de la politique.

### Étape 2 : actions de réponse

1. **Actions.** D'abord une seule famille : isolation réseau d'un poste et levée de l'isolation. Les autres
   (arrêt d'un processus, mise à l'écart d'un fichier) ne sont pas étudiées ici.
2. **Artefacts enveloppes.** Keryx ne lance pas directement les artefacts d'isolation fournis : marqués `basic`,
   ils laisseraient le compte choisir le chemin de l'exécutable lancé (`pathToNFT`, `PfctlPath`, `CurlPath`) ou les
   règles autorisées, donc exécuter ce qu'il veut sur le poste (faits 4 et 9). Le projet fournit des artefacts
   enveloppes (`Keryx.Isolation.Windows`, `.Linux`, `.MacOS`, et un artefact de **constat** par système) qui
   appellent l'artefact officiel avec des paramètres fixés, sans chemin ni règle libres. L'administrateur
   Velociraptor du client les installe, les relit et les marque `basic` : **cet acte matérialise l'accord du
   client** ; tant qu'il n'est pas fait, aucune action de réponse ne peut partir, quoi que règle Keryx.
   Conséquence du fait 4 : un second compte d'API « de réponse » n'apporterait pas de séparation réelle tant que
   les deux comptes n'ont que `COLLECT_BASIC` (question 3).
3. **Destinations gardées ouvertes.** L'isolation fournie coupe aussi l'agent Wazuh. La politique du client liste
   les destinations à garder (manager Wazuh, contrôleur de domaine si le client le veut) : possible sous Windows et
   macOS, **pas sous Linux** avec l'artefact fourni (fait 9). L'adresse d'essai « interdite » est réglée par
   client, à l'intérieur de son SI : la valeur par défaut interroge un site public depuis le poste.
4. **Machine à états** d'une action (collecte comme réponse), chaque transition horodatée, signée de son auteur
   et inscrite au journal :

   | État | Sens | Suite |
   |---|---|---|
   | Demandée | Un membre de l'équipe l'a demandée sur un ticket, avec un motif et la cible confirmée | Autorisée, Refusée, Annulée |
   | Autorisée | La politique du client est satisfaite (voir 5) | Envoyée, Annulée, Délai dépassé |
   | Envoyée | Le worker a planifié la collecte ; Keryx tient l'identifiant du flow | Exécutée, Échec, Délai dépassé, Annulée |
   | Exécutée | Velociraptor déclare le flow terminé sans erreur. **Ce n'est pas un succès** | Vérifiée, Échec |
   | Vérifiée | L'effet a été constaté par un contrôle distinct (voir 6) | Levée (isolation seulement) |
   | Refusée | Le valideur ou la politique l'a refusée, avec un motif | fin |
   | Échec | Flow en erreur, effet non constaté, ou artefact qui a retiré lui-même sa politique | fin ; une nouvelle demande est une nouvelle action |
   | Délai dépassé | Pas autorisée, pas remise au poste ou pas terminée dans le délai de la politique | fin, après tentative d'annulation |
   | Annulée | Retirée par le demandeur ou un manager avant l'exécution | fin |
   | Levée | Retour arrière : une action « levée de l'isolation », liée à la première, a été vérifiée | fin |

   Le retour arrière est une action à part entière, avec sa propre demande, son envoi et sa vérification (le poste
   doit de nouveau joindre la destination d'essai). Elle est toujours « autorisée » pour un manager : lever une
   isolation fautive ne doit attendre personne. Une isolation sans échéance n'existe pas : la demande porte une
   date de réexamen, rappelée à l'équipe (PRIS VI.5.4.a, mesures réévaluées).
5. **Politique par client et par action**, réglée par le manager dans « Politique des clients », chaque changement
   au journal d'audit. Niveaux, du plus fermé au plus ouvert :
   - **interdite** : valeur par défaut de toute action de réponse ;
   - **validation renforcée** : deux managers autres que le demandeur, et une décision du client sur cette action
     (mesure d'endiguement acceptée sur le portail ou rapportée avec son auteur) ; imposée d'office pour un poste
     marqué important (ADR-0003) ou de type serveur ;
   - **validation d'un manager** : un manager autre que le demandeur (comme le réglage des règles, ADR-0040) ;
   - **autorisée** : un analyste la lance seul, avec un motif ; valeur par défaut des collectes en lecture ;
   - **automatique** : lancée par Keryx sur un déclencheur (par exemple une collecte de premier niveau à
     l'ouverture d'un ticket critique). Proposée **pour la collecte seulement** ; jamais pour la réponse dans cet ADR.
   Indépendamment du niveau, toute action de réponse exige une **préautorisation écrite du client** enregistrée par
   le manager : référence du document, date, signataire, périmètre (postes ou groupes couverts, postes exclus),
   échéance. Sans elle, ou hors de son périmètre, l'action exige la décision du client pour ce ticket (niveau
   « validation renforcée »). Une préautorisation échue ferme les actions.
6. **Vérification réelle.** Une isolation n'est réussie que si elle est constatée :
   - le résultat de l'artefact est lu ligne à ligne : essai du serveur réussi, essai de la destination interdite
     réussi, aucune ligne de retrait de la politique (les artefacts fournis se retirent seuls en cas d'échec, fait 9) ;
   - puis une **seconde collecte**, l'artefact de constat, relit l'état sur le poste (politique IPsec, table
     nftables ou ancre PF présente) et refait l'essai de la destination interdite ;
   - quand l'agent Wazuh n'est pas gardé ouvert, sa déconnexion relevée par le parc (ADR-0030) est un constat
     indépendant de Velociraptor ; quand il l'est, Keryx le dit et ne s'appuie que sur les deux premiers ;
   - le constat est **répété** tant que l'isolation dure (cadence réglée), parce qu'elle peut tomber seule
     (redémarrage sous macOS, fait 9) : une isolation qui n'est plus constatée repasse en alerte et prévient
     l'équipe.
   Sous Windows, l'artefact fourni n'essaie pas de destination interdite : l'artefact de constat est le seul
   contrôle. Sans constat possible, l'action reste « Exécutée » et l'interface l'affiche comme **non vérifiée**.
7. **Ordres en attente.** Une collecte non remise part à la reconnexion du poste (fait 5) : un ordre d'isolation
   pourrait s'exécuter des jours après la décision. Keryx n'envoie donc une action de réponse que si le poste a
   été vu depuis moins d'un délai court (réglé, 2 minutes proposées), la marque urgente, et à l'échéance de la
   politique l'annule. L'annulation demande `COLLECT_CLIENT`, que le compte minimal n'a pas : soit on ajoute cette
   permission au compte (il peut alors lancer tout artefact client dont il a les permissions requises, mais
   toujours pas ceux qui exigent `EXECVE`), soit l'enveloppe refuse elle-même de s'appliquer passé une échéance
   reçue en paramètre. La seconde voie garde le compte minimal : proposée, à éprouver sur l'instance de test.
8. **Mode crise et procédure d'urgence** (PRIS VI.5.4.b) : aucune voie accélérée qui saute la validation n'est
   proposée. Une procédure d'urgence se prépare à l'avance par la préautorisation et le niveau de la politique.

### Journalisation

- **Registre des actions sur le SI cible** (PRIS VI.5.3.d) : table nouvelle, une ligne par action (ticket, client,
  ressource visée, nature, motif, demandeur, valideurs, décision du client ou préautorisation invoquée,
  identifiants Velociraptor, états et leurs dates, résultat, constat). Elle alimente l'annexe « registre des
  actions » du rapport d'analyse et fait passer VI.5.3.d de « Partiel » à « Couvert » pour ces actions ; une action
  faite à la main hors de Keryx pourrait y être saisie aussi (question 7).
- **Registre du ticket** : un événement interne par transition. Le client voit une isolation par la mesure
  d'endiguement à laquelle elle est rattachée, pas le détail technique.
- **Journal d'audit** : famille `velociraptor.*` (réglage du connecteur, demande, validation, refus, envoi,
  résultat, constat, annulation, levée, changement de politique, préautorisation), détails masqués à l'Admin.
- **Preuves** : résultat brut de chaque action de réponse et de chaque constat gardé comme pièce interne avec son
  empreinte, comme une collecte.
- Le journal d'audit de Velociraptor (par organisation) reste la trace côté client ; Keryx y apparaît sous le nom
  de son compte d'API, ce qui permet au client de recouper.

## Ce qui est écarté, et pourquoi

- **Pilote noyau, « hook » anti-altération, ELAM, processus protégé (PPL).** Un pilote exécuté dans le noyau de
  tous les postes d'un client fait porter au projet un risque sans rapport avec sa taille : une erreur arrête les
  machines du client, pas Keryx. Il exige une signature et un programme de l'éditeur du système (conditions non
  relues, de mémoire), un suivi de chaque version de Windows, des essais sur parc réel, une réponse à incident
  propre. Keryx est un outil de pilotage et de suivi : il n'a aujourd'hui aucun agent sur les postes, et ses
  capteurs sont ceux de Wazuh et de Velociraptor. Un attaquant administrateur du poste finit par arrêter un agent ;
  l'objectif réaliste est de **le voir**, ce que fait la surveillance croisée depuis le serveur, sans code sur le
  poste. À revoir seulement si un besoin précis, non couvert par cette surveillance, est constaté à l'usage.
- **Positionnement « EDR ».** Keryx avec Velociraptor ne fait aucune prévention locale : rien n'est bloqué sur le
  poste au moment de l'exécution. Les actions sont décidées par une personne, après l'alerte. La documentation et
  l'interface parleront d'investigation et de réponse à distance, jamais d'EDR.
- **Réponse automatique** (isolation déclenchée par une règle, sans personne) : une fausse alerte couperait un
  serveur de production. Écartée dans cet ADR.
- **VQL libre, choix libre d'un artefact, chasse sur tout un parc (« hunt »)** depuis Keryx : cela ferait du compte
  d'API un accès complet aux postes. Ces usages restent dans l'interface de Velociraptor.
- **Compte d'API administrateur, ou compte de l'organisation racine**, « pour que cela marche » : refusés par le
  connecteur.
- **Distribution ou installation de Velociraptor par Keryx** : le serveur et ses agents restent ceux du client ou du
  prestataire, installés par leurs soins.

## Risques

| Risque | Mesure proposée | Reste |
|---|---|---|
| Le compte d'API est une cible : qui le vole agit sur les postes du client | Compte minimal (`api`, `COLLECT_BASIC`), artefacts `basic` tenus par le client, un certificat par client, chiffré au repos, tenu par le seul worker, refus d'un compte trop puissant, échéance suivie, révocation documentée, API Velociraptor filtrée à l'adresse du worker | Le voleur peut lancer tout le catalogue `basic`, isolation comprise une fois l'étape 2 installée |
| Cloisonnement : action sur le poste d'un autre client | Connecteur, parc et actions portés par `tenant_id` (filtre de l'ORM, ADR-0044), `org_id` imposé, poste repris du parc du client, lignes de la matrice de cloisonnement pour chaque route ; réponse réservée à une instance dédiée | Sur une instance partagée, la séparation des organisations est « souple » (fait 8) |
| Isolation d'un serveur de production, ou du mauvais poste | Interdite par défaut, préautorisation avec périmètre et exclusions, validation renforcée pour les postes importants, cible confirmée et affichée (nom, système, adresse, dernière vue) à la demande et à la validation, retour arrière toujours ouvert au manager, date de réexamen | Une personne peut valider une erreur ; un poste mal inventorié n'est pas reconnu comme important |
| Poste isolé qui ne peut plus recevoir la levée | Les artefacts fournis se retirent si le serveur n'est plus joignable ; procédure de levée manuelle fournie au client pour chaque système | Adresse du serveur changée pendant l'isolation |
| Isolation crue réussie et qui ne l'est pas | Vérification en deux temps, constat répété, état « non vérifiée » affiché | Windows : un seul contrôle (fait 9) |
| Ordre exécuté longtemps après la décision | Poste vu récemment, échéance dans l'enveloppe, annulation | À éprouver (non vérifié) |
| Collecte qui alerte l'attaquant ou charge le poste | Discrétion du ticket, plafonds du catalogue | |
| Données sensibles du client rapatriées dans Keryx | Collecte de fichiers réglée à part, pièces internes, plancher TLP, rétention et destruction ordinaires | |
| Fichier malveillant rapatrié | Antivirus et quarantaine ordinaires, archives jamais extraites | |
| Dépendance nouvelle (`grpcio`) dans le worker | Verrouillée avec empreintes, isolée dans un module, absente de l'API en mode console | Surface de code natif ajoutée |
| API de Velociraptor qui change | Deux méthodes prises en charge seulement, version relevée et affichée, faux serveur de test fidèle | Compatibilité entre versions non vérifiée |

## Lots et prérequis

Prérequis avant tout code : une **instance Velociraptor de test** à version fixée, avec deux organisations, et trois
postes d'essai (Windows, Linux, macOS) qui portent aussi un agent Wazuh de la préproduction ; les réponses aux
questions 1 à 5. Ordres de grandeur, à affiner après le lot A :

| Lot | Contenu | Estimation |
|---|---|---|
| A | Essais à la main sur l'instance de test : lever chaque point « non vérifié », figer le catalogue et le compte minimal ; mise à jour de cet ADR | 2 à 3 jours |
| B | `sortie_grpc`, connecteur par client, faux serveur gRPC des tests, relevé du parc Velociraptor, page du parc | 4 à 6 jours |
| C | Rapprochement des postes, fenêtres de maintenance, versions attendues, surveillance croisée et tickets | 4 à 5 jours |
| D | Étape 1 : table des actions, machine à états, tâche du worker, catalogue, pièces et chaîne de possession, interface du ticket, registre des actions dans le rapport | 8 à 10 jours |
| E | Étape 2 : artefacts enveloppes et de constat, politique par client, préautorisation, validations, vérification répétée, levée, procédures de levée manuelle | 10 à 15 jours, dont les essais sur les trois systèmes |
| F | Documentation (déploiement, matrice des flux, sécurité, couverture PRIS VI.5.3.d), essais de bout en bout | 3 à 4 jours |

Les lots B et C ne demandent aucun droit d'action sur les postes et peuvent être livrés seuls. Le lot E ne commence
qu'après un usage réel du lot D.

## Questions ouvertes pour le mainteneur

1. L'ordre proposé (surveillance croisée, puis collecte, puis réponse) convient-il, ou la collecte passe-t-elle
   avant la surveillance croisée ?
2. Réponse sur une instance Velociraptor partagée entre clients : refus pur (comme l'écriture des règles sur un
   manager partagé), ou admise avec une acceptation écrite du risque ?
3. Un seul compte d'API par client, ou deux (collecte, réponse) en sachant que `COLLECT_BASIC` ne les sépare pas
   réellement ?
4. La surveillance croisée ouvre-t-elle un ticket d'office, ce qui revient sur la décision 7 de l'ADR-0030, ou
   seulement une alerte dans « État du système » et le canal d'astreinte ?
5. Accepte-t-on la dépendance `grpcio` et `protobuf` dans Keryx (worker), avec un module `sortie_grpc` qui complète
   l'ADR-0042 ?
6. La collecte automatique à l'ouverture d'un ticket critique : dès l'étape 1, plus tard, ou jamais ?
7. Le registre des actions sur le SI cible doit-il aussi recevoir les actions faites à la main hors de Keryx, pour
   couvrir PRIS VI.5.3.d en entier ?
8. Qui installe et tient les artefacts enveloppes chez le client : l'équipe du prestataire ou l'administrateur du
   client ? Sont-ils publiés dans le dépôt de Keryx (`integrations/`) ?
9. Sous Linux, l'artefact d'isolation fourni ne permet pas de garder le manager Wazuh joignable : accepte-t-on que
   l'enveloppe Linux écrive ses propres règles, ou l'isolation Linux coupe-t-elle Wazuh ?

- **Tests** : aucun, étude sans code. Prévus par lot : faux serveur gRPC (`tests/fake_velociraptor.py`), matrice du
  cloisonnement pour chaque route nouvelle, machine à états transition par transition, refus d'un compte trop
  puissant, empreintes comparées, isolation « exécutée » mais non constatée.
