# ADR-0040 : Catalogue et réglage des règles de détection Wazuh

- **Statut** : lots 1 (catalogue et indicateurs), 2 (composant Kanban commun), 3 (réglages : API, Kanban, fiche), 4
  (entrée automatique et seuils), 5 (générateur XML 4.x), 6 (exception appliquée par Keryx), 7 (vérification,
  bulletin, registre) et 8 (envoi par Keryx à Wazuh 4.x) implémentés les 21 et 22/12/2026, publiés dans la
  0.16.0 (22/12/2026). Lot 9 (règles Wazuh 5 : générateur Sigma et envoi par l'API Content Manager) implémenté le
  23/12/2026. Deux points restent à trancher (voir la fin).
- **Contexte** : les mêmes faux positifs reviennent d'une semaine à l'autre et rien dans Keryx ne montre quelle règle
  les produit. Keryx ne tient ni la liste des règles de détection par client ni le bulletin d'état des règles que
  demande PDIS : la couverture était notée « Wazuh » (`docs/conformite/couverture-pdis.md`). Le mainteneur demande un
  Kanban de réglage des règles et, à terme, la gestion des règles Wazuh depuis Keryx. Wazuh 5.0.0, publié le
  15/12/2026, déplace la détection dans l'indexeur avec des règles de type Sigma et retire les routes `/rules`,
  `/decoders` et `/logtest` de son API (fichier `api/api/spec/spec.yaml` du tag `v5.0.0`, relu le 21/12/2026) :
  le format XML de Wazuh 4.x n'a pas d'avenir.
- **Décision** :
  1. **Catalogue par client** (lot 1). Table `regles_client` : une ligne par règle et par client, tenue par
     l'ingestion sous le verrou d'ingestion du client (identifiant, description, niveau et groupes de la dernière
     alerte, première et dernière alerte, alertes reçues hors doublons). Jamais partagée entre clients. Remplie à la
     migration 0039 à partir des tickets existants. Données internes à l'équipe : ni portail, ni archive de
     restitution ; détruite avec le client.
  2. **Indicateurs calculés à la demande** (lot 1), sur les tickets créés dans une fenêtre glissante (30 jours par
     défaut, 1 à 366) : tickets, tickets qualifiés (avec verdict), faux positifs, **taux de faux positifs = faux
     positifs / tickets qualifiés** (vide sans ticket qualifié), même taux pondéré par les alertes regroupées,
     tickets non qualifiés, vrais positifs, délai moyen de qualification, alertes brutes reçues dans la fenêtre,
     incidents avérés sur 180 jours (signalés pour ne pas régler à l'aveugle une règle qui a déjà servi), criticité
     imposée. Un ticket rouvert perd son verdict et sort des tickets qualifiés. Rien n'est recopié : un verdict corrigé
     change aussitôt le taux.
  3. **Réglage décrit indépendamment du format** (lots 3 à 7) : règle, type (exception ciblée, changement de niveau,
     désactivation, nouvelle règle), conditions typées, motif, origine (veille, demande du client, faux positifs,
     seuil), tickets qui le prouvent. Circuit en six états, sur un Kanban : à examiner, proposé, validé, déployé,
     vérifié, abandonné. La validation est faite par un manager **autre que l'auteur**. « Vérifié » compare les
     14 jours avant et après le déploiement. Une règle qui dépasse un seuil (50 % de faux positifs sur au moins
     10 tickets qualifiés en 30 jours, réglables par client ; choix du projet) entre seule dans « à examiner ».
  4. **Points d'application** :
     - **Wazuh, à la main** : Keryx génère le bloc XML 4.x (construit par un générateur XML, jamais par concaténation
       de texte libre ; valeurs typées), un humain le dépose et le déclare déployé, ce qui met à jour la version du jeu
       de règles du client (`version_regles`, déjà reportée sur chaque ticket).
     - **Wazuh, envoyé par Keryx** (demande du mainteneur, lot 8, facultatif par client) : second compte d'API dédié,
       distinct du compte de lecture, avec l'accord écrit du client. Keryx n'écrit que son propre fichier
       (`keryx_<CLE>.xml` dans `etc/rules`), teste le réglage avec `PUT /logtest` en rejouant les alertes brutes
       conservées, dépose le fichier (`PUT /rules/files/{filename}`, l'ancien est gardé), puis le rechargement
       (`PUT /manager/analysisd/reload`, présent en 4.14.10 et 4.14.11) reste décidé par un humain ; retour arrière en
       un clic. **Refusé sur un manager partagé entre plusieurs clients** : le droit `rules:update` de Wazuh ne se
       limite pas à un fichier (ressource `*:*:*`), un compte qui peut écrire le fichier de Keryx peut éteindre une
       détection pour tous les clients du manager. Wazuh 4.x seulement. Amende l'ADR-0030 (lecture seule) pour ces
       seuls clients.
     - **Keryx, à l'ingestion** (lot 6) : exception propre à un client. **Décision du mainteneur (21/12/2026) :
       l'alerte est écartée mais gardée.** Elle ne crée ni ticket ni notification, mais elle est conservée (même
       empreinte, même rétention qu'une alerte brute), rattachée au réglage et consultable sur sa fiche ; un analyste
       peut en faire un ticket. Validation par une autre personne que l'auteur, date de fin obligatoire (90 jours au
       plus, renouvelable), compteur visible des alertes écartées, jamais d'effet sur une alerte de criticité Élevée
       ou Critique. Écartés : la suppression sans trace (PDIS IV.2.1.aa, un vrai incident pourrait disparaître) et le
       ticket clos d'office en faux positif (notifications envoyées au client pour du bruit, registre et taux de
       faux positifs faussés). C'est un pansement en attendant le réglage dans Wazuh, que la carte rappelle.
  5. **Manager partagé** : la syntaxe 4.x n'a pas de condition sur le groupe d'agents. Sur un manager déclaré
     partagé, ni remplacement de règle (`overwrite="yes"`) ni désactivation : seules des règles filles qui visent des
     agents nommés du parc du client. Plage d'identifiants 110000 à 119999 réservée à Keryx (allouée pour tout Keryx au
     lot 5, ce qui la rend unique sur chaque manager).
  6. **Interface** : entrée « Règles » du menu de l'équipe, après « Parc Wazuh ». Le Kanban des réglages réutilisera
     un composant de tableau commun sorti de la page Kanban des tickets.
- **Lot 3, tel qu'implémenté** : tables `reglages` (référence `CLIENT-Rn` par client), `reglage_preuves` (tickets du même
  client et de la même règle) et `reglage_events` (historique). Transitions : à examiner vers proposé (motif d'au
  moins 20 caractères et conditions complètes) ou abandonné ; proposé vers validé (manager autre que celui qui a
  proposé), à examiner (renvoi, motif) ou abandonné ; validé vers déployé (version du jeu de règles déclarée, reportée
  sur le client) ou abandonné ; déployé vers vérifié (manager) ou validé (retrait, manager, motif). Un analyste
  n'abandonne que son réglage encore à examiner. Seul un réglage à examiner se modifie. Niveaux visés exprimés dans
  l'échelle de Wazuh 5 (`informational` à `critical`). Conditions typées : noms d'agents, adresses ou réseaux IP,
  champs `nom=valeur` sans caractère de contrôle. Chaque action est inscrite à l'historique et au journal d'audit
  (`reglage.*`, détails masqués à l'Admin). Application limitée à « Wazuh, à la main » jusqu'aux lots 6 et 8.
- **Lot 4, tel qu'implémenté** : seuil par client dans la Politique (`tenants.seuil_reglage` : actif, taux de faux
  positifs de 1 à 100 %, tickets qualifiés de 1 à 1000, fenêtre de 1 à 366 jours ; vide : 50 %, 10, 30 jours, actif).
  Quand une règle l'atteint, Keryx (auteur `keryx`) ouvre un réglage « à examiner », origine « seuil », type exception
  sans condition, avec le constat chiffré en motif et les faux positifs de la fenêtre en preuve (50 au plus). Les
  conditions restent à décrire par l'équipe : le réglage ne peut pas être proposé en l'état. Pas de second réglage tant
  qu'un réglage est en cours sur la règle, ni pendant la fenêtre qui suit un réglage vérifié ou abandonné (un abandon
  n'est pas rouvert à la qualification suivante). Réexamen : de la règle du ticket à chaque verdict, de toutes les règles
  du client au changement de seuil, de tous les clients par une tâche de fond (`KERYX_REGLAGES_SEUIL_S`, une heure).
  Le réexamen se fait dans une transaction à part, verrou du client pris d'abord comme à l'ingestion : un échec
  n'annule pas la qualification déjà enregistrée.
- **Lot 5, tel qu'implémenté** : `keryx/wazuh_xml.py` traduit un réglage validé en règle fille Wazuh 4.x, construite par
  ElementTree à partir des valeurs typées : `if_sid` sur la règle réglée ; agents par `<location type="pcre2">`
  ancré sur « (nom) » ; adresses et réseaux par `<srcip>` (un par valeur, combinés en « ou ») ; champs `data.*` par
  `<field>` ou, pour un champ statique de Wazuh (srcip, dstip, ports, protocol, action, id, url, data, extra_data,
  status, system_name, géolocalisation, srcuser et dstuser par `<user>`), par son option. Chaque valeur est comparée
  exactement (`^…$`) et échappée octet par octet (`\xHH`) : aucun caractère spécial de XML ni d'expression régulière
  n'est produit, ce que le générateur contrôle encore avant de rendre la règle. Exception et désactivation : niveau 0 ;
  changement de niveau : bas de la tranche de la correspondance officielle (informational 1, low 4, medium 7, high 10,
  critical 14), avec les groupes et la description d'origine quand ils sont sûrs ; l'alerte porte alors le numéro de la
  règle Keryx. Nouvelle règle : écrite à la main, non générée. Numéro de 110000 à 119999 attribué à la validation,
  jamais réutilisé ; unique pour tout Keryx (Keryx ne tient pas la liste des managers : c'est la seule façon de le
  garantir unique sur un manager partagé). **Manager partagé par défaut** : tant que le manager n'est pas déclaré dédié
  dans la Politique (`tenants.wazuh_manager_dedie`), et même déclaré s'il a un groupe d'agents ou la même API qu'un autre
  client, chaque règle est limitée aux agents connus du client (parc et tickets, 200 au plus), un agent inconnu du client
  est refusé et la désactivation n'est pas générée. Fichier `keryx_<CLE>.xml` : réglages validés, déployés ou vérifiés,
  exceptions avant changements de niveau (la première règle fille qui correspond l'emporte), contenu stable (empreinte
  SHA-256 inchangée tant que les réglages ne changent pas) et vide quand il n'y a rien à déployer. Aperçu sur la fiche,
  page « Fichier Wazuh » (réglages inclus et non générés avec la raison, contenu, consignes de dépôt), téléchargement
  inscrit au journal d'audit avec l'empreinte (`reglage.export_wazuh`), version proposée au déploiement : nom et
  empreinte du fichier. Manager en Wazuh 5 (version relevée par le parc) : refus explicite, le générateur Sigma reste à
  écrire. Raisons et avertissements renvoyés avec leur modèle et leurs paramètres, traduits par l'interface.
- **Lot 6, tel qu'implémenté** : application « Par Keryx, à l'ingestion », réservée aux exceptions ciblées (un
  changement de niveau ou une désactivation se règle dans Wazuh). Mise en service déclarée avec une durée de 1 à
  90 jours (`reglages.fin_at`) ; un manager la prolonge avec un motif (nouvelle fin comptée du jour, 90 jours au
  plus) ; le retrait (retour en « validé ») l'arrête aussitôt ; passé la fin, elle ne s'applique plus. Active : déployée
  ou vérifiée et avant sa fin. À l'ingestion, sous le verrou du client et après le catalogue (l'alerte compte toujours
  dans les alertes de la règle), une alerte d'une criticité autre qu'Élevée ou Critique que vise une exception active
  du client sur la même règle (mêmes critères que la règle générée : un agent parmi la liste, une adresse source parmi
  les réseaux, tous les champs à l'identique, natures combinées en « et ») est écartée : table `alertes_ecartees`
  (alerte telle que reçue, empreinte SHA-256, identifiant Wazuh, agent, criticité), audit `reglage.alerte_ecartee`,
  réponse 202 `{"status": "ecartee"}` ; la même alerte renvoyée n'est pas écartée deux fois. Ni ticket ni
  notification. Sur la fiche : liste des alertes écartées, alerte complète, bouton « Ouvrir un ticket » qui la repasse
  par l'ingestion sans les exceptions (dédoublonnage, criticité, notifications habituels), une seule fois ; compteur sur
  la carte du Kanban. Rétention : celle des alertes brutes (`conserver_contexte` compris) ; remises dans l'archive de
  restitution (`alertes-ecartees.json`) et détruites avec le client. Pas de règle Wazuh générée pour ces exceptions.
- **Lot 7, tel qu'implémenté** (`keryx/bulletin_regles.py`) :
  - **Vérification** : sur la fiche d'un réglage en service, les 14 jours qui précèdent la mise en service et ce qui
    est écoulé depuis (14 jours au plus) : alertes de la règle, alertes que visent les conditions de l'exception
    (relues dans les alertes brutes, 5 000 par fenêtre au plus), alertes écartées par Keryx, tickets, faux et vrais
    positifs, non qualifiés, tickets par jour. Déclarer vérifié reste possible avant 14 jours (le manager en juge) ;
    la comparaison vue à ce moment est gardée à l'historique (`verification`, avec `complet`). Un réglage vérifié se
    retire comme un réglage déployé (retour en « validé », manager, motif) : il reste au registre.
  - **Changements** : tirés de l'historique des réglages, une ligne par mise en service et par retrait (ou fin d'une
    exception de Keryx), avec l'effet sur la règle (nouvelle règle : créée ; désactivation : retirée, rétablie au
    retrait ; exception ou niveau : modifiée), l'origine et le motif (celui du réglage à la mise en service, celui du
    retrait sinon). Un réglage redéployé après un retrait a une période par déploiement.
  - **Bulletin d'état des règles** (onglet « Bulletin » des Règles, `/api/v1/bulletin-regles/{client}`, période du
    mois en cours par défaut, un an au plus) : synthèse (règles connues, déclenchées, créées, modifiées, retirées, vues
    pour la première fois, réglages en service et en cours, délai moyen après une demande du client, version du jeu
    de règles), répartition par origine, changements avec leur motif, règles vues pour la première fois, réglages en
    service (et alertes écartées) et en cours, 20 règles les plus déclenchées. PDF marqué TLP:AMBER, à remettre au
    client par l'équipe ; chaque production est inscrite au journal d'audit avec l'empreinte SHA-256 du document
    (`reglage.bulletin`, en-tête `X-Keryx-SHA256`). Le portail du client ne le montre pas (choix du projet : le
    catalogue et les réglages restent internes, le manager remet le document).
  - **Registre des règles** (`/api/v1/registre-regles/{client}`, JSON ou CSV) : une ligne par règle vue chez le
    client (premier et dernier déclenchement, alertes), puis une ligne par période de mise en service de chacun de ses
    réglages, avec la date et l'auteur du retrait et son motif ; rien n'est effacé. Export inscrit au journal d'audit
    (`reglage.export_registre`).
  - **Indicateurs** (Pilotage, IV.5.1.e, f) : nombre de règles connues, règles créées, modifiées ou retirées par mois
    et par origine, délai moyen entre la demande du client et la mise en service.
- **Lot 8, tel qu'implémenté** (`keryx/wazuh_regles.py`, onglet « Fichier Wazuh ») :
  - **Conditions**, toutes requises : manager déclaré dédié dans la Politique et non tenu pour partagé (pas de groupe
    d'agents, pas d'autre client sur la même API) ; adresse de l'API ; compte d'écriture des règles (second compte,
    chiffré, jamais relu, effacé avec un changement d'adresse ou de confiance TLS) et référence de l'accord écrit du
    client (son retrait efface le compte), saisis par l'Admin ; manager en Wazuh 4.x (version lue à chaque envoi). Sinon
    la page dit pourquoi et le dépôt à la main reste possible.
  - **Envoi** (manager) : Keryx lit le fichier `keryx_<CLE>.xml` en place (gardé pour le retour arrière), dépose le
    nouveau (ou retire le fichier quand plus aucun réglage n'en relève), puis rejoue par `PUT /logtest` des alertes
    conservées de chaque règle réglée (90 jours, 5 visées et 5 autres par réglage, 100 au plus) : la règle de Keryx
    doit s'appliquer aux alertes visées et à elles seules. Une session logtest neuve lit les fichiers sur le disque :
    l'essai ne change rien à l'analyse en cours. Une alerte non conforme, ou une erreur après le dépôt : le fichier
    précédent est remis. Une alerte visée dont la règle d'origine n'est pas reproduite (corrélation) est « non
    concluante ». Un envoi à la fois par client (`envois_regles.verrou`, unique), sans tenir le verrou d'ingestion ;
    libéré après 10 minutes si le processus s'est interrompu.
  - **Rechargement** (`PUT /manager/analysisd/reload`) : décidé par un manager, sur le dernier envoi déposé ; les
    réglages validés du fichier sont alors déclarés déployés, version « nom et empreinte du fichier », reportée sur
    le client. Les avertissements de Wazuh (règle ignorée, if_sid introuvable) sont relevés et affichés. Sans droit de
    rechargement, Keryx le dit et le rechargement se fait à la main.
  - **Retour arrière** en un clic (manager) : fichier précédent remis (ou retiré), rechargement si l'envoi avait été
    rechargé, réglages qu'il avait déployés repassés en « validé » avec un motif, version du client rétablie.
  - **Traces** : `reglage.envoi_wazuh`, `reglage.recharge_wazuh`, `reglage.retour_wazuh` (empreintes, réglages, résultat de
    l'essai), historique des envois sur la page, envois détruits avec le client.
  - **Droits du compte d'écriture** (relevés sur 4.14.10) : `rules:read` et `rules:delete` limités à
    `rule:file:keryx_<CLE>.xml` (le dépôt avec remplacement demande les deux) ; `rules:update` et `logtest:run` ne se
    limitent pas (`*:*`) ; `manager:read` et `manager:restart` pour le rechargement (facultatifs). `manager:restart`
    permettrait aussi de redémarrer le manager : Keryx n'appelle que le rechargement.
  - **Décision** : pas d'application « wazuh_api » par réglage, prévue à l'origine : c'est le fichier du client qui
    part, avec tous ses réglages « dans Wazuh » ; le choix entre dépôt à la main et envoi par Keryx est fait par client.
- **Lot 9, tel qu'implémenté (complément du 23/12/2026)** : règles d'un client passé en Wazuh 5 (`keryx/wazuh_sigma.py`,
  `keryx/wazuh_regles5.py`, `keryx/routes_regles5.py`). Les routes, le circuit de validation, le registre et le bulletin
  sont ceux des lots 3 à 8 ; seuls changent le format de la règle et la façon de la déposer.
  - **Sources** (dépôts `wazuh/wazuh`, commit `d474bba8`, et `wazuh/wazuh-indexer-plugins`, commit `80468da7`, au tag
    `v5.0.0`, lus le 23/12/2026) : `wazuh/docs/guide/migration/rules-4x-to-5x.md` (règles Sigma, espaces, pas de règle
    fille ni de corrélation, modificateurs, correspondance des champs vers le Wazuh Common Schema) ;
    `wazuh-indexer-plugins/docs/ref/modules/ruleset-management/rules.md` (format d'une règle) et `index.md` du même
    dossier (détecteurs) ; `docs/ref/modules/content-manager/api.md` (routes `rules`, `promote`,
    `logtest/detection`) ; `docs/dev/plugins/content-manager.md` (ce qui se modifie dans l'espace Standard) ;
    `docs/ref/security/permissions.md` (droits). Chaque point ci-dessous a ensuite été essayé sur un indexeur réel
    (voir « Essais du lot 9 ») ; ce qui n'a pas pu l'être est dit.
  - **Ce que Wazuh 5.0.0 permet**. Une règle est un document Sigma de l'index `wazuh-threatintel-rules`, rangé dans un
    espace : Standard (fourni par Wazuh), Draft, Test, Custom (en service). Il n'y a plus de règle fille, de niveau 0,
    de fichier de règles ni de rechargement. L'API Content Manager ne modifie une règle que dans l'espace Draft
    (`PUT /_plugins/_content_manager/rules/{id}`), puis la promeut vers Test et vers Custom. **Une règle de l'espace
    Standard ne se modifie pas et ne se désactive pas seule** : la documentation ne permet d'y changer que la
    politique, les filtres et l'état d'une intégration entière, et l'essai le confirme (400 « is not in draft space »).
    La phrase du guide de migration « Users can disable items but cannot modify them » vaut pour une intégration, pas
    pour une règle. Une copie Custom d'une règle Standard ne la remplace pas : les deux produisent leur alerte pour le
    même événement (essayé), donc une copie avec exception ne retire aucun bruit.
  - **Traduction d'un réglage**, pour une règle de l'espace Custom seulement. Keryx lit la règle en service dans
    l'indexeur du client et calcule la règle modifiée ; la règle part entière, puisque l'API remplace le document.
    - Exception : une sélection `keryx_<CLE>_R<n>` ajoutée à `detection` et la condition
      `(<condition d'origine>) and not keryx_<CLE>_R<n>`. Agents : `wazuh.agent.name` (liste, « ou ») ; adresses
      source : `source.ip|cidr` (liste de réseaux, IPv4 et IPv6) ; champs : nom du Wazuh Common Schema et valeur
      comparée exactement. Dans une valeur, `*` et `?` sont des jokers pour Wazuh : Keryx écrit `\*`, `\?` et `\\`.
      La comparaison est sensible à la casse. `source.ip` et `destination.ip` passent par `|cidr`.
    - Changement de niveau : champ `level` (les niveaux des réglages sont déjà ceux de Wazuh 5). Désactivation :
      `enabled: false`.
    - Chaque réglage laisse une marque dans `metadata.references` (« Keryx ACME-R3 : exception », « Keryx ACME-R4 :
      niveau, origine medium ») : la règle d'origine se retrouve à partir de la règle en place, sans table de plus
      dans Keryx. Un réglage abandonné après sa mise en service est retiré de la règle à la génération suivante ; les
      marques d'un autre client restent en place.
    - Rien n'est du texte libre : noms de champ et valeurs viennent de la définition typée du réglage (lot 3), les
      noms de sélection de la référence du réglage. Un contrôle final refuse toute sélection de Keryx qui n'aurait
      pas la forme prévue.
  - **Ce que Keryx ne génère pas**, avec la raison affichée sur la fiche et dans le fichier : règle de l'espace Standard
    (Wazuh 5.0.0 ne le permet pas : choisir l'exception appliquée par Keryx, lot 6) ; règle inconnue de l'indexeur ou
    encore en préparation ; identifiant de règle 4.x (les réglages d'une règle 4.x sont à refaire sur la règle 5 qui la
    remplace) ; changement de niveau ou désactivation limités à des agents, des adresses ou des champs (une règle n'a
    qu'un niveau : il faudrait une seconde règle) ; champ d'alerte 4.x (`data.…`) ou hors du schéma ;
    `event.original` (non interrogeable) ; règle dont la condition engloberait la sélection ajoutée (`1 of them`) ;
    règle retouchée à la main de façon incohérente ; nouvelle règle (à écrire à la main, comme en 4.x).
  - **Indexeur partagé** (cas par défaut, comme le manager en 4.x ; partagé aussi quand un autre client lit le même
    indexeur). Une exception est limitée au groupe d'agents du client (`wazuh.agent.groups`, groupe du Parc Wazuh),
    ce que la syntaxe 4.x ne permettait pas, ou à défaut à ses agents connus ; un agent inconnu du client est refusé.
    Ni le niveau ni l'état d'une règle ne changent : ils vaudraient pour tous les clients. [PDIS IV.3.8.g] La règle
    d'un indexeur partagé peut porter l'exception d'un autre client (ses agents, ses adresses) : Keryx ne la montre
    qu'à une équipe qui suit aussi ce client.
  - **Fichier** `keryx_<CLE>_wazuh5.json` : une requête `PUT` par règle à modifier, les réglages, les consignes de
    dépôt, empreinte SHA-256, version proposée « nom et empreinte », téléchargement inscrit à l'audit
    (`reglage.export_wazuh`, avec le format). Le contenu ne dépend que des réglages et des règles d'origine : il est le
    même avant et après la mise en service. Pas de numéro 110000 à 119999 : la règle garde son identifiant.
  - **Envoi par Keryx** (API Content Manager), avec exactement les garde-fous du lot 8 : indexeur déclaré dédié et non
    tenu pour partagé, compte d'écriture des règles (le même réglage, chiffré, présenté ici à l'indexeur, effacé aussi
    quand l'adresse de l'indexeur change), accord écrit du client, envoi et mise en service par un manager, réglages
    validés par un autre manager que leur auteur, un envoi à la fois par client.
    - Envoi : Keryx vérifie que la règle est la même dans les espaces Draft, Test et Custom (personne n'a de
      modification en préparation, que l'envoi emporterait) et qu'elle n'a pas changé depuis la génération, garde la
      règle en service pour le retour arrière, écrit en Draft, promeut vers Test ces seules règles, puis les relit.
      Rien ne change en service.
    - Essai : pour chaque événement Wazuh 5 conservé de la règle (90 jours, 5 visés et 5 autres par réglage, 100 au
      plus), `logtest/detection` sur l'espace Custom (avant) puis Test (après). Conforme : un événement visé n'est
      plus détecté, un autre l'est encore, au niveau voulu. Non concluant : la règle en service ne détecte pas
      l'événement rejoué. Un événement non conforme : les règles d'avant sont remises et l'envoi est refusé.
    - Mise en service (remplace le rechargement) : promotion de Test vers Custom, refusée si l'espace Test n'est
      plus ce que Keryx a essayé ; les réglages validés sont alors déclarés déployés, version « nom et empreinte ».
      Wazuh refuse une désactivation qui laisserait un détecteur sans règle active (400, essayé) : Keryx affiche son
      message et l'envoi reste à annuler.
    - Retour arrière : règles d'avant remises en Draft et Test, et en Custom si l'envoi était en service.
    - Mêmes traces qu'en 4.x (`reglage.envoi_wazuh`, `reglage.recharge_wazuh`, `reglage.retour_wazuh`), avec le format.
  - **Choix du générateur** : la version du manager relevée par le parc (`Tenant.wazuh_manager_version`), comme prévu par
    `docs/memo-wazuh5.md`. Le relevé du parc échoue encore sur un manager 5 (champ `node_name` disparu de
    `framework/wazuh/core/agent.py`, tag `v5.0.0` ; non essayé sur un vrai manager 5) : la version lue par `GET /`
    avant l'échec est désormais gardée. Un réglage peut être ouvert sur une règle Wazuh 5 qui n'a produit aucun ticket :
    Keryx vérifie qu'elle existe dans l'indexeur du client. Il accepte l'identifiant Content Manager de la règle et
    celui que portent ses alertes (`wazuh.rule.id` d'une règle Custom : identifiant de sa copie Security Analytics).
  - **Limites connues** : l'ingestion des alertes Wazuh 5 n'existe pas encore (`docs/memo-wazuh5.md`), donc Keryx n'a
    aujourd'hui aucun événement Wazuh 5 conservé : l'essai se réduit à la relecture, et les réglages sont signalés
    « sans alerte à rejouer ». Le rejeu est écrit et essayé sur un vrai indexeur, mais la forme de l'événement que
    gardera l'ingestion reste à fixer par ce lot. Les colonnes `rule_id` du catalogue et des tickets font 32
    caractères (un UUID en fait 36) : à élargir par le lot d'ingestion ; seul `reglages.rule_id` (64) reçoit un UUID
    ici. Le rôle du compte d'écriture agit sur toutes les règles des espaces Draft, Test et Custom : Wazuh 5.0.0 n'a
    pas de droit par règle, d'où l'indexeur dédié. Les droits essayés sont dans `docs/regles-wazuh5.md` ; rien ne
    prouve qu'ils sont minimaux. L'import du fichier par le tableau de bord de Wazuh n'a pas été étudié.
  - **Essais du lot 9** (23/12/2026, conteneur jetable `wazuh/wazuh-indexer:5.0.0`,
    `sha256:1be5e14fe24ad87935f8f7fd1b8a801ccb3829dac61ad7d2299ca508fd34d61e`, 635 règles standard, sans moteur ni
    manager) :
    - `PUT …/rules/{id}` sur une règle Standard : 400 « Rule with ID '…' is not in draft space. ».
    - `logtest/detection` fonctionne sans le moteur, sur les espaces `standard`, `test` et `custom` ; `input` est un objet
      JSON (une chaîne est refusée), `integration` est l'identifiant de l'intégration (son titre est refusé).
    - Sélection d'exclusion : l'événement visé n'est plus détecté ; autre agent, autre adresse ou champ absent : il
      l'est encore. `wazuh.agent.groups: acme` correspond à un agent des groupes `default` et `acme`.
      `source.port: "22"` correspond au port 22 (champ numérique).
    - Sans échappement, `*` et `?` écartent des événements non visés ; avec, la comparaison est exacte.
    - Un champ `data.…` est refusé à l'écriture (400, « not part of the Wazuh Common Schema ») ; `event.original` est
      accepté et ne correspond jamais.
    - `promote` exige les six listes de `changes` ; avec les seules règles de Keryx sous `rules`, ces règles passent à
      l'espace suivant et l'espace Custom garde l'ancienne règle jusqu'à la seconde promotion. Que les autres contenus
      en préparation ne bougent pas vient de la documentation : l'essai n'avait qu'une règle en préparation.
    - L'indexeur complète la règle écrite (`metadata.supports: []`, `metadata.modified`) : la relecture en tient compte.
    - Alerte d'une règle Custom : `wazuh.rule.id` est l'identifiant de sa copie dans
      `.opensearch-sap-custom-rules-config` (dont `rule.document.id` est l'identifiant Content Manager), pas
      l'identifiant Content Manager. Alerte d'une règle Standard : l'identifiant de la règle.
    - Compte de lecture restreint : recherche des règles permise, écriture refusée (403). Compte d'écriture restreint :
      modification, promotions et essai permis, création de règle refusée (403).
    - `tests/test_wazuh5_reel.py` rejoue ce circuit avec le code de Keryx (`KERYX_TEST_WAZUH5`) : lecture, génération,
      écriture, promotion, essai avant et après, mise en service, règle reconnue à jour, changement de niveau, retrait.
  - **Exigences** : celles de cet ADR, lues le 21/12/2026 et non relues pour ce lot : PDIS IV.2.1.i (règles par client,
    historique), IV.2.1.m, n, o (règles implémentées, ajouts tracés, échec signalé), IV.3.8.g (cloisonnement). Aucune
    exigence du PRIS ni de l'ISO/IEC 27035 n'est citée pour ce lot : ces textes n'ont pas été consultés.
- **Lots** : 1. catalogue et indicateurs (fait) ; 2. composant Kanban commun (fait) ; 3. réglages : API, Kanban, fiche (fait) ;
  4. entrée automatique et seuils (fait) ; 5. générateur XML 4.x et export du fichier du client (fait) ; 6. exception appliquée par
  Keryx (fait) ; 7. vérification avant et après, bulletin d'état des règles et registre exportable (fait) ; 8. envoi par Keryx à
  Wazuh (managers dédiés, Wazuh 4.x) (fait) ; 9. règles Wazuh 5 : générateur Sigma, fichier et envoi par l'API Content Manager (fait).
- **Exigences** (PDIS v2.0, lu le 21/12/2026) :
  - **IV.2.1.i** : liste par commanditaire des règles mises en œuvre ou l'ayant été, avec dates d'introduction et de
    retrait, historique ; une règle retirée est marquée, jamais supprimée ; les modifications propres à un
    sous-périmètre sont détaillées. Le catalogue (lot 1) en est la base ; les dates d'introduction et de retrait
    viennent des réglages déployés (lots 3 à 7).
  - **IV.2.1.j, k, l** : bulletin d'état des règles au moins mensuel (créées, modifiées, retirées, motif), protégé ;
    hebdomadaire recommandé (lot 7).
  - **IV.2.1.h** : politique de marquage (identifiant, version, propriétaire, auteur, source, dates, sensibilité,
    diffusion, consignes d'analyse) : champs à ajouter au catalogue (lot 3).
  - **IV.2.1.m, n, o** : règles de la liste implémentées ; ajouts tracés ; échec d'implémentation signalé au client.
  - **IV.4.3.1.c** : revue de la liste des règles et des bulletins en comité opérationnel.
  - **IV.5.1.e** : nombre de règles, règles créées, modifiées ou retirées par mois selon l'origine, classement des
    20 règles les plus déclenchées ; **IV.5.1.f** : délai moyen de mise à jour des règles après une demande du client.
  - **IV.3.8.g** : cloisonnement par client.
  - ISO/IEC 27001/27002:2022 (gestion des changements, séparation des tâches) : texte non consulté, à vérifier avant
    de le citer.
- **Conséquences** : une écriture de plus par alerte ingérée (ligne du catalogue, sous le verrou déjà pris) ; un index
  `(tenant_id, rule_id, created_at)` sur les tickets ; le générateur XML 4.x reste pour les managers 4.x ; un
  client passé en Wazuh 5 relève du générateur Sigma (lot 9).
- **Essais** (22/12/2026, manager `wazuh/wazuh-manager:4.14.10` jetable, même version que la préproduction ;
  `wazuh-analysisd -t` et `wazuh-logtest` par sa socket ; documentation 4.14 « Rules syntax » et « Custom rules ») :
  - `location` d'un événement d'agent : « (nom) adresse->chemin » ; c'est aussi la forme à passer à `/logtest` pour
    simuler un agent. `<location type="pcre2">^\(web01\) </location>` vise web01 et pas web0 ; l'alternance couvre
    plusieurs agents. Les journaux du manager lui-même n'ont pas ce préfixe.
  - `<field name="agent.name">` est accepté au chargement mais ne correspond jamais : un réglage qui viserait l'agent
    ainsi ne s'appliquerait pas, sans erreur. Aucune option ne vise le groupe d'agents (confirmé).
  - Champs statiques (srcip, dstip, srcport, dstport, protocol, action, id, url, data, extra_data, status, system_name,
    srcgeoip, dstgeoip, srcuser, dstuser, user) refusés dans `<field>` (« Field '…' is static ») ; `<srcuser>` et
    `<dstuser>` n'existent pas ; `<user>` compare dstuser, ou srcuser sans dstuser. Toutes les options produites, avec
    `type="pcre2"`, passent `-t`.
  - Deux `<srcip>` : « ou » ; options différentes : « et » ; `<srcip>` accepte un réseau CIDR et l'IPv6.
  - PCRE2 sans mode UTF : `\xHH` compare un octet (valeur accentuée ou avec `<&>` comparée exactement), `\x{e9}` ne
    correspond pas. Wazuh ne décode pas les entités XML : `&amp;` reste tel quel dans une description.
  - Une règle fille de niveau 0 retire l'événement des corrélations de la règle mère : 12 échecs SSH déclenchent 5763
    (force brute) sans exception, jamais avec. Avertissement affiché sur chaque exception et désactivation.
  - Deux règles filles de la même mère qui correspondent : la première du fichier l'emporte.
  - Un groupe sans règle et un fichier fait d'un seul commentaire sont refusés ; un fichier vide est accepté.
  - `tests/test_wazuh_xml_reel.py` rejoue ces essais sur un conteneur (`KERYX_TEST_WAZUH_CONTENEUR`).
- **Wazuh 5** : prochaine grosse mise à jour du SOC (décision du mainteneur, 21/12/2026). Les lots 5 et 8 ont leur
  équivalent Wazuh 5 depuis le lot 9 (23/12/2026), choisi par la version du manager du client ; les lots 2 à 4, 6 et 7
  ne dépendent pas de la version. Le reste de la migration est dans `docs/memo-wazuh5.md`.
- **Tests** : `tests/test_regles.py`, `tests/test_reglages.py`, `tests/test_migrations.py` (remplissage du catalogue),
  `tests/test_reglages_wazuh.py` (générateur, numéro, fichier, manager partagé, cloisonnement, Wazuh 5),
  `tests/test_wazuh_xml_reel.py` (facultatif, vrai manager), `tests/test_reglages_keryx.py` (lot 6),
  `tests/test_regles_suivi.py` (lot 7), `tests/test_reglages_envoi.py` (lot 8, faux manager),
  `tests/test_wazuh_envoi_reel.py` (lot 8, facultatif, vrai manager), `tests/test_wazuh_sigma.py` (lot 9, générateur),
  `tests/test_reglages_wazuh5.py` (lot 9, faux indexeur `tests/fake_wazuh5.py` : aperçu, fichier, envoi, garde-fous,
  cloisonnement), `tests/test_wazuh5_reel.py` (lot 9, facultatif, vrai indexeur), `e2e/scenarios/99-regles.mjs` (catalogue, proposition
  par un analyste, validation et déploiement par le manager, règle et fichier générés, téléchargement).
- **Complément du 23/12/2026 (ADR-0047), clé du catalogue** : le catalogue des règles d'un client est tenu sur
  l'identifiant de règle tel qu'il arrive dans l'alerte : `rule.id` en 4.x, `wazuh.rule.id` en 5 (UUID ; colonnes
  portées à 64 caractères, migration `0046`). La criticité imposée par règle et la table MITRE portent sur cette
  même clé. Le catalogue garde le niveau d'origine en texte (`niveau_texte`), l'espace de la règle (`espace`) et son
  identifiant Content Manager (`cm_id` : celui du finding pour une règle standard ; pour une règle personnalisée
  promue, celui que donne `.opensearch-sap-custom-rules-config`, lu quand le compte de lecture en a le droit).
  Depuis la lecture des findings, les événements Wazuh 5 conservés servent à l'essai avant mise en service du
  lot 9 ; le relevé du parc réussit sur un manager 5. La version du client suit désormais le choix de la Politique,
  puis la version du manager, puis le format des dernières alertes.
