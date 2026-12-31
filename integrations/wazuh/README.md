# Brancher Wazuh sur Keryx

Testé uniquement avec des alertes simulées : à valider sur ton manager Wazuh.

## 1. Créer la clé d'ingestion côté Keryx

```bash
python -m keryx.cli add-api-key ACME wazuh-manager-01
```

La clé n'est affichée qu'une fois. Une clé = un manager Wazuh = un client, sauf pour un manager partagé (ci-dessous). Elle se crée aussi dans l'interface
(Administration > Clés d'API). Avec le déploiement Docker (`deploy/docker`) :
`docker compose exec keryx python -m keryx.cli add-api-key ACME wazuh-manager-01` ; `install.sh` affiche en fin
d'installation le bloc `<integration>` avec l'adresse réelle.

**Un manager pour plusieurs clients** (ADR-0056) : donner à chaque client, dans Administration > Clients, la même adresse d'API
Wazuh, son compte et son groupe d'agents ; puis, dans Administration > Clés d'API, choisir « Serveur Wazuh partagé ». Le manager
n'a qu'une clé et qu'un bloc `<integration>` ; Keryx donne chaque alerte au client du groupe de l'agent. Une alerte sans client
certain, dont celles du manager lui-même (agent 000), attend sur la page « Alertes à attribuer » d'un manager d'équipe affecté à
tous ces clients.

## 2. Installer le script sur le manager Wazuh

Wazuh exige que les intégrations personnalisées soient nommées `custom-…` et placées dans
`/var/ossec/integrations/`. Le wrapper `custom-keryx` (sans extension) lance le script Python
avec l'interpréteur embarqué de Wazuh.

```bash
sudo cp custom-keryx.py /var/ossec/integrations/custom-keryx.py
sudo cp custom-keryx /var/ossec/integrations/custom-keryx
sudo chmod 750 /var/ossec/integrations/custom-keryx /var/ossec/integrations/custom-keryx.py
sudo chown root:wazuh /var/ossec/integrations/custom-keryx /var/ossec/integrations/custom-keryx.py
```

## 3. Déclarer l'intégration dans `/var/ossec/etc/ossec.conf`

```xml
<integration>
  <name>custom-keryx</name>
  <hook_url>https://keryx.example.eu/api/v1/ingest/wazuh</hook_url>
  <api_key>kx_REMPLACER_PAR_LA_CLE</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

Dans un **cluster Wazuh**, ce bloc `<integration>`, le script et son wrapper vont sur **chaque nœud qui analyse des
agents** (chaque nœud où les alertes sont produites), pas seulement sur le maître : un nœud sans le bloc n'envoie rien à
Keryx. La configuration de `ossec.conf` n'est pas synchronisée entre nœuds par le cluster.

`<level>7</level>` : seules les alertes de niveau 7 ou plus quittent le manager (même seuil que Keryx).

Si le certificat de Keryx est signé par une autorité privée (mode `local` ou `fourni` du déploiement Docker), le script
doit la connaître : variable d'environnement `KERYX_CA_BUNDLE` (chemin du certificat de l'autorité, PEM) dans
l'environnement du service `wazuh-manager`.

Puis : `sudo systemctl restart wazuh-manager`. Les traces de l'intégration sont dans
`/var/ossec/logs/integrations.log`.

### Limites observées côté Wazuh (préproduction, Wazuh 4.14.10, 27/11/2026)

Constats tirés des données d'un essai de quatre jours (24 568 alertes de niveau 7 ou plus), **non lus dans le code de
Wazuh** : à vérifier pour votre version.

- **Alertes de plus de 64 Kio jamais transmises.** Les 22 alertes de plus de 65 536 octets de la période n'ont été
  envoyées à aucune intégration, sans aucune trace dans les journaux du manager ; toutes les autres sont arrivées.
  Une alerte volumineuse (script PowerShell long, évènement chargé) peut donc ne jamais atteindre Keryx. À surveiller
  sur le manager, par exemple chaque jour :

  ```bash
  LC_ALL=C awk 'length($0) > 65536' /var/ossec/logs/alerts/alerts.json \
    | jq -c 'select(.rule.level >= 7) | {id, regle: .rule.id, agent: .agent.name}'
  ```

  Et réduire la taille de ces alertes à la source (champs repris en double dans le décodeur ou la règle).
- **Débit : une alerte à la fois.** Le manager lance le script une fois par alerte (environ 0,26 s chacune, soit
  quelque 14 000 alertes par heure au plus, Keryx en traitant une en 0,025 s). Une rafale plus rapide (campagne de
  tests, attaque bruyante) est mise en file puis livrée dans l'ordre : 30 minutes de retard ont été mesurées après
  une rafale de 9 640 alertes en 3 minutes. Cet arriéré n'est pas gardé sur disque : il est perdu si le manager
  redémarre avant de l'avoir livré (lu dans le code de Wazuh 4.14.12 pour l'ADR-0048, non essayé). Pour les règles
  très bavardes, regrouper côté Wazuh ou relever leur niveau ; une seconde intégration sur les mêmes alertes
  ralentit aussi la file. Le rattrapage (section 8) relit dans l'indexeur ce que l'envoi a perdu.
- **Horloge.** Le délai entre la production d'une alerte et sa réception se lit avec les heures du manager : mettre
  le manager à l'heure (NTP), sinon les délais affichés sont faussés.

## 4. (Optionnel) Importance des équipements

Pour pré-remplir l'importance (standard / sensible / vital) utilisée dans la gravité,
ajouter un label dans l'`ossec.conf` de l'agent concerné :

```xml
<labels>
  <label key="importance">vital</label>
</labels>
```

Keryx lit `agent.labels.importance` dans l'alerte. À vérifier sur ton instance que le label
apparaît bien à cet emplacement dans le JSON des alertes.

Depuis l'ADR-0047, l'importance se règle aussi dans Keryx, sur la fiche de l'agent (« Parc Wazuh », manager
d'équipe) : la fiche prime sur le label, qui reste lu quand elle ne dit rien. En Wazuh 5, seule la fiche existe.

## 5. (Optionnel) Journal d'audit de Keryx dans Wazuh

Définir `KERYX_SYSLOG_HOST` (nom, adresse IPv4 ou IPv6) sur le serveur Keryx, et le transport
(`KERYX_SYSLOG_TRANSPORT` : `tls` recommandé, `tcp`, ou `udp` par défaut) : le journal d'audit est envoyé en
syslog RFC 5424, ce qui aide le SOC à superviser son propre outil.

Ce que fait l'export (ADR-0007, complément du 23/12/2026) :

- un exportateur relit le journal après la dernière entrée envoyée (curseur gardé en base) : toutes les entrées
  partent, dans l'ordre, y compris celles de la ligne de commande (`keryx add-user`, `destroy-client`…), des
  tâches de fond et du journal rapatrié des portails (lignes marquées `origine="portail:CLE:N"`) ;
- après une panne du manager ou du réseau, les entrées en attente partent au retour du récepteur ;
- syslog n'accuse pas réception : après une coupure, les entrées envoyées dans la minute précédente sont
  renvoyées. Le récepteur doit écarter les doublons sur le couple `seq`, `hash`. Ce flux ne remplace pas le
  point de contrôle archivé (`keryx checkpoint`) ;
- par défaut les détails sont masqués : le message est `{"details_sha256":"…"}`. `KERYX_SYSLOG_DETAILS=complets`
  n'est admis qu'en `tls` ; une ligne ne dépasse alors pas `KERYX_SYSLOG_MAX_OCTETS` (1 024 par défaut) :
  au-delà, le message devient `{"tronque":true,"octets":N,"details_sha256":"…"}` ;
- `tls` : RFC 5425, port 6514 par défaut, cadrage par compte d'octets, certificat du récepteur vérifié
  (`KERYX_SYSLOG_CA` pour une autorité privée). `tcp` : RFC 6587, cadrage `octets` ou `lf`
  (`KERYX_SYSLOG_CADRAGE`) ;
- Administration > État du système affiche l'état (à jour, en retard, en échec), les entrées en attente, le
  dernier envoi accepté et la dernière erreur ; un échec est aussi écrit dans le journal de l'application ;
- ni configuration de réception, ni décodeur, ni règle ne sont fournis ici, et la réception par un manager
  Wazuh réel n'a pas été essayée (cadrage attendu en TCP, terminaison TLS) : à valider sur ton instance. Si le
  manager ne termine pas TLS lui-même, placer un relais syslog (rsyslog, par exemple) devant lui.

## 6. (Optionnel) Parc d'agents : compte de lecture de l'API du manager

Le tableau de bord « Parc Wazuh » de Keryx lit l'état des agents dans l'API REST du manager (port 55000 par défaut),
en lecture seule (ADR-0030). Créer côté Wazuh un utilisateur d'API dédié, limité à la lecture des agents du client :
une politique RBAC avec l'action `agent:read` sur la ressource `agent:group:<groupe du client>` (ou `agent:id:*` si
le manager ne sert qu'un client), rattachée à un rôle donné à cet utilisateur. Les noms exacts des actions et des
ressources dépendent de la version de Wazuh : **à vérifier dans sa documentation RBAC** avant de créer le compte.
Essayé le 27/11/2026 contre un manager Wazuh 4.14.10 avec un utilisateur portant le rôle prédéfini
`agents_readonly` (lecture des agents et des groupes) : relevé complet des agents.

Puis, dans Keryx (Admin, Administration > Clients > Paramétrer > Parc d'agents Wazuh) : adresse de l'API, groupe
Wazuh des agents du client (obligatoire si le manager sert plusieurs clients), identifiant et mot de passe. La même
autorité de certification que pour l'indexeur est utilisée. Keryx doit pouvoir joindre le manager (sortie réseau).

## 7. (Optionnel) Battement de cœur de la chaîne d'alerte

Une ligne de test part régulièrement du manager et traverse toute la chaîne (collecte, analyse, règle, intégration,
réseau) jusqu'à Keryx. Keryx la reconnaît, ne crée aucun ticket, note l'heure de réception et signale son absence :
bandeau de l'équipe, état du système de l'Admin, et canal d'astreinte du client s'il en a un. Sans battement, un
silence ne dit pas si la chaîne est coupée ou si tout est calme. Non essayé sur un manager Wazuh réel : à valider.

Sur **chaque manager (chaque nœud qui analyse)** du client :

1. la tâche planifiée : `sudo cp keryx-battement.cron /etc/cron.d/keryx-battement` (une ligne toutes les 5 minutes
   dans `/var/ossec/logs/keryx-battement.log`) ;
2. la règle : `sudo cp keryx-battement.xml /var/ossec/etc/rules/keryx-battement.xml` puis
   `sudo chown wazuh:wazuh /var/ossec/etc/rules/keryx-battement.xml` (règle 119990, niveau 3, groupe
   `keryx_battement` ; changer l'identifiant s'il est déjà pris) ;
3. dans `/var/ossec/etc/ossec.conf`, la lecture du journal et un second bloc d'intégration, filtré sur le groupe (le
   premier, filtré sur le niveau 7, ne l'enverrait pas) :

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/ossec/logs/keryx-battement.log</location>
</localfile>

<integration>
  <name>custom-keryx</name>
  <hook_url>https://keryx.example.eu/api/v1/ingest/wazuh</hook_url>
  <api_key>kx_MEME_CLE_QUE_LE_PREMIER_BLOC</api_key>
  <group>keryx_battement</group>
  <alert_format>json</alert_format>
</integration>
```

4. `sudo systemctl restart wazuh-manager`, puis vérifier la règle : `sudo /var/ossec/bin/wazuh-logtest` et coller une
   ligne du journal (attendu : règle 119990, groupe `keryx_battement`).

Dans Keryx, le manager active le battement du client dans **Politique des clients**, avec la période de la tâche
planifiée (5 minutes) et le délai d'alerte (15 minutes par défaut, au moins deux périodes). Le délai court dès
l'activation : un client activé mais jamais branché est signalé. Le retour des battements est signalé aussi.

## 8. Rattrapage : Keryx relit les alertes de Wazuh 4.x dans l'indexeur

L'envoi par le manager peut perdre des alertes sans que Keryx en refuse aucune : arriéré d'une rafale perdu au
redémarrage du manager, file sur disque du script pleine (`KERYX_SPOOL_MAX`, 50 000 fichiers) pendant une longue
panne de Keryx, alertes de plus de 64 Kio. Ces alertes sont dans l'indexeur du client. Depuis la 0.21.0, Keryx les y
relit et ingère celles que l'envoi n'a pas apportées (ADR-0049). L'envoi reste la voie normale : rien ne change sur
le manager.

**Ce que l'exploitant doit faire : rien de plus si l'indexeur du client est déjà réglé dans Keryx** (Admin,
Administration > Clients > Paramétrer > Contexte Wazuh : adresse, compte de lecture, autorité). Le rattrapage est
alors actif, pour chaque client en Wazuh 4. Si l'indexeur n'est pas réglé, le rattrapage ne fait rien pour ce
client : le régler suffit à le mettre en route.

- **Droits du compte de lecture** : l'action `read` sur `wazuh-alerts-*` (ou sur le motif d'index du client), sans
  aucun droit de grappe. C'est le compte déjà demandé pour le contexte d'un ticket. Essayé le 24/12/2026 sur un
  indexeur 4.14.10 avec ce rôle :

  ```json
  {"index_permissions": [{"index_patterns": ["wazuh-alerts-*"], "allowed_actions": ["read"]}]}
  ```

- **Indexeur partagé.** Dès que deux clients de Keryx peuvent lire les mêmes index, chacun doit avoir sa source
  (« Manager » : nom du manager, champ `manager.name` ; « Cluster » : champ `cluster.name`), du même type et de nom
  différent : sans elle, Keryx refuse de relire et l'affiche. Restreindre aussi le compte de lecture aux documents
  du client dans l'indexeur (sécurité au niveau du document) quand l'indexeur sert d'autres clients.
- **Plusieurs managers pour un client.** Une alerte se reconnaît à son identifiant et au manager qui l'a écrite :
  donner à chaque manager son propre nom d'hôte. Le niveau du bloc `<integration>` doit rester celui de Keryx
  (`KERYX_MIN_RULE_LEVEL`, 7).
- **Délai.** Seules les alertes de plus de cinq minutes sont relues (`KERYX_RATTRAPAGE_W4_DELAI_S`), pour laisser
  l'envoi arriver d'abord. Une alerte rattrapée ouvre donc son ticket avec au moins ce retard.
- **Rien d'antérieur n'est relu** : à la mise à jour, ou quand l'indexeur d'un client vient d'être réglé, la relecture
  part du premier passage. L'historique de l'indexeur ne devient pas des tickets.
- **Ce qu'il faut regarder.** Administration > État du système, ligne « Alertes Wazuh 4 rattrapées (24 h) », et
  l'état du rattrapage dans l'administration de chaque client. Un nombre non nul n'est pas une panne de Keryx : il
  dit que l'envoi du manager a perdu ou retardé des alertes. Vérifier alors `/var/ossec/logs/integrations.log`, la
  file `/var/ossec/var/keryx-spool`, les redémarrages du manager et le débit des règles bavardes. Chaque passage
  qui rattrape des alertes écrit `rattrapage.alertes` au journal d'audit ; les tickets concernés portent l'acteur
  `wazuh4:rattrapage`.
- **Couper le rattrapage** d'un client : même écran, case « Relire dans l'indexeur les alertes de Wazuh 4.x que
  l'envoi n'a pas apportées ». La coupure est tracée ; une alerte perdue par l'envoi n'ouvre alors plus de ticket.
  `KERYX_RATTRAPAGE_W4_POLL_S=0` le coupe pour toute l'instance.
- **Battement de cœur** (section 7) : inchangé et toujours utile. Le rattrapage rend les alertes perdues, il ne dit
  pas qu'une chaîne est muette ; un battement n'est jamais rattrapé.

Limites : un cluster de managers et plusieurs managers dans un même indexeur n'ont pas été essayés ; une alerte
indexée avec plus de vingt minutes de retard alors que d'autres ont été relues entre-temps n'est pas rattrapée
(`KERYX_RATTRAPAGE_W4_FENETRE_S`, jusqu'à 24 h) ; le rattrapage charge l'indexeur du client d'une recherche par
minute et par page de cent alertes au-dessus du seuil.

## Wazuh 5 : Keryx lit les alertes dans l'indexeur

Wazuh 5 n'a plus de bloc `<integration>` (un bloc restant empêche le manager de démarrer) : les sections 2 et 3 ne
valent que pour Wazuh 4.x. Pour un client en Wazuh 5, Keryx lit lui-même ses alertes (« findings ») dans l'indexeur
du client (ADR-0047). Rien n'est à installer sur le manager. Les deux versions fonctionnent en même temps : pendant
la bascule d'un client, ses alertes 4.x continuent d'arriver par sa clé d'ingestion. Le rattrapage de la section 8
ne vaut que tant que le client est tenu pour un Wazuh 4 : pendant une bascule, laisser la version sur « Wazuh 4 »
dans la Politique jusqu'à l'arrêt du dernier manager 4.x.

1. **Compte de lecture dans l'indexeur du client.** Créer un utilisateur dédié, avec un rôle limité à l'action
   `read` sur les motifs `wazuh-findings-v5-*` et `wazuh-events-v5-*`, sans aucun droit de grappe. Essayé le
   23/12/2026 sur un indexeur 5.0.0 : ce rôle suffit à la lecture des alertes, au contexte d'un ticket et au dernier
   événement par agent. Sur un indexeur partagé entre plusieurs clients, ajouter au rôle une sécurité au niveau du
   document sur le groupe du client :

   ```json
   {"index_permissions": [{"index_patterns": ["wazuh-findings-v5-*", "wazuh-events-v5-*"],
                           "dls": "{\"term\": {\"wazuh.agent.groups\": \"acme\"}}",
                           "allowed_actions": ["read"]}]}
   ```

2. **Source du client.** Dans Keryx (Admin, Administration > Clients > Paramétrer > Contexte Wazuh) : adresse de
   l'indexeur, compte de lecture, autorité de certification, et la source : « Cluster » (nom du cluster du client,
   champ `wazuh.cluster.name`) si le manager ne sert que ce client, « Groupe d'agents » (champ
   `wazuh.agent.groups`) si le manager est partagé. Dès que deux clients de Keryx lisent le même indexeur, la source
   est obligatoire pour chacun, du même type et de nom différent : sans elle, Keryx refuse de lire. Le groupe
   `default` et une source de type « Manager » sont refusés pour Wazuh 5. Un agent qui porte les groupes de deux
   clients n'est rattaché à aucun des deux.
3. **Activer la lecture** : même écran, « Lire les alertes de Wazuh 5 (findings) de ce client dans son indexeur ».
   La lecture part de l'activation (et des quinze minutes qui précèdent). L'état (dernière lecture, échec) est
   affiché à l'Admin et, dans la Politique, au manager d'équipe.
4. **Niveaux** : `critical` ouvre un ticket Critique, `high` Moyenne, `medium` Faible ; `low` et `informational`
   n'ouvrent pas de ticket (`KERYX_MIN_NIVEAU_WAZUH5`). Pour une règle `high` importante, imposer sa criticité dans
   la Politique (identifiant de la règle tel qu'il figure dans l'alerte).
5. **Importance des équipements** : les labels d'agent n'existent plus. Le manager d'équipe règle l'importance sur
   la fiche de l'agent, dans « Parc Wazuh ».
6. **Parc d'agents** (section 6) : inchangé, avec l'API du manager 5.
7. **Battement de cœur** (section 7) : la tâche planifiée et la règle XML ne servent plus. Avec le battement activé
   dans la Politique, Keryx le constate à chaque lecture : l'indexeur répond et un événement du client y a été écrit
   pendant la période. Régler le délai d'alerte au-dessus du plus long silence normal du parc du client.

Limites : Wazuh 5 n'a plus de corrélation dans les règles (une force brute devient une série d'alertes de niveau
bas, sous le seuil) et Keryx n'en invente pas ; un journal arrivé avec plus de quinze minutes de retard n'est pas lu
(`KERYX_WAZUH5_FENETRE_S`). L'essai du 23/12/2026 a été fait sans vrais agents : à valider sur ta préproduction.
Envoyer un finding d'essai par l'API : `curl ... -d @exemple-finding-wazuh5.json` (même commande que pour
`exemple-alerte.json`).

## Rétention des alertes côté Wazuh : 12 mois (à relever)

Le plan de projet fixe 12 mois pour les index `wazuh-alerts-*` (PDIS IV.2.2.w : 6 mois minimum ; PDIS IV.2.1.ee : analyse rétroactive sur 6 mois à la demande). Les exemples de la documentation Wazuh sont à 90 jours : à relever. Exemple de politique ISM (Wazuh indexer, onglet Dev Tools) :

```json
PUT _plugins/_ism/policies/wazuh-alerts-12-mois
{
  "policy": {
    "description": "Conserver les alertes Wazuh 12 mois puis les supprimer",
    "default_state": "hot",
    "states": [
      { "name": "hot", "actions": [], "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "365d" } } ] },
      { "name": "delete", "actions": [ { "delete": {} } ], "transitions": [] }
    ],
    "ism_template": [ { "index_patterns": ["wazuh-alerts-*"], "priority": 100 } ]
  }
}
```

Cette politique n'a pas été exécutée sur un indexer depuis Keryx : la tester sur un environnement de recette, et valider la durée avec le DPO. Côté Keryx, la rétention des alertes brutes se règle par client (Administration > Clients) et par `KERYX_RETENTION_MONTHS`.
