# ADR-0030 : Parc d'agents Wazuh

- **Statut** : accepté (24/11/2026). Amendé le 22/12/2026 par l'ADR-0040 (lot 8) : pour un client dont le manager est
  déclaré dédié et qui a donné son accord écrit, Keryx écrit son propre fichier de règles avec un second compte d'API
  distinct ; le compte de lecture du parc reste en lecture seule. Le 23/12/2026 (ADR-0040, lot 9), la même exception
  vaut pour un client en Wazuh 5 : le compte d'écriture est alors présenté à l'indexeur (API Content Manager), et la
  version du manager lue avant un échec du relevé est gardée.
- **Contexte** : un agent Wazuh arrêté ne produit plus d'alerte, et rien dans Keryx ne le montrait : un poste ou un
  serveur pouvait sortir de la surveillance sans que l'équipe le voie. Le mainteneur demande un tableau de bord des
  agents : état, version, depuis quand ils sont hors ligne.
- **Décision** :
  1. **Source** : l'API REST du manager Wazuh de chaque client, en lecture seule (`POST /security/user/authenticate`,
     `GET /` pour la version, `GET /agents` par pages). Keryx n'agit jamais sur Wazuh. Le dernier événement de
     chaque agent (tous niveaux, 30 derniers jours) vient de l'indexeur quand il est relié (ADR-0021), en une
     agrégation ; sans indexeur, la notion d'agent « silencieux » n'est pas proposée.
  2. **Connexion** : même connecteur que le contexte Wazuh (adresse résolue et contrôlée par Keryx, boucle locale,
     lien local et métadonnées refusés, TLS 1.2 au moins, autorité du client, aucune redirection, réponse bornée).
     Même autorité et même contrôle TLS que l'indexeur. Compte de lecture chiffré, jamais renvoyé ; changer
     l'adresse ou la confiance TLS l'efface.
  3. **Cloisonnement** (PDIS IV.3.8.g) : un manager qui sert plusieurs clients exige un groupe Wazuh par client,
     différent pour chacun et jamais `default` (qui contient tous les agents enregistrés sans groupe). Keryx demande
     ce groupe à l'API et **écarte lui-même** tout agent hors du groupe, et tout agent qui porte aussi le groupe d'un
     autre client du même manager (un agent Wazuh peut appartenir à plusieurs groupes). L'agent `000` (le manager)
     est ignoré. Changer ou retirer l'adresse de l'API efface l'état courant des agents du client : les numéros
     d'agent ne sont uniques que par manager. L'historique reste, rattaché à son manager d'origine (colonne
     `source`), et n'est jamais mêlé à celui d'un autre manager.
  4. **Relevé** toutes les `KERYX_WAZUH_AGENTS_POLL_S` secondes (300 par défaut, 0 = à la demande seulement), et à la
     demande par l'équipe (deux fois par minute au plus et par client).
  5. **Historique** : une ligne par changement d'état constaté, **conservée sans limite** (décision du mainteneur).
     Un agent absent d'un relevé n'est déclaré retiré qu'au deuxième relevé consécutif sans lui (une suppression
     dans Wazuh pendant un relevé paginé décale les pages) ; un numéro vu deux fois dans un relevé n'est compté
     qu'une fois. Le dernier événement est demandé à l'indexeur par lots de 5 000 agents ; « silencieux » n'est
     proposé que si le dernier relevé a pu lire l'indexeur.
     À la première observation, « depuis quand » vient du dernier contact (agent déconnecté) ou de l'enregistrement
     (jamais connecté). Disponibilité = temps actif sur le temps observé ; un agent jamais connecté ou en attente
     n'est pas compté (pas déployé n'est pas en panne).
  6. **Versions** : « en retard » si plus ancienne que le manager, « très ancienne » si autre version majeure ou trois
     versions mineures d'écart ou plus, « plus récente que le manager » signalée aussi. Ces seuils sont un choix du
     projet.
  7. **Pas de ticket automatique** (décision du mainteneur) : l'équipe ouvre à la main un ticket « agent
     déconnecté », qui passe par l'ingestion ordinaire (dédoublonnage, notifications envoyées au client, audit ;
     niveau 10, jamais sous le seuil d'ingestion de l'instance).
  8. **Le client voit son parc** (décision du mainteneur), sans les éléments internes : ni nœud du manager, ni tickets,
     ni le détail technique d'un relevé en échec (seulement qu'il a échoué). L'Admin règle l'accès mais ne lit pas
     le parc.
  9. **Pilotage et rapport périodique** : état du parc et disponibilité moyenne sur la période, agents les moins
     disponibles.
- **Exigences** : PDIS IV.3.8.g (cloisonnement par client, au minimum logique), lue et citée dans
  `docs/deploiement-docker.md`. Le suivi de l'état des sondes de collecte relève aussi de la disponibilité du service
  de détection ; l'exigence PDIS précise n'a pas été relue pour cet ADR : **à vérifier**.
- **Conséquences** : une sortie réseau de Keryx vers chaque manager (port de l'API, souvent 55000) ; un compte
  d'API par client à créer côté Wazuh ; avec plusieurs processus Keryx, un seul doit avoir le relevé actif.
- **Essayé contre un vrai manager** le 27/11/2026 (préproduction, Wazuh 4.14.10, compte au rôle `agents_readonly`) :
  authentification, version et liste des agents conformes après correction d'un défaut. Le « + » du tri `sort=+id`
  n'était pas encodé et valait un espace : le manager répondait 400 (« Not a valid sort field »). Il est désormais
  encodé (`%2B`) et le faux manager des tests (`tests/fake_wazuh_api.py`) refuse, comme le vrai, un tri mal formé.
- **Tests** : `tests/test_parc.py`, `e2e/scenarios/04-parc.mjs`, `e2e/scenarios/97-parc-ticket.mjs`.
- **Complément du 02/01/2027 (ADR-0056)** : un même manager saisi sous deux adresses pour deux clients est reconnu à ses agents, et les
  deux relevés s'arrêtent jusqu'à correction. Une réponse mal formée du manager est un échec affiché à l'équipe, plus une erreur 500.
- **Complément du 23/12/2026 (ADR-0047)** : un manager Wazuh 5 n'a plus le champ `node_name` ni d'agent `000` ; le
  demander vaut un refus (400, erreur 1724, constaté sur un manager 5.0.0). Keryx ne le demande qu'à un manager 4.x
  et refait la demande sans lui si la version n'a pas pu être lue. Pour un client en Wazuh 5, le dernier événement
  par agent se lit dans `wazuh-events-v5-*` (champ `wazuh.agent.id`). La fiche d'un agent porte l'importance de
  l'équipement, réglée par le manager d'équipe (`PUT /api/v1/parc/{client}/agents/{agent_id}/importance`).
