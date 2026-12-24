# Mémo : préparer Keryx pour Wazuh 5

- **Date** : 21/12/2026, mis à jour le 23/12/2026. **Statut** : les points 1 à 9 du plan sont codés (réglage des
  règles : ADR-0040, lot 9 ; réception des alertes, niveaux, contexte, parc, importance, battement : ADR-0047, le
  23/12/2026). Les décisions A à F sont prises (23/12/2026). Reste : l'essai sur une préproduction avec de vrais
  agents, avant la bascule du SOC sur Wazuh 5 (voir « À essayer »).
- **Sources** : Wazuh 5.0.0, publié le 15/12/2026. Dépôts `wazuh/wazuh` et `wazuh/wazuh-indexer-plugins` au tag
  `v5.0.0` (`api/api/spec/spec.yaml`, `framework/wazuh/core/agent.py`, `docs/guide/migration/*.md`, `docs/ref/`),
  comparés au tag `v4.14.11`. Lus le 21/12/2026. **Le 21/12/2026, rien n'avait été essayé sur un vrai Wazuh 5.** Le
  23/12/2026, les règles ont été essayées sur un indexeur `wazuh/wazuh-indexer:5.0.0` jetable, sans manager ni moteur :
  les points marqués **essayé** en viennent, et le détail est dans l'ADR-0040 (lot 9). Le même jour, un second essai
  (indexeur 5.0.0 avec son moteur de détection, manager `wazuh/wazuh-manager:5.0.0`, conteneurs jetables) a porté sur
  la réception des alertes et sur l'API du manager : voir « Essai du 23/12/2026 : réception des alertes » et
  l'ADR-0047.
- Points marqués **vérifié** : relus directement dans les sources citées. Les autres viennent de l'étude et sont à
  confirmer.

## En bref

Avant l'ADR-0047, Keryx ne fonctionnait pas avec un Wazuh 5 : l'ingestion, la criticité, le contexte de l'indexeur,
le parc et le battement de cœur cassaient. La détection passe du manager à l'indexeur, avec des règles Sigma et des
« findings » à la place des alertes. Depuis le 23/12/2026, Keryx lit lui-même les findings dans l'indexeur de chaque
client et gère les deux versions à la fois ; le tableau ci-dessous garde l'état de départ, la section « Plan » dit
ce qui est fait.

## Ce qui casse

| Fonction de Keryx | Wazuh 4.14 | Wazuh 5.0 | Effet |
|---|---|---|---|
| Envoi des alertes (`integrations/wazuh/`) | Bloc `<integration>` du manager | **Vérifié** : plus d'`integratord` ; un bloc `<integration>` restant empêche le manager de démarrer. Remplacé par les extensions Alerting et Notifications du tableau de bord (`integratord-notifications.md`) | Plus aucune alerte n'arrive |
| Identifiant de règle | Nombre (1 à 999999) | **Vérifié** : UUID de 36 caractères attribué par le serveur (`rules-4x-to-5x.md`) | Coupé à 32 caractères (`ingest.py`, `models.py`, `routes_admin.py`) |
| Niveau de règle, criticité initiale | 0 à 16 | **Vérifié** : `informational`, `low`, `medium`, `high`, `critical` | `ingest.py` rejette l'alerte ; `severity.py` à revoir |
| Parc d'agents (ADR-0030) | `GET /agents` avec `node_name` | **Vérifié** : `node_name` absent des champs d'agent | Le relevé échoue (`wazuh_agents.py`) |
| Format des alertes | `rule.*`, `agent.*`, `data.*`, `full_log` | Findings au schéma WCS : `wazuh.rule.*`, `wazuh.agent.*`, `source.ip`, `event.original`, `@timestamp` | Ingestion, MITRE (`mitre.py`), éléments relevés (`observables.py`) à adapter |
| Contexte de l'indexeur (ADR-0021, ADR-0031) | `wazuh-alerts-*`, `agent.id`, `manager.name` | `wazuh-findings-v5-*`, `wazuh-events-v5-*`, `wazuh.agent.id`, `wazuh.cluster.name` | `wazuh_context.py` à adapter ; les anciens index ne sont pas migrés |
| Importance des équipements (ADR-0003) | Label d'agent `importance` | Labels d'agent supprimés | Toujours « standard » |
| Corrélation | `frequency`, `if_matched_sid` | Supprimée : chaque règle est autonome (**vérifié** pour le chaînage) | Une force brute devient une série d'alertes `low`, sous le seuil de Keryx |
| Battement de cœur (ADR-0032) | Règle XML sur l'agent `000` | Plus d'agent `000` | À refaire |
| Règles (ADR-0040, lots 5 et 8) | XML, `/rules/files`, `/logtest` | **Vérifié** : ces routes n'existent plus dans l'API du manager | Fait le 23/12/2026 (ADR-0040, lot 9) : générateur Sigma et envoi par l'API Content Manager, pour les règles de l'espace Custom |

### Correspondance officielle des niveaux (vérifié, `rules-4x-to-5x.md`)

| Niveau 4.x | Niveau 5.x | Criticité Keryx actuelle |
|---|---|---|
| 0 | règle désactivée | pas de ticket |
| 1 à 3 | `informational` | pas de ticket |
| 4 à 6 | `low` | pas de ticket |
| 7 à 9 | `medium` | Faible |
| 10 à 13 | `high` | Moyenne (10, 11) ou Élevée (12, 13) |
| 14 à 16 | `critical` | Critique |

## Règles en Wazuh 5 (selon l'étude)

- Les règles sont des documents Sigma (JSON ou YAML) dans l'index `wazuh-threatintel-rules` de l'indexeur. Elles sont
  rangées en espaces : Standard (fourni par Wazuh, en lecture seule), puis Draft, Test et Custom.
- L'API Content Manager (`/_plugins/_content_manager/`) permet de créer, modifier et supprimer une règle en Draft, de
  la promouvoir en Test puis en Custom, et de la tester avant activation (`logtest`).
- Une règle peut viser les seuls agents d'un client avec `wazuh.agent.groups` : la limite du 4.x sur les managers
  partagés tombe.
- Les règles standard ne se modifient pas et ne se désactivent pas une à une (**essayé** : `PUT` refusé, 400 « is not
  in draft space » ; seuls une intégration entière ou son détecteur se désactivent). Cloner la règle ne sert à rien :
  la copie et la règle standard produisent chacune leur alerte pour le même événement (**essayé**). Pour une règle
  standard, il reste l'exception écartée-mais-gardée de Keryx (ADR-0040, lot 6), qui devient l'outil principal.
- Une règle personnalisée (espace Custom) se règle dans Wazuh : Keryx génère la règle modifiée et peut l'envoyer
  (ADR-0040, lot 9). Dans une valeur, `*` et `?` sont des jokers et la comparaison est sensible à la casse
  (**essayé**).
- Aucun rôle par défaut, hors `admin`, ne porte les droits d'écriture des règles. L'espace Draft est commun à tous les
  clients. Un rôle restreint suffit à modifier, promouvoir et essayer une règle (**essayé**, `docs/regles-wazuh5.md`),
  mais il vaut pour toutes les règles de l'indexeur : pas de droit par règle.

## Transition

- Pas de mise à niveau sur place : manager et indexeur 5 sont des installations neuves. Les agents 4.14 peuvent parler
  à un manager 5, avec moins de fonctions.
- Les règles personnalisées 4.x ne sont pas converties : à réécrire à la main.
- L'envoi des règles par Keryx (ADR-0040, lot 8 : fichier `keryx_<CLE>.xml`, `PUT /rules/files`, logtest, rechargement)
  ne vaut que pour la 4.x : Keryx lit la version du manager à chaque envoi et refuse un manager 5. En 5, il faudra
  écrire des documents Sigma dans l'espace Draft, avec un rôle d'écriture créé exprès (aucun rôle par défaut).
- Un manager 5 ne produit que le nouveau format. Keryx verra les deux formats tant qu'un client reste en 4.x.
- Rattrapage des alertes 4.x (ADR-0049, 0.21.0) : il ne vaut que pour un client tenu pour un Wazuh 4. Pendant la
  bascule d'un client, laisser sa version sur « Wazuh 4 » dans la Politique jusqu'à l'arrêt du dernier manager 4.x :
  ses findings sont lus en même temps dès que l'Admin a activé leur lecture. Une source de type groupe d'agents,
  faite pour Wazuh 5, refuse la relecture des alertes 4.x.
- Les anciens index restent en consultation : un ticket ancien doit continuer à lire l'ancien indexeur.

## Support de Wazuh 4 et 5 en même temps (décision du mainteneur, 21/12/2026)

Keryx gère les deux versions à la fois, avec une détection automatique :

- **Ingestion : le format de l'alerte fait foi.** Une alerte 4.x porte `rule.id` et un niveau numérique, un finding
  5.x porte `wazuh.rule.id` (UUID) et un niveau en mots. Chaque alerte est lue par le bon lecteur, sans réglage, y
  compris pendant la bascule d'un client.
- **Le reste : la version du manager.** Indexeur, parc et générateur de règles ne reçoivent pas d'alerte : ils suivent
  la version lue par le relevé du parc (`GET /`, déjà enregistrée par client dans `Tenant.wazuh_manager_version`).
- **Garde-fous** : sans API du manager branchée, Keryx prend la version des dernières alertes reçues ; un choix manuel
  « Wazuh 4 / Wazuh 5 » dans la Politique du client prime sur la détection, pour les cas ambigus.

## Plan (points 1 à 8 faits le 23/12/2026, ADR-0047)

1. **Fait.** `node_name` demandé seulement en 4.x (et demande refaite sans lui si la version n'a pas pu être lue) ;
   identifiants de règle à 64 caractères (migration `0046`).
2. **Fait.** Couche de normalisation (`keryx/alerte_wazuh.py`) : l'alerte 4.x ou le finding 5.x devient une structure
   interne unique, seule lue par l'ingestion, MITRE et l'astreinte ; les éléments relevés et l'analyse par le modèle
   lisent le document sans son enveloppe. L'alerte brute reste conservée telle quelle. Version de Wazuh par client :
   choix de la Politique, puis version du manager, puis format de la dernière alerte.
3. **Fait.** Deux échelles de niveau : niveau d'origine gardé en texte, criticité selon la décision B, seuil
   d'entrée `KERYX_MIN_NIVEAU_WAZUH5`.
4. **Fait.** Réception des findings (`keryx/wazuh_findings.py`, tâche `findings-wazuh5`) : décision A.
5. **Fait.** Contexte de l'indexeur et parc : index, champs et source selon la version ; les tickets anciens lisent
   toujours les index 4.x.
6. **Fait.** Importance des équipements réglée sur la fiche de l'agent : décision C.
7. **Fait.** Battement de cœur par la lecture de l'indexeur (ADR-0047, décision 10).
8. **Fait.** Faux Wazuh des tests (`tests/fake_wazuh_api.py`, `tests/fake_indexer.py`), fuzzing, exemple
   `exemple-finding-wazuh5.json`.
9. **ADR-0040** : le lot 5 a été fait en XML 4.x (22/12/2026) : les managers actuels sont en 4.14 et la migration est
   reportée, et le support des deux versions est décidé. **Fait le 23/12/2026 (lot 9)** : générateur Sigma pour les
   clients passés en 5, choisi par la version du manager, et envoi par l'API Content Manager. Il dépend encore du
   point 1 (le relevé du parc doit réussir sur un manager 5 ; d'ici là, seule la version lue avant l'échec est gardée)
   et du point 4 (sans ingestion, aucun événement Wazuh 5 n'est conservé pour l'essai avant mise en service).

## Décisions prises par le mainteneur le 23/12/2026

- **A** : Keryx lit lui-même `wazuh-findings-v5-*` dans l'indexeur du client, avec le compte de lecture par client ;
  le webhook du tableau de bord n'est pas retenu.
- **B** : `critical` Critique, `high` Moyenne, `medium` Faible ; `low` et `informational` sans ticket.
- **C** : importance tenue dans Keryx sur la fiche de l'agent, par client ; le label 4.x reste lu si la fiche ne dit
  rien ; « standard » par défaut.
- **D** : pas d'élévation automatique de la criticité par le nombre d'occurrences.
- **E** : clé du catalogue = identifiant de règle tel qu'il arrive dans le finding ; l'identifiant Content Manager
  est gardé à côté ; criticité imposée par règle et table MITRE sur cette clé.
- **F** : Wazuh 4 et 5 en parallèle ; rien n'est retiré du support de la 4.x.

Le détail de ce qui a été codé est dans l'ADR-0047. Les questions telles qu'elles étaient posées :

## Décisions à prendre (avec la recommandation)

- **A. Réception des findings** : Keryx lit lui-même `wazuh-findings-v5-*` avec le compte de lecture de l'indexeur
  qu'il a déjà (recommandé : rien n'est perdu pendant une panne, aucun moniteur à configurer par client, dédoublonnage
  sur l'identifiant du finding, relecture d'une fenêtre glissante car les findings arrivent avec une à deux minutes de
  retard). Autre voie : le webhook du tableau de bord, sans réessai documenté et qui refuse les adresses privées par
  défaut.
- **B. Criticité de `high`** : Moyenne par défaut, et les règles importantes remontées en Élevée par la criticité
  imposée par règle, qui existe déjà (recommandé). Tout `high` en Élevée rendrait le retour d'expérience obligatoire
  sur trop de tickets. Le seuil d'entrée reste à `medium`.
- **C. Importance des équipements** : tenue dans Keryx sur la fiche de l'agent (recommandé : indépendante de Wazuh,
  réglable par client), ou déduite d'un groupe d'agents Wazuh.
- **D. Corrélation** : Keryx relève-t-il la criticité d'un ticket d'après le nombre d'occurrences regroupées ?
- **E. Clé du catalogue des règles** : UUID de Wazuh ou `sigma_id`, et reprise de la criticité imposée par règle et
  de la table MITRE.
- **F. Calendrier** : date de bascule et durée de vie de l'export XML 4.x.

## À essayer sur une préproduction Wazuh 5

- Un finding réel : identifiant, `wazuh.rule.id` d'une règle standard puis d'une règle personnalisée (**essayé le
  23/12/2026**, voir plus bas), stabilité de l'UUID entre deux installations (non essayé).
- `GET /agents` avec le compte `agents_readonly`, et le code renvoyé si `node_name` est demandé.
- Lecture de `wazuh-findings-v5-*` par un compte restreint (sécurité au niveau du document sur `wazuh.agent.groups`).
- Retard d'écriture des findings, journal arrivé en retard.
- Cycle complet d'une règle : création, promotion, `logtest`, détecteur, avec un rôle minimal. **Essayé le 23/12/2026**
  pour la modification, la promotion et `logtest/detection` avec un rôle restreint ; la création et le détecteur l'ont
  été avec le compte `admin`.
- Battement de cœur, volume produit par une force brute.
- URL d'un finding dans le tableau de bord.

## Essai du 23/12/2026 : réception des alertes

Conteneurs jetables `wazuh/wazuh-indexer:5.0.0` (avec son moteur de détection) et `wazuh/wazuh-manager:5.0.0`,
supprimés après l'essai. Le manager n'avait aucun agent connecté : les événements ont été écrits à la main dans
`wazuh-events-v5-*`, et les findings ont été produits par les détecteurs de l'indexeur.

**Essayé, et constaté :**

- Les findings sont dans des flux de données `wazuh-findings-v5-<catégorie>` (`access-management`, `applications`,
  `cloud-services`, `network-activity`, `other`, `security`, `system-activity`, `unclassified`), les événements
  dans `wazuh-events-v5-<catégorie>`. Un événement sans `wazuh.integration.category` valide ne produit pas de
  finding.
- Un finding n'a pas de champ d'identifiant : c'est le `_id` du document (22 caractères). Son `@timestamp` est
  celui de l'événement, pas celui de son écriture. Il porte l'événement entier, `wazuh.rule` (`id`, `level`,
  `title`, `tags`, `mitre`, `compliance`), `wazuh.agent` (dont `groups`), `wazuh.cluster` (`name`, `node`),
  `wazuh.space.name` et `event.doc_id` (l'événement d'origine).
- Retard d'écriture : les détecteurs passent toutes les une à deux minutes ; un finding a paru au plus 110 secondes
  après son événement.
- Lecture par un compte restreint : un rôle limité à `read` sur `wazuh-findings-v5-*` et `wazuh-events-v5-*`
  suffit à Keryx (lecture des findings, contexte, dernier événement par agent) ; il ne lit ni les règles ni
  `.opensearch-sap-custom-rules-config` et n'écrit rien. Avec une sécurité au niveau du document sur
  `wazuh.agent.groups`, le compte ne voit que les findings du groupe.
- Le code de Keryx a lu ces findings de bout en bout : tickets créés avec la bonne criticité, second passage sans
  doublon, contexte lu dans `wazuh-events-v5-*`.
- `GET /agents` sur un manager 5.0.0 : avec `node_name`, refus 400, erreur 1724 (« Not a valid select field ») ;
  sans, 200 ; pas d'agent `000`. `GET /` rend `api_version` « 5.0.0 ». Le relevé de Keryx réussit. Essayé avec le
  compte par défaut de l'API, pas avec un compte au rôle `agents_readonly`.

**Non essayé, à faire sur une préproduction :**

- Des findings produits par de vrais agents (décodeurs et intégrations réels), et leur volume.
- Le finding d'une règle personnalisée lu par la tâche, avec la correspondance vers l'identifiant Content Manager.
- Un journal arrivé en retard de plus de quinze minutes (fenêtre `KERYX_WAZUH5_FENETRE_S`).
- Le battement de cœur sur un parc réel : fréquence réelle des événements d'un client peu actif.
- L'adresse d'un finding dans le tableau de bord (modèle d'URL du client).
- Le volume produit par une force brute, et une règle d'agrégation côté Wazuh (l'indexeur porte un index
  `.opensearch-sap-correlation-alerts`, non essayé).
- La stabilité de l'UUID d'une règle entre deux installations.
- Un compte de l'API du manager au rôle `agents_readonly`.

## Non confirmé

- Le comportement de réessai des notifications du tableau de bord.
- L'import d'un fichier de règles par le tableau de bord de Wazuh.

## Confirmé par l'essai du 23/12/2026

- La désactivation d'une seule règle standard n'existe pas en 5.0.0 (voir « Règles en Wazuh 5 »).
- `wazuh.rule.id` d'un finding : l'identifiant de la règle pour une règle standard ; pour une règle personnalisée
  promue, l'identifiant de sa copie dans Security Analytics (index `.opensearch-sap-custom-rules-config`, dont
  `rule.document.id` donne l'identifiant Content Manager). Le catalogue des règles (décision E) devra en tenir compte.
- Un finding paraît environ une minute après l'événement (un seul essai, indexeur sans charge).
- L'écart entre les notes de version, qui citent une sortie `alerts.json`, et la documentation du moteur, qui ne décrit
  qu'une sortie fichier d'événements désactivée par défaut.
