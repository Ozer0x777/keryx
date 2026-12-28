# ADR-0050 : Console des tickets

- **Statut** : accepté le 24/12/2026 (maquette validée par le mainteneur). Remplace la disposition de la file décrite par
  l'ADR-0025 ; les vues de priorisation et leurs définitions ne changent pas.
- **Contexte** : la file mettait la machine, l'adresse et le client sous le titre, la gravité (souvent vide avant
  qualification) dans une colonne, et ne filtrait ni par règle, ni par machine, ni par période.
- **Décision** :
  1. Une ligne par ticket : référence, dernière occurrence, incident, machine, règle, client, criticité, statut,
     échéance, assigné. La colonne « Gravité » disparaît ; la gravité reste sur la fiche et dans la tuile « Critiques
     ouverts ». Le titre est affiché sans la machine ; le titre enregistré ne change pas.
  2. Un clic sur la machine, la règle, le client ou la criticité filtre la file ; un second clic retire le filtre.
     Chaque filtre posé est montré par une étiquette et inscrit dans l'URL.
  3. La période porte sur la **dernière occurrence**, pas sur la création. Par défaut, aucune période : un ticket ancien
     et toujours ouvert n'est jamais caché sans que l'équipe l'ait demandé.
  4. Tri par défaut de l'équipe : dernière occurrence d'abord (avant : échéance la plus proche). La tuile « En retard »
     et le tri par échéance restent à un clic.
  5. Largeur et visibilité des colonnes réglables à la souris et au clavier, mémorisées dans le navigateur seulement.
  6. API : `GET /api/v1/tickets` reçoit `criticite`, `regle`, `agent`, `vu_depuis`, `vu_avant` et le tri `last_seen` ;
     `client` accepte plusieurs clés. Un client hors de la portée du compte ne rend rien.
- **Exigences** : aide à l'exploitation, aucune exigence de référentiel invoquée pour la disposition. Le cloisonnement par
  client [PDIS IV.3.8.g] est vérifié sur les nouveaux filtres. Le portail client n'est pas modifié.
- **Conséquences** : les filtres enregistrés gardent leur tri ; un lien sans tri suit le nouveau tri par défaut. Un filtre
  enregistré depuis une vue de priorisation gardait son nom mais perdait son critère : corrigé.
- **Tests** : `tests/test_console_tickets.py`, `web/tests/queue.test.mjs`, `web/tests/colonnes.test.mjs`,
  `e2e/scenarios/23-console.mjs`.
