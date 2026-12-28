# ADR-0051 : Fiche ticket en trois colonnes

- **Statut** : accepté le 28/12/2026 (maquette validée par le mainteneur). Complète l'ADR-0026 : les cinq onglets et la barre
  fixe demeurent, la vue générale est recomposée.
- **Contexte** : la vue générale répétait l'alerte (description générée, puis « autres données »), rangeait les tickets liés
  sous la qualification et ne montrait ni le JSON complet de l'alerte ni le passé de la machine et de la règle.
- **Décision** (équipe du SOC ; le portail client ne change pas) :
  1. **En-tête fixe** : titre sans la machine, lien « Ouvrir dans Wazuh », menu « Actions » (rapports, export, fusion, ouverture
     du mode crise), étapes ; puis statut, criticité, gravité, marquage, échéances et assigné. Sur écran étroit ou bas,
     l'en-tête défile avec la page.
  2. **Gauche** : machine et règle, avec les tickets de la machine sur 30 jours, ceux de la règle et ses réglages. Ces
     chiffres ne portent que sur le client du ticket et mènent à la file filtrée.
  3. **Centre** : faits de l'alerte, journal brut, JSON complet repliable (recherche, copie, tickets de même valeur), tickets
     liés, activité avec une note interne rapide. La description générée à l'ingestion n'est plus affichée à l'équipe tant
     qu'elle n'a pas été modifiée et que l'alerte est conservée : elle répète les faits. Elle reste modifiable, et le client la voit.
  4. **Droite** : qualification (trois verdicts, comme avant), puis « Pour avancer ». Impact, risque, marquage et niveau de
     classification sont repliés.
  5. **API** : `GET /api/v1/tickets/{ref}/alertes?position=n` rend une alerte brute et son empreinte, à l'équipe seulement ;
     chaque lecture est inscrite au journal d'audit. La fiche reçoit `alerte`, `reperes` et `description_modifiee`, absents pour
     le client. Le modèle de lien Wazuh (ADR-0021) accepte `{agent_name}`.
- **Exigences** : cloisonnement par client et refus au rôle Client [PDIS IV.3.8.g] ; conservation de l'alerte d'origine comme
  contexte du ticket [PDIS IV.2.1.aa, IV.2.2.s, d'après `keryx/models.py`, texte non relu]. Disposition : aide à l'exploitation,
  aucune exigence de référentiel invoquée.
- **Conséquences** : les panneaux de la vue générale ne se replient plus. Un modèle de lien Wazuh déjà réglé n'est pas modifié :
  pour filtrer sur l'agent, l'Admin y ajoute `{agent_name}`. Après la purge des alertes brutes par la rétention, la
  description enregistrée est affichée de nouveau. Le contexte client et le mail client de la maquette viendront à part.
- **Tests** : `tests/test_fiche_ticket.py`, `web/tests/alerte.test.mjs`, `e2e/scenarios/99-fiche-equipe.mjs`,
  `e2e/scenarios/23-onglets.mjs`.
