# ADR-0052 : Palette Ctrl+K et vue regroupée

- **Statut** : accepté le 28/12/2026 (maquette validée par le mainteneur). Complète l'ADR-0050.
- **Contexte** : passer d'une adresse vue dans une alerte aux tickets qui la portent demandait de revenir à la file, de taper
  un préfixe de champ et de relire les résultats sans savoir où la valeur avait été trouvée.
- **Décision** (équipe du SOC ; ni le client ni l'Admin n'ont la palette) :
  1. **Ouverture** : Ctrl+K (Cmd+K) depuis toute page, même pendant une saisie ; « / » hors saisie. Jamais par-dessus une
     autre fenêtre de dialogue. Tout se fait au clavier (motif ARIA « combobox » avec liste).
  2. **Tickets** : `GET /api/v1/recherche?q=` rend six tickets au plus des clients de l'appelant, avec le champ de l'alerte et
     sa valeur complète. Le journal d'audit garde le nombre de résultats, pas la saisie.
  3. **Actions** : filtrer la file sur la valeur relevée ; la chercher dans Wazuh, si l'Admin a réglé pour ce client un modèle
     d'URL de recherche (`{valeur}`, colonne `tenants.wazuh_recherche_url`, migration 0049). Une valeur hors du jeu de
     caractères admis ne produit aucun lien.
  4. **Commandes** : m'assigner le ticket visé (A), le qualifier en faux positif (F), vue regroupée (G), mes vues. Le ticket
     visé est la fiche ouverte, la seule ligne cochée de la file ou la ligne qui a le focus. « Faux positif » coche le verdict
     sur la fiche : rien n'est enregistré sans un clic sur « Enregistrer ».
  5. **Regrouper par** règle, machine ou client : les tickets de la page affichée sont rassemblés, la pagination ne change pas.
- **Exigences** : cloisonnement par client et refus au rôle Client [PDIS IV.3.8.g]. Disposition : aide à l'exploitation, aucune
  exigence de référentiel invoquée.
- **Conséquences** : « / » ouvre la palette au lieu de placer le curseur dans le champ de recherche de la file, qui reste en place.
  Un groupe peut continuer sur la page suivante.
- **Tests** : `tests/test_recherche_palette.py`, `web/tests/palette.test.mjs`, `e2e/scenarios/99-palette.mjs`.

## Complément du 30/12/2026 : temps de recherche

Mesuré sur PostgreSQL (100 000 tickets, 300 000 alertes, 469 Mio, rôle applicatif soumis à la Row-Level Security) : 1,5 s par
recherche en texte libre, dont 1,1 s pour lire les alertes brutes.

- **Index trigramme (`pg_trgm`) écarté** : construit et mesuré, 672 Mio, aucun gain. PostgreSQL ne l'emploie pas sous
  Row-Level Security : l'opérateur `ILIKE` n'est pas déclaré étanche (« leakproof »), la politique passe donc avant lui. Le
  même index sert à un superutilisateur. Lever la politique pour la recherche affaiblirait le cloisonnement [PDIS IV.3.8.g].
- **Décision** : la palette cherche d'abord dans les tickets, les commentaires et les valeurs relevées (IP, comptes, hôtes,
  empreintes, domaines). Elle ne lit les alertes brutes que si elle n'a rien trouvé.
- **Conséquence** : quand un ticket correspond déjà, un autre dont seule l'alerte brute porte le texte n'est pas proposé par la
  palette ; la recherche de la file, complète, le trouve. Une recherche sans résultat garde le temps d'avant.
