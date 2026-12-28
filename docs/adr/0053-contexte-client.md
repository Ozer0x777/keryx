# ADR-0053 : Contexte d'un client

- **Statut** : accepté le 28/12/2026 (maquette de la fiche validée par le mainteneur).
- **Contexte** : les consignes propres à un client (machines à ne pas isoler, exceptions connues, contacts) vivaient hors de
  Keryx. L'analyste les cherchait ailleurs pendant la qualification.
- **Décision** :
  1. Un texte par client, en Markdown, lu et écrit par les analystes et les managers affectés à ce client. Il s'affiche en tête
     de la colonne de gauche de la fiche et se modifie sur `/contexte/<CLÉ>`, avec aperçu.
  2. **Versions** : table `contextes_client` (migration 0050), une ligne par enregistrement, jamais modifiée. L'auteur envoie la
     version qu'il a lue : si une autre a été enregistrée depuis, l'écriture est refusée (409) et rien n'est écrasé.
  3. **Interne au SOC** : refusé aux rôles Client et Admin, absent du portail séparé et de l'export remis au client. Politique de
     Row-Level Security par client. Le texte est détruit avec les données du client.
  4. **Affichage** : le Markdown est lu en arbre puis affiché en éléments React (`web/src/markdown.js`), sans passer par du HTML :
     une balise saisie reste du texte. Liens admis : `https`, `http`, `mailto` et pages de Keryx. Aucune dépendance ajoutée.
  5. **Audit** : chaque version est inscrite (numéro, taille, empreinte SHA-256), sans le texte. La lecture ne l'est pas à part :
     elle accompagne l'ouverture d'une fiche, déjà tracée.
- **Exigences** : cloisonnement par client [PDIS IV.3.8.g]. Disposition : aide à l'exploitation, aucune autre exigence de
  référentiel invoquée.
- **Conséquences** : le texte n'est pas chiffré à part dans la base ; l'écran demande de ne pas y écrire de mot de passe. Il n'est pas
  transmis à l'analyse automatique (ADR-0039). Les 100 dernières versions sont listées.
- **Tests** : `tests/test_contexte_client.py`, `tests/test_rls.py`, `web/tests/markdown.test.mjs`, `e2e/scenarios/99-contexte-client.mjs`.
