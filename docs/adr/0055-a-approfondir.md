# ADR-0055 : « À approfondir », un ticket que personne n'a encore tranché

- **Statut** : accepté le 31/12/2026 (proposition validée par le mainteneur).
- **Contexte** : la qualification n'offrait que trois verdicts. Un analyste qui n'arrivait pas à conclure laissait le ticket « à
  qualifier », mêlé à ceux que personne n'avait ouverts, sans dire ce qu'il avait déjà vérifié.
- **Décision** :
  1. **Quatrième choix** dans la qualification, « À approfondir », avec une note obligatoire de 10 caractères au moins : ce qui a été
     vérifié, ce qui bloque. La note est interne et reste au registre du ticket, même après le verdict.
  2. **Ce n'est pas un verdict.** L'état est tenu à part (`tickets.approfondir_at`, `approfondir_par`, `approfondir_note`, migration
     0053) et `tickets.verdict` reste vide. Tout ce qui lit le verdict garde donc son sens sans être modifié : ni la réponse ni la
     clôture ne sont possibles, le ticket ne compte ni comme faux ni comme vrai positif, le seuil de faux positifs l'ignore, la
     projection vers le portail et l'export du client n'en disent rien. Écarté : une quatrième valeur de `verdict`, à exclure
     partout où il est lu, avec une fuite vers le client au premier oubli.
  3. **Le ticket reste ouvert** et passe « En évaluation » s'il était nouveau. L'échéance de qualification court toujours. Demandé
     après un verdict, « À approfondir » le retire et l'échéance reprend, comptée depuis la création du ticket.
  4. **Une tuile et un filtre** dans la file (`approfondir=oui` ou `non` sur `GET /api/v1/tickets`), pour toute l'équipe du client. La
     tuile « À qualifier » ne compte plus ces tickets.
  5. **Pas de rôle « niveau 2 »** : le niveau 2 est la personne à qui le ticket est affecté, prévenue comme pour toute affectation.
  6. **Clôture groupée** : un ticket à approfondir y est refusé ; son verdict se donne sur sa fiche.
- **Exigences** : PDIS IV.2.1.q (qualification avant réponse, déjà citée par la matrice) : elle reste exigée. PDIS IV.3.8.g pour le
  cloisonnement. Le choix lui-même est une aide à l'exploitation, sans exigence source.
- **Conséquences** : le client voit « En évaluation », comme avant. Le rapport d'un ticket à approfondir indique « À qualifier ».
