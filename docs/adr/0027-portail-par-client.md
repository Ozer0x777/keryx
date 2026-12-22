# ADR-0027 : Portail séparé par client, alimenté par la console

- **Statut** : accepté (26/11/2026), par délégation du mainteneur, après lecture intégrale du référentiel PDIS v2.0
  (21/12/2017). Décisions détaillées dans `docs/conception/portail-par-client.md`, section 6 ; code dans l'ordre de
  la section 5.
- **Contexte** : un seul Keryx sert l'équipe et les clients. PDIS IV.3.13.b demande une machine physique ou virtuelle
  par commanditaire pour le portail et son stockage, dans une zone d'échange distincte de la zone d'analyse
  (IV.3.8.b). Détail dans `docs/conception/portail-par-client.md`.
- **Décision proposée** :
  1. Un seul code, trois modes : `tout-en-un` (défaut, comportement actuel), `console` (zone d'analyse, équipe
     seulement), `portail` (zone d'échange, un seul client, rôle Client seulement).
  2. Le portail ne reçoit que la projection client, calculée par une fonction unique déjà utilisée par l'API du
     rôle Client.
  3. Tous les flux sont ouverts par la console (poussée des projections, rapatriement des saisies) ; aucune connexion
     de la zone d'échange vers la zone d'analyse.
  4. TLS mutuel entre console et portails, certificats signés par une autorité interne dédiée ; versions par objet
     contre le rejeu.
- **Options écartées** : un Keryx complet par client (la console et les données internes dans la zone exposée) ;
  un portail qui interroge la console (flux entrant dans la zone d'analyse) ; un portail sans base, mandataire de la
  console (même flux entrant, et le portail ne fonctionne plus si la console est coupée).
- **Décisions** (questions ouvertes de la conception, tranchées le 26/11/2026) :
  1. poussée immédiate vers le portail ; la notification au client part après l'accusé de réception du portail (au
     plus 2 minutes d'attente) ; saisies du client rapatriées toutes les 15 secondes ;
  2. comptes des clients gérés dans la console par l'Admin, secrets créés et gardés sur le portail seulement
     (annuaire dédié, IV.3.13.c, distinct de celui de l'équipe, IV.3.9.d) ;
  3. SQLite pour le portail (un client, peu d'utilisateurs, moins de composants par VM), PostgreSQL possible
     (remplacée le 01/12/2026 par l'ADR-0038 : PostgreSQL pour le portail) ;
  4. le tout-en-un reste le mode par défaut, avec la liste publiée des exigences PDIS qu'il ne couvre pas (III.3) ;
  5. fichiers analysés aux deux bouts, archives chiffrées « non analysables » et isolées, journal de passage
     (IV.3.13.a) ;
  6. le client modifie l'état de ses tickets sur un cycle qui lui est propre (pris en compte, en cours chez lui,
     traité de son côté, demande de clôture ou de réouverture) et l'état des actions demandées ; la qualification et
     la clôture restent à l'équipe (IV.2.3.l, tel que la trame d'évaluation le vérifie) ;
  7. pare-feu applicatif Coraza avec l'OWASP CRS devant chaque portail (IV.3.13.g) ;
  8. indicateurs du portail rapatriés par la console (IV.5.1.e, g) ;
  9. IPsec agréé, filtrage qualifié et relais de messagerie restent à l'infrastructure (IV.3.8.e, IV.3.10, IV.3.12).
- **Exigences** : référentiel PDIS v2.0 lu en entier ; IV.3.8.b à g, IV.3.9.c et d, IV.3.10, IV.3.12, IV.3.13.a à h,
  IV.2.3.g à l, IV.5.1.e et g, III.3 (voir le tableau de la conception, section 1). Reste à lire : le chapitre
  « Système d'échange » de la note technique [NT_ADMIN], avant l'étape 4.
- **Avancement** : étapes 2, 3 et 4 du découpage faites en tout-en-un (27/11/2026) ; étapes 1 et 5 faites le
  29/11/2026 : fonction unique de projection client (`keryx/projection.py`), qui filtre l'API du rôle Client et
  définit la copie vers le portail, avec la preuve qu'une base réduite à cette projection rend au client les mêmes
  réponses (`tests/test_projection.py`) ; modes `console` et `portail` (`keryx/modes.py`, `KERYX_MODE`,
  `KERYX_PORTAIL_CLIENT`, `tests/test_modes.py`).
  Étapes 6, 7 et 8 faites le 30/11/2026 (ADR-0037) : synchronisation en TLS mutuel depuis la console, versions par
  objet, notification après l'accusé du portail, rapatriement et rejeu des saisies du client, comptes activés sur le
  portail sans secret dans la console, journal d'audit du portail rapatrié et vérifié, disponibilité et indicateurs
  (`keryx/synchro.py`, `keryx/synchro_portail.py`, `keryx/pki.py`, `tests/test_portail_synchro.py`).
  Étape 9 faite le 01/12/2026 : kit par machine virtuelle (`deploy/docker/docker-compose.portail.yml` et
  `docker-compose.console.yml`, `install.sh` avec `KERYX_DEPLOIEMENT`), matrice des flux et exploitation
  (`docs/deploiement-portail.md`), couverture PDIS mise à jour, parcours du client joué de bout en bout au travers
  du pare-feu (`e2e/scenarios/97-portail-separe.mjs`). Le découpage est terminé.
- **Conséquences** : une VM, une base et un certificat par client à exploiter ; un délai (quelques secondes) entre
  une réponse du SOC et son affichage sur le portail ; le mode tout-en-un reste disponible et inchangé.
- **Complément du 21/12/2026 : réouverture d'un ticket clos** (décision 6). Le client pouvait demander la
  réouverture, mais aucune transition ne sortait d'un état clos : l'équipe ne pouvait que refuser. Règle retenue, la
  plus simple :
  1. un ticket clos (clôturé, faux positif, retour d'expérience) se rouvre vers « En évaluation », par la route de
     changement de statut (`POST /api/v1/tickets/{ref}/status`, statut `en_evaluation`, champ `reason`). Un seul
     statut d'arrivée : le ticket reprend le cycle normal. La réouverture efface le verdict et la date de
     qualification : le ticket rouvert doit être requalifié avant de passer en réponse ou d'être reclos en faux positif
     (sans cela, l'ancien verdict suffisait à le reclore sans réexamen). La gravité, les dommages et la synthèse sont
     gardés ; l'ancien verdict est noté dans l'événement interne `motif_reouverture` (`ancien_verdict`) et reste
     lisible dans les événements `qualification` antérieurs. Conséquence : l'échéance de qualification, comptée depuis
     la création du ticket, s'applique de nouveau tant que le ticket n'est pas requalifié ;
  2. seuls l'analyste et le manager du client rouvrent. Le client demande, il ne rouvre pas ; la demande peut toujours
     être refusée avec un motif visible. L'équipe peut aussi rouvrir sans demande (clôture par erreur, récidive) ;
  3. un motif d'au moins 10 caractères est obligatoire. Il reste interne (événement `motif_reouverture`, qui note si
     la réouverture répond à une demande du client), comme le motif d'un faux positif ; pour expliquer la réouverture
     au client, l'équipe publie un commentaire visible ;
  4. le client voit le changement de statut au registre (`reouverture: true`) et reçoit la notification « Réponse du
     SOC » dans le portail ; sa demande est soldée ; la date de clôture est effacée jusqu'à la clôture suivante ;
  5. l'acquittement d'origine (ADR-0032) n'est pas réécrit ; le journal d'audit reçoit `ticket.statut` et
     `ticket.motif_reouverture`.
  Reste à faire côté interface : le bouton de réouverture sur la fiche d'un ticket clos (`web/src/labels.js`,
  `web/src/transitions.jsx`) et un type de notification propre à la réouverture (`INBOX_KINDS_CLIENT`).
