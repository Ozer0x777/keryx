# Clauses proposées pour la convention de service

Textes à adapter et à faire relire par un juriste. Keryx fournit les réglages ; l'engagement est celui du prestataire.

## 1. Personnes à notifier selon la gravité (PDIS IV.2.3.d)

> Chaque personne désignée par le commanditaire est notifiée à partir d'une criticité convenue. À défaut de choix
> écrit, le seuil est « Moyenne » pour les contacts opérationnels et « Élevée » pour les contacts de direction.

Réglage : Administration, Clients, Paramétrer, un seuil par contact. Un contact sans seuil reçoit un courriel pour
chaque ticket, même Faible : l'écran le signale. Keryx ne change jamais un seuil de lui-même.

| Contact | Seuil proposé |
|---|---|
| Équipe informatique, exploitation | Moyenne |
| RSSI | Moyenne ou Élevée |
| Direction | Critique |

## 2. Portail indisponible (PDIS IV.2.3.b)

> Si le portail ne répond pas, le commanditaire le signale au numéro convenu. Le prestataire communique alors l'état
> du ticket par le moyen de notification secondaire, en ne citant que son numéro ; le détail est donné de vive voix à
> une personne désignée, après rappel au numéro connu. Le moyen secondaire est essayé au moins tous les six mois.

Réglage : Politique des clients, moyen secondaire et son essai. Le courriel de notification renvoie vers le portail :
pendant une panne de celui-ci, le lien ne répond pas, le ticket reste valable.

## 3. Disponibilité du portail

> La disponibilité du portail est mesurée par une sonde placée hors du réseau du prestataire.

La mesure donnée par le rapport périodique de Keryx (« Portails séparés joints par la console ») porte sur la liaison
entre la console et le portail, pas sur l'accès du commanditaire : voir `docs/deploiement-portail.md`.

## 4. Reprise du service (PDIS IV.5.1.e)

> En cas de panne, le prestataire vise une reprise en [durée mesurée, avec une marge] et une perte de données d'au plus [durée
> mesurée, avec une marge]. Ces valeurs viennent de son dernier exercice, daté du [date], qu'il refait au moins une fois par an.

N'inscrire que des durées **mesurées chez vous**. Keryx ne garantit aucun taux ni aucun délai. Points de départ, à remplacer par vos
mesures (`docs/guide-haute-disponibilite.md`, sections 1.5 et 3.5) :

| Installation | Perte visée | Reprise visée |
|---|---|---|
| Sauvegarde horaire copiée hors de la machine | 2 h | Un jour ouvré |
| Archivage continu | 15 min | 4 h |
| Base avec réplica, bascule manuelle | Les dernières secondes | À mesurer |
| Plusieurs instances | Rien pour la perte d'une API ou d'un worker | À mesurer |

Ne pas afficher ensemble un taux de disponibilité et une reprise qui se contredisent : une seule reprise de 4 h dépasse déjà 99,5 % sur
un mois (3 h 39 min).
