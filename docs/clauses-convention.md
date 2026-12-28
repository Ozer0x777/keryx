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
