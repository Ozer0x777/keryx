# Feuille de route

*In English: planned work for the next twelve months, in priority order. No date is promised; security fixes always
come first (`SECURITY.md`).*

État au 01/01/2027, version 0.23.0 publiée (architecture issue de l'audit de la 0.16.0 terminée, ADR-0041 à 0045) : analyse des
tickets par un modèle de langage local et réglage des règles de détection Wazuh. Le portail séparé par client est livré, sur
PostgreSQL depuis la 0.15.0. Les priorités viennent des retours d'usage, en premier lieu l'essai sur une préproduction
Wazuh réelle (188 alertes reçues sur 188, 63 tickets). Une idée nouvelle se propose en issue ; un choix technique
passe par un ADR (`GOVERNANCE.md`).

## 0. Suites de l'audit de la 0.16.0

Décisions argumentées dans l'ADR-0041. Fait dans la 0.16.1 : appel du modèle sans redirection et adresse contrôlée,
horodatage en https, notifications d'un compte retiré d'un client, commandes en ligne sans tâche de fond, échecs de
l'export syslog visibles. Fait dans la 0.17.0 : boîte d'envoi des notifications (prise atomique, envoi hors
transaction, reprise), rejeu idempotent des saisies du portail, exportateur du journal d'audit à curseur en UDP, TCP et
TLS, détails masqués, journaux des portails exportés, matrice de tests du cloisonnement route par route, objets communs
réservés à qui couvre tous les clients, sortie HTTP commune, durcissement contre l'injection de prompt (prompt 4.0, à
valider sur un modèle réel). Fait dans la 0.18.0 : registre des tâches de fond avec bail et arrêt propre, commande
`keryx worker` (par défaut en console), points de contrôle et vérification automatiques du journal, réseau Docker
dédié au modèle, portée de session et filtre de l'ORM. Fait dans la 0.19.0 : rôles PostgreSQL séparés et Row-Level
Security (ADR-0045), découpage de `keryx/api.py` sous un test qui fige la description OpenAPI, réglage des règles
Wazuh 5 (générateur Sigma et envoi par l'API Content Manager). Fait dans la 0.20.0 : réception des alertes de Wazuh 5
(ADR-0047). Reste pour Wazuh 5 : la validation sur une préproduction avec de vrais agents. Fait dans la 0.21.0 :
rattrapage des alertes de Wazuh 4 dans l'indexeur (ADR-0049) et premiers lots de haute disponibilité (ADR-0048 :
connexions robustes, `/readyz`, migrations sous verrou). Fait dans la 0.21.1 : un portail restauré d'une sauvegarde
est rattrapé par la console (ADR-0048, section 16.4). Fait dans la 0.22.0 : interface de l'équipe refondue
(ADR-0050 à 0053), sauvegarde horaire, numérotation après une restauration, garde-fou des rafales et lot 3 (archivage
continu de la base). Fait dans la 0.23.0 : lots 5 à 10 de la haute disponibilité (limites par client, base avec réplica,
plusieurs instances, fichier de déploiement), serveur Wazuh partagé (ADR-0056), page de notifications (ADR-0054). Reste :
l'essai sur plusieurs machines réelles, avec coupure réseau et charge.

## 1. Aide au triage

Faits : titres courts, écart d'horloge signalé, gravité proposée à l'analyste (ADR-0028, 0.8.0) ; client DEMO pour
les essais (`keryx demo`, 0.8.0) ; criticité initiale imposée par règle Wazuh, réglée par le manager pour ses clients
(« Politique des clients », 0.11.0), qui répond aux changements sensibles (groupes, ACL, PowerShell) que le niveau
Wazuh sous-estime. Une règle qui arrive sans technique MITRE se complète par l'équipe (`add-mitre`) : Keryx ne devine
jamais une technique (`CONTRIBUTING.md`, règle 5). Dans la 0.16.0 : première lecture de chaque ticket par un modèle de langage
local, facultative (ADR-0039), et catalogue des règles par client avec réglage validé par un second manager, jusqu'à
l'envoi testé au manager Wazuh 4.x (ADR-0040).

## 1 bis. Wazuh 5

Wazuh 5.0.0 (15/12/2026) déplace la détection dans l'indexeur, avec des règles de type Sigma. Décidé : prendre en
charge Wazuh 4 et 5, avec détection automatique de la version du manager. Fait dans la 0.19.0 : générateur Sigma des
réglages et envoi par l'API Content Manager (`docs/regles-wazuh5.md`). Fait dans la 0.20.0 (ADR-0047) : lecture des
findings dans l'indexeur par Keryx, identifiants de règle à 64 caractères, contexte, parc, importance des équipements
et battement de cœur d'un client en Wazuh 5. Reste : la validation sur une préproduction Wazuh 5 avec de vrais agents
(liste dans `docs/memo-wazuh5.md`).

## 2. Conformité documentée

- Couverture des exigences PDIS (`docs/conformite/couverture-pdis.md`) : écarts du logiciel corrigés dans la 0.10.0,
  puis fichiers chiffrés ou non analysables et indicateurs de capacité dans la 0.11.0, pare-feu applicatif dans la
  0.13.0, portail séparé par client dans la 0.14.0 (section 4) : plus aucun écart du logiciel ouvert.
- Couverture du référentiel PRIS v3.2 (`docs/conformite/couverture-pris.md`) : écarts du logiciel corrigés le
  27/11/2026 ; restent partiels, et pourraient se coder, le registre des actions sur une ressource du SI cible
  (VI.5.3.d) et le retour d'expérience par rubriques (VI.6.c, e).

## 3. Robustesse et exploitation

Fait le 28/11/2026 : déconnexion demandée par Keycloak (ADR-0017), exports IODEF validés contre le schéma de la
RFC 8727, PDF des rapports produits par le serveur (ADR-0036). Parc d'agents validé contre le manager de la
préproduction (Wazuh 4.14.10), corrigé dans la 0.12.0. Les fonctions essayées seulement contre les faux serveurs des
tests restent signalées dans le README (« Limites connues »).

## 4. Portail par client

Fait dans la 0.14.0 (ADR-0027 et ADR-0037) : projection client unique, modes `console` et `portail`,
synchronisation en TLS mutuel à l'initiative de la console, saisies du client rapatriées, comptes activés sur le
portail sans secret dans la console, journal du portail rapatrié et vérifié, disponibilité, kit par machine virtuelle
et matrice des flux (`docs/deploiement-portail.md`). Dans la 0.15.0 : base PostgreSQL du portail (ADR-0038) et
reprise d'un portail réinstallé, corrigée dans la 0.15.1. Le pare-feu applicatif était fait dans la 0.13.0. Reste à
l'essayer sur de vraies machines virtuelles, avec le filtrage et l'IPsec de l'infrastructure, quand un déploiement
visant la qualification se présente. Le mode tout-en-un reste le produit principal.

## Souhaité, selon les moyens

Audit d'accessibilité RGAA et test d'intrusion par un tiers (`docs/homologation/`) : à faire faire quand un
utilisateur ou un financement le permet.

## Propositions (non planifiées)

Idées relevées à l'usage, à discuter avant toute décision : elles ne sont pas inscrites au plan.

- **Envoi des alertes par lots depuis le manager.** Le manager Wazuh lance le script d'intégration une fois par
  alerte (environ 0,26 s chacune en préproduction, une connexion TLS par alerte), soit quelque 14 000 alertes par
  heure au plus ; une rafale plus rapide est livrée en retard (30 minutes mesurées, rapport du 27/11/2026). Piste :
  un relais sur le manager qui regroupe les alertes et les envoie par lots à une route d'ingestion acceptant
  plusieurs alertes, en gardant le dédoublonnage et l'alerte brute de chacune.
- **Signaler une alerte manquante.** Le manager ne transmet pas une alerte de plus de 64 Kio, sans aucune trace
  (observé en préproduction) ; rien ne le montre dans Keryx. Piste : repérer les trous dans la suite des alertes
  reçues d'un manager (identifiants ou compteurs Wazuh, à vérifier selon la version), ou recevoir du manager le
  nombre d'alertes produites pour le comparer au nombre reçu ; afficher l'écart dans « État du système ».
- **Investigation et réponse sur les postes avec Velociraptor (à l'étude).** Déclencher depuis un ticket une collecte
  en lecture sur le poste (résultats rattachés au ticket comme preuves, avec empreinte et chaîne de possession), puis,
  par client et sous validation, une action de réponse comme l'isolation réseau, tenue pour réussie seulement une
  fois constatée. D'abord une surveillance croisée des capteurs côté serveur (poste vu par Wazuh sans Velociraptor ou
  l'inverse, agent arrêté hors maintenance, version changée sans mise à jour déclarée). Ni pilote noyau ni
  prévention locale : ce n'est pas un EDR. Étude et questions ouvertes dans l'ADR-0046, au statut « proposé » ;
  rien n'est décidé, et une instance Velociraptor de test est un prérequis.
