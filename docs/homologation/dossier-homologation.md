# Keryx : éléments pour le dossier d'homologation

*Mesures (section 3) et risques (section 5) à jour de la version 0.23.0, 01/01/2027 ; les essais de la section 4 portent leur propre date et leur version. Ce document **n'est pas** une homologation, un audit ni un test d'intrusion : il rassemble ce que Keryx fournit à une commission d'homologation, avec ce qui a été réellement vérifié et ce qui reste à décider ou à faire faire par un tiers.*

## 1. Système décrit
- **Rôle** : gestion des incidents de sécurité alimentée par Wazuh (tickets, registres, preuves, notifications, rapports).
- **Composants** : application web (FastAPI + interface React servie par l'application), base de données (SQLite pour les essais, PostgreSQL en production), stockage des pièces (disque ou stockage objet S3 chiffré avant envoi), antivirus ClamAV (optionnel), SMTP (optionnel), annuaire OpenID Connect Keycloak (optionnel), autorité d'horodatage RFC 3161 (optionnelle), export syslog vers Wazuh (optionnel).
- **Flux entrants** : alertes Wazuh (HTTPS, clé d'API par manager et par client) ; navigateurs des utilisateurs (HTTPS derrière un proxy TLS). **Flux sortants** : SMTP, ClamAV, Keycloak, stockage objet, autorité d'horodatage, syslog, indexeur Wazuh d'un client (lecture seule, HTTPS, réglé par client, ADR-0021) ; tous désactivés par défaut et configurables.
- **Hébergement visé** : UE, sans service externe obligatoire (décision du plan).
- **Rôles** : Admin (sans accès au contenu des tickets), Manager, Analyste, Client (cloisonnés par client).

## 2. Données traitées
Alertes de sécurité (adresses IP, noms d'hôtes, journaux bruts pouvant contenir des données personnelles), preuves déposées, commentaires, identités des utilisateurs, journal d'audit. Marquage TLP 2.0 par ticket et par pièce. **Durées de conservation à valider avec le DPO** (défauts : 12 mois pour les alertes brutes des tickets clos, 6 mois minimum ; tickets et registres sur la durée de la convention).

## 3. Mesures de sécurité en place
Voir `docs/matrice-tracabilite.md` (exigence → fonction → code → test) et les ADR (`docs/adr/`). Synthèse :

| Domaine | Mesures |
|---|---|
| Authentification | Argon2id, TOTP obligatoire (secret chiffré AES-256-GCM, anti-rejeu), codes de secours, clés WebAuthn en option, SSO OIDC (PKCE, jeton vérifié, liaison par courriel vérifié), activation du compte par code à usage unique, verrouillage après échecs, limites de débit par IP et par identifiant (partagées en base avec PostgreSQL) |
| Sessions | Cookie HttpOnly/SameSite, jeton CSRF en double soumission sur toute route qui modifie, rotation à l'élévation, expiration absolue et par inactivité |
| Autorisation | Cloisonnement par client tenu par les routes, par le filtre de l'ORM (ADR-0044) et, sous PostgreSQL, par la Row-Level Security avec un rôle applicatif sans droit sur le schéma (ADR-0045) ; un ticket d'un autre client est « introuvable » ; Admin sans accès au contenu (détails d'audit masqués), contrôle de rôle avant validation du corps |
| Données | HTML assaini côté serveur (liste blanche), CSP stricte sans source externe, images ré-encodées, archives jamais extraites sur disque, quarantaine chiffrée, empreintes SHA-256, chaîne de possession, horodatage RFC 3161 optionnel |
| Traçabilité | Journal d'audit chaîné et scellé (HMAC), en ajout seul dans PostgreSQL, vérifié automatiquement chaque jour, consultable, point de contrôle exportable et horodatable, export syslog RFC 5424, registre des actions par ticket |
| Exploitation | Migrations versionnées (testées sur base remplie), sauvegarde chiffrée par blocs (AES-GCM) avec restauration vérifiée, chaque heure dans le kit, copie sur une autre machine et archivage continu en option, SBOM CycloneDX, dépendances figées avec empreintes, intégration continue |
| Disponibilité | En option (ADR-0048) : base avec réplica et bascule manuelle, plusieurs API et workers, stockage objet à plusieurs nœuds. Essayée sur une seule machine |

## 4. Ce qui a été vérifié (reproductible)
- **Tests automatisés, version 0.23.0** (01/01/2027) : 1611 réussis, 81 ignorés faute d'environnement ; suite rejouée sous PostgreSQL 16 par l'intégration continue à chaque modification.
- **Tests automatisés, version 0.7.0** (21/11/2026) : `python -m pytest` (201 réussis, 8 ignorés faute d'environnement) ; `python scripts/pg_tests.py` sous PostgreSQL 16.2 (201 réussis). Dont `tests/test_security_surface.py` : toutes les routes découvertes automatiquement (96) exigent une authentification sauf une liste justifiée, toutes celles qui modifient exigent le jeton CSRF, aucune route d'administration n'est atteignable par un autre rôle, en-têtes de sécurité et cookies contrôlés, pas d'énumération de comptes.
- **Parcours navigateur** (Chrome sans tête, base temporaire) : `cd e2e && E2E_KEYCLOAK=http://localhost:8180 node run.mjs` (plus de 100 contrôles : parcours de chaque rôle, mise en page, traduction, accessibilité axe-core sur 19 écrans).
- **Analyse dynamique OWASP ZAP** (authentifiée, 5 min d'analyse active) : voir `dast-zap.md` ; un constat réel corrigé (CSP), un défaut de forme corrigé (chemins de fichiers), un faux positif démontré et verrouillé par test.
- **Essais contre de vrais composants** : Keycloak 26.4 (SSO complet, déconnexion unique), PostgreSQL 16.2, Garage 1.0.1 (serveur S3 qui vérifie les signatures), FreeTSA (autorité d'horodatage publique, jeton revérifié par `openssl ts -verify`). Non testé : un vrai manager Wazuh, une clé WebAuthn physique, une autorité d'horodatage qualifiée eIDAS.
- **Déploiement par conteneurs** (22/11/2026, `docs/deploiement-docker.md`, section 8) : Keryx derrière Caddy en HTTPS (autorité locale, TLS 1.0 et 1.1 refusés), PostgreSQL 16.16, un vrai ClamAV 1.4.7 (fichier EICAR mis en quarantaine), Keycloak 26.8.2 avec second facteur imposé, Garage 1.3.1, sauvegarde planifiée ; huit conteneurs sans capability, en lecture seule, sans root. Non testé : certificat ACME, certificat fourni par une autorité, réglages du démon Docker (`userns-remap`, `bridge: none`, export des journaux).

## 5. Risques résiduels et limites connues
- Sans SMTP ni adresse courriel, l'Admin connaît le code d'activation d'un nouveau compte et pourrait l'enrôler à sa place (ADR-0011).
- Le contenu des tickets en base et les pièces sur disque ne sont pas chiffrés par Keryx (le stockage objet l'est) ; compter sur le chiffrement des volumes.
- Le partage qui reçoit la copie des sauvegardes est accessible en écriture depuis Keryx : une machine compromise peut le vider. Prévoir une copie que Keryx ne peut pas effacer (`docs/reprise-autre-site.md`, section 1).
- Haute disponibilité : jamais essayée sur plusieurs machines réelles, avec une coupure réseau entre elles, ni en charge. Avec un réplica, les toutes dernières écritures peuvent être perdues à la bascule.
- Sans `KERYX_SECRET_KEY`, 2FA, sauvegardes et pièces chiffrées sont définitivement perdus : sa conservation séparée est une exigence d'exploitation.
- Écart à valider avec un destinataire : l'export ETSI ISI utilise `AdditionalData` pour un incident individuel (ADR-0020).
- Un manager Wazuh muet n'est notifié à l'on-call que si le heartbeat du client est réglé (ADR-0032) ; sinon, seul un bandeau le signale à l'administrateur.
- Contexte Wazuh (ADR-0021) : essayé contre un faux indexeur seulement. Un Admin peut faire émettre à Keryx une recherche authentifiée vers un hôte interne en HTTPS (les adresses privées sont acceptées, un indexeur étant interne) : le cloisonnement réseau du serveur reste nécessaire. Le compte de lecture doit être restreint, dans l'indexeur, aux index du client.

## 6. À décider ou fournir par l'organisation
Durées de conservation (DPO) ; autorité d'horodatage : **prestataire qualifié eIDAS de l'UE retenu**, à désigner dans la liste de confiance (guide : `docs/horodatage-qualifie.md`) ; stockage des pièces : **Garage auto-hébergé retenu** (guide : `docs/deploiement-stockage-garage.md`) ; hébergeur et proxy TLS (TLS 1.2 minimum) ; autorité de certification (le mode ACME du kit Docker n'a pas d'autorité par défaut : Let's Encrypt est hors UE, ADR-0023) ; source des signatures ClamAV (`database.clamav.net`, hors UE, ou miroir privé) ; architecture en zones si la qualification PDIS est visée (le kit tout-en-un ne la réalise pas ; le mode console et portails séparés la permet, `docs/deploiement-portail.md`) ; politique de mots de passe et de rotation des clés d'API ; configuration MFA du realm Keycloak ; stratégie de sauvegarde (fréquence, lieu, test de restauration) ; supervision de Keryx lui-même ; niveau de sécurité visé (PRIS substantiel, compatible élevé) et commission d'homologation.

## 7. Prestations externes à commander
1. **Audit d'accessibilité RGAA** : voir `rgaa.md`.
2. **Test d'intrusion** : voir `cahier-test-intrusion.md`.
3. **Audit de configuration** du déploiement réel (proxy TLS, base, système, sauvegardes).
4. **Décision d'homologation** par l'autorité désignée, sur la base de ce dossier, des rapports ci-dessus et d'une analyse de risques propre à l'organisation (non fournie ici).
