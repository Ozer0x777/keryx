# Versions

## Numérotation

Keryx suit la gestion sémantique des versions (`MAJEUR.MINEUR.CORRECTIF`). Tant que la version majeure est 0, une
version mineure peut changer l'API ou le schéma de la base ; la migration Alembic correspondante est toujours fournie.

La version est écrite à deux endroits, à garder identiques : `keryx/__init__.py` et `web/package.json`.

## Publier une version

1. Déplacer la section « Non publié » de `CHANGELOG.md` sous le nouveau numéro, avec la date.
2. Mettre à jour les numéros de version (`keryx/__init__.py`, `web/package.json` et `web/package-lock.json`).
3. CI verte sur `main`, puis pousser l'étiquette git `vX.Y.Z`. Le workflow `publication.yml` vérifie que les numéros
   concordent, publie l'image signée sur `ghcr.io` et crée la version GitHub (voir `docs/publication.md`).

Les étiquettes git ne sont pas signées ; l'image publiée l'est (cosign, signature liée au workflow de publication,
voir `docs/publication.md`). Image : `ghcr.io/ozer0x777/keryx:X.Y.Z`. Pas de rythme fixe : une version sort quand des
changements utiles sont prêts, et sans attendre quand elle corrige une vulnérabilité.

Les notes de version (`CHANGELOG.md`) ont une section « Sécurité » qui cite chaque vulnérabilité corrigée, avec son
identifiant CVE s'il existe (voir `SECURITY.md`).

## Versions maintenues

| Version | Correctifs de sécurité |
|---|---|
| 0.23.0 (dernière publiée) et `main` | oui |
| 0.22.0 | non : mettre à jour vers 0.23.0 (connexion SSO et activation d'un compte refusées au hasard par le pare-feu applicatif, limites partagées entre clients ; migrations 0051 à 0057 ; kit Docker : relancer `./install.sh`) |
| 0.21.1 | non : mettre à jour vers 0.23.0 (numéros de ticket, de réglage et de règle Wazuh redonnés après une restauration, sauvegarde horaire et copie hors de la machine ; migrations 0049 à 0057 ; kit Docker : relancer `./install.sh`) |
| 0.21.0 | non : mettre à jour vers 0.23.0 (portail restauré d'une sauvegarde non rattrapé par la console, compte désactivé redevenu actif sur le portail, V-2026-008 ; migrations 0048 à 0057) |
| 0.20.0 | non : mettre à jour vers 0.23.0 (mot de passe de la base visible dans la liste des processus pendant `keryx backup`, V-2026-007 ; rattrapage des alertes Wazuh 4 perdues en rafale ; migrations 0047 à 0057) |
| 0.19.1 | non : mettre à jour vers 0.23.0 (réception des alertes de Wazuh 5, Wazuh 4 inchangé ; migrations 0046 à 0057) |
| 0.19.0 | non : mettre à jour vers 0.23.0 (34 correctifs de la revue de sécurité, dont trois élevés : compte client désactivé resté actif sur un portail, ticket gonflé par une alerte, synchronisation arrêtée par un portail ; migrations 0045 à 0057 ; portails : relais de synchronisation) |
| 0.18.1 | non : mettre à jour vers 0.23.0 (Row-Level Security et rôles PostgreSQL séparés, réglage des règles Wazuh 5 ; migrations 0044 à 0057 ; kit Docker : relancer `./install.sh`) |
| 0.18.0 | non : mettre à jour vers 0.23.0 (kit Docker : Caddy démarre avec les constructeurs qui conservent les capabilities, corrigé dans la 0.18.1 ; puis Row-Level Security et rôles PostgreSQL séparés, migrations 0044 à 0057 ; relancer `./install.sh`) |
| 0.17.0 | non : mettre à jour vers 0.23.0 (seconde barrière du cloisonnement dans l'ORM, contrôle automatique du journal d'audit, worker ; migrations 0042 à 0057 ; console : ajouter le profil worker avant la mise à jour) |
| 0.16.1 | non : mettre à jour vers 0.23.0 (notifications reprises après un arrêt, saisies du portail jamais rejouées deux fois, export du journal d'audit complet et en TLS, sortie HTTP commune ; migrations 0040 à 0057) |
| 0.16.0 | non : mettre à jour vers 0.23.0 (redirections du serveur du modèle, contrôle de son adresse, horodatage en https, notifications d'un compte retiré d'un client, échecs de l'export syslog visibles, puis migrations 0040 à 0057 ; voir les notes « À lire avant la mise à jour » des sections [0.16.1] et [0.17.0] du `CHANGELOG.md`) |
| 0.15.1 | non : mettre à jour vers 0.23.0 (analyse par un modèle de langage local, réglage des règles de détection Wazuh, correctifs de sécurité de l'archive de restitution, des archives ZIP et du contexte Wazuh conservé ; migrations 0038 à 0057, lire la note « À lire avant la mise à jour » de la section [0.16.0] du `CHANGELOG.md`) |
| 0.15.0 | non : mettre à jour vers 0.23.0 (deux failles de la reprise d'un portail réinstallé corrigées dans la 0.15.1, puis migrations 0038 à 0057) |
| 0.14.0 | non : mettre à jour vers 0.23.0 (portail séparé sur PostgreSQL, base du portail à recopier avec `keryx copier-base`, reprise d'un portail réinstallé ; migrations 0037 à 0057) |
| 0.13.0 | non : mettre à jour vers 0.23.0 (portail séparé par client en option, mises à jour des dépendances ; migrations 0036 à 0057) |
| 0.12.0 | non : mettre à jour vers 0.23.0 (pare-feu applicatif dans le kit, déconnexion par Keycloak, exports IODEF conformes, PDF côté serveur, portail séparé par client ; migrations 0035 à 0057) |
| 0.11.1 | non : mettre à jour vers 0.23.0 (portail client, recherche par champ et liens, revue de l'interface, thème sombre en option ; migrations 0033 à 0057) |
| 0.11.0 | non : mettre à jour vers 0.23.0 (corrections de la 0.11.1, puis migrations 0033 à 0057) |
| 0.10.0 | non : mettre à jour vers 0.23.0 (réponse aux incidents PRIS, criticité par règle, fichiers non analysables ; migrations 0031 à 0057) |
| 0.9.0 | non : mettre à jour vers 0.23.0 (écarts PDIS corrigés, migrations 0026 à 0057 ; lire l'avertissement de la section [0.10.0] du `CHANGELOG.md`) |
| 0.8.4 | non : mettre à jour vers 0.23.0 (migrations de base 0022 à 0037 appliquées par l'image au démarrage) |
| 0.8.3 | non : mettre à jour vers 0.23.0 (cloisonnement d'un indexeur Wazuh partagé, correctifs de sécurité, voir `CHANGELOG.md`) |
| 0.8.2 | non : mettre à jour vers 0.23.0 (correctif de l'ingestion d'une alerte contenant un caractère nul, voir `CHANGELOG.md`) |
| 0.8.1 | non : publication incomplète (image seule), mettre à jour vers 0.23.0 |
| 0.8.0 | non : mettre à jour vers 0.23.0 (image touchée par des failles élevées de Debian, voir `CHANGELOG.md`) |
| numéros antérieurs (jamais publiés) | non |

Aucune durée de maintenance n'est promise pour une version ancienne : un correctif de sécurité sort dans une
nouvelle version, et il faut mettre à jour vers celle-ci.
