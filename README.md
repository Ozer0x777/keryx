# Keryx

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17087/badge)](https://www.bestpractices.dev/projects/17087)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/17087/baseline)](https://www.bestpractices.dev/projects/17087)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Ozer0x777/keryx/badge)](https://scorecard.dev/viewer/?uri=github.com/Ozer0x777/keryx)
[![ISO/IEC 18974 : conformité déclarée](https://img.shields.io/badge/ISO%2FIEC%2018974-conformit%C3%A9%20d%C3%A9clar%C3%A9e-1f6feb)](docs/programme-securite-open-source.md)

Console de gestion des incidents de sécurité pour un SOC équipé de Wazuh. Une alerte Wazuh arrive, Keryx ouvre un
ticket pré-rempli (règle, équipement, criticité, MITRE ATT&CK), l'équipe le qualifie et le traite, le client suit
son incident sur son portail, et chaque action est inscrite dans un journal d'audit scellé.

Keryx est écrit pour les exigences des référentiels PDIS et PRIS de l'ANSSI et de l'ISO/IEC 27035 : registres,
traçabilité, cloisonnement par client, chaîne de possession des preuves. Un outil ne qualifie pas un prestataire :
la qualification reste une affaire d'organisation.

![File de triage](docs/captures/file-de-triage.png)

| Fiche d'un ticket (analyste) | Le même incident vu par le client |
|---|---|
| ![Fiche ticket](docs/captures/fiche-ticket.png) | ![Vue client](docs/captures/vue-client.png) |

| Recherche Ctrl+K | Notifications |
|---|---|
| ![Recherche](docs/captures/recherche.png) | ![Notifications](docs/captures/notifications.png) |

| Endpoints (état, versions, disponibilité des agents) | Kanban des tickets |
|---|---|
| ![Endpoints](docs/captures/endpoints.png) | ![Kanban](docs/captures/kanban.png) |

| Pilotage | Tunings des rules |
|---|---|
| ![Pilotage](docs/captures/pilotage.png) | ![Tunings](docs/captures/tuning-kanban.png) |

| Administration : état du système |
|---|
| ![Administration](docs/captures/administration.png) |

Les captures viennent du banc d'essai : client, équipements et alertes sont fictifs.

## Installer en une commande (Docker)

```bash
git clone https://github.com/Ozer0x777/keryx.git
cd keryx/deploy/docker && ./install.sh
```

Le script demande le nom de domaine, le mode HTTPS (certificat automatique, certificat fourni, ou essai local) et les
profils facultatifs. Il génère les secrets, démarre Keryx, PostgreSQL et le reverse proxy Caddy, crée le premier compte
Admin et affiche le bloc à coller dans Wazuh.

| Profil | Ajoute |
|---|---|
| (socle) | Keryx, PostgreSQL 16, Caddy (HTTPS) |
| `antivirus` | ClamAV : analyse des pièces déposées, quarantaine |
| `sso` | Keycloak : authentification unique, double authentification imposée |
| `objets` | Garage : stockage objet des pièces, chiffré avant envoi |
| `sauvegarde` | Sauvegarde chiffrée chaque heure, copie sur une autre machine au choix |
| `worker` | Tâches de fond dans un conteneur à part de l'API |

**Sauvegardez `deploy/docker/.env`** : il contient la clé maîtresse. Si elle est perdue, les secrets chiffrés et les
sauvegardes le sont aussi. Arrêt sans perte de données : `./uninstall.sh`.

Sauvegarde, restauration, base avec réplica, plusieurs instances : [`docs/guide-haute-disponibilite.md`](docs/guide-haute-disponibilite.md)
aide à choisir. Sécurité de la base et des sauvegardes : [`docs/securite.md`](docs/securite.md), section 7.

Mode d'emploi : [`deploy/docker/README.md`](deploy/docker/README.md). Durcissement, matrice des flux et limites :
[`docs/deploiement-docker.md`](docs/deploiement-docker.md).

Ce kit tout-en-un convient aux essais, aux démonstrations et à un petit SOC non qualifié. Ce n'est pas une
architecture qualifiable PDIS (une seule machine, pas de zones de confiance). L'architecture cible par zones est
décrite dans la même page ; le même kit installe aussi une console et un portail séparé par client
([`docs/deploiement-portail.md`](docs/deploiement-portail.md)).

## Brancher Wazuh

1. Dans Keryx : créer le client, puis une clé d'API pour son manager Wazuh (Administration > Clés d'API).
2. Sur le manager : copier `integrations/wazuh/custom-keryx` et `custom-keryx.py` dans `/var/ossec/integrations/`.
3. Ajouter dans `/var/ossec/etc/ossec.conf`, puis redémarrer le manager :

```xml
<integration>
  <name>custom-keryx</name>
  <hook_url>https://keryx.exemple.eu/api/v1/ingest/wazuh</hook_url>
  <api_key>kx_VOTRE_CLE</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

Détail, file d'attente locale si Keryx est injoignable : [`integrations/wazuh/README.md`](integrations/wazuh/README.md).

## Ce que fait Keryx

**Traiter**
- Ticket pré-rempli depuis l'alerte, alerte brute conservée avec son empreinte, dédoublonnage sur 15 minutes.
- Cycle de vie ISO/IEC 27035 : nouveau, en évaluation, faux positif ou incident confirmé, en réponse, clôturé, retour
  d'expérience (obligatoire si la gravité est Élevée ou Critique).
- Criticité initiale tirée du niveau Wazuh, gravité qualifiée selon une grille propre à chaque client, échéances.
- MITRE ATT&CK : repris de Wazuh, sinon d'une table de correspondance, sinon complété à la main. Jamais deviné.
- File de triage paginée, Kanban, recherche, filtres enregistrés, affectation en masse, liens et fusion, modèles,
  mode crise. Les listes longues (tickets, parc, historique d'un ticket, comptes) sont paginées : un SOC peut
  accumuler des milliers de tickets et d'agents sans ralentir l'interface.

**Prouver**
- Pièces jointes avec registre de collecte, empreinte SHA-256, chaîne de possession, quarantaine antivirus.
- Journal d'audit en ajout seul, scellé par HMAC, exportable en syslog, avec point de contrôle externe.
- Horodatage de confiance RFC 3161 des pièces et du journal (facultatif).
- Export IODEF, classification ETSI GS ISI 002, registre par client, rapports imprimables.

**Cloisonner**
- Quatre rôles : Admin (aucun accès au contenu des tickets), Manager, Analyste, Client (ses incidents seulement,
  jamais les notes internes).
- Cloisonnement par client dans la couche d'accès aux données, vérifié par des tests.
- Mot de passe Argon2id et TOTP obligatoire, clés de sécurité WebAuthn, authentification unique OpenID Connect.

**Enrichir** (facultatif)
- Contexte Wazuh : lien vers l'alerte et lecture des événements voisins du même agent dans l'indexeur. Un indexeur
  partagé entre plusieurs clients exige une source Wazuh (manager ou cluster) propre à chacun (ADR-0031).
- Parc d'agents Wazuh : état, version, disponibilité et historique des agents de chaque client, lus en lecture seule
  dans l'API du manager ; visible de l'équipe et du client.
- Recherche d'une empreinte sur VirusTotal avec la clé de l'analyste. Seule l'empreinte sort, jamais un fichier.
  C'est un service externe hors UE : voir l'ADR-0022 avant de l'activer.

Interface en français et en anglais. Aucun service externe n'est appelé par défaut : pas de CDN, pas d'API tierce.

**Livrer sans surprise**
- Image publiée signée (cosign, sans clé), avec attestation de provenance SLSA et SBOM ; `install.sh` vérifie
  toujours la signature. Liste des empreintes des fichiers de chaque version, signée elle aussi (`docs/publication.md`).
- Dépendances figées avec empreintes, actions GitHub et images de base épinglées par empreinte, audits pip-audit,
  npm audit et Grype bloquants, veille hebdomadaire, fuzzing des entrées non fiables (`fuzz/README.md`).
- Programme de sécurité des composants libres conforme à ISO/IEC 18974 (conformité déclarée, auto-certification
  OpenChain) : [`docs/programme-securite-open-source.md`](docs/programme-securite-open-source.md).

Table complète des fonctions et de leurs exigences : [`docs/fonctions-et-exigences.md`](docs/fonctions-et-exigences.md).

## Documentation

| Sujet | Où |
|---|---|
| Prise en main, une fiche par rôle | [`docs/prise-en-main/`](docs/prise-en-main/) |
| Exploitation au quotidien | [`docs/exploitation.md`](docs/exploitation.md) |
| Variables de configuration | [`docs/configuration.md`](docs/configuration.md) |
| Déploiement Docker, fiche ANSSI, PDIS | [`docs/deploiement-docker.md`](docs/deploiement-docker.md) |
| Portails séparés par client : console, un portail par client, TLS mutuel, matrice des flux | [`docs/deploiement-portail.md`](docs/deploiement-portail.md) |
| Architecture (vue d'ensemble) | [`docs/architecture.md`](docs/architecture.md) |
| Sécurité : garanties, menaces, argumentaire | [`docs/securite.md`](docs/securite.md) |
| Fuzzing des entrées non fiables | [`fuzz/README.md`](fuzz/README.md) |
| Sécurité des composants libres (ISO/IEC 18974) | [`docs/programme-securite-open-source.md`](docs/programme-securite-open-source.md), [registre](docs/registre-vulnerabilites.md) |
| Décisions d'architecture (ADR) | [`docs/adr/`](docs/adr/) |
| Feuille de route | [`ROADMAP.md`](ROADMAP.md) |
| Matrice exigence, code, test | [`docs/matrice-tracabilite.md`](docs/matrice-tracabilite.md) |
| Dossier pour l'homologation | [`docs/homologation/`](docs/homologation/) |
| API REST (description OpenAPI) | servie par Keryx sur `/api/openapi.json` |

## Démarrer en local (SQLite)

Prérequis : Python 3.12 et pip, Node.js 22 et npm, git. Les bibliothèques sont installées par les commandes
ci-dessous (Python : `requirements.lock`, avec empreintes ; interface : `web/package-lock.json`) ; leur choix et leur
suivi sont décrits dans `CONTRIBUTING.md`, section « Dépendances ». Pour PostgreSQL : un serveur 16 et le client de
la même version majeure. Image de production : `docker build .` (le `Dockerfile` reprend ces étapes).

```bash
pip install -r requirements-dev.txt
(cd web && npm ci && npm run build)          # interface servie par FastAPI depuis keryx/web_dist

export KERYX_DATABASE_URL=sqlite:///./keryx.db
export KERYX_SECRET_KEY=$(python -m keryx.cli gen-key)   # à conserver : chiffre les secrets TOTP et scelle l'audit
export KERYX_COOKIE_SECURE=false            # uniquement en local sans HTTPS
alembic upgrade head                        # crée / met à jour le schéma

python -m keryx.cli add-client ACME "ACME Industrie"
python -m keryx.cli set-contacts ACME soc@acme.example
python -m keryx.cli add-user sbenali "S. Benali" analyst --clients ACME   # affiche l'URI TOTP et 10 codes de secours
python -m keryx.cli add-api-key ACME wazuh-manager-01
python -m keryx.cli add-mitre --group authentication_failures T1110 "Brute Force" "Credential Access"
python -m keryx.cli demo                     # facultatif : client DEMO et dix incidents fictifs, pour essayer sans Wazuh
uvicorn keryx.api:create_app --factory --port 8000
```

Interface : http://localhost:8000 (connexion mot de passe + TOTP). En développement de l'interface :
`cd web && npm run dev` (port 5173, l'API est relayée vers le port 8000).

Envoyer une alerte de test :

```bash
curl -X POST http://localhost:8000/api/v1/ingest/wazuh \
  -H "Authorization: Bearer kx_..." -H "Content-Type: application/json" \
  -d @exemple-alerte.json
```

Une alerte de Wazuh 5 (finding) s'envoie de la même façon : `-d @exemple-finding-wazuh5.json`.

Brancher un vrai Wazuh : voir `integrations/wazuh/README.md` (script d'intégration avec file d'attente locale si Keryx est injoignable).

## Tests

```bash
python -m pytest -q        # échoue sur tout avertissement de dépréciation (pytest.ini)
ruff check .               # analyse statique Python (ruff.toml)
cd web && npm run lint     # analyse statique de l'interface (ESLint)
```

Plus de 1 600 tests avec des alertes Wazuh simulées, sous SQLite et, à chaque modification, sous PostgreSQL 16 : ingestion,
cloisonnement par client, workflow, audit,
régressions des revues, migrations, notifications (SMTP simulé, relances), pièces jointes (clamd simulé, EICAR),
administration, confort de travail, pilotage, conformité, sauvegarde, script d'intégration Wazuh,
contexte Wazuh (faux indexeur OpenSearch local, `tests/fake_indexer.py`),
recherche d'empreinte sur VirusTotal (faux serveur local, `tests/fake_virustotal.py` : rien ne part vers le vrai service),
parc d'agents (faux manager, `tests/fake_wazuh_api.py`), pagination, workflows de la CI. Fuzzing Atheris de
l'assainissement HTML et des alertes Wazuh : `fuzz/README.md`.

Essais contre de vrais composants (facultatifs) : `KERYX_TEST_S3_REAL='endpoint|bucket|clé|secret|région'` (serveur S3), `KERYX_TEST_TSA_REAL='url|ca.pem'` (autorité d'horodatage), `E2E_KEYCLOAK=http://hôte:8180` (SSO). Dossier pour les tiers : `docs/homologation/`.

Parcours dans un navigateur (Chrome sans tête, base temporaire : parcours de chaque rôle, mise en page à 1400, 1024, 768 et 390 px, couverture de la traduction anglaise, SSO réel, horodatage, ETSI ISI, contrôle d'accessibilité axe-core) :
```bash
cd e2e && npm ci && node run.mjs        # CHROME_PATH et KERYX_PYTHON si besoin
```

## Limites connues

- Haute disponibilité (ADR-0048), facultative : base avec réplica (`docs/base-externe.md`), plusieurs instances de Keryx (`docs/plusieurs-instances.md`), archivage continu (`docs/archivage-continu.md`). Essayée avec de vrais processus arrêtés brutalement, mais **sur une seule machine** : ni plusieurs machines réelles, ni une coupure réseau entre elles, ni la tenue en charge n'ont été essayées. La bascule de la base est manuelle. PostgreSQL seulement.
- Quarantaine : archive ZIP chiffrée (mot de passe « infected ») ; les pièces mises en quarantaine avant cette version restent stockées telles quelles (ADR-0019).
- PostgreSQL 16 : la suite complète passe à chaque modification (CI), dont migrations aller-retour, ingestion concurrente, sauvegarde pg_dump / pg_restore. Réplication et bascule essayées avec deux serveurs sur une machine. Non testé : très gros volumes.
- Ingestion testée contre un vrai manager Wazuh de préproduction (188 alertes envoyées, 188 reçues, aucune perte), en plus du serveur simulé des tests. Le contexte de l'indexeur et le lien vers le tableau de bord n'ont pas été éprouvés (voir ci-dessous).
- Déploiement Docker (ADR-0023) : essayé en mode local avec tous les profils ; le mode ACME, un vrai certificat fourni et les réglages du démon Docker (`userns-remap`, `bridge: none`, export des journaux) ne l'ont pas été. Ce n'est pas le cloisonnement en zones de PDIS IV.3.8.b. Le déploiement à portails séparés (une console, un portail par client, `docs/deploiement-portail.md`) est joué de bout en bout par la suite e2e sur une seule machine : console et portail en processus distincts, en TLS mutuel, pare-feu devant le portail. Ses fichiers Docker ont été contrôlés (configuration de compose, shellcheck), mais pas encore installés sur de vraies machines virtuelles avec filtrage et IPsec.
- Parc d'agents Wazuh (ADR-0030) : essayé contre un vrai manager Wazuh en préproduction, en plus du faux manager des tests. Non éprouvés en conditions réelles : un très grand parc et un manager partagé entre plusieurs clients.
- Contexte Wazuh (ADR-0021) : jamais testé contre un vrai indexeur ni un vrai tableau de bord Wazuh, seulement contre le faux indexeur des tests. À valider avant usage : champ de date, type du champ `agent.id`, motif d'index, droits du compte de lecture, certificat, modèle d'URL.
- Recherche VirusTotal (ADR-0022) : jamais testée contre le vrai VirusTotal, seulement contre le faux serveur des tests. À valider avant usage : forme des réponses et des erreurs, forme des clés, quotas, conditions d'utilisation de l'API (à vérifier par l'exploitant). Keryx n'envoie aucun fichier à VirusTotal.
- Interface testée dans Chrome sans tête (parcours de chaque rôle) et contrôlée avec axe-core (WCAG 2.1 A/AA) ; pas d'audit RGAA complet ni de test d'intrusion.
- Restent en français par construction, même en mode anglais : le corps de ticket généré par le serveur à partir de l'alerte Wazuh (libellés « Règle », « Décodeur »…), les lignes techniques du registre des actions (codes d'action et clés de détail) et les noms de langues.
- Les PDF des rapports sont produits par le serveur, en français. Les exports IODEF sont validés en test contre le schéma JSON de la RFC 8727.

## Contribuer, signaler une vulnérabilité

Keryx est un projet libre. Pour contribuer : [`CONTRIBUTING.md`](CONTRIBUTING.md) (règles du projet, vérifications avant
une demande de fusion). Une vulnérabilité se signale en privé : [`SECURITY.md`](SECURITY.md). Gouvernance :
[`GOVERNANCE.md`](GOVERNANCE.md) ; code de conduite : [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Les changements sont
listés dans [`CHANGELOG.md`](CHANGELOG.md).

## In English

Keryx is a free software (MIT) incident ticketing console for SOCs running Wazuh, written for small SOCs, managed
security providers and CERTs. A Wazuh alert opens a pre-filled ticket; the team qualifies and handles it; the client
follows the incident in its portal; every action goes to a sealed audit log. It targets the French ANSSI PDIS and
PRIS frameworks and ISO/IEC 27035. The documentation is in French and the interface is available in French and
English. Issues and pull requests in English are welcome (`CONTRIBUTING.md`); report vulnerabilities privately
(`SECURITY.md`).

## Licence

MIT. Voir [`LICENSE`](LICENSE).
