# Configuration

Toutes les variables d'environnement lues par Keryx. Le kit Docker (`deploy/docker/`) en règle la plupart lui-même.

| Variable | Rôle | Défaut |
|---|---|---|
| `KERYX_MODE` | Mode de déploiement (ADR-0027) : `tout-en-un` (l'équipe et les clients sur la même instance), `console` (zone d'analyse : l'équipe seulement, le rôle Client ne s'y connecte pas), `portail` (zone d'échange d'un seul client : rôle Client et routes du client seulement, sans courriel, SSO ni tâche de fond) | `tout-en-un` |
| `KERYX_PORTAIL_CLIENT` | Mode `portail` seulement, et alors obligatoire : clé du client servi (`ACME`) | aucun |
| `KERYX_SYNC_CA`, `KERYX_SYNC_CERT`, `KERYX_SYNC_KEY` | Modes `console` et `portail` : autorité interne de synchronisation, certificat et clé de l'instance (console : certificat client ; portail : certificat serveur `<clé>.portail.keryx`), créés par `keryx pki` (ADR-0037) | aucun |
| `KERYX_SYNC_INTERVAL_S` | Console : intervalle maximal entre deux cycles de synchronisation, de 5 à 300 s (un changement en déclenche un aussitôt) ; 0 coupe la tâche de fond | 15 |
| `KERYX_SYNC_ADRESSE`, `KERYX_SYNC_PORT_PUBLIC` | Kit Docker d'un portail : interface de la machine et port publiés pour la synchronisation (à n'ouvrir qu'à la console) | `0.0.0.0`, 8443 |
| `KERYX_SYNC_HOST`, `KERYX_SYNC_PORT` | Portail : adresse et port de l'interface de synchronisation, en TLS mutuel (`keryx portail-serve`) | `0.0.0.0`, 8443 |
| `KERYX_DATABASE_URL` | SQLite (tests) ou PostgreSQL, ex. `postgresql+psycopg://u:p@hôte/base` (production) | `sqlite:///./keryx.db` |
| `KERYX_MAX_BODY_BYTES` | Taille maximale d'une requête ordinaire, contrôlée avant lecture, voir `docs/exploitation.md` | `2097152` |
| `KERYX_DEPOT_PIECE_USER_LIMIT` | Dépôts de pièces par minute et par utilisateur (réponse 429 au-delà) ; le rejeu des saisies d'un portail n'est pas compté, voir ADR-0008 | 30 |
| `KERYX_OIDC_PROVIDERS`, `KERYX_OIDC_ENFORCE`, `KERYX_OIDC_REQUIRED_ACR`, `KERYX_OIDC_ALLOW_HTTP` | SSO OpenID Connect (Keycloak), voir `docs/exploitation.md` et ADR-0017 | désactivé |
| `KERYX_STORAGE`, `KERYX_S3_*`, `KERYX_QUARANTINE_PASSWORD` | Stockage objet S3 chiffré avant envoi ; mot de passe de l'archive de quarantaine, voir ADR-0019 | disque ; « infected » |
| `KERYX_TSA_URL`, `KERYX_TSA_CA_FILE`, `KERYX_TSA_USER`/`_PASSWORD`/`_BEARER`/`_CLIENT_CERT`/`_CLIENT_KEY`, `KERYX_TSA_POLICY_OID` | Horodatage de confiance RFC 3161 (autorité à choisir dans l'UE), voir ADR-0018. L'adresse est en `https://` ; les variables `HTTP_PROXY` ne sont pas lues ; le certificat de l'autorité est vérifié avec les autorités du système ou celles de `SSL_CERT_FILE` | désactivé |
| `KERYX_TSA_ALLOW_HTTP` | Admet une adresse d'horodatage en `http://`, pour une autorité qui ne répond qu'en clair. Refusé au démarrage si `KERYX_TSA_USER`, `KERYX_TSA_PASSWORD` ou `KERYX_TSA_BEARER` est réglé : ces identifiants partiraient en clair | `false` |
| `KERYX_WAZUH_AGENTS_POLL_S` | Parc d'agents Wazuh : intervalle du relevé de l'API de chaque manager, en secondes ; 0 = relevé à la demande seulement. Avec plusieurs processus, un seul doit l'avoir non nul (ADR-0030) | 300 |
| `KERYX_WAZUH_ALLOW_LOOPBACK`, `KERYX_WAZUH_TIME_FIELD`, `KERYX_WAZUH_CONTEXT_USER_LIMIT`, `KERYX_WAZUH_CONTEXT_CLIENT_LIMIT` | Contexte Wazuh (lecture de l'indexeur) : le reste se règle par client dans l'administration, voir ADR-0021 | boucle locale refusée ; `timestamp` ; 20 et 60 par minute |
| `KERYX_VIRUSTOTAL_ENABLED` | Recherche d'une empreinte de fichier sur VirusTotal (**service externe hors UE**, dérogation ADR-0022) : seule l'empreinte sort, avec la clé d'API que chaque analyste saisit dans son profil. `false` coupe la fonction pour toute l'instance | `true` |
| `KERYX_VIRUSTOTAL_USER_LIMIT`, `KERYX_VIRUSTOTAL_CLIENT_LIMIT`, `KERYX_VIRUSTOTAL_PROXY` | Recherches VirusTotal par minute, par utilisateur et par client ; mandataire HTTP explicite de cette sortie (les variables `HTTP_PROXY` ne sont pas lues) | 4 et 20 ; aucun |
| `KERYX_VIRUSTOTAL_URL`, `KERYX_VIRUSTOTAL_ALLOW_LOOPBACK` | **Essais seulement** : adresse d'un faux VirusTotal (HTTPS, ou HTTP sur la boucle locale avec la dérogation). Ne pas régler en production | `https://www.virustotal.com` ; refusée |
| `KERYX_LLM_ACTIF` | Analyse des tickets par un modèle de langage **local** (ADR-0039, `docs/analyse-llm.md`) : met chaque nouveau ticket en file, le modèle écrit un commentaire interne que l'analyste évalue. Le texte du ticket part vers le serveur de modèle désigné par `KERYX_LLM_URL`, et nulle part ailleurs | `false` |
| `KERYX_LLM_URL`, `KERYX_LLM_MODELE` | Serveur du modèle (API compatible OpenAI, ex. `llama-server`) et nom du modèle. Réglage de l'exploitant, jamais une saisie d'utilisateur ; aucun mandataire n'est utilisé, aucune redirection n'est suivie. Adresse contrôlée au démarrage et à chaque appel : `http://` ou `https://`, sans identifiants, paramètres ni fragment, vers la boucle locale ou une adresse privée (un nom d'hôte est jugé sur toutes ses adresses). Une valeur refusée empêche le démarrage | `http://127.0.0.1:18085` ; `modele-local` |
| `KERYX_LLM_AUTORISER_PUBLIC` | Dérogation de l'exploitant : admet un serveur de modèle à une adresse publique, en `https://` seulement, avec un avertissement au journal à chaque démarrage. Le texte des tickets sort alors de la machine et du réseau privé (ADR-0041) | `false` |
| `KERYX_LLM_CONTEXTE_MAX`, `KERYX_LLM_SORTIE_MAX`, `KERYX_LLM_BUDGET_LOGS` | Fenêtre de contexte du serveur, part réservée à la réponse (raisonnement compris) et part donnée aux logs ajoutés, en jetons | 32768 ; 3072 ; 10000 |
| `KERYX_LLM_CLE_API` | Clé d'API du serveur du modèle, facultative (en-tête `Authorization: Bearer`) ; jamais journalisée | aucune |
| `KERYX_LLM_TEMPERATURE`, `KERYX_LLM_DELAI_S` | Température de génération ; délai d'une analyse en secondes : durée complète d'un appel du modèle, connexion (5 s au plus) et lecture comprises (une analyse « en cours » plus vieille que le double passe en erreur) | 0,1 ; 180 |
| `KERYX_LLM_POLL_S` | Intervalle de relève de la file par le processus Keryx (0 : seulement la commande `keryx travailleur-llm`). Avec plusieurs processus, un seul doit l'avoir non nul. Les commandes en ligne (`keryx synchroniser`) ne démarrent ni cette relève ni aucune autre tâche de fond | 5 |
| `KERYX_LLM_LOG_MAX_OCTETS` | Taille maximale de logs ajoutés en une fois par un analyste | `400000` |
| `KERYX_LOGIN_USER_LIMIT` | Tentatives de connexion par identifiant et par 5 minutes | 10 |
| `KERYX_LOGIN_IP_LIMIT` | Tentatives de connexion par adresse IP et par 5 minutes | 30 |
| `KERYX_RATE_LIMIT_BACKEND` | `memory` (par processus) ou `db` (partagée entre processus) | `db` si PostgreSQL |
| `KERYX_RETENTION_MONTHS` | Rétention des alertes brutes des tickets clos (6 minimum) | 12 |
| `KERYX_NOTIFY_RETRY_S` | Intervalle de la tâche de relance des courriels : nouvel essai des envois en échec et reprise des courriels restés `en_attente` (plus de 2 minutes) ou `en_cours` (plus de 5 minutes) après un arrêt, cinq prises au plus. Tourne aussi sans relais SMTP (la ligne oubliée finit en `non_envoye_smtp_absent` et le moyen secondaire est essayé). 0 = désactivée : une notification interrompue n'est alors jamais reprise (ADR-0041) | 300 |
| `KERYX_ASTREINTE_TICK_S` | Période de la tâche d'astreinte : escalade des tickets non pris en charge, relance des envois en échec, reprise des messages restés `en_attente` ou `en_cours` après un arrêt (0 = coupée) (ADR-0032, ADR-0041) | 60 |
| `KERYX_REGLAGES_SEUIL_S` | Période du réexamen des seuils de faux positifs de tous les clients, qui ouvre un réglage de règle « à examiner » (0 = coupé ; la qualification d'un ticket réexamine sa règle) (ADR-0040) | 3600 |
| `KERYX_ASTREINTE_CA_FILE` | Autorité (PEM) des webhooks d'astreinte internes, à la place du magasin du système ; le fichier doit être monté dans le conteneur | aucun |
| `KERYX_ASTREINTE_ALLOW_LOOPBACK` | Accepte un webhook en boucle locale : essais seulement | `false` |
| `KERYX_SECRET_KEY` | Clé maîtresse 32 octets base64 (`keryx gen-key`) : obligatoire | aucun |
| `KERYX_PUBLIC_URL` | URL utilisée dans les liens des notifications | `https://keryx.local` |
| `KERYX_SMTP_HOST`, `_PORT`, `_TLS` (`starttls`/`ssl`), `_USER`, `_PASSWORD`, `_FROM` | Envoi des notifications | désactivé |
| `KERYX_ATTACHMENTS_DIR` | Stockage des pièces (hors racine web) | `./data/attachments` |
| `KERYX_CLAMAV_HOST`, `_PORT` | Analyse antivirus clamd | désactivé |
| `KERYX_PDF_FONT_DIR` | Dossier des polices DejaVu des PDF produits par le serveur (ADR-0036), si elles ne sont pas dans un dossier habituel ; sans elles, polices de base du PDF | dossiers du système |
| `KERYX_SYSLOG_HOST`, `_PORT` | Copie du journal d'audit en syslog RFC 5424 (vers Wazuh), en UDP (RFC 5426) : livraison non garantie, aucun rattrapage, seules les entrées écrites par l'API sont envoyées (ADR-0007, complément du 22/12/2026). L'hôte est un nom ou une adresse IPv4 ou IPv6. État, dernier envoi et échecs : Administration > État du système | désactivé, port 514 |
| `KERYX_SYSLOG_MAX_OCTETS` | Taille maximale d'une ligne exportée, en octets (RFC 5424 §6.1, RFC 5426 §3.2). Au-delà, l'en-tête et le bloc structuré (numéro, acteur, action, objet, sceau) sont gardés et le message devient `{"tronque":true,"octets":N,"details_sha256":"…"}` (taille et empreinte SHA-256 des détails canoniques). Valeurs ramenées entre 480 et 65 507 | 1024 |
| `KERYX_MIN_RULE_LEVEL`, `KERYX_DEDUP_MINUTES` | Seuil d'ouverture de ticket, fenêtre de dédoublonnage | 7, 15 |
