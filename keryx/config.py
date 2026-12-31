"""Configuration par variables d'environnement (aucune valeur secrète en dur)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _borne(v: int, bas: int, haut: int, zero: bool = False) -> int:
    if zero and v == 0:
        return 0
    return max(bas, min(haut, v))


# Rétention minimale des alertes brutes [PDIS IV.2.2.w : 6 mois minimum, texte non revérifié ici] : plancher ET valeur par défaut.
MIN_RETENTION_MONTHS = 6


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, str(default)))


def _float(name: str, default: float) -> float:
    return float(os.environ.get(name, str(default)))


@dataclass
class Settings:
    # SQLite pour les tests, PostgreSQL en production (ADR-0002).
    database_url: str = field(default_factory=lambda: os.environ.get("KERYX_DATABASE_URL", "sqlite:///./keryx.db"))
    # PostgreSQL, rôles séparés (ADR-0045) : URL du rôle propriétaire du schéma, lue par les migrations (Alembic) et par
    # `keryx roles-base` seulement. KERYX_DATABASE_URL désigne alors le rôle applicatif, sans droit sur le schéma, qui
    # sert l'API, le worker et les commandes en ligne. Absente : un seul rôle fait tout, comme avant la 0.19.0.
    database_url_migrations: str | None = field(
        default_factory=lambda: os.environ.get("KERYX_DATABASE_URL_MIGRATIONS") or None, repr=False)
    # Connexions à PostgreSQL (ADR-0048, constat A2 ; sans effet sous SQLite). Taille du pool de chaque processus et
    # dépassement admis en pointe ; attente d'une connexion libre ; délai de connexion, par hôte de l'URL ; keepalives
    # TCP de libpq et délai au-delà duquel des données non acquittées ferment la connexion (hôte disparu sans fermer
    # ses connexions). Un paramètre de même nom écrit dans l'URL l'emporte sur ces valeurs.
    db_pool_size: int = field(default_factory=lambda: _int("KERYX_DB_POOL_SIZE", 5))
    db_max_overflow: int = field(default_factory=lambda: _int("KERYX_DB_MAX_OVERFLOW", 10))
    db_pool_timeout_s: int = field(default_factory=lambda: _int("KERYX_DB_POOL_TIMEOUT_S", 30))
    db_connect_timeout_s: int = field(default_factory=lambda: _int("KERYX_DB_CONNECT_TIMEOUT_S", 5))
    db_keepalives_idle_s: int = field(default_factory=lambda: _int("KERYX_DB_KEEPALIVES_IDLE_S", 30))
    db_keepalives_interval_s: int = field(default_factory=lambda: _int("KERYX_DB_KEEPALIVES_INTERVAL_S", 10))
    db_keepalives_count: int = field(default_factory=lambda: _int("KERYX_DB_KEEPALIVES_COUNT", 3))
    db_tcp_user_timeout_ms: int = field(default_factory=lambda: _int("KERYX_DB_TCP_USER_TIMEOUT_MS", 30000))
    # Durée maximale d'une requête SQL de l'application (API et worker), en millisecondes ; 0 : aucune (défaut). Les
    # commandes d'exploitation (migrations, sauvegarde, restauration, copie de base, roles-base, verify-audit) ne la
    # reçoivent jamais. L'attente d'un verrou compte dans cette durée.
    db_statement_timeout_ms: int = field(default_factory=lambda: _int("KERYX_DB_STATEMENT_TIMEOUT_MS", 0))
    # Migrations simultanées (ADR-0048, constat A4) : attente maximale, en secondes, du verrou tenu par une autre
    # migration de la même base (0 : aucune attente, échec immédiat).
    # Attente du réplica synchrone avant un envoi vers l'extérieur, en secondes (keryx/barriere.py). 0 : pas d'attente.
    barriere_s: int = field(default_factory=lambda: _borne(_int("KERYX_BARRIERE_S", 5), 0, 60))
    migrations_attente_s: int = field(default_factory=lambda: _int("KERYX_MIGRATIONS_ATTENTE_S", 600))
    # Création directe du schéma : réservée aux tests. En déploiement, `alembic upgrade head` (ADR-0005).
    auto_create_schema: bool = field(default_factory=lambda: _bool("KERYX_AUTO_CREATE_SCHEMA", False))
    # Clé de chiffrement des secrets au repos (secrets TOTP) : 32 octets en base64 (ADR-0006).
    secret_key: str | None = field(default_factory=lambda: os.environ.get("KERYX_SECRET_KEY"))

    # Mode de déploiement (ADR-0027, keryx/modes.py) : « tout-en-un » (défaut : équipe et clients sur la même instance),
    # « console » (zone d'analyse : l'équipe seulement), « portail » (zone d'échange : un seul client, rôle Client
    # seulement). KERYX_PORTAIL_CLIENT : clé du client servi par un portail (ACME).
    mode: str = field(default_factory=lambda: os.environ.get("KERYX_MODE", "tout-en-un").strip().lower())
    # Tâches de fond (ADR-0043, keryx/taches.py) : « api » (dans le processus de l'API, défaut en tout-en-un et sur un
    # portail), « worker » (dans le processus `keryx worker`, défaut en console : l'API n'en exécute alors aucune et
    # n'ouvre plus de connexion vers le relais de messagerie, les portails ni le modèle), « aucune » (maintenance,
    # essais). Vide : la valeur par défaut du mode, donnée par mode_taches().
    taches: str = field(default_factory=lambda: os.environ.get("KERYX_TACHES", "").strip().lower())
    # Bail d'une tâche, en secondes (15 à 3600) : durée après laquelle une exécution dont le processus a disparu peut
    # être reprise par un autre. Renouvelé au tiers de sa durée tant que l'exécution dure.
    taches_bail_s: int = field(default_factory=lambda: _borne(_int("KERYX_TACHES_BAIL_S", 120), 15, 3600))
    # Arrêt propre : attente maximale de la fin des exécutions en cours, en secondes (1 à 600). À garder sous le délai
    # d'arrêt du conteneur (stop_grace_period du kit : 40 s).
    taches_arret_s: int = field(default_factory=lambda: _borne(_int("KERYX_TACHES_ARRET_S", 25), 1, 600))
    portail_client: str | None = field(default_factory=lambda: (os.environ.get("KERYX_PORTAIL_CLIENT") or "").strip().upper() or None)

    # Synchronisation console et portails (ADR-0037), TLS mutuel : autorité interne, certificat et clé de cette instance
    # (console : certificat client ; portail : certificat serveur), créés par `keryx pki`. Console : intervalle maximal
    # entre deux cycles, en secondes (5 à 300 ; un changement déclenche un cycle aussitôt ; 0 : aucune tâche de fond).
    # Portail : adresse et port de l'interface de synchronisation (`keryx portail-serve`).
    sync_ca: str | None = field(default_factory=lambda: os.environ.get("KERYX_SYNC_CA") or None)
    sync_cert: str | None = field(default_factory=lambda: os.environ.get("KERYX_SYNC_CERT") or None)
    sync_key: str | None = field(default_factory=lambda: os.environ.get("KERYX_SYNC_KEY") or None)
    sync_interval_s: int = field(default_factory=lambda: _borne(_int("KERYX_SYNC_INTERVAL_S", 15), 5, 300, zero=True))
    sync_host: str = field(default_factory=lambda: os.environ.get("KERYX_SYNC_HOST", "0.0.0.0"))
    sync_port: int = field(default_factory=lambda: _int("KERYX_SYNC_PORT", 8443))

    # Ingestion Wazuh
    min_rule_level: int = field(default_factory=lambda: _int("KERYX_MIN_RULE_LEVEL", 7))
    dedup_minutes: int = field(default_factory=lambda: _int("KERYX_DEDUP_MINUTES", 15))
    # Wazuh 5 (ADR-0047) : niveau minimal d'un finding pour ouvrir un ticket (informational, low, medium, high,
    # critical ; valeur inconnue : medium).
    min_niveau_wazuh5: str = field(default_factory=lambda: (os.environ.get("KERYX_MIN_NIVEAU_WAZUH5") or "medium").strip().lower())
    max_alert_bytes: int = 1_000_000
    # Corps de requête ordinaire (JSON) : borne appliquée avant toute lecture, session ouverte ou non (voir bodylimit.py)
    max_body_bytes: int = field(default_factory=lambda: _int("KERYX_MAX_BODY_BYTES", 2 * 1024 * 1024))

    # Sessions et authentification (RFC 6265, ASVS V6/V7)
    cookie_secure: bool = field(default_factory=lambda: _bool("KERYX_COOKIE_SECURE", True))
    session_hours: int = field(default_factory=lambda: _int("KERYX_SESSION_HOURS", 8))
    max_failed_logins: int = 5
    # Registre des instances (ADR-0048, section 27) : nom de cette machine (celui du conteneur sinon), et empreinte du
    # fichier de déploiement, écrite par « keryx deploiement rendre ».
    machine: str | None = field(default_factory=lambda: os.environ.get("KERYX_MACHINE") or None)
    deploiement_empreinte: str | None = field(default_factory=lambda: os.environ.get("KERYX_DEPLOIEMENT_EMPREINTE") or None)
    # Processus de l'API sur cette machine (variable lue aussi par uvicorn) et fils de traitement de chacun : une requête
    # occupe un fil. À rapprocher de la taille du pool de connexions (ADR-0048, constat A13).
    api_processus: int = field(default_factory=lambda: max(1, _int("WEB_CONCURRENCY", 1)))
    api_fils: int = field(default_factory=lambda: _borne(_int("KERYX_API_FILS", 40), 4, 200))
    # Dépôts de pièces par utilisateur et par minute (réponse 429 au-delà). Large pour l'usage normal : borne le coût
    # de l'antivirus et du contrôle des archives qu'un seul compte peut imposer (ADR-0008, complément du 21/12/2026).
    depot_piece_user_limit: int = field(default_factory=lambda: _int("KERYX_DEPOT_PIECE_USER_LIMIT", 30))
    # Alertes reçues par client et par minute (ADR-0048, lot 7) : valeur par défaut, plafond de la valeur propre à un
    # client, et part réservée aux alertes Élevées ou Critiques et au battement de cœur quand la limite est atteinte.
    ingest_client_limit: int = field(default_factory=lambda: _int("KERYX_INGEST_CLIENT_LIMIT", 600))
    ingest_client_limit_max: int = field(default_factory=lambda: _int("KERYX_INGEST_CLIENT_LIMIT_MAX", 3000))
    ingest_reserve: int = field(default_factory=lambda: _int("KERYX_INGEST_RESERVE", 120))
    # Budget de toute l'instance (ADR-0048, section 23) : atteint, seuls les clients au-dessus de leur part attendent.
    # Compté par processus. 0 : pas de budget.
    ingest_instance_limit: int = field(default_factory=lambda: _int("KERYX_INGEST_INSTANCE_LIMIT", 6000))
    # Volume des pièces gardées par client, en Mo : valeur par défaut, 0 pour aucun quota.
    pieces_client_max_mo: int = field(default_factory=lambda: _int("KERYX_PIECES_CLIENT_MAX_MO", 0))
    # PDF, CSV et archives produits par utilisateur et par minute.
    export_user_limit: int = field(default_factory=lambda: _int("KERYX_EXPORT_USER_LIMIT", 30))
    # Tentatives de connexion par adresse IP et par 5 minutes. À relever derrière un proxy partagé (ADR-0010).
    login_user_limit: int = field(default_factory=lambda: _int("KERYX_LOGIN_USER_LIMIT", 10))
    login_ip_limit: int = field(default_factory=lambda: _int("KERYX_LOGIN_IP_LIMIT", 30))
    lockout_minutes: int = 15

    # Notifications : référence + lien uniquement (PDIS IV.2.3.g)
    public_url: str = field(default_factory=lambda: os.environ.get("KERYX_PUBLIC_URL", "https://keryx.local"))
    smtp_host: str | None = field(default_factory=lambda: os.environ.get("KERYX_SMTP_HOST"))
    smtp_port: int = field(default_factory=lambda: _int("KERYX_SMTP_PORT", 587))
    smtp_tls: str = field(default_factory=lambda: os.environ.get("KERYX_SMTP_TLS", "starttls"))  # starttls | ssl
    smtp_user: str | None = field(default_factory=lambda: os.environ.get("KERYX_SMTP_USER"))
    smtp_password: str | None = field(default_factory=lambda: os.environ.get("KERYX_SMTP_PASSWORD"))
    smtp_from: str = field(default_factory=lambda: os.environ.get("KERYX_SMTP_FROM", "keryx@keryx.local"))
    smtp_timeout_s: int = 10
    # Nouvelle tentative des courriels en échec : intervalle de relance en secondes (0 = désactivée), essais maximum.
    notify_retry_interval_s: int = field(default_factory=lambda: _int("KERYX_NOTIFY_RETRY_S", 300))
    # Mode worker seulement : intervalle de relève de la boîte d'envoi par le worker, en secondes (0 : coupée). L'API
    # n'envoie alors plus rien elle-même après une requête.
    notify_envoi_s: int = field(default_factory=lambda: _int("KERYX_NOTIFY_ENVOI_S", 2))
    # Astreinte (ADR-0032) : période de la tâche d'escalade et de relance (0 : coupée) ; autorité des webhooks internes
    # (fichier PEM qui remplace le magasin du système) ; boucle locale acceptée pour les essais seulement.
    astreinte_tick_s: int = field(default_factory=lambda: _int("KERYX_ASTREINTE_TICK_S", 60))
    # Réglage des règles (ADR-0040, lot 4) : période du balayage des seuils de faux positifs (0 : coupé ; la
    # qualification d'un ticket déclenche de toute façon l'examen de sa règle).
    reglages_seuil_s: int = field(default_factory=lambda: _int("KERYX_REGLAGES_SEUIL_S", 3600))
    astreinte_ca_file: str | None = field(default_factory=lambda: os.environ.get("KERYX_ASTREINTE_CA_FILE") or None)
    astreinte_allow_loopback: bool = field(default_factory=lambda: _bool("KERYX_ASTREINTE_ALLOW_LOOPBACK", False))
    notify_max_attempts: int = 5
    # Boîte d'envoi (ADR-0041) : une notification « en_attente » ou « en_cours » depuis plus longtemps que ces délais
    # (arrêt du processus avant ou pendant l'envoi) est reprise par la tâche de relance. Le second doit dépasser la
    # durée la plus longue d'un envoi (délais du relais SMTP et des webhooks).
    notify_reprise_attente_s: int = 120
    notify_reprise_en_cours_s: int = 300

    # Pièces jointes (PRIS VI.5.3.c, VI.2.4, IV.3.q)
    attachments_dir: str = field(default_factory=lambda: os.environ.get("KERYX_ATTACHMENTS_DIR", "./data/attachments"))
    max_attachment_bytes: int = 20 * 1024 * 1024
    clamav_host: str | None = field(default_factory=lambda: os.environ.get("KERYX_CLAMAV_HOST"))
    clamav_port: int = field(default_factory=lambda: _int("KERYX_CLAMAV_PORT", 3310))
    # Mot de passe de l'archive de quarantaine (convention du métier : « infected »). Il ne protège pas un secret :
    # il empêche l'ouverture accidentelle et l'analyse automatique du fichier par un poste ou une messagerie.
    quarantine_password: str = field(default_factory=lambda: os.environ.get("KERYX_QUARANTINE_PASSWORD", "infected"))
    # Stockage des pièces : « disk » (dossier local) ou « s3 » (stockage objet compatible S3, chiffré avant envoi).
    storage_backend: str = field(default_factory=lambda: os.environ.get("KERYX_STORAGE", "disk"))
    s3_endpoint: str | None = field(default_factory=lambda: os.environ.get("KERYX_S3_ENDPOINT"))
    s3_bucket: str | None = field(default_factory=lambda: os.environ.get("KERYX_S3_BUCKET"))
    s3_access_key: str | None = field(default_factory=lambda: os.environ.get("KERYX_S3_ACCESS_KEY"))
    s3_secret_key: str | None = field(default_factory=lambda: os.environ.get("KERYX_S3_SECRET_KEY"))
    s3_region: str = field(default_factory=lambda: os.environ.get("KERYX_S3_REGION", "us-east-1"))
    s3_prefix: str = field(default_factory=lambda: os.environ.get("KERYX_S3_PREFIX", "keryx"))
    s3_allow_http: bool = field(default_factory=lambda: _bool("KERYX_S3_ALLOW_HTTP", False))
    # Sans ClamAV : les fichiers sont acceptés mais marqués « non analysé » (jamais présentés comme sains).

    # Journal d'audit vers Wazuh (RFC 5424), par l'exportateur à curseur (keryx/export_audit.py)
    syslog_host: str | None = field(default_factory=lambda: os.environ.get("KERYX_SYSLOG_HOST") or None)
    # Transport : udp (RFC 5426, valeur par défaut pour la compatibilité), tcp (RFC 6587) ou tls (RFC 5425).
    syslog_transport: str = field(default_factory=lambda: (os.environ.get("KERYX_SYSLOG_TRANSPORT") or "udp").strip().lower())
    # Port : 514 par défaut, 6514 en tls (RFC 5425 §4.1).
    syslog_port: int = field(default_factory=lambda: _int(
        "KERYX_SYSLOG_PORT", 6514 if (os.environ.get("KERYX_SYSLOG_TRANSPORT") or "").strip().lower() == "tls" else 514))
    # tls : fichier PEM des autorités admises pour le certificat du récepteur (défaut : autorités du système).
    syslog_ca: str | None = field(default_factory=lambda: os.environ.get("KERYX_SYSLOG_CA") or None)
    # tcp : cadrage « octets » (RFC 6587 §3.4.1) ou « lf » (§3.4.2). tls : toujours « octets » (RFC 5425 §4.3).
    syslog_cadrage: str = field(default_factory=lambda: (os.environ.get("KERYX_SYSLOG_CADRAGE") or "octets").strip().lower())
    # Détails des entrées : « masques » (empreinte seule, ADR-0041 décision 1) ou « complets » (tls seulement).
    syslog_details: str = field(default_factory=lambda: (os.environ.get("KERYX_SYSLOG_DETAILS") or "masques").strip().lower())
    # Intervalle de relève du journal par l'exportateur, en secondes (0 : ce processus n'exporte pas).
    syslog_poll_s: int = field(default_factory=lambda: _int("KERYX_SYSLOG_POLL_S", 2))
    # Taille maximale d'une ligne exportée, en octets (RFC 5424 §6.1, RFC 5426 §3.2) ; plancher 480.
    syslog_max_octets: int = field(default_factory=lambda: _int("KERYX_SYSLOG_MAX_OCTETS", 1024))
    # Curseur confirmé de l'export : une entrée n'est tenue pour reçue que remise depuis plus de syslog_rejeu_s
    # secondes sans coupure et suivie de plus de syslog_rejeu entrées ; le reste est renvoyé après une coupure.
    syslog_rejeu: int = field(default_factory=lambda: max(0, _int("KERYX_SYSLOG_REJEU", 200)))
    syslog_rejeu_s: int = field(default_factory=lambda: max(0, _int("KERYX_SYSLOG_REJEU_S", 300)))
    hostname: str = field(default_factory=lambda: os.environ.get("KERYX_HOSTNAME", "keryx"))
    # Points de contrôle et vérification automatiques du journal d'audit (keryx/controle_audit.py ; ADR-0007, complément
    # du 23/12/2026) : intervalle en secondes entre deux passages (24 h par défaut, 60 s au moins ; 0 : coupé).
    audit_controle_s: int = field(default_factory=lambda: _borne(_int("KERYX_AUDIT_CONTROLE_S", 86400), 60, 30 * 86400, zero=True))
    # Répertoire (volume monté, hors de la base) où chaque point de contrôle est ajouté à un fichier. Vide : aucun fichier.
    audit_controle_dir: str | None = field(default_factory=lambda: os.environ.get("KERYX_AUDIT_CONTROLE_DIR") or None)
    # Vérification complète (toute la chaîne, et non depuis le dernier point vérifié) au plus tard après ce délai, en
    # secondes (7 jours par défaut ; 0 : jamais, la vérification reste incrémentale après la première).
    audit_verif_complete_s: int = field(default_factory=lambda: max(0, _int("KERYX_AUDIT_VERIF_COMPLETE_S", 7 * 86400)))

    # Limites de débit : « memory » (par processus) ou « db » (partagées entre processus, base commune).
    # Par défaut : partagées dès que la base est PostgreSQL.
    rate_limit_backend: str | None = field(default_factory=lambda: os.environ.get("KERYX_RATE_LIMIT_BACKEND"))

    # Rétention des alertes brutes des tickets clos, en mois (PDIS IV.2.2.w : 6 mois minimum ; ISM : 12 mois).
    # À valider avec le DPO ; chaque client peut avoir sa propre valeur.
    retention_months: int = field(default_factory=lambda: max(MIN_RETENTION_MONTHS, _int("KERYX_RETENTION_MONTHS", MIN_RETENTION_MONTHS)))

    # Authentification unique OIDC (Keycloak). JSON : [{"name":"soc","label":"Compte SOC","issuer":"https://…/realms/soc",
    # "client_id":"keryx","client_secret":"…"}]. Plusieurs fournisseurs possibles (realms « soc » et « clients »).
    oidc_providers: str | None = field(default_factory=lambda: os.environ.get("KERYX_OIDC_PROVIDERS"))
    # HTTP autorisé pour l'émetteur : essais locaux uniquement (en production : HTTPS obligatoire)
    oidc_allow_http: bool = field(default_factory=lambda: _bool("KERYX_OIDC_ALLOW_HTTP", False))
    # Si vrai, seul un Admin peut encore se connecter par mot de passe local (accès de secours) ; les autres passent par SSO.
    oidc_enforce: bool = field(default_factory=lambda: _bool("KERYX_OIDC_ENFORCE", False))
    # Exige cette valeur dans la revendication « acr » du jeton (ex. niveau d'authentification MFA du realm). Vide = non contrôlé.
    oidc_required_acr: str | None = field(default_factory=lambda: os.environ.get("KERYX_OIDC_REQUIRED_ACR"))

    # Horodatage de confiance RFC 3161 : URL de l'autorité d'horodatage (à choisir dans l'UE) et fichier PEM de ses
    # certificats d'autorité (racine, et intermédiaires éventuels). Désactivé si l'URL est vide.
    tsa_url: str | None = field(default_factory=lambda: os.environ.get("KERYX_TSA_URL") or None)
    # https obligatoire. http:// seulement sur dérogation, pour une autorité qui ne répond qu'en clair, et jamais avec un
    # identifiant (KERYX_TSA_USER, KERYX_TSA_PASSWORD, KERYX_TSA_BEARER), qui partirait en clair.
    tsa_allow_http: bool = field(default_factory=lambda: _bool("KERYX_TSA_ALLOW_HTTP", False))
    tsa_ca_file: str | None = field(default_factory=lambda: os.environ.get("KERYX_TSA_CA_FILE") or None)
    # Authentification auprès de l'autorité (les prestataires qualifiés l'exigent presque toujours) : identifiant et mot de
    # passe (HTTP Basic), OU jeton (Bearer), OU certificat client (TLS mutuel) ; et politique d'horodatage attendue (OID).
    tsa_user: str | None = field(default_factory=lambda: os.environ.get("KERYX_TSA_USER") or None)
    tsa_password: str | None = field(default_factory=lambda: os.environ.get("KERYX_TSA_PASSWORD") or None)
    tsa_bearer: str | None = field(default_factory=lambda: os.environ.get("KERYX_TSA_BEARER") or None)
    tsa_client_cert: str | None = field(default_factory=lambda: os.environ.get("KERYX_TSA_CLIENT_CERT") or None)
    tsa_client_key: str | None = field(default_factory=lambda: os.environ.get("KERYX_TSA_CLIENT_KEY") or None)
    tsa_policy_oid: str | None = field(default_factory=lambda: os.environ.get("KERYX_TSA_POLICY_OID") or None)

    # Contexte Wazuh (ADR-0021) : lecture de l'indexeur d'un client. Les adresses et le compte se règlent par client
    # (Administration > Clients). Ici : la boucle locale n'est acceptée comme destination que sur demande explicite
    # (essais, indexeur sur la même machine), et le champ de date des alertes (à confirmer sur un vrai Wazuh).
    wazuh_allow_loopback: bool = field(default_factory=lambda: _bool("KERYX_WAZUH_ALLOW_LOOPBACK", False))
    wazuh_time_field: str = field(default_factory=lambda: os.environ.get("KERYX_WAZUH_TIME_FIELD") or "@timestamp")
    # Récupérations de contexte par minute : par analyste, et par client (protège l'indexeur).
    wazuh_context_user_limit: int = field(default_factory=lambda: _int("KERYX_WAZUH_CONTEXT_USER_LIMIT", 20))
    wazuh_context_client_limit: int = field(default_factory=lambda: _int("KERYX_WAZUH_CONTEXT_CLIENT_LIMIT", 60))
    # Parc d'agents (ADR-0030) : intervalle du relevé de l'API Wazuh de chaque client, en secondes (0 : relevé manuel
    # seulement). Avec plusieurs processus, le bail de la tâche (ADR-0043) n'en laisse relever qu'un à la fois.
    wazuh_agents_poll_s: int = field(default_factory=lambda: _int("KERYX_WAZUH_AGENTS_POLL_S", 300))
    # Réception des alertes de Wazuh 5 (ADR-0047) : intervalle de lecture des findings dans l'indexeur de chaque client
    # qui l'a activée, en secondes (0 : coupée) ; fenêtre relue à chaque passage avant le dernier finding traité, en
    # secondes (un finding est écrit une à deux minutes après son événement, et un journal peut arriver en retard) ;
    # findings traités au plus par client et par passage (le passage suivant reprend où celui-ci s'est arrêté).
    wazuh5_poll_s: int = field(default_factory=lambda: _borne(_int("KERYX_WAZUH5_POLL_S", 60), 10, 3600, zero=True))
    wazuh5_fenetre_s: int = field(default_factory=lambda: _borne(_int("KERYX_WAZUH5_FENETRE_S", 900), 120, 86400))
    # Temps donné à un client par passage de lecture de son indexeur, en secondes : un client lent ne retient pas les autres.
    lecture_budget_s: int = field(default_factory=lambda: _borne(_int("KERYX_LECTURE_BUDGET_S", 120), 10, 3600))
    wazuh5_max_par_passage: int = field(default_factory=lambda: _borne(_int("KERYX_WAZUH5_MAX_PAR_PASSAGE", 5000), 100, 100000))
    # Rattrapage des alertes de Wazuh 4.x (ADR-0049) : Keryx relit wazuh-alerts-* dans l'indexeur de chaque client en
    # Wazuh 4 dont l'indexeur est réglé, et ingère les alertes que l'envoi par le manager n'a pas apportées.
    # Intervalle en secondes (0 : coupé pour toute l'instance) ; délai de grâce : seules les alertes plus vieilles sont
    # relues, pour laisser l'envoi arriver d'abord ; fenêtre relue avant la dernière alerte vue (une alerte peut être
    # indexée en retard) ; alertes lues au plus par client et par passage, déjà reçues comprises.
    rattrapage_poll_s: int = field(default_factory=lambda: _borne(_int("KERYX_RATTRAPAGE_W4_POLL_S", 60), 10, 3600, zero=True))
    rattrapage_delai_s: int = field(default_factory=lambda: _borne(_int("KERYX_RATTRAPAGE_W4_DELAI_S", 300), 30, 86400))
    rattrapage_fenetre_s: int = field(default_factory=lambda: _borne(_int("KERYX_RATTRAPAGE_W4_FENETRE_S", 900), 120, 86400))
    rattrapage_max_par_passage: int = field(
        default_factory=lambda: _borne(_int("KERYX_RATTRAPAGE_W4_MAX_PAR_PASSAGE", 20000), 100, 200000))

    # Recherche d'empreinte sur VirusTotal (ADR-0022) : DÉROGATION à « aucun service externe ». Seule une empreinte
    # (SHA-256 ou SHA-1) sort, avec la clé d'API de l'utilisateur qui lance la recherche (saisie dans son profil).
    # Disponible par défaut ; cet interrupteur la coupe pour toute l'instance (routes en 409, rien dans l'interface).
    virustotal_enabled: bool = field(default_factory=lambda: _bool("KERYX_VIRUSTOTAL_ENABLED", True))
    # Adresse de base de l'API : NE PAS RÉGLER en production (vide = https://www.virustotal.com, hôte fixe). Sert aux
    # essais contre un faux serveur : HTTPS, ou boucle locale en clair seulement si KERYX_VIRUSTOTAL_ALLOW_LOOPBACK.
    virustotal_url: str | None = field(default_factory=lambda: os.environ.get("KERYX_VIRUSTOTAL_URL") or None)
    virustotal_allow_loopback: bool = field(default_factory=lambda: _bool("KERYX_VIRUSTOTAL_ALLOW_LOOPBACK", False))
    # Mandataire HTTP explicite pour cette seule sortie (http://hôte:port). Les variables HTTP(S)_PROXY de
    # l'environnement ne sont jamais lues.
    virustotal_proxy: str | None = field(default_factory=lambda: os.environ.get("KERYX_VIRUSTOTAL_PROXY") or None)
    # Recherches par minute : par utilisateur (à rapprocher du quota réel de la clé employée) et par client.
    virustotal_user_limit: int = field(default_factory=lambda: _int("KERYX_VIRUSTOTAL_USER_LIMIT", 4))
    virustotal_client_limit: int = field(default_factory=lambda: _int("KERYX_VIRUSTOTAL_CLIENT_LIMIT", 20))

    # Analyse assistée par un modèle de langage local (ADR-0039). Désactivée par défaut : sans elle, aucun ticket n'est mis
    # en file et rien ne sort. Le serveur du modèle (API compatible OpenAI, ex. llama-server) est sur la machine ou sur un
    # réseau privé : son adresse est un réglage de l'exploitant, jamais une saisie d'utilisateur.
    llm_actif: bool = field(default_factory=lambda: _bool("KERYX_LLM_ACTIF", False))
    llm_url: str = field(default_factory=lambda: os.environ.get("KERYX_LLM_URL", "http://127.0.0.1:18085"))
    # Adresse contrôlée au démarrage et à chaque appel (analyse_llm.controler_url) : http ou https vers la boucle locale
    # ou une adresse privée. Adresse publique : refusée, sauf cette dérogation de l'exploitant, et alors en https seulement
    # (le texte des tickets sort de la machine et du réseau privé : ADR-0041).
    llm_autoriser_public: bool = field(default_factory=lambda: _bool("KERYX_LLM_AUTORISER_PUBLIC", False))
    # Clé d'API du serveur du modèle, facultative (en-tête Authorization) ; ne figure dans aucun journal.
    llm_cle_api: str | None = field(default_factory=lambda: os.environ.get("KERYX_LLM_CLE_API") or None, repr=False)
    llm_modele: str = field(default_factory=lambda: os.environ.get("KERYX_LLM_MODELE", "modele-local"))
    # Fenêtre de contexte du serveur, en jetons, et part réservée à la réponse (raisonnement compris).
    llm_contexte_max: int = field(default_factory=lambda: _int("KERYX_LLM_CONTEXTE_MAX", 32768))
    llm_sortie_max: int = field(default_factory=lambda: _int("KERYX_LLM_SORTIE_MAX", 3072))
    # Part du contexte donnée aux logs ajoutés par les analystes, en jetons (le reste va au ticket et aux alertes).
    llm_budget_logs: int = field(default_factory=lambda: _int("KERYX_LLM_BUDGET_LOGS", 10000))
    llm_temperature: float = field(default_factory=lambda: _float("KERYX_LLM_TEMPERATURE", 0.1))
    # Délai d'une analyse (secondes) : durée complète d'un appel du modèle, connexion et lecture comprises ; une analyse
    # « en cours » plus ancienne que ce délai, doublé, passe en erreur.
    llm_delai_s: int = field(default_factory=lambda: _int("KERYX_LLM_DELAI_S", 180))
    # Analyses automatiques en attente par client ; au-delà, seuls les tickets High et Critical en ajoutent. 0 : sans borne.
    llm_attente_client: int = field(default_factory=lambda: _int("KERYX_LLM_ATTENTE_CLIENT", 200))
    # Intervalle de relève de la file (0 : seulement la commande keryx travailleur-llm). Un seul processus à la fois : bail.
    llm_poll_s: int = field(default_factory=lambda: _int("KERYX_LLM_POLL_S", 5))
    # Taille maximale de logs acceptés en une fois (octets).
    llm_log_max_octets: int = field(default_factory=lambda: _int("KERYX_LLM_LOG_MAX_OCTETS", 400_000))

    # Interface web (fichiers construits par Vite)
    web_dist: str = field(default_factory=lambda: os.environ.get(
        "KERYX_WEB_DIST", os.path.join(os.path.dirname(__file__), "web_dist")))


# Intervalles des tâches de fond du registre (keryx/taches.py). Toute nouvelle tâche de fond y ajoute le sien :
# tests/test_cli_sans_tache.py échoue si une application « sans tâche » garde une tâche active.
INTERVALLES_TACHES = ("sync_interval_s", "notify_retry_interval_s", "astreinte_tick_s", "reglages_seuil_s",
                      "wazuh_agents_poll_s", "llm_poll_s", "syslog_poll_s", "notify_envoi_s",
                      "audit_controle_s", "wazuh5_poll_s", "rattrapage_poll_s")

MODES_TACHES = ("api", "worker", "aucune")


def url_migrations(settings: Settings) -> str:
    """URL de la base pour ce qui modifie le schéma : celle du rôle propriétaire si elle est réglée
    (KERYX_DATABASE_URL_MIGRATIONS), sinon celle de l'application (un seul rôle, comportement d'avant la 0.19.0)."""
    return settings.database_url_migrations or settings.database_url


def mode_taches(settings: Settings) -> str:
    """Processus qui porte les tâches de fond (ADR-0043) : « api », « worker » ou « aucune ». Sans réglage
    KERYX_TACHES : « worker » en mode console (ADR-0041, décision 5), « api » sinon. Valeur inconnue : ValueError."""
    valeur = (settings.taches or "").strip().lower()
    if not valeur:
        return "worker" if settings.mode == "console" else "api"
    if valeur not in MODES_TACHES:
        raise ValueError(f"KERYX_TACHES : valeur inconnue « {valeur} » (attendu : {', '.join(MODES_TACHES)}).")
    return valeur


def sans_taches_de_fond(settings: Settings) -> Settings:
    """Copie des réglages où aucune tâche de fond ne démarre : pour les commandes en ligne qui construisent
    l'application sans la servir. Un fil démarré par une commande mourrait avec elle au milieu de son travail (une
    analyse du modèle prise puis abandonnée bloque la file, par exemple)."""
    return replace(settings, taches="aucune", **dict.fromkeys(INTERVALLES_TACHES, 0))
