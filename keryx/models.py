"""Modèle de données Keryx.

Chaque table indique entre crochets les exigences qu'elle sert.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    LargeBinary,
    BigInteger,
    false,
    true,
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Index,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base
from .ids import utcnow, uuid7

ROLES = ("admin", "manager", "analyst", "client")
# Compte de service du modèle de langage local (ADR-0039). Volontairement absent de ROLES et de modes.ROLES : aucun mode
# ne l'admet à la connexion, aucune session ne peut donc lui appartenir, et un Admin ne peut pas en créer un.
ROLE_SERVICE_LLM = "service_llm"
NOM_SERVICE_LLM = "service-llm"

# Statuts calqués sur les phases ISO/IEC 27035-1 (détection → évaluation → réponse → enseignements).
STATUSES = (
    "nouveau",            # détection et signalement
    "en_evaluation",      # évaluation et décision (triage, qualification)
    "faux_positif",       # clos après évaluation
    "en_reponse",         # confinement, éradication, rétablissement
    "cloture",            # incident traité
    "retour_experience",  # tirer les enseignements (obligatoire si Élevée/Critique)
)
TERMINAL_STATUSES = ("faux_positif", "cloture", "retour_experience")

SEVERITIES = ("Faible", "Moyenne", "Élevée", "Critique")
VERDICTS = ("vrai_positif_avere", "vrai_positif_non_avere", "faux_positif")
# Quatrième choix de la qualification (ADR-0055) : le ticket attend un examen plus poussé. Ce n'est pas un verdict : il
# n'est jamais enregistré dans tickets.verdict, qui reste vide tant que personne n'a tranché.
A_APPROFONDIR = "a_approfondir"
TLP = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED")  # FIRST TLP 2.0, du moins au plus restrictif
TLP_DEFAUT = "TLP:AMBER"
# Niveau de classification d'un incident au sens d'[IGI_1300] et d'[II_901] (PDIS IV.2.1.e, IV.2.1.w), du moins au plus
# protégé. Keryx ne traite pas d'information classifiée de défense : seuls ces deux niveaux sont proposés.
NIVEAUX_CLASSIFICATION = ("Non protégé", "Diffusion Restreinte")


def tlp_rang(valeur: str | None) -> int:
    """Rang d'un marquage TLP (plus grand = plus restrictif) ; -1 si inconnu ou absent."""
    return TLP.index(valeur) if valeur in TLP else -1


def tlp_initial(plancher: str | None) -> str:
    """Marquage d'un nouveau ticket ou d'une nouvelle pièce d'un client : son plancher, sinon TLP:AMBER (ADR-0033)."""
    return plancher if plancher in TLP else TLP_DEFAUT


def _id() -> Mapped[str]:
    return mapped_column(String(36), primary_key=True, default=uuid7)


class Tenant(Base):
    """Client / commanditaire. [PDIS IV.3.8.g cloisonnement, IV.2.1.bb registre par client]"""
    __tablename__ = "tenants"
    id: Mapped[str] = _id()
    key: Mapped[str] = mapped_column(String(16), unique=True)       # préfixe des références (ACME-123)
    name: Mapped[str] = mapped_column(String(200))
    next_seq: Mapped[int] = mapped_column(Integer, default=1)
    # Grille de gravité propre au client [PDIS IV.2.1.e, r, s]. None = grille par défaut.
    severity_grid: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Destinataires des notifications du client [PDIS IV.2.3.d stratégie de notification]
    contact_emails: Mapped[list] = mapped_column(JSON, default=list)
    # Rétention des alertes brutes en mois (None = valeur par défaut de la configuration) [PDIS IV.2.2.w]
    retention_months: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # PDIS IV.5.3.6 : les incidents, leur contexte (alertes brutes) et les notifications se gardent toute la durée de
    # la prestation. Vrai par défaut : la purge des alertes brutes ne touche pas ce client. L'Admin peut le décocher
    # (prestation hors référentiel, minimisation) ; la durée de rétention s'applique alors.
    conserver_contexte: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    # Contenu du ticket (PDIS IV.2.1.w), réglé par le manager : niveau de classification par défaut des incidents du
    # client, et version du jeu de règles de détection en service (reportée sur chaque ticket créé).
    niveau_classification_defaut: Mapped[str | None] = mapped_column(String(40), nullable=True)
    version_regles: Mapped[str | None] = mapped_column(String(120), nullable=True)
    # Seuil de faux positifs qui ouvre seul un réglage « à examiner » (ADR-0040, lot 4) ; vide : valeurs par défaut.
    seuil_reglage: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Manager Wazuh dédié à ce client, déclaré par le manager (ADR-0040, lot 5). Faux par défaut : le manager est
    # tenu pour partagé, et les règles générées sont limitées aux agents du client, sans désactivation.
    wazuh_manager_dedie: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Stratégie de notification (PDIS IV.2.3.b, d) : criticité minimale par contact (adresse -> criticité ; absent :
    # toutes) réglée par l'Admin avec les contacts ; moyen secondaire (un canal déclaré par l'Admin, choisi par le
    # manager), utilisé quand le courriel échoue, et date de son dernier essai réussi (au moins tous les six mois).
    contacts_criticite: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    notif_secours_canal_id: Mapped[str | None] = mapped_column(ForeignKey("canaux_astreinte.id"), nullable=True)
    notif_secours_teste_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # PDIS IV.1.g : accord du client avant toute communication d'informations à un tiers. Une recherche VirusTotal
    # envoie une empreinte à un service externe : refusée tant que le manager n'a pas enregistré cet accord.
    virustotal_autorise: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Criticité initiale imposée par règle Wazuh, réglée par le manager pour ce client (identifiant de règle ->
    # criticité) : le niveau Wazuh d'une règle peut ne pas refléter son enjeu chez ce client. Aucune règle en dur.
    criticite_regles: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Délais cibles par gravité, en heures : {"Critique": {"qualification": 1, "resolution": 8}, ...}
    sla: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Taille maximale d'une pièce, en Mio (1 à 20) ; vide = 20 Mio, plafond fixé par le plan [PRIS VI.2.4]
    max_attachment_mb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Débit d'ingestion (ADR-0048, lot 7) : alertes par minute, toutes clés confondues (vide = valeur de l'instance) ;
    # limitation en cours, dernier refus et dernière annonce à l'équipe (keryx/limites.py).
    pieces_max_mo: Mapped[int | None] = mapped_column(Integer, nullable=True)          # volume des pièces (ADR-0048, section 23)
    ingestion_limite: Mapped[int | None] = mapped_column(Integer, nullable=True)
    limitation_depuis: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    limitation_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    limitation_annoncee_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Vrai : le client est sous sa propre limite, c'est le budget de l'instance qui est épuisé (section 25).
    limitation_instance: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Contexte Wazuh [PDIS IV.2.1.aa ; ADR-0021]. Tout est vide par défaut : la fonction est alors masquée.
    # Modèle d'URL de l'alerte dans le tableau de bord Wazuh (variables entre accolades), montré à l'équipe seulement.
    wazuh_dashboard_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # Modèle d'URL d'une recherche de valeur ({valeur}) dans le même tableau de bord : palette Ctrl+K (ADR-0052).
    wazuh_recherche_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # Indexeur Wazuh (API OpenSearch) lu pour le contexte d'une alerte : adresse HTTPS, motif d'index (vide = wazuh-alerts-*).
    wazuh_indexer_url: Mapped[str | None] = mapped_column(String(300), nullable=True)
    wazuh_index_pattern: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Source des événements du client dans l'indexeur : nom de son manager Wazuh (manager.name) ou de son cluster
    # (cluster.name). Obligatoire et propre à chaque client quand plusieurs clients lisent le même indexeur avec des
    # motifs d'index qui se recouvrent : les numéros d'agent ne sont uniques que par manager (ADR-0031).
    wazuh_indexer_source: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Politique du client (ADR-0033), réglée par le manager : TLP plancher. Les tickets et les pièces du client naissent
    # à ce niveau ; un analyste ne peut pas descendre en dessous, un manager le peut sur un ticket avec un motif.
    # Vide : pas de plancher, les tickets naissent en TLP:AMBER comme avant.
    tlp_plancher: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # Délai d'acquittement dans le rapport périodique remis au client (ADR-0032), choix du manager ; toujours visible
    # de l'équipe.
    acquittement_rapport: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Astreinte du client (ADR-0032), réglée par le manager : activation, criticités qui la préviennent, délai avant
    # escalade par criticité (minutes), canaux choisis parmi ceux que l'Admin a déclarés. Désactivée par défaut.
    astreinte_active: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    astreinte_criticites: Mapped[list | None] = mapped_column(JSON, nullable=True)
    astreinte_delais: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    astreinte_canal_id: Mapped[str | None] = mapped_column(ForeignKey("canaux_astreinte.id"), nullable=True)
    escalade_canal_id: Mapped[str | None] = mapped_column(ForeignKey("canaux_astreinte.id"), nullable=True)
    # Battement de cœur de la chaîne Wazuh vers Keryx (ADR-0032, partie 3), réglé par le manager : période de la tâche
    # planifiée sur le manager Wazuh, délai d'alerte sans battement ; dernière réception, source, début de l'absence.
    battement_active: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    battement_periode_min: Mapped[int] = mapped_column(Integer, default=5, server_default="5")
    battement_delai_min: Mapped[int] = mapped_column(Integer, default=15, server_default="15")
    battement_depuis: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    battement_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    battement_source: Mapped[str | None] = mapped_column(String(200), nullable=True)
    battement_manquant_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Compte en lecture seule de l'indexeur : chiffré AES-256-GCM comme le secret TOTP (ADR-0006), jamais renvoyé par l'API.
    wazuh_indexer_user: Mapped[str | None] = mapped_column(Text, nullable=True)
    wazuh_indexer_password: Mapped[str | None] = mapped_column(Text, nullable=True)
    wazuh_tls_verify: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    wazuh_ca_pem: Mapped[str | None] = mapped_column(Text, nullable=True)   # autorité de certification propre au client (PEM)
    # Parc d'agents (ADR-0030) : API du manager Wazuh lue en lecture seule. Même autorité et même contrôle TLS que
    # l'indexeur. `wazuh_api_group` : groupe Wazuh des agents du client quand un manager sert plusieurs clients.
    wazuh_api_url: Mapped[str | None] = mapped_column(String(300), nullable=True)
    wazuh_api_user: Mapped[str | None] = mapped_column(Text, nullable=True)       # chiffré, jamais renvoyé par l'API
    wazuh_api_password: Mapped[str | None] = mapped_column(Text, nullable=True)   # chiffré, jamais renvoyé par l'API
    wazuh_api_group: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Envoi des règles par Keryx (ADR-0040, lot 8) : second compte d'API, dédié à l'écriture de keryx_<CLE>.xml, ouvert
    # avec l'accord écrit du client (référence obligatoire). Chiffré, jamais renvoyé par l'API.
    wazuh_regles_user: Mapped[str | None] = mapped_column(Text, nullable=True)
    wazuh_regles_password: Mapped[str | None] = mapped_column(Text, nullable=True)
    wazuh_regles_accord: Mapped[str | None] = mapped_column(String(300), nullable=True)
    wazuh_manager_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    wazuh_agents_polled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    wazuh_agents_error: Mapped[str | None] = mapped_column(String(300), nullable=True)   # dernier échec du relevé, vide si réussi
    # Autre client relevé sur le même manager sous une autre adresse (ADR-0056) : plus aucun relevé tant que dure ce
    # conflit. Identifiant seul, sans clé étrangère : il ne doit ni empêcher ni suivre la destruction de l'autre client.
    wazuh_api_conflit: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # Empreintes des agents de ce manager, gardées au constat : les parcs sont effacés, la preuve non. Un troisième client
    # du même manager est ainsi reconnu. Vidées quand l'adresse de ce client change.
    wazuh_api_preuves: Mapped[list | None] = mapped_column(JSON, nullable=True, deferred=True)
    # Le dernier relevé a pu lire le dernier événement de chaque agent dans l'indexeur (sinon « silencieux » n'a pas de sens).
    wazuh_events_ok: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Wazuh 4 et 5 en même temps (ADR-0047). Version de Wazuh du client : choix du manager d'équipe dans la Politique
    # (« 4 » ou « 5 », vide : détection), qui prime sur la version lue par le relevé du parc, puis sur le format de la
    # dernière alerte reçue (`wazuh_format_vu`, tenu par l'ingestion).
    wazuh_version_forcee: Mapped[str | None] = mapped_column(String(1), nullable=True)
    wazuh_format_vu: Mapped[str | None] = mapped_column(String(1), nullable=True)
    # Réception des alertes de Wazuh 5 (ADR-0047) : Keryx lit lui-même les findings dans l'indexeur du client, avec le
    # compte de lecture. Activée par l'Admin. Curseur : date du dernier finding traité (la lecture repart un peu
    # avant) ; reprise : position exacte d'un passage interrompu ; dernière lecture réussie ; dernier échec.
    wazuh5_ingestion: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    wazuh5_curseur: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    wazuh5_reprise: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    wazuh5_lu_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    wazuh5_erreur: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # Rattrapage des alertes de Wazuh 4.x (ADR-0049) : Keryx relit wazuh-alerts-* dans l'indexeur du client et ingère
    # les alertes que l'envoi par le manager n'a pas apportées. Actif par défaut dès que l'indexeur est réglé ; un
    # Admin peut le couper. Mêmes colonnes d'état que la lecture des findings, plus : la date avant laquelle rien
    # n'est relu (début du rattrapage), le nombre d'alertes rattrapées par heure (25 dernières heures) et au total.
    rattrapage_actif: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    rattrapage_depuis: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rattrapage_curseur: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rattrapage_reprise: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    rattrapage_lu_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rattrapage_erreur: Mapped[str | None] = mapped_column(String(300), nullable=True)
    rattrapage_compteurs: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    rattrapage_total: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # Importance des équipements tenue dans Keryx (ADR-0047, remplace le label d'agent de l'ADR-0003 quand elle est
    # réglée) : nom de l'agent -> standard | sensible | vital, réglée par le manager sur la fiche de l'agent.
    importance_equipements: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(Base):
    """Utilisateur. [PDIS IV.3.9 comptes, ISO 27002 5.15/5.17/5.18/8.5, RFC 6238, RFC 9106]"""
    __tablename__ = "users"
    id: Mapped[str] = _id()
    username: Mapped[str] = mapped_column(String(120), unique=True)
    display_name: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(16))
    email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    totp_secret: Mapped[str] = mapped_column(String(255))  # chiffré AES-256-GCM (ADR-0006)
    recovery_codes: Mapped[list] = mapped_column(JSON, default=list)   # hachés Argon2id
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_totp_step: Mapped[int | None] = mapped_column(Integer, nullable=True)  # anti-rejeu TOTP
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    # False : compte créé par un Admin, le titulaire n'a pas encore enrôlé son application TOTP ni choisi son
    # mot de passe. Le secret TOTP est alors généré chez l'utilisateur et jamais montré à l'Admin.
    enrolled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    # Code d'activation à usage unique (haché), remis au titulaire hors de l'Admin : sans lui, personne ne peut
    # enrôler le TOTP avec le seul mot de passe temporaire.
    enroll_code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enroll_code_expires: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Préférences de notification dans l'interface : {"mention": true, "assignation": false, ...}
    notif_prefs: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Identité fédérée (OIDC, Keycloak) : « émetteur » et « sub » du jeton, liés à la première connexion SSO
    oidc_issuer: Mapped[str | None] = mapped_column(String(300), nullable=True)
    oidc_sub: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # Clé d'API VirusTotal personnelle (ADR-0022) : chiffrée AES-256-GCM, contexte « vt_api_key:<id> ». Jamais
    # renvoyée par l'API, jamais journalisée ; l'Admin n'en voit rien.
    vt_api_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Portail séparé (ADR-0027, ADR-0037) : génération d'activation d'un compte client. La console l'augmente à chaque
    # activation qu'elle délivre (création, réinitialisation) ; le portail efface alors les secrets qu'il détient.
    activation_gen: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    tenants: Mapped[list["Tenant"]] = relationship(secondary="user_tenants")


class OidcFlow(Base):
    """Connexion SSO en cours : état, nonce et vérificateur PKCE, à usage unique et de courte durée. [RFC 7636, RFC 9700]"""
    __tablename__ = "oidc_flows"
    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider: Mapped[str] = mapped_column(String(40))
    nonce: Mapped[str] = mapped_column(String(64))
    code_verifier: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class UserTenant(Base):
    """Affectation d'un utilisateur à un client (besoin d'en connaître). [PDIS IV.3.9.g, PRIS IV.3.d]"""
    __tablename__ = "user_tenants"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)


class Session(Base):
    """Session navigateur. stage = 'password' (1er facteur validé) puis 'full' (2FA validée)."""
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    stage: Mapped[str] = mapped_column(String(16))
    csrf_token: Mapped[str] = mapped_column(String(64))
    webauthn_challenge: Mapped[str | None] = mapped_column(String(200), nullable=True)  # défi en cours (base64url)
    sso_provider: Mapped[str | None] = mapped_column(String(40), nullable=True)   # session ouverte par SSO : fournisseur
    sso_id_token: Mapped[str | None] = mapped_column(Text, nullable=True)         # jeton d'identité chiffré, pour la déconnexion unique
    sso_sid: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)  # « sid » du fournisseur : déconnexion par le canal arrière
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ApiKey(Base):
    """Clé d'ingestion d'un manager Wazuh, rattachée à un client. Stockée hachée (SHA-256)."""
    __tablename__ = "api_keys"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(120))
    prefix: Mapped[str] = mapped_column(String(12))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ServeurPartage(Base):
    """Clé d'ingestion d'un manager Wazuh qui sert plusieurs clients, séparés par groupe d'agents (ADR-0056). Ses clients
    sont ceux dont l'API Wazuh a cette adresse. Stockée hachée (SHA-256), comme une clé de client."""
    __tablename__ = "serveurs_partages"
    id: Mapped[str] = _id()
    name: Mapped[str] = mapped_column(String(120))
    api_url: Mapped[str] = mapped_column(String(300), index=True)
    clients: Mapped[str] = mapped_column(Text, default="")      # tous les clients connus de la clé (« , ») : ne fait que grandir
    prefix: Mapped[str] = mapped_column(String(12))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    annonce_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)   # dernier message on-call


class AlerteAAttribuer(Base):
    """Alerte d'un serveur partagé dont le client n'est pas certain (ADR-0056) : gardée telle quelle, sans ticket, jusqu'à
    ce que Keryx reconnaisse l'agent ou qu'un manager l'attribue ou l'écarte. Elle peut appartenir à n'importe quel client
    du serveur : fermée à toute portée sauf celle du système (keryx/portee.py, FERMEES), et montrée par la route aux seuls
    managers affectés à tous les clients du serveur. [PDIS IV.3.8.g ; IV.2.1.aa]"""
    __tablename__ = "alertes_a_attribuer"
    __table_args__ = (Index("ix_a_attribuer_wazuh", "serveur_id", "wazuh_id"),
                      Index("ix_a_attribuer_ouvertes", "ecartee_at", "received_at"))
    id: Mapped[str] = _id()
    serveur_id: Mapped[str] = mapped_column(ForeignKey("serveurs_partages.id"))
    raison: Mapped[str] = mapped_column(String(24))
    format_alerte: Mapped[str] = mapped_column(String(1))
    agent_id: Mapped[str] = mapped_column(String(32))
    agent_name: Mapped[str] = mapped_column(String(200))
    rule_id: Mapped[str] = mapped_column(String(64))
    rule_description: Mapped[str] = mapped_column(String(500))
    criticite: Mapped[str] = mapped_column(String(16))
    wazuh_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    origine: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64))
    payload: Mapped[str] = mapped_column(Text)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ecartee_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ecartee_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ecartee_motif: Mapped[str | None] = mapped_column(String(1000), nullable=True)


class Ticket(Base):
    """Ticket d'incident. Contenu minimal exigé par PDIS IV.2.1.w."""
    __tablename__ = "tickets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "seq"),
        Index("ix_ticket_dedup", "tenant_id", "rule_id", "agent_id", "status"),
        Index("ix_ticket_regle_periode", "tenant_id", "rule_id", "created_at"),   # indicateurs par règle (ADR-0040)
    )
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    ref: Mapped[str] = mapped_column(String(32), unique=True)
    title: Mapped[str] = mapped_column(String(500))
    body_html: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(32), default="nouveau")
    tlp: Mapped[str] = mapped_column(String(20), default="TLP:AMBER")
    # Criticité (automatique) vs gravité (qualifiée) [PDIS IV.2.1.q]
    criticite_initiale: Mapped[str] = mapped_column(String(16))
    gravite: Mapped[str | None] = mapped_column(String(16), nullable=True)
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dommages: Mapped[str | None] = mapped_column(String(16), nullable=True)
    importance: Mapped[str] = mapped_column(String(16), default="standard")
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    risque: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Règles déclenchées
    # 64 caractères : un identifiant de règle Wazuh 5 est un UUID de 36 caractères (ADR-0047).
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    # Niveau numérique (Wazuh 4.x : 0 à 16 ; Wazuh 5 : équivalent de la correspondance officielle) et niveau d'origine
    # tel que Wazuh l'a écrit (« 10 », « high »). Format de l'alerte d'origine : « 4 » ou « 5 ».
    rule_level: Mapped[int] = mapped_column(Integer)
    rule_niveau: Mapped[str | None] = mapped_column(String(16), nullable=True)
    format_alerte: Mapped[str] = mapped_column(String(1), default="4", server_default="4")
    rule_description: Mapped[str] = mapped_column(String(500))
    rule_groups: Mapped[list] = mapped_column(JSON, default=list)
    # Équipements
    agent_id: Mapped[str] = mapped_column(String(32), default="")
    agent_name: Mapped[str] = mapped_column(String(200), default="")
    agent_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # MITRE ATT&CK + provenance (wazuh | table | manuel | a_completer)
    mitre: Mapped[list] = mapped_column(JSON, default=list)
    mitre_source: Mapped[str] = mapped_column(String(16), default="a_completer")
    classification: Mapped[list] = mapped_column(JSON, default=list)  # groupes + tags conformité
    # PDIS IV.2.1.w : niveau de classification de l'incident, version de la règle déclenchée, collecteur (manager
    # Wazuh) qui a transmis l'évènement.
    niveau_classification: Mapped[str] = mapped_column(String(40), default="Non protégé", server_default="Non protégé")
    rule_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    collecteur: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # Suivi par le client (PDIS IV.2.3.l) : état du ticket de son côté et demande de clôture ou de réouverture,
    # que l'équipe accepte (par le statut) ou refuse. La qualification et la clôture restent à l'équipe.
    etat_client: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # Réponse aux incidents (PRIS) : compréhension structurée de l'incident (VI.5.3.e), posture et niveau de
    # discrétion vis-à-vis de l'attaquant (VI.3.b), cadre du rapport d'analyse (VI.7). Voir keryx/pris.py.
    pris: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Ce que le client lit en premier (portail client) : un titre en mots de client et le résumé « Ce qui se passe »,
    # écrits par l'équipe ; à défaut, le titre Wazuh. Distincts de la description technique.
    titre_client: Mapped[str | None] = mapped_column(String(300), nullable=True)
    resume_client: Mapped[str | None] = mapped_column(Text, nullable=True)
    resume_client_le: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    demande_client: Mapped[str | None] = mapped_column(String(16), nullable=True)
    etat_client_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    rex_required: Mapped[bool] = mapped_column(Boolean, default=False)
    # Synthèse évolutive de l'incident [PRIS VI.5.3.e]
    compromission_initiale: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    chronologie: Mapped[str | None] = mapped_column(Text, nullable=True)
    mode_operatoire: Mapped[str | None] = mapped_column(Text, nullable=True)
    perimetre: Mapped[str | None] = mapped_column(Text, nullable=True)
    rex_html: Mapped[str | None] = mapped_column(Text, nullable=True)
    assignee_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    qualified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # À approfondir (ADR-0055) : depuis quand, par qui, ce qui a été vérifié et ce qui bloque. Interne à l'équipe.
    approfondir_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approfondir_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approfondir_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Acquittement (ADR-0032) : première action humaine de l'équipe (prise en charge, affectation, statut,
    # qualification). Le délai d'acquittement va de la détection Wazuh à cet instant. Une consultation n'acquitte pas.
    acquitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    acquitted_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Astreinte (ADR-0032) : heure à laquelle l'astreinte a été prévenue, puis l'escalade (une seule fois).
    astreinte_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    escalade_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Mode « crise » [PRIS VI.5.5.1] : registre des décisions, plan d'action, synthèse de crise
    crisis: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    crisis_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Classification ETSI GS ISI 002 (modèle d'événement) : axes qui décrivent l'incident, voir keryx/isi.py
    isi: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class RawAlert(Base):
    """Alerte Wazuh brute, conservée telle quelle comme contexte du ticket. [PDIS IV.2.1.aa, IV.2.2.s]"""
    __tablename__ = "raw_alerts"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    wazuh_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # Manager d'origine d'une alerte 4.x (ADR-0049) : avec wazuh_id, la clé de dédoublonnage. Vide : alerte reçue
    # avant la 0.21.0, finding de Wazuh 5 (son identifiant est unique dans l'indexeur) ou alerte sans nom de manager.
    origine: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    payload: Mapped[str] = mapped_column(Text)


class Comment(Base):
    """Commentaire : interne ou visible par le client. [PDIS IV.2.3.l portail, IV.1.g consentement]"""
    __tablename__ = "comments"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    body_html: Mapped[str] = mapped_column(Text)
    visible_client: Mapped[bool] = mapped_column(Boolean, default=False)
    # « humain » ou « llm » : un commentaire du modèle local est étiqueté comme tel (ADR-0039).
    source: Mapped[str] = mapped_column(String(8), default="humain", server_default="humain")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


STATUTS_ANALYSE = ("en_attente", "en_cours", "terminee", "attente_logs", "erreur", "suspendue", "annulee")


class AnalyseLlm(Base):
    """Analyse d'un ticket par le modèle de langage local : une ligne par version, traitée une à la fois (ADR-0039).
    [exigences à vérifier avant fusion, voir l'ADR]"""
    __tablename__ = "analyses_llm"
    __table_args__ = (UniqueConstraint("ticket_id", "version", name="uq_analyse_llm_version"),)
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    statut: Mapped[str] = mapped_column(String(16), default="en_attente", index=True)
    demandee_par: Mapped[str] = mapped_column(String(120))        # nom d'utilisateur, ou « systeme » à l'arrivée du ticket
    modele: Mapped[str | None] = mapped_column(String(120), nullable=True)
    version_prompt: Mapped[str | None] = mapped_column(String(32), nullable=True)
    jetons_contexte: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duree_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    comment_id: Mapped[str | None] = mapped_column(ForeignKey("comments.id", ondelete="SET NULL"), nullable=True)
    # Demande de logs du modèle : {"equipement": ..., "debut": ..., "fin": ..., "type": ..., "motif": ...}
    demande_logs: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    erreur: Mapped[str | None] = mapped_column(Text, nullable=True)
    prompt: Mapped[str | None] = mapped_column(Text, nullable=True)   # texte exact envoyé au modèle, conservé pour l'audit
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class LogAnalyse(Base):
    """Logs ajoutés à un ticket par un analyste à la demande du modèle local, ou de sa propre initiative (ADR-0039).
    Texte brut borné, empreinte SHA-256 ; distinct des pièces jointes, qui sont des preuves analysées en binaire."""
    __tablename__ = "logs_analyse"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    auteur_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    nom: Mapped[str] = mapped_column(String(200))
    contenu: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EvaluationLlm(Base):
    """Pouce haut (+1) ou bas (-1) d'un analyste sur une version d'analyse. Conservée, jamais lue par le modèle tant que
    le réglage llm_retours_actifs est faux (ADR-0039)."""
    __tablename__ = "evaluations_llm"
    __table_args__ = (UniqueConstraint("analyse_id", "analyste_id", name="uq_evaluation_llm"),)
    id: Mapped[str] = _id()
    analyse_id: Mapped[str] = mapped_column(ForeignKey("analyses_llm.id", ondelete="CASCADE"), index=True)
    analyste_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    note: Mapped[int] = mapped_column(Integer)
    comment_id: Mapped[str | None] = mapped_column(ForeignKey("comments.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TicketEvent(Base):
    """Registre horodaté des actions sur un ticket. [PRIS VI.5.3.d, ISO 27035]"""
    __tablename__ = "ticket_events"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(64))
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    visible_client: Mapped[bool] = mapped_column(Boolean, default=False)


class Notification(Base):
    """Registre des notifications : référence du ticket uniquement. [PDIS IV.2.3.g, h, j]"""
    __tablename__ = "notifications"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    # Vide pour un message qui ne concerne pas un ticket (battement de cœur manquant ou rétabli, ADR-0032).
    ticket_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), nullable=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    channel: Mapped[str] = mapped_column(String(16))
    recipient: Mapped[str] = mapped_column(String(200))
    content: Mapped[str] = mapped_column(Text)
    # Boîte d'envoi : en_attente (inscrite par la transaction métier), en_cours (prise par une tâche d'envoi), puis
    # envoye, echec, non_envoye_smtp_absent, sans_destinataire ou canal_inactif ; attente_portail avant l'accusé du
    # portail. Le plus long : non_envoye_smtp_absent (22 caractères).
    status: Mapped[str] = mapped_column(String(32), index=True)
    # Nombre de prises : augmenté à chaque passage en « en_cours », donc aussi quand l'envoi est interrompu.
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # Date de la prise en cours ; vide hors de « en_cours ». Une prise trop ancienne (arrêt pendant l'envoi) est reprise.
    pris_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Astreinte et escalade de l'équipe (ADR-0032) : canal utilisé, motif, code de réponse du service appelé.
    canal_id: Mapped[str | None] = mapped_column(ForeignKey("canaux_astreinte.id"), nullable=True)
    motif: Mapped[str | None] = mapped_column(String(16), nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Portail séparé (ADR-0027, décision 1) : notification au client retenue jusqu'à l'accusé de réception du portail
    # (« attente »), envoyée après lui (« recu ») ou au bout de deux minutes sans lui (« retard »). Vide : pas de portail.
    portail: Mapped[str | None] = mapped_column(String(16), nullable=True)


class OnCallChannel(Base):
    """Canal d'astreinte déclaré par l'Admin (ADR-0032) : webhook ou courriel de l'équipe. L'adresse (un webhook
    contient souvent son jeton) et le secret de signature sont chiffrés au repos ; seul un libellé est affiché."""
    __tablename__ = "canaux_astreinte"
    id: Mapped[str] = _id()
    name: Mapped[str] = mapped_column(String(80), unique=True)
    kind: Mapped[str] = mapped_column(String(24))                 # webhook_json | webhook_mattermost | webhook_teams | email
    target_enc: Mapped[str] = mapped_column(Text)
    target_label: Mapped[str] = mapped_column(String(300))
    secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    include_title: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MitreMapping(Base):
    """Table de correspondance Keryx (2e niveau de la cascade MITRE)."""
    __tablename__ = "mitre_mappings"
    id: Mapped[str] = _id()
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    rule_group: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    technique_id: Mapped[str] = mapped_column(String(16))
    technique_name: Mapped[str] = mapped_column(String(200), default="")
    tactic: Mapped[str] = mapped_column(String(120), default="")
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


ATTACHMENT_KINDS = ("fichier", "image", "preuve_externe")
SCAN_STATUS = ("non_analyse", "sain", "quarantaine", "non_analysable")
LIFECYCLE = ("conserve", "restitue", "detruit")
SENSITIVITY = TLP


class Attachment(Base):
    """Pièce jointe ou preuve, avec registre de collecte.
    [PRIS VI.5.3.c registre des informations collectées ; VI.2.4 conservation/restitution/destruction ;
    IV.3.q codes malveillants ; ISO/IEC 27037]"""
    __tablename__ = "attachments"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    filename: Mapped[str] = mapped_column(String(255))            # nom d'origine, affichage seulement
    storage_name: Mapped[str | None] = mapped_column(String(64), nullable=True)  # nom aléatoire sur disque
    content_type: Mapped[str] = mapped_column(String(100), default="application/octet-stream")
    size: Mapped[int] = mapped_column(BigInteger, default=0)  # une preuve externe (image mémoire) dépasse 2 Gio
    sha256: Mapped[str] = mapped_column(String(64))
    # Registre de collecte
    description: Mapped[str] = mapped_column(Text)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    method: Mapped[str] = mapped_column(String(500))
    sensitivity: Mapped[str] = mapped_column(String(20), default="TLP:AMBER")
    location: Mapped[str | None] = mapped_column(String(500), nullable=True)  # preuve externe : lieu de stockage
    # Antivirus et cycle de vie
    scan_status: Mapped[str] = mapped_column(String(16), default="non_analyse")
    scan_detail: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lifecycle: Mapped[str] = mapped_column(String(16), default="conserve")
    visible_client: Mapped[bool] = mapped_column(Boolean, default=False)
    uploaded_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CustodyEvent(Base):
    """Chaîne de possession : qui a déposé, consulté, téléchargé, restitué ou détruit quoi, quand et pourquoi.
    [ISO/IEC 27037, RFC 3227, PRIS VI.5.3.d]"""
    __tablename__ = "custody_events"
    id: Mapped[str] = _id()
    attachment_id: Mapped[str] = mapped_column(ForeignKey("attachments.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(String(500), default="")


HASH_SOURCES = ("piece", "preuve_externe", "alerte", "saisie")
HASH_LOOKUP_STATUS = ("trouve", "inconnu")


class HashLookup(Base):
    """Recherche d'une empreinte sur VirusTotal, rattachée à un ticket : ce qui a été demandé, par qui, quand, et le
    résumé borné de la réponse. Interne : jamais montré au client. Un échec n'est pas enregistré ici (audit seulement).
    [PRIS VI.5.3.d registre des actions ; PDIS IV.3.8.g cloisonnement ; ADR-0022]"""
    __tablename__ = "hash_lookups"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    hash: Mapped[str] = mapped_column(String(64))                  # hexadécimal en minuscules
    hash_type: Mapped[str] = mapped_column(String(8))              # sha256 | sha1
    source_type: Mapped[str] = mapped_column(String(16))           # piece | preuve_externe | alerte | saisie
    source_id: Mapped[str | None] = mapped_column(String(64), nullable=True)   # pièce ou alerte brute ; vide en saisie
    status: Mapped[str] = mapped_column(String(16))                # trouve | inconnu (jamais « sain »)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)      # résumé borné, texte assaini (voir virustotal.summarize)
    actor: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WazuhAgent(Base):
    """Dernier état connu d'un agent Wazuh d'un client, tel que l'API du manager l'a renvoyé au dernier relevé.
    [ADR-0030 ; PDIS IV.3.8.g cloisonnement : un agent appartient à un seul client]"""
    __tablename__ = "wazuh_agents"
    __table_args__ = (UniqueConstraint("tenant_id", "agent_id", name="uq_wazuh_agent"),)
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    agent_id: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(200))
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    os_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    version: Mapped[str | None] = mapped_column(String(32), nullable=True)      # « 4.12.0 », sans le préfixe « Wazuh v »
    status: Mapped[str] = mapped_column(String(20))      # active | disconnected | never_connected | pending
    groups: Mapped[list] = mapped_column(JSON, default=list)
    node: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_keepalive: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    registered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)   # indexeur, tous niveaux
    status_since: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)          # vu par Keryx
    missed: Mapped[int] = mapped_column(Integer, default=0, server_default="0")   # relevés consécutifs sans cet agent
    # Arrivée chez ce client, vue par Keryx (ADR-0056) ; vide : déjà là avant la migration 0054.
    premier_releve_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RegleClient(Base):
    """Règle de détection Wazuh vue chez un client : liste des règles par client et historique (PDIS IV.2.1.i), base
    du catalogue des règles et du suivi de leur réglage (ADR-0040). Tenue par l'ingestion : une ligne par règle et par
    client, jamais partagée entre clients (PDIS IV.3.8.g). Données internes à l'équipe : ni portail ni restitution."""
    __tablename__ = "regles_client"
    __table_args__ = (UniqueConstraint("tenant_id", "rule_id", name="uq_regle_client"),)
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    # Clé : l'identifiant de règle tel qu'il arrive dans l'alerte (`rule.id` en 4.x, `wazuh.rule.id` en 5 ; ADR-0047).
    rule_id: Mapped[str] = mapped_column(String(64))
    # Description, niveau et groupes de la dernière alerte reçue (une mise à jour de Wazuh peut les changer).
    description: Mapped[str] = mapped_column(String(500), default="")
    niveau: Mapped[int] = mapped_column(Integer, default=0)
    niveau_texte: Mapped[str | None] = mapped_column(String(16), nullable=True)   # niveau d'origine (« 10 », « high »)
    # Wazuh 5 : espace de la règle (standard, custom) et identifiant de la règle dans l'API Content Manager, qui est
    # aussi l'identifiant de son document Sigma. Pour une règle standard c'est la clé ; pour une règle personnalisée
    # la clé est l'identifiant de sa copie dans Security Analytics, et cette colonne donne la correspondance.
    espace: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cm_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    groupes: Mapped[list] = mapped_column(JSON, default=list)
    # alerte : connue par les alertes reçues ; api : lue dans l'API du manager (lot ultérieur, ADR-0040).
    source: Mapped[str] = mapped_column(String(8), default="alerte", server_default="alerte")
    premiere_vue_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    derniere_vue_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Alertes reçues au-dessus du seuil d'ingestion (tickets créés ou complétés), hors doublons ; sans limite de durée.
    alertes_total: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class Reglage(Base):
    """Réglage d'une règle de détection chez un client (ADR-0040) : intention décrite indépendamment du format des
    règles Wazuh, circuit à six états suivi sur un Kanban, validé par un manager autre que l'auteur. Historique des
    créations, modifications et retraits de règles [PDIS IV.2.1.i, j, n ; IV.5.1.e, f]. Interne à l'équipe."""
    __tablename__ = "reglages"
    __table_args__ = (UniqueConstraint("tenant_id", "seq", name="uq_reglage_seq"),
                      UniqueConstraint("numero_wazuh", name="uq_reglage_numero_wazuh"),
                      Index("ix_reglage_regle", "tenant_id", "rule_id", "statut"))
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    ref: Mapped[str] = mapped_column(String(40), unique=True)          # ACME-R12
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)   # vide : nouvelle règle
    type: Mapped[str] = mapped_column(String(16))           # exception | niveau | desactivation | nouvelle_regle
    application: Mapped[str] = mapped_column(String(16))    # wazuh_manuel (lot 3) ; keryx, wazuh_api plus tard
    origine: Mapped[str] = mapped_column(String(16))        # faux_positifs | demande_client | veille | seuil | autre
    statut: Mapped[str] = mapped_column(String(16), default="a_examiner", index=True)
    motif: Mapped[str] = mapped_column(Text, default="")
    definition: Mapped[dict] = mapped_column(JSON, default=dict)   # conditions typées, voir keryx/reglages.py
    demande_client_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # IV.5.1.f
    version_regles: Mapped[str | None] = mapped_column(String(120), nullable=True)   # déclarée au déploiement
    # Numéro de la règle Wazuh 4.x générée (110000 à 119999), attribué à la validation, jamais réutilisé (lot 5).
    numero_wazuh: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Exception appliquée par Keryx à l'ingestion (lot 6) : fin obligatoire, 90 jours au plus, renouvelable.
    fin_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cree_par: Mapped[str] = mapped_column(String(64))
    propose_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    propose_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valide_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    valide_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deploye_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    deploye_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verifie_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verifie_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    clos_par: Mapped[str | None] = mapped_column(String(64), nullable=True)      # abandon
    clos_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReglagePreuve(Base):
    """Ticket du même client et de la même règle qui justifie un réglage (faux positif répété, par exemple)."""
    __tablename__ = "reglage_preuves"
    __table_args__ = (UniqueConstraint("reglage_id", "ticket_id", name="uq_reglage_preuve"),)
    id: Mapped[str] = _id()
    reglage_id: Mapped[str] = mapped_column(ForeignKey("reglages.id", ondelete="CASCADE"), index=True)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id"), index=True)
    ajoute_par: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AlerteEcartee(Base):
    """Alerte écartée à l'ingestion par une exception appliquée par Keryx (ADR-0040, lot 6) : ni ticket ni notification,
    mais conservée telle quelle (même empreinte, même rétention qu'une alerte brute), rattachée au réglage et consultable
    sur sa fiche ; l'équipe peut en faire un ticket. [PDIS IV.2.1.aa : aucune alerte supprimée sans trace]"""
    __tablename__ = "alertes_ecartees"
    __table_args__ = (Index("ix_ecartee_tenant_wazuh", "tenant_id", "wazuh_id"),)
    id: Mapped[str] = _id()
    reglage_id: Mapped[str] = mapped_column(ForeignKey("reglages.id"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    wazuh_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    origine: Mapped[str | None] = mapped_column(String(255), nullable=True)   # comme raw_alerts.origine (ADR-0049)
    sha256: Mapped[str] = mapped_column(String(64))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    payload: Mapped[str] = mapped_column(Text)
    rule_id: Mapped[str] = mapped_column(String(64))
    agent_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    criticite: Mapped[str] = mapped_column(String(16))
    ticket_id: Mapped[str | None] = mapped_column(ForeignKey("tickets.id"), nullable=True)   # ticket ouvert ensuite
    ticket_par: Mapped[str | None] = mapped_column(String(64), nullable=True)


class EnvoiRegles(Base):
    """Envoi du fichier de règles d'un client à son manager Wazuh par Keryx (ADR-0040, lot 8) : contenu envoyé et
    contenu remplacé (pour le retour arrière), résultat du rejeu des alertes conservées, rechargement décidé par un
    humain. `verrou` (identifiant du client tant que l'envoi est en cours, unique) empêche deux envois simultanés
    sans bloquer l'ingestion. Interne à l'équipe, détruit avec le client."""
    __tablename__ = "envois_regles"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    verrou: Mapped[str | None] = mapped_column(String(36), nullable=True, unique=True)
    statut: Mapped[str] = mapped_column(String(16))   # en_cours | refuse | depose | recharge | annule | erreur
    par: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    fichier: Mapped[str] = mapped_column(String(40))
    sha256: Mapped[str] = mapped_column(String(64))
    contenu: Mapped[str] = mapped_column(Text, default="")
    precedent: Mapped[str | None] = mapped_column(Text, nullable=True)        # None : pas de fichier avant l'envoi
    precedent_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reglages: Mapped[list] = mapped_column(JSON, default=list)                 # références incluses dans le fichier
    essai: Mapped[dict] = mapped_column(JSON, default=dict)                    # rejeu par logtest
    message: Mapped[str | None] = mapped_column(Text, nullable=True)           # erreur, ou message du rechargement
    version_wazuh: Mapped[str | None] = mapped_column(String(32), nullable=True)
    recharge_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    recharge_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deployes: Mapped[list] = mapped_column(JSON, default=list)                 # réglages déclarés déployés au rechargement
    version_avant: Mapped[str | None] = mapped_column(String(120), nullable=True)
    annule_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    annule_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ReglageEvent(Base):
    """Historique d'un réglage (création, modification, changement d'état, preuves), affiché sur sa fiche."""
    __tablename__ = "reglage_events"
    id: Mapped[str] = _id()
    reglage_id: Mapped[str] = mapped_column(ForeignKey("reglages.id", ondelete="CASCADE"), index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(40))
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WazuhAgentEvent(Base):
    """Historique des changements d'état d'un agent, conservé sans limite (décision du mainteneur, 24/11/2026).
    Une ligne par changement constaté par Keryx, pas par relevé. [ADR-0030]"""
    __tablename__ = "wazuh_agent_events"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    agent_id: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(20))      # nouvel état ; « removed » : agent retiré de Wazuh
    previous: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # Manager d'origine (adresse de son API) : les numéros d'agent ne sont uniques que par manager ; l'historique d'un
    # autre manager n'est jamais mêlé à celui du manager courant.
    source: Mapped[str] = mapped_column(String(300), default="")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class AuditEntry(Base):
    """Journal d'audit en ajout seul, chaîné par empreintes SHA-256.
    [PDIS IV.3.9.c, ISO 27002 8.15, NT journalisation ANSSI]"""
    __tablename__ = "audit_log"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    ts: Mapped[str] = mapped_column(String(32))                # RFC 3339, figé dans l'empreinte
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(64))
    object_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    object_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class AuditExport(Base):
    """Curseur de l'export syslog du journal d'audit : dernier numéro remis au récepteur, par journal exporté.
    `cible` : « console » (table audit_log) ou « portail:<client>:<installation> » (table audit_portails). L'état
    de l'envoi (échecs, dernière erreur) est porté par la ligne « console ».
    [PDIS IV.3.9.c ; ADR-0007, complément du 23/12/2026]"""
    __tablename__ = "audit_export"
    cible: Mapped[str] = mapped_column(String(80), primary_key=True)
    seq_exporte: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # Curseur confirmé : dernier numéro tenu pour reçu (remis depuis assez longtemps et assez loin derrière le
    # curseur, sans coupure depuis). L'export repart de là après une coupure ou un redémarrage.
    seq_confirme: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    exporte_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    echecs: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    derniere_erreur: Mapped[str | None] = mapped_column(String(300), nullable=True)
    derniere_erreur_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TacheFond(Base):
    """Bail et état d'une tâche de fond du registre (keryx/taches.py, ADR-0043). Une ligne par tâche.

    Bail : `jeton` identifie l'exécution qui le tient, `detenteur` le processus (machine, numéro, rôle) ; passé
    `bail_expire_at`, un autre processus peut le reprendre (`reprises` compte ces reprises). État : dates et durée du
    dernier passage, dernière erreur (le nom de l'exception seulement, jamais son texte : il peut contenir une donnée
    de client), lus par « État du système »."""
    __tablename__ = "taches_fond"
    nom: Mapped[str] = mapped_column(String(40), primary_key=True)
    jeton: Mapped[str | None] = mapped_column(String(36), nullable=True)
    detenteur: Mapped[str | None] = mapped_column(String(120), nullable=True)
    pris_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    bail_expire_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reprises: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # Dernier processus qui a inscrit cette tâche à son démarrage, et quand : repère pour « en retard ».
    inscrite_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dernier_detenteur: Mapped[str | None] = mapped_column(String(120), nullable=True)
    dernier_debut_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dernier_fin_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dernier_succes_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duree_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    executions: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    echecs: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    derniere_erreur: Mapped[str | None] = mapped_column(String(120), nullable=True)
    derniere_erreur_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TacheDemande(Base):
    """Mode worker (ADR-0043) : action demandée par l'API et faite par le worker, parce qu'elle ouvre une connexion
    vers un portail ou un canal de notification (synchronisation immédiate, message d'essai). Les paramètres ne sont
    que des identifiants ; le résultat est celui que la route rend à l'utilisateur. Lignes purgées après un jour."""
    __tablename__ = "taches_demandes"
    id: Mapped[str] = _id()
    type: Mapped[str] = mapped_column(String(40))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    # en_attente, en_cours, fait, echec (la fonction a levé une erreur), perimee (jamais prise à temps).
    statut: Mapped[str] = mapped_column(String(16), index=True)
    resultat: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    demandee_par: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditControle(Base):
    """Point de contrôle automatique du journal d'audit (keryx/controle_audit.py). Le point est lui-même une entrée
    du journal (`audit.point_controle`) : `seq` et `sceau` sont le numéro et le sceau de cette entrée, `tete` le
    sceau de l'entrée qui la précède (tête du journal au moment du point). `seq:sceau` est la valeur qu'accepte
    `keryx verify-audit --checkpoint`. `verifie_at` : la chaîne a été vérifiée jusqu'à ce point ; la vérification
    suivante repart de là. `fichier_at` : point écrit dans le fichier du répertoire monté.
    [PDIS IV.3.9.c ; ADR-0007, complément du 23/12/2026 sur les points de contrôle automatiques]"""
    __tablename__ = "audit_controles"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    sceau: Mapped[str] = mapped_column(String(64))
    tete: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    origine: Mapped[str] = mapped_column(String(16), default="auto", server_default="auto")   # auto | reprise
    verifie_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fichier_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    timestamp_id: Mapped[str | None] = mapped_column(ForeignKey("timestamps.id"), nullable=True)   # jeton RFC 3161


LINK_KINDS = ("parent", "lie", "doublon")
INBOX_KINDS_EQUIPE = ("assignation", "mention", "echeance", "reponse_client")
# Portail client (C13) : décision attendue de lui, réponse du SOC, incident résolu ; chacun désactivable dans son profil.
INBOX_KINDS_CLIENT = ("decision_attendue", "reponse_soc", "incident_resolu")
INBOX_KINDS = INBOX_KINDS_EQUIPE + INBOX_KINDS_CLIENT
# Celles qui attendent une action de leur destinataire, tant que le ticket est ouvert (ADR-0054).
INBOX_KINDS_A_FAIRE = ("assignation", "mention", "reponse_client", "decision_attendue")


class Observable(Base):
    """Élément relevé dans une alerte du ticket (IP, hôte, compte, empreinte, domaine) : recherche par valeur et tickets
    « peut-être liés ». Cloisonné par client comme le ticket. [voir keryx/observables.py]"""
    __tablename__ = "observables"
    __table_args__ = (UniqueConstraint("ticket_id", "kind", "value"), Index("ix_observable_valeur", "tenant_id", "kind", "value"))
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TicketLink(Base):
    """Lien entre deux tickets du même client (parent, lié, doublon). [ISO/IEC 27035 : regroupement d'incidents]"""
    __tablename__ = "ticket_links"
    __table_args__ = (UniqueConstraint("ticket_id", "other_id", "kind"),)
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    other_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Template(Base):
    """Modèle de commentaire ou de synthèse. tenant_id vide = modèle commun à tous les clients."""
    __tablename__ = "templates"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str | None] = mapped_column(ForeignKey("tenants.id"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(16))  # commentaire | synthese
    name: Mapped[str] = mapped_column(String(120))
    body_html: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ContexteClient(Base):
    """Contexte d'un client, écrit par l'équipe en Markdown : consignes, périmètre, contacts (ADR-0053). Une ligne par
    version, jamais modifiée ; la plus haute est en vigueur. Interne au SOC : ni le client, ni son portail, ni l'export de
    ses données ne le reçoivent. [PDIS IV.3.8.g]"""
    __tablename__ = "contextes_client"
    __table_args__ = (UniqueConstraint("tenant_id", "version"),)
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    markdown: Mapped[str] = mapped_column(Text)
    auteur: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class InboxItem(Base):
    """Notification dans l'interface : référence du ticket et nature de l'événement, sans détail de l'incident."""
    __tablename__ = "inbox"
    __table_args__ = (UniqueConstraint("user_id", "dedup_key"),)
    id: Mapped[str] = _id()
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kind: Mapped[str] = mapped_column(String(24))
    ticket_ref: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    dedup_key: Mapped[str | None] = mapped_column(String(120), nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Supprimée par son destinataire (ADR-0054) : masquée, et rendue s'il annule. Propre à l'instance, comme la lecture.
    supprimee_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SavedFilter(Base):
    """Filtre de liste enregistré par un utilisateur."""
    __tablename__ = "saved_filters"
    id: Mapped[str] = _id()
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# Registre de crise (PRIS VI.5.5.1) : décision (arbitrage), objectif stratégique, action (objectif opérationnel, avec
# responsable et délai), synthèse de la situation, critère de sortie de crise (VI.3.g, VI.5.5.1.h), dérogation (d.iii).
CRISIS_KINDS = ("decision", "objectif", "action", "synthese", "critere_sortie", "derogation")


class CrisisEntry(Base):
    """Entrée du registre de crise d'un ticket : décision, action du plan d'action ou point de synthèse.
    [PRIS VI.5.5.1]"""
    __tablename__ = "crisis_entries"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    body: Mapped[str] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(String(120), nullable=True)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    done: Mapped[bool] = mapped_column(Boolean, default=False)
    # PRIS VI.5.5.1.e, j : objectif stratégique de rattachement d'une action, arbitrage qui l'a permise et entité
    # responsable de l'arbitrage ; risque associé à une dérogation ; validation par la cellule de crise stratégique.
    parent_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    decision_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    entite: Mapped[str | None] = mapped_column(String(200), nullable=True)
    risque: Mapped[str | None] = mapped_column(Text, nullable=True)
    valide_par: Mapped[str | None] = mapped_column(String(200), nullable=True)
    valide_le: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MitreTechnique(Base):
    """Référentiel MITRE ATT&CK importé (STIX 2.1) : nom et tactiques d'une technique."""
    __tablename__ = "mitre_techniques"
    technique_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    tactics: Mapped[list] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class InstanceKeryx(Base):
    """Processus de l'API ou du worker en marche (keryx/instances.py, ADR-0048 section 27). Des empreintes, aucune valeur."""
    __tablename__ = "instances"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    machine: Mapped[str] = mapped_column(String(80))
    role: Mapped[str] = mapped_column(String(16))                      # api | worker
    processus: Mapped[int] = mapped_column(Integer)
    empreintes: Mapped[dict] = mapped_column(JSON, default=dict)
    demarree_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    vue_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class SystemSetting(Base):
    """Réglage global de l'instance, modifiable par l'Admin (ex. durée de rétention par défaut). Absent = valeur par défaut."""
    __tablename__ = "system_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(64), default="")


class RateHit(Base):
    """Passage compté par une limite de débit partagée (plusieurs processus ou conteneurs). [ADR-0010]"""
    __tablename__ = "rate_hits"
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    key: Mapped[str] = mapped_column(String(200), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class RepereInstance(Base):
    """Petit état à usage unique ou à durée limitée que plusieurs processus doivent voir (ADR-0048, section 25) : jeton de
    déconnexion déjà reçu, premier report d'une saisie de portail. La clé primaire arbitre deux processus. Aucun contenu :
    un usage, une clé (empreinte ou identifiants), une date."""
    __tablename__ = "reperes_instance"
    usage: Mapped[str] = mapped_column(String(32), primary_key=True)
    cle: Mapped[str] = mapped_column(String(120), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class WebAuthnCredential(Base):
    """Clé de sécurité WebAuthn / FIDO2, second facteur en option à la place du TOTP. [RFC 8809 ; W3C WebAuthn]
    La clé publique ne permet pas de se connecter : seul l'authentificateur détient la clé privée."""
    __tablename__ = "webauthn_credentials"
    id: Mapped[str] = _id()
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    credential_id: Mapped[str] = mapped_column(String(512), unique=True)   # base64url
    public_key: Mapped[str] = mapped_column(Text)                          # base64url (COSE)
    sign_count: Mapped[int] = mapped_column(BigInteger, default=0)
    name: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Timestamp(Base):
    """Jeton d'horodatage de confiance (RFC 3161) conservé avec la pièce ou le point de contrôle qu'il atteste.
    Le message horodaté est « keryx-v1:<type>:<identifiant>:<empreinte> » : il lie le type, l'objet et son empreinte."""
    __tablename__ = "timestamps"
    id: Mapped[str] = _id()
    object_type: Mapped[str] = mapped_column(String(24))      # attachment | audit
    object_id: Mapped[str] = mapped_column(String(64), index=True)
    tenant_id: Mapped[str | None] = mapped_column(ForeignKey("tenants.id"), nullable=True, index=True)
    message: Mapped[str] = mapped_column(String(300))
    token: Mapped[bytes] = mapped_column(LargeBinary)          # réponse RFC 3161 complète (DER)
    gen_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    serial: Mapped[str] = mapped_column(String(80))
    tsa_url: Mapped[str] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ActionClient(Base):
    """Action demandée au client par l'équipe (PDIS IV.2.3.l : état des actions engagées, visible et mis à jour par
    le client sur le portail)."""
    __tablename__ = "actions_client"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    libelle: Mapped[str] = mapped_column(String(500))
    etat: Mapped[str] = mapped_column(String(16), default="a_faire", server_default="a_faire")
    commentaire: Mapped[str | None] = mapped_column(Text, nullable=True)
    cree_par: Mapped[str] = mapped_column(String(64))
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    maj_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    maj_le: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MesureEndiguement(Base):
    """Mesure d'endiguement ou procédure d'urgence « bouton rouge » (PRIS VI.5.4) : proposée par l'équipe, décidée
    par le commanditaire (sur le portail ou rapportée par l'équipe), appliquée puis levée ; réévaluée au fil de
    l'incident."""
    __tablename__ = "mesures_endiguement"
    id: Mapped[str] = _id()
    ticket_id: Mapped[str] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    type: Mapped[str] = mapped_column(String(16), default="endiguement")        # endiguement | urgence
    libelle: Mapped[str] = mapped_column(String(1000))
    etat: Mapped[str] = mapped_column(String(16), default="proposee")           # proposee | acceptee | refusee | appliquee | levee
    decision_par: Mapped[str | None] = mapped_column(String(200), nullable=True)
    commentaire: Mapped[str | None] = mapped_column(Text, nullable=True)
    cree_par: Mapped[str] = mapped_column(String(64))
    cree_le: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    maj_par: Mapped[str | None] = mapped_column(String(64), nullable=True)
    maj_le: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ------------------------------------------------------------------------------------------- portails séparés
# ADR-0027, ADR-0037. Console : portails déclarés, file d'envoi, versions envoyées par objet, journal d'audit des
# portails rapatrié, disponibilité. Portail : versions reçues par objet, saisies du client.


class Portail(Base):
    """Portail séparé d'un client, déclaré dans la console par l'Admin : adresses et état de la synchronisation."""
    __tablename__ = "portails"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), unique=True)
    url: Mapped[str] = mapped_column(String(300))             # interface de synchronisation (TLS mutuel)
    adresse: Mapped[str] = mapped_column(String(300))         # adresse du portail pour les personnes du client
    actif: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    # Clé de scellement du journal d'audit du portail (32 octets en base64), chiffrée AES-256-GCM : vérifie la chaîne
    # rapatriée. Elle permettrait aussi de sceller : elle reste dans la zone d'analyse.
    cle_audit: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_curseur: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")   # dernière ligne de la file vue
    reconcilie_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dernier_succes_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dernier_echec_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    derniere_erreur: Mapped[str | None] = mapped_column(String(300), nullable=True)
    audit_rompu_seq: Mapped[int | None] = mapped_column(Integer, nullable=True)   # rupture du scellement, à examiner
    # Numéro de l'installation du portail : augmenté à chaque réinitialisation (portail réinstallé, base neuve). Le
    # journal de chaque installation est copié à part, sa chaîne repartant de zéro. Augmenté aussi quand le portail
    # revient en arrière (synchro.detecter_recul).
    generation: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    # Portail revenu en arrière (restauré d'une sauvegarde, redémarré sur une copie plus ancienne de son disque ;
    # synchro.detecter_recul, ADR-0048, section 16.4) : date du dernier retour en arrière traité ; comptes à réactiver
    # ({id, username}, aussi après une réinitialisation) ; date du point commun, au-delà de laquelle les saisies de ces
    # comptes sont refusées (vide : toutes ; NULL : aucune) ; second retour en arrière rapproché, à examiner.
    recul_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recul_comptes: Mapped[list | None] = mapped_column(JSON, nullable=True)
    recul_limite: Mapped[str | None] = mapped_column(String(32), nullable=True)
    recul_a_examiner: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Début de la copie du journal de l'installation en cours (point commun d'un retour en arrière ; 0 : début de la
    # chaîne) et plus haute tête vue quand la copie est en retard : références de la détection.
    audit_base_seq: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    audit_base_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tete_vue_seq: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tete_vue_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SyncFile(Base):
    """File d'envoi de la console : un changement de la projection d'un client (ticket, client, comptes, parc,
    notifications), inscrit dans la même transaction que le changement."""
    __tablename__ = "sync_file"
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(16))
    objet_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SyncVersion(Base):
    """Console : dernière version envoyée de chaque objet à chaque portail, et l'empreinte de son contenu."""
    __tablename__ = "sync_versions"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    type: Mapped[str] = mapped_column(String(16), primary_key=True)
    objet_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    version: Mapped[int] = mapped_column(Integer)
    empreinte: Mapped[str | None] = mapped_column(String(64), nullable=True)
    contenu: Mapped[str | None] = mapped_column(String(64), nullable=True)      # SHA-256 du fichier envoyé
    ticket_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    supprime: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class SyncRecu(Base):
    """Portail : dernière version reçue de chaque objet. Un message de version égale ou inférieure est ignoré (rejeu,
    retard) : un ticket ne revient jamais en arrière."""
    __tablename__ = "sync_recus"
    type: Mapped[str] = mapped_column(String(16), primary_key=True)
    objet_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    version: Mapped[int] = mapped_column(Integer)
    ticket_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class Saisie(Base):
    """Portail : saisie du client (commentaire, pièce, état du ticket, d'une action, d'une mesure) en attente de la
    console, avec les objets provisoires qu'elle a créés localement."""
    __tablename__ = "saisies"
    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(36), unique=True)
    op: Mapped[str] = mapped_column(String(16))
    user_id: Mapped[str] = mapped_column(String(36))
    username: Mapped[str] = mapped_column(String(120))
    ticket_id: Mapped[str] = mapped_column(String(36), index=True)
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    objets: Mapped[list] = mapped_column(JSON, default=list)
    piece_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    etat: Mapped[str] = mapped_column(String(16), index=True)          # en_attente | appliquee | refusee
    motif: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    traitee_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SaisieRejouee(Base):
    """Console : saisie d'un portail déjà rejouée, avec la réponse rendue. La clé primaire (client, identifiant de la
    saisie) empêche un second rejeu si l'accusé n'est pas arrivé au portail ou si deux synchronisations se croisent :
    la même réponse est rendue, sans commentaire ni action en double. [PDIS IV.2.3.l ; ADR-0037]"""
    __tablename__ = "saisies_rejouees"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    saisie_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    etat: Mapped[str] = mapped_column(String(16))                       # appliquee | refusee
    motif: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # Pièce créée dans la console par le rejeu d'un dépôt : sert à réécrire l'adresse d'une image dans un commentaire
    # rejoué plus tard.
    objet_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditPortail(Base):
    """Console : copie du journal d'audit d'un portail (connexions et actions de ses comptes), scellement vérifié.
    [PDIS IV.3.9.c ; ADR-0027 décision 6]"""
    __tablename__ = "audit_portails"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    generation: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False, default=1,
                                            server_default="1")                       # installation du portail
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    ts: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(64))
    object_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    object_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    entree_tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
    verifie: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class PortailMesure(Base):
    """Console : cycles de synchronisation tentés et réussis, heure par heure (disponibilité du portail, PDIS
    IV.5.1.e, g)."""
    __tablename__ = "portail_mesures"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    heure: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    essais: Mapped[int] = mapped_column(Integer, default=0)
    reussites: Mapped[int] = mapped_column(Integer, default=0)
