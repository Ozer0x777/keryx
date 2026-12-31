"""Déclaration de toutes les routes de l'application pour la matrice de cloisonnement (ADR-0041 ; PDIS IV.3.8.g).

Toute route de l'application figure ici avec sa portée. Une route ajoutée sans déclaration fait échouer
`tests/test_cloisonnement_matrice.py` : c'est voulu, on décide de sa portée avant de la livrer.

Portées :

- PUBLIQUE : répond sans session (motif obligatoire) ;
- STATIQUE : fichiers de l'interface et description de l'API, sans donnée ;
- COMPTE : session exigée, ne porte que sur le compte de l'appelant (profil, cloche, préférences) ;
- ADMIN : réservée au rôle Admin, sans contenu de ticket ;
- COMMUN : référentiel commun à tous les clients, sans donnée de client (motif obligatoire) ;
- COLLECTION : liste ou action bornée aux clients de l'appelant ; le client ou l'objet visé se passe en paramètre
  ou dans le corps ;
- OBJET : le chemin nomme un objet d'un client (ticket, pièce, réglage, clé du client...). Chaque route de cette portée
  est rejouée par un compte de chaque rôle rattaché à un autre client : la réponse attendue est 403 ou 404, identique à
  celle d'un objet inexistant, sans aucune donnée de l'autre client.

Pour une route OBJET ou COLLECTION, `corps`, `params` et `fichier` décrivent une requête valide : ils reçoivent les
identifiants du client visé (`ids`, construits par `semer` dans le fichier de test). `temoin` nomme le compte
légitime et les codes admis pour la même requête : il prouve que le refus vient du contrôle de client, pas d'un corps
invalide. `corps_autre` construit, pour un appelant sur SON client, un corps qui nomme un objet d'un autre client.
"""
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

PUBLIQUE, STATIQUE, COMPTE, ADMIN, COMMUN, COLLECTION, OBJET = (
    "publique", "statique", "compte", "admin", "commun", "collection", "objet")
PORTEES = (PUBLIQUE, STATIQUE, COMPTE, ADMIN, COMMUN, COLLECTION, OBJET)
OK = frozenset({200, 201})
# Codes admis pour un témoin quand la route, atteinte, répond par un refus d'état : la fonction n'est pas configurée
# dans les tests (API Wazuh, indexeur, autorité d'horodatage, moyen secondaire) ou l'objet n'est pas dans l'état voulu.
ETAT = frozenset({409})
NON_CONFIGURE = frozenset({409, 422, 502})


@dataclass(frozen=True)
class Decl:
    portee: str
    motif: str = ""                              # justification, obligatoire pour PUBLIQUE et COMMUN
    corps: Callable[[dict], dict] | None = None  # corps JSON valide, à partir des identifiants du client visé
    params: Callable[[dict], dict] | None = None  # paramètres de requête
    fichier: bool = False                        # formulaire avec fichier (dépôt de pièce)
    temoin: str = "manager"                      # compte légitime qui rejoue la requête
    codes: frozenset = OK                        # codes admis pour le témoin
    fin: bool = False                            # le témoin détruit ou ferme l'objet : rejoué en dernier
    corps_autre: Callable[[dict, dict], dict] | None = None   # (ids de son client, ids de l'autre) -> corps croisé


D: dict[tuple[str, str], Decl] = {}


def _declare(decl: Decl, *routes: str) -> None:
    for r in routes:
        methode, chemin = r.split(" ", 1)
        assert (methode, chemin) not in D, f"route déclarée deux fois : {r}"
        D[(methode, chemin)] = decl


def _maintenant() -> str:
    return datetime.now(UTC).isoformat()


def objet(route: str, corps=None, **kw) -> None:
    _declare(Decl(OBJET, corps=(lambda d, c=corps: dict(c)) if isinstance(corps, dict) else corps, **kw), route)


def collection(route: str, corps=None, **kw) -> None:
    _declare(Decl(COLLECTION, corps=(lambda d, c=corps: dict(c)) if isinstance(corps, dict) else corps, **kw), route)


# ---------------------------------------------------------------- sans session
_declare(Decl(PUBLIQUE, "supervision : état du service, sans donnée"), "GET /healthz")
_declare(Decl(PUBLIQUE, "supervision : disponibilité (base joignable, schéma au niveau attendu), un état sans détail"),
         "GET /readyz")
_declare(Decl(PUBLIQUE, "authentification : étapes de connexion et d'activation, session intermédiaire contrôlée "
                        "dans la route"),
         "POST /api/v1/auth/login", "POST /api/v1/auth/totp", "POST /api/v1/auth/enroll/start",
         "POST /api/v1/auth/enroll/finish", "POST /api/v1/auth/webauthn/begin", "POST /api/v1/auth/webauthn/finish")
_declare(Decl(PUBLIQUE, "authentification unique : noms des fournisseurs, redirections et jeton signé du fournisseur"),
         "GET /api/v1/auth/providers", "GET /api/v1/auth/oidc/{name}/start", "GET /api/v1/auth/oidc/{name}/callback",
         "POST /api/v1/auth/oidc/{name}/backchannel-logout")
_declare(Decl(PUBLIQUE, "ingestion : clé d'API du client ou du serveur partagé ; le client vient de la clé, ou de l'agent (ADR-0056), jamais d'un paramètre"),
         "POST /api/v1/ingest/wazuh", "POST /api/v1/ingest/wazuh/lot")
_declare(Decl(STATIQUE), "GET /api/openapi.json", "GET /favicon.svg", "GET /{full_path:path}")

# ---------------------------------------------------------------- compte de l'appelant
_declare(Decl(COMPTE),
         "POST /api/v1/auth/logout", "GET /api/v1/me", "POST /api/v1/me/password", "POST /api/v1/me/recovery-codes",
         "GET /api/v1/me/sessions", "DELETE /api/v1/me/sessions", "DELETE /api/v1/me/sessions/{session_id}",
         "GET /api/v1/me/preferences", "PUT /api/v1/me/preferences", "GET /api/v1/me/filters",
         "POST /api/v1/me/filters", "DELETE /api/v1/me/filters/{filter_id}", "GET /api/v1/me/webauthn",
         "POST /api/v1/me/webauthn/register/begin", "POST /api/v1/me/webauthn/register/finish",
         "DELETE /api/v1/me/webauthn/{key_id}", "GET /api/v1/me/virustotal", "PUT /api/v1/me/virustotal",
         "DELETE /api/v1/me/virustotal")

# ---------------------------------------------------------------- Admin (aucun contenu de ticket)
_declare(Decl(ADMIN),
         "GET /api/v1/admin/revue-comptes", "GET /api/v1/admin/users", "POST /api/v1/admin/users",
         "PATCH /api/v1/admin/users/{username}", "POST /api/v1/admin/users/{username}/reset-2fa",
         "POST /api/v1/admin/users/{username}/reset-password", "POST /api/v1/admin/users/{username}/unlink-sso",
         "GET /api/v1/admin/clients", "POST /api/v1/admin/clients", "PATCH /api/v1/admin/clients/{key}",
         "GET /api/v1/admin/api-keys", "POST /api/v1/admin/api-keys", "POST /api/v1/admin/api-keys/{key_id}/revoke",
         "POST /api/v1/admin/api-keys/{key_id}/rotate", "GET /api/v1/admin/system",
         "GET /api/v1/admin/settings/retention", "PUT /api/v1/admin/settings/retention",
         "POST /api/v1/admin/retention", "GET /api/v1/admin/canaux", "POST /api/v1/admin/canaux",
         "PUT /api/v1/admin/canaux/{canal_id}", "POST /api/v1/admin/canaux/{canal_id}/essai",
         "GET /api/v1/admin/portails", "POST /api/v1/admin/portails", "PATCH /api/v1/admin/portails/{cle}",
         "POST /api/v1/admin/portails/{cle}/reinitialiser", "POST /api/v1/admin/portails/{cle}/synchroniser",
         "GET /api/v1/audit/verify", "GET /api/v1/audit/checkpoint", "POST /api/v1/audit/checkpoint/timestamp",
         "GET /api/v1/audit/timestamps")

# ---------------------------------------------------------------- référentiels communs à tous les clients
_declare(Decl(COMMUN, "table de correspondance et référentiel MITRE ATT&CK : sans donnée de client ; écriture réservée "
                      "à l'Admin et au manager affecté à tous les clients (ADR-0041, test_objets_communs.py)"),
         "GET /api/v1/mitre/mappings", "POST /api/v1/mitre/mappings", "DELETE /api/v1/mitre/mappings/{mapping_id}",
         "POST /api/v1/mitre/import", "GET /api/v1/mitre/techniques")
_declare(Decl(COMMUN, "dictionnaire public des indicateurs ETSI ISI, sans donnée de client"),
         "GET /api/v1/isi/dictionary")

# ---------------------------------------------------------------- collections bornées aux clients de l'appelant
_AUTRE_CLIENT = lambda d: {"client": d["client"]}                                   # noqa: E731
collection("GET /api/v1/tickets")
collection("GET /api/v1/tickets/counts")
collection("GET /api/v1/recherche", params=lambda d: {"q": d["ref"]})
collection("POST /api/v1/tickets/bulk-assign", lambda d: {"refs": [d["ref"]], "username": None},
           corps_autre=lambda a, b: {"refs": [b["ref"]], "username": None})
collection("POST /api/v1/tickets/bulk-false-positive", lambda d: {"refs": [d["ref"]], "reason": "Bruit connu, vérifié."},
           corps_autre=lambda a, b: {"refs": [b["ref"]], "reason": "Bruit connu, vérifié."})
collection("GET /api/v1/templates")
collection("POST /api/v1/templates",
           lambda d: {"kind": "commentaire", "name": "essai", "body_html": "<p>essai</p>", "client": d["client"]},
           corps_autre=lambda a, b: {"kind": "commentaire", "name": "essai", "body_html": "<p>essai</p>",
                                     "client": b["client"]})
collection("GET /api/v1/notifications")
collection("GET /api/v1/notifications/count")
collection("POST /api/v1/notifications/read", {})
collection("POST /api/v1/notifications/delete", {"lues": True})
collection("POST /api/v1/notifications/restore", {"ids": []})
collection("GET /api/v1/dashboard")
collection("GET /api/v1/reports/period")
collection("GET /api/v1/reports/period.pdf")
collection("GET /api/v1/registre-notifications")
collection("GET /api/v1/registre")
collection("GET /api/v1/audit/entries")
collection("GET /api/v1/mitre/suggestions")
collection("GET /api/v1/parc")
collection("GET /api/v1/politique")
collection("PUT /api/v1/politique/criticite-regles",
           lambda d: {"regle": "5712", "criticite": "Élevée", "clients": [d["client"]]},
           corps_autre=lambda a, b: {"regle": "5712", "criticite": "Élevée", "clients": [b["client"]]})
collection("GET /api/v1/battements")
collection("GET /api/v1/rafales")
# Alertes d'un serveur partagé : visibles du manager de TOUS ses clients seulement (test_serveur_partage.py)
collection("GET /api/v1/a-attribuer")
collection("POST /api/v1/a-attribuer/attribuer", lambda d: {"ids": ["absente"], "client": d["client"]},
           corps_autre=lambda a, b: {"ids": ["absente"], "client": b["client"]})
collection("POST /api/v1/a-attribuer/ecarter", {"ids": ["absente"], "motif": "essai de mise à l'écart"})
collection("GET /api/v1/regles")
collection("GET /api/v1/reglages")
collection("POST /api/v1/reglages",
           lambda d: {"client": d["client"], "rule_id": "5712", "type": "exception", "origine": "autre",
                      "motif": "essai de réglage", "tickets": [d["ref"]]},
           corps_autre=lambda a, b: {"client": a["client"], "rule_id": "5712", "type": "exception", "origine": "autre",
                                     "motif": "essai de réglage", "tickets": [b["ref"]]})
collection("GET /api/v1/client/accueil")

# ---------------------------------------------------------------- objets d'un client : tickets
objet("GET /api/v1/tickets/{ref}")
objet("GET /api/v1/tickets/{ref}/comments", params=lambda d: {"before": d["comment_id"]})
objet("GET /api/v1/tickets/{ref}/alertes")
objet("GET /api/v1/tickets/{ref}/events", params=lambda d: {"before": d["event_id"]})
objet("POST /api/v1/tickets/{ref}/comments", {"body_html": "<p>essai</p>", "visible_client": False})
objet("POST /api/v1/tickets/{ref}/qualification", {"verdict": "vrai_positif_avere", "dommages": "limites"})
objet("POST /api/v1/tickets/{ref}/status", {"status": "en_evaluation"})
objet("POST /api/v1/tickets/{ref}/assign", {"username": None},
      corps_autre=lambda a, b: {"username": "analyst_delta"})
objet("POST /api/v1/tickets/{ref}/prise-en-charge")
objet("GET /api/v1/tickets/{ref}/assignables")
objet("PUT /api/v1/tickets/{ref}/body", {"body_html": "<p>essai de description</p>"})
objet("PUT /api/v1/tickets/{ref}/synthese", {"chronologie": "<p>essai</p>"})
objet("POST /api/v1/tickets/{ref}/mitre", {"techniques": ["T1110"]})
objet("GET /api/v1/tickets/{ref}/iodef")
objet("POST /api/v1/tickets/{ref}/attachments", fichier=True)
objet("POST /api/v1/tickets/{ref}/preuves-externes",
      lambda d: {"description": "essai de preuve externe", "collected_at": _maintenant(), "method": "copie",
                 "sha256": "a" * 64, "location": "coffre du client, armoire 2"})
objet("GET /api/v1/tickets/{ref}/links")
objet("POST /api/v1/tickets/{ref}/links", lambda d: {"ref": d["ref2"], "kind": "lie"}, codes=ETAT,   # déjà liés
      corps_autre=lambda a, b: {"ref": b["ref"], "kind": "lie"})
objet("GET /api/v1/tickets/{ref}/links/search", params=lambda d: {"q": d["ref2"]})
objet("GET /api/v1/tickets/{ref}/links/suggestions")
objet("DELETE /api/v1/tickets/{ref}/links/{link_id}", fin=True)
objet("POST /api/v1/tickets/{ref}/merge", lambda d: {"into": d["ref2"], "reason": "doublon confirmé à l'essai"},
      fin=True, corps_autre=lambda a, b: {"into": b["ref"], "reason": "doublon confirmé à l'essai"})
objet("GET /api/v1/tickets/{ref}/body-history")
objet("GET /api/v1/tickets/{ref}/crisis")
objet("POST /api/v1/tickets/{ref}/crisis", {"active": False, "reason": "fin de l'essai de crise"}, fin=True)
objet("POST /api/v1/tickets/{ref}/crisis/entries", {"kind": "action", "body": "essai"},
      corps_autre=lambda a, b: {"kind": "action", "body": "essai", "parent_id": b["entry_id"]})
objet("PATCH /api/v1/tickets/{ref}/crisis/entries/{entry_id}", {"done": True})
objet("GET /api/v1/tickets/{ref}/isi")
objet("PUT /api/v1/tickets/{ref}/isi", {})
objet("GET /api/v1/tickets/{ref}/isi/iodef", codes=ETAT)                 # classification ISI incomplète
objet("POST /api/v1/tickets/{ref}/wazuh-context", {"before": 5, "after": 5}, codes=NON_CONFIGURE)
objet("POST /api/v1/tickets/{ref}/wazuh-context/keep",
      {"document": {}, "token": "0" * 64, "description": "essai de conservation"}, codes=NON_CONFIGURE)
objet("GET /api/v1/tickets/{ref}/virustotal/hashes")
objet("POST /api/v1/tickets/{ref}/virustotal", lambda d: {"source": "piece", "attachment_id": d["attachment_id"]},
      codes=NON_CONFIGURE,
      corps_autre=lambda a, b: {"source": "piece", "attachment_id": b["attachment_id"]})
objet("GET /api/v1/tickets/{ref}/analyses")
objet("POST /api/v1/tickets/{ref}/analyses")
objet("POST /api/v1/tickets/{ref}/logs", {"nom": "essai.log", "contenu": "ligne de journal d'essai"})
objet("POST /api/v1/analyses/{analyse_id}/evaluation", {"note": 1})
objet("PUT /api/v1/tickets/{ref}/vue-client", {"titre_client": "Titre d'essai", "resume_client": "Résumé d'essai"})
objet("POST /api/v1/tickets/{ref}/etat-client", {"etat": "pris_en_compte"}, temoin="client_delta")
objet("POST /api/v1/tickets/{ref}/demande-client/refus", {"motif": "essai de refus"}, codes=ETAT)   # sans demande
objet("POST /api/v1/tickets/{ref}/actions-client", {"libelle": "essai d'action"})
objet("PATCH /api/v1/tickets/{ref}/actions-client/{action_id}", {"etat": "faite"}, temoin="client_delta")
objet("PUT /api/v1/tickets/{ref}/pris/{bloc}", {"discretion": "eleve"})
objet("POST /api/v1/tickets/{ref}/mesures", {"type": "endiguement", "libelle": "essai de mesure"})
objet("PATCH /api/v1/tickets/{ref}/mesures/{mesure_id}", {"etat": "acceptee"}, temoin="client_delta")
objet("GET /api/v1/tickets/{ref}/point-situation")
objet("GET /api/v1/tickets/{ref}/point-situation.pdf")
objet("GET /api/v1/tickets/{ref}/rapport.pdf")
objet("GET /api/v1/tickets/{ref}/rapport-analyse.pdf")

# ---------------------------------------------------------------- objets d'un client : pièces et jetons d'horodatage
objet("GET /api/v1/attachments/{attachment_id}/content", params=lambda d: {"motif": "essai de téléchargement"})
objet("GET /api/v1/attachments/{attachment_id}/custody")
objet("POST /api/v1/attachments/{attachment_id}/lifecycle",
      {"lifecycle": "restitue", "reason": "essai de restitution"}, fin=True)
objet("POST /api/v1/attachments/{attachment_id}/timestamp", codes=NON_CONFIGURE)
objet("GET /api/v1/attachments/{attachment_id}/timestamps")
objet("GET /api/v1/timestamps/{tid}/token")
objet("POST /api/v1/timestamps/{tid}/verify")

# ---------------------------------------------------------------- objets d'un client : modèles de réponse
objet("DELETE /api/v1/templates/{template_id}", fin=True)

# ---------------------------------------------------------------- objets d'un client : parc Wazuh
objet("GET /api/v1/parc/{client}/agents/{agent_id}")
objet("POST /api/v1/parc/{client}/refresh", codes=NON_CONFIGURE)
objet("PUT /api/v1/parc/{client}/agents/{agent_id}/importance", {"importance": "vital"})
objet("GET /api/v1/parc/{client}/export.csv")
objet("POST /api/v1/parc/{client}/agents/{agent_id}/ticket")

# ---------------------------------------------------------------- objets d'un client : politique
objet("POST /api/v1/politique/{client}/essai-secours", codes=NON_CONFIGURE)
objet("GET /api/v1/politique/{client}/export")
objet("PUT /api/v1/politique/{client}", {})

# ---------------------------------------------------------------- objets d'un client : règles et réglages
objet("GET /api/v1/regles/{client}/{rule_id}")
objet("GET /api/v1/envoi-regles/{client}")
objet("POST /api/v1/envoi-regles/{client}", codes=NON_CONFIGURE)
objet("POST /api/v1/envoi-regles/{client}/{ident}/recharger", codes=NON_CONFIGURE)
objet("POST /api/v1/envoi-regles/{client}/{ident}/annuler", codes=NON_CONFIGURE)
objet("GET /api/v1/bulletin-regles/{client}")
objet("GET /api/v1/bulletin-regles/{client}/pdf")
objet("GET /api/v1/registre-regles/{client}")
objet("GET /api/v1/fichier-regles/{client}")
objet("GET /api/v1/fichier-regles/{client}/telecharger")
objet("GET /api/v1/reglages/{ref}")
objet("PATCH /api/v1/reglages/{ref}", {"motif": "essai de modification"})
objet("GET /api/v1/reglages/{ref}/verification")
objet("GET /api/v1/reglages/{ref}/ecartees")
objet("GET /api/v1/reglages/{ref}/wazuh")
objet("POST /api/v1/reglages/{ref}/statut", {"statut": "abandonne", "motif": "essai d'abandon"}, fin=True)
objet("POST /api/v1/reglages/{ref}/prolonger", {"jours": 7, "motif": "essai de prolongation"}, codes=ETAT)
objet("POST /api/v1/reglages/{ref}/preuves", lambda d: {"tickets": [d["ref"]]},
      corps_autre=lambda a, b: {"tickets": [b["ref"]]})
objet("DELETE /api/v1/reglages/{ref}/preuves/{ticket}", fin=True)
objet("GET /api/v1/contexte/{client}")
objet("GET /api/v1/contexte/{client}/versions")
objet("PUT /api/v1/contexte/{client}", {"markdown": "essai", "version": 0})
objet("GET /api/v1/alertes-ecartees/{ident}")
objet("POST /api/v1/alertes-ecartees/{ident}/ticket")

# Les 47 routes à objet que l'audit de la 0.16.0 a relevées sans test de refus entre clients : elles doivent rester de
# portée OBJET, donc rejouées par la matrice.
AUDIT_0_16_0 = """
GET /tickets/{ref}/events | POST /tickets/{ref}/qualification | POST /tickets/{ref}/assign
POST /tickets/{ref}/prise-en-charge | GET /tickets/{ref}/assignables | PUT /tickets/{ref}/body
PUT /tickets/{ref}/synthese | POST /tickets/{ref}/mitre | GET /tickets/{ref}/iodef | POST /tickets/{ref}/attachments
POST /tickets/{ref}/preuves-externes | GET /attachments/{attachment_id}/custody
POST /attachments/{attachment_id}/lifecycle | GET /tickets/{ref}/links | POST /tickets/{ref}/links
GET /tickets/{ref}/links/search | GET /tickets/{ref}/links/suggestions | DELETE /tickets/{ref}/links/{link_id}
POST /tickets/{ref}/crisis | POST /tickets/{ref}/crisis/entries | PATCH /tickets/{ref}/crisis/entries/{entry_id}
GET /attachments/{attachment_id}/timestamps | GET /tickets/{ref}/isi/iodef | GET /parc/{client}/agents/{agent_id}
POST /parc/{client}/refresh | GET /parc/{client}/export.csv | POST /parc/{client}/agents/{agent_id}/ticket
POST /politique/{client}/essai-secours | GET /politique/{client}/export | PUT /politique/{client}
POST /envoi-regles/{client} | POST /envoi-regles/{client}/{ident}/recharger
POST /envoi-regles/{client}/{ident}/annuler | POST /reglages/{ref}/prolonger | POST /reglages/{ref}/preuves
DELETE /reglages/{ref}/preuves/{ticket} | PUT /tickets/{ref}/vue-client | POST /tickets/{ref}/etat-client
POST /tickets/{ref}/demande-client/refus | POST /tickets/{ref}/actions-client
PATCH /tickets/{ref}/actions-client/{action_id} | PUT /tickets/{ref}/pris/{bloc} | POST /tickets/{ref}/mesures
PATCH /tickets/{ref}/mesures/{mesure_id} | GET /tickets/{ref}/point-situation
GET /tickets/{ref}/point-situation.pdf | GET /tickets/{ref}/rapport-analyse.pdf
"""


def routes_audit() -> list[tuple[str, str]]:
    out = []
    for r in AUDIT_0_16_0.replace("\n", "|").split("|"):
        if r.strip():
            methode, chemin = r.strip().split(" ", 1)
            out.append((methode, "/api/v1" + chemin))
    return out


def inexistant() -> dict:
    """Identifiants de même forme que ceux d'un client, qui ne désignent rien."""
    u = str(uuid.uuid4())
    return {"ref": "DELTA-999", "ref2": "DELTA-998", "client": "NEANT", "attachment_id": u, "entry_id": u,
            "mesure_id": u, "action_id": u, "link_id": u, "reglage": "DELTA-R999", "template_id": u, "analyse_id": u,
            "tid": u, "ecartee": u, "envoi": u, "agent_id": "999", "rule_id": "99999", "ticket": "DELTA-999",
            "bloc": "posture", "comment_id": u, "event_id": u}
