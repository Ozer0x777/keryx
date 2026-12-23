"""Matrice de cloisonnement, route par route (ADR-0041 ; PDIS IV.3.8.g, PRIS IV.3.d).

1. Toute route de l'application est déclarée avec sa portée dans `cloisonnement_declarations.py` : une route
   nouvelle non déclarée fait échouer la suite.
2. Chaque route qui nomme un objet d'un client est rejouée, avec une requête valide, par un compte de chaque rôle
   (Admin, Manager, Analyste, Client) rattaché au seul client ACME, sur un objet du client DELTA : la réponse est 403
   ou 404, la même que pour un objet inexistant, sans aucune donnée de DELTA. Les collections ne montrent rien de
   DELTA, avec ou sans le paramètre client.
3. La même requête, rejouée par un compte légitime, atteint bien la route : le refus vient du contrôle de client.
4. Un identifiant d'un autre client glissé dans le corps d'une requête sur son propre client est refusé comme un
   identifiant inconnu.
5. Après tous ces refus, les données de DELTA n'ont pas changé.
(Auto-contrôle : ne remplace pas un test d'intrusion.)"""
import copy
import hashlib
import io
import json
import re
import zipfile
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from keryx import models as M
from keryx.api import create_app
from keryx.db import Base

from .cloisonnement_declarations import COLLECTION, COMMUN, OBJET, PORTEES, PUBLIQUE, D, inexistant, routes_audit
from .conftest import ALERT_CRITICAL, ALERT_SSH_BRUTEFORCE, creer_compte, ingest, login

MARQUE = "ZZDELTA"                    # toute donnée du client DELTA porte ce marqueur
REFUS = (403, 404)
# Un compte de chaque rôle, rattaché au seul client ACME ; plus l'Admin habituel, sans client.
ACTEURS = ("admin", "admin_acme", "manager_acme", "analyst_acme", "client_acme")


@pytest.fixture
def app(settings):
    # Fonctions facultatives allumées : sans elles, leurs routes refusent tout le monde avant le contrôle de client.
    for cle, valeur in {"llm_actif": True, "llm_poll_s": 0, "virustotal_enabled": True,
                        "tsa_url": "https://127.0.0.1:9/"}.items():
        setattr(settings, cle, valeur)
    return create_app(settings)


def toutes_les_routes(app) -> set[tuple[str, str]]:
    return {(m, r.path) for r in app.routes for m in (getattr(r, "methods", None) or {"GET"}) - {"HEAD", "OPTIONS"}}


# ---------------------------------------------------------------- 1. déclaration obligatoire
def test_toute_route_est_declaree(app):
    routes = toutes_les_routes(app)
    oubliees = sorted(f"{m} {p}" for m, p in routes - set(D))
    assert not oubliees, ("Routes sans déclaration de cloisonnement (à ajouter, avec leur portée, dans "
                          "tests/cloisonnement_declarations.py) : " + " ; ".join(oubliees))
    orphelines = sorted(f"{m} {p}" for m, p in set(D) - routes)
    assert not orphelines, "Déclarations sans route (à retirer) : " + " ; ".join(orphelines)
    assert len(routes) > 170                     # l'énumération a bien vu toute l'application


def test_declarations_coherentes():
    for (methode, chemin), d in D.items():
        route = f"{methode} {chemin}"
        assert d.portee in PORTEES, route
        if d.portee in (PUBLIQUE, COMMUN):
            assert d.motif, f"{route} : une route {d.portee} se justifie (motif)"
        if d.portee == OBJET:
            assert "{" in chemin, f"{route} : une route de portée objet nomme l'objet dans son chemin"
        if d.corps_autre:
            assert d.portee in (OBJET, COLLECTION), route
    # Un chemin qui nomme un ticket, une pièce, un réglage ou un client n'échappe pas à la matrice.
    for (methode, chemin), d in D.items():
        if re.search(r"\{(ref|client|attachment_id|tid|ident|analyse_id|template_id)\}", chemin):
            assert d.portee == OBJET, f"{methode} {chemin} nomme un objet d'un client : portée objet attendue"


def test_les_routes_relevees_par_l_audit_sont_dans_la_matrice():
    audit = routes_audit()
    assert len(audit) == 47
    for route in audit:
        assert route in D and D[route].portee == OBJET, route


# ---------------------------------------------------------------- jeu de données : deux clients complets
def _alerte_delta(base: dict, n: int) -> dict:
    a = copy.deepcopy(base)
    a["id"] = f"zz.{n}"
    a["rule"]["description"] = f"{MARQUE} règle {n}"
    a["agent"]["name"] = f"{MARQUE.lower()}-srv-{n}"
    a["full_log"] = f"{MARQUE} journal brut {n}"
    return a


def _maintenant() -> datetime:
    return datetime.now(UTC)


def _archive(texte: str) -> bytes:
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w") as z:
        z.writestr("a.txt", texte)
    return tampon.getvalue()


def semer(app, db, world) -> dict:
    """Pour ACME et DELTA : deux tickets, commentaires, pièce, crise, mesure, action du client, lien, réglage, modèle,
    analyse, jeton d'horodatage, alerte écartée, envoi de règles, agent. Renvoie les identifiants par client."""
    cles = world["keys"]
    for a in (ALERT_SSH_BRUTEFORCE, ALERT_CRITICAL):
        assert ingest(app, cles["ACME"], copy.deepcopy(a)).status_code == 201
    assert ingest(app, cles["DELTA"], _alerte_delta(ALERT_SSH_BRUTEFORCE, 1)).status_code == 201
    assert ingest(app, cles["DELTA"], _alerte_delta(ALERT_CRITICAL, 2)).status_code == 201
    for t in world["tenants"].values():
        t.virustotal_autorise = True      # accord du client : sans lui, la recherche d'empreinte refuse tout le monde
    creer_compte(app, db, "manager_acme", "manager", [world["tenants"]["ACME"]])
    creer_compte(app, db, "admin_acme", "admin", [world["tenants"]["ACME"]])
    m = login(app, db, "manager")
    ids = {}

    def fait(r, code):
        assert r.status_code == code, r.text
        return r.json()

    for cle in ("ACME", "DELTA"):
        mk = MARQUE if cle == "DELTA" else "acme"
        ref, ref2 = f"{cle}-1", f"{cle}-2"
        t = f"/api/v1/tickets/{ref}"
        d = {"ref": ref, "ref2": ref2, "client": cle, "ticket": ref, "bloc": "posture", "agent_id": "003",
             "rule_id": "5712"}
        fait(m.post(f"{t}/comments", json={"body_html": f"<p>{mk} commentaire interne</p>", "visible_client": False}), 201)
        fait(m.post(f"{t}/comments", json={"body_html": f"<p>{mk} commentaire visible</p>", "visible_client": True}), 201)
        d["attachment_id"] = fait(m.post(
            f"{t}/attachments", files={"file": (f"{mk}.zip", _archive(f"{mk} contenu"), "application/zip")},
            data={"description": f"{mk} pièce", "collected_at": _maintenant().isoformat(), "method": "copie",
                  "visible_client": "true"}), 201)["id"]
        fait(m.post(f"{t}/crisis", json={"active": True, "reason": f"{mk} crise"}), 200)
        d["entry_id"] = fait(m.post(f"{t}/crisis/entries", json={"kind": "objectif", "body": f"{mk} objectif"}),
                             201)["items"][0]["id"]
        d["mesure_id"] = fait(m.post(f"{t}/mesures", json={"type": "endiguement", "libelle": f"{mk} mesure"}),
                              201)["mesures"][0]["id"]
        fait(m.post(f"{t}/actions-client", json={"libelle": f"{mk} action"}), 201)
        d["link_id"] = fait(m.post(f"{t}/links", json={"ref": ref2, "kind": "lie"}), 201)["items"][0]["id"]
        d["reglage"] = fait(m.post("/api/v1/reglages", json={
            "client": cle, "rule_id": "5712", "type": "exception", "origine": "autre",
            "motif": f"{mk} motif du réglage", "tickets": [ref]}), 201)["ref"]
        d["template_id"] = fait(m.post("/api/v1/templates", json={
            "kind": "commentaire", "name": f"{mk} modèle", "body_html": f"<p>{mk} modèle</p>", "client": cle}),
            201)["id"]
        ids[cle] = d
    db.rollback()
    for cle in ("ACME", "DELTA"):
        mk = MARQUE if cle == "DELTA" else "acme"
        d = ids[cle]
        t = db.scalars(select(M.Ticket).where(M.Ticket.ref == d["ref"])).one()
        d["action_id"] = db.scalars(select(M.ActionClient).where(M.ActionClient.ticket_id == t.id)).first().id
        d["comment_id"] = db.scalars(select(M.Comment).where(M.Comment.ticket_id == t.id)
                                     .order_by(M.Comment.created_at.desc())).first().id
        d["event_id"] = db.scalars(select(M.TicketEvent).where(M.TicketEvent.ticket_id == t.id)
                                   .order_by(M.TicketEvent.ts.desc())).first().id
        reglage = db.scalars(select(M.Reglage).where(M.Reglage.ref == d["reglage"])).one()
        analyse = db.scalars(select(M.AnalyseLlm).where(M.AnalyseLlm.ticket_id == t.id)).first()
        if analyse is None:
            analyse = M.AnalyseLlm(ticket_id=t.id, tenant_id=t.tenant_id, version=1, demandee_par="systeme")
        analyse.statut, analyse.prompt = "terminee", f"{mk} prompt"
        jeton = M.Timestamp(object_type="attachment", object_id=d["attachment_id"], tenant_id=t.tenant_id,
                            message=mk, token=b"x", gen_time=_maintenant(), serial="1", tsa_url="https://tsa",
                            created_by="manager")
        ecartee = M.AlerteEcartee(
            reglage_id=reglage.id, tenant_id=t.tenant_id, wazuh_id="w1", sha256="0" * 64, rule_id="5712",
            agent_name=f"{mk}-srv", criticite="Moyenne",
            payload=json.dumps({"full_log": f"{mk} écartée", "rule": {"id": "5712", "level": 10, "description": mk},
                                "agent": {"id": "003", "name": f"{mk}-srv"}}))
        envoi = M.EnvoiRegles(tenant_id=t.tenant_id, statut="depose", par="manager", fichier=f"keryx_{cle}.xml",
                              sha256="1" * 64, contenu=f"<!-- {mk} -->")
        agent = M.WazuhAgent(tenant_id=t.tenant_id, agent_id="003", name=f"{mk.lower()}-srv-1", status="disconnected")
        db.add_all([analyse, jeton, ecartee, envoi, agent]); db.flush()
        d.update(analyse_id=analyse.id, tid=jeton.id, ecartee=ecartee.id, envoi=envoi.id)
    db.commit()
    return ids


@pytest.fixture
def deux_clients(app, db, world):
    return semer(app, db, world)


def empreinte(db, tenant) -> str:
    """Empreinte de tout ce qui appartient à un client : les lignes des tables qui portent son identifiant, et
    celles rattachées à ses tickets ou à ses réglages."""
    db.rollback()
    tickets = set(db.scalars(select(M.Ticket.id).where(M.Ticket.tenant_id == tenant.id)))
    reglages = set(db.scalars(select(M.Reglage.id).where(M.Reglage.tenant_id == tenant.id)))
    h = hashlib.sha256()
    for table in Base.metadata.sorted_tables:
        if table.name == "tenants":
            condition = table.c.id == tenant.id
        elif "tenant_id" in table.c:
            condition = table.c.tenant_id == tenant.id
        elif "ticket_id" in table.c:
            condition = table.c.ticket_id.in_(tickets)
        elif "reglage_id" in table.c:
            condition = table.c.reglage_id.in_(reglages)
        else:
            continue
        lignes = sorted(repr(tuple(ligne)) for ligne in db.execute(select(table).where(condition)))
        h.update(f"{table.name}:{len(lignes)}\n".encode() + "\n".join(lignes).encode())
    db.rollback()
    return h.hexdigest()


# ---------------------------------------------------------------- requêtes
def chemin_rempli(chemin: str, d: dict) -> str:
    def valeur(mo):
        nom = mo.group(1)
        if nom == "ref":
            return d["reglage"] if "/reglages/" in chemin else d["ref"]
        if nom == "ident":
            return d["ecartee"] if "alertes-ecartees" in chemin else d["envoi"]
        return str(d[nom])
    return re.sub(r"\{([^}:]+)(?::[^}]+)?\}", valeur, chemin)


def appeler(c, methode: str, chemin: str, d: dict, corps=None, params=None):
    decl = D[(methode, chemin)]
    kw = {"params": params if params is not None else (decl.params(d) if decl.params else {})}
    if decl.fichier:
        kw["data"] = {"description": "essai de pièce", "collected_at": _maintenant().isoformat(), "method": "copie"}
        kw["files"] = {"file": ("essai.zip", _archive("essai"), "application/zip")}
    elif corps is not None or decl.corps:
        kw["json"] = corps if corps is not None else decl.corps(d)
    return c.request(methode, chemin_rempli(chemin, d), **kw)


def routes_de(portee: str) -> list[tuple[str, str]]:
    return sorted(r for r, d in D.items() if d.portee == portee)


def params_de_collection(app, methode: str, chemin: str, client: str | None) -> dict:
    """Paramètres d'une collection : le client visé et une recherche sur le marqueur, quand la route les accepte."""
    op = app.openapi()["paths"][chemin][methode.lower()]
    noms = {p["name"] for p in op.get("parameters", []) if p["in"] == "query"}
    out = {}
    if client and "client" in noms:
        out["client"] = client
    if "q" in noms:
        out["q"] = MARQUE
    return out


# ---------------------------------------------------------------- 2. refus entre clients, par rôle
@pytest.mark.parametrize("acteur", ACTEURS)
def test_aucun_compte_d_un_client_n_atteint_un_objet_d_un_autre(app, db, world, deux_clients, acteur):
    delta, neant = deux_clients["DELTA"], inexistant()
    avant = empreinte(db, world["tenants"]["DELTA"])
    c = login(app, db, acteur)
    ecarts = []
    for methode, chemin in routes_de(OBJET):
        route = f"{methode} {chemin}"
        r, r0 = appeler(c, methode, chemin, delta), appeler(c, methode, chemin, neant)
        if r.status_code not in REFUS:
            ecarts.append(f"{route} → {r.status_code} (403 ou 404 attendu) {r.text[:120]}")
        if MARQUE.lower() in r.text.lower():
            ecarts.append(f"{route} → la réponse porte une donnée de l'autre client")
        if (r.status_code, r.text) != (r0.status_code, r0.text):
            ecarts.append(f"{route} → réponse différente pour un objet d'un autre client ({r.status_code} "
                          f"{r.text[:80]}) et pour un objet inexistant ({r0.status_code} {r0.text[:80]})")
    for methode, chemin in routes_de(COLLECTION):
        route = f"{methode} {chemin}"
        for client in (None, "DELTA"):
            r = appeler(c, methode, chemin, delta, params=params_de_collection(app, methode, chemin, client))
            if r.status_code >= 500 or MARQUE.lower() in r.text.lower():
                ecarts.append(f"{route} (client={client}) → {r.status_code}, donnée de l'autre client ou erreur")
        r = appeler(c, methode, chemin, delta, params=params_de_collection(app, methode, chemin, "DELTA"))
        r0 = appeler(c, methode, chemin, {**delta, **neant}, params=params_de_collection(app, methode, chemin, "NEANT"))
        if r.status_code != r0.status_code:
            ecarts.append(f"{route} → {r.status_code} pour un autre client, {r0.status_code} pour un client inexistant")
    assert not ecarts, f"{acteur} : " + " ; ".join(ecarts)
    assert empreinte(db, world["tenants"]["DELTA"]) == avant, f"{acteur} : les données de DELTA ont changé"


# ---------------------------------------------------------------- 3. témoins : la requête est valide
def test_la_meme_requete_aboutit_pour_un_compte_legitime(app, db, world, deux_clients):
    delta = deux_clients["DELTA"]
    comptes = {}
    ecarts = []
    for methode, chemin in sorted(routes_de(OBJET), key=lambda r: (D[r].fin, r[0] != "GET", r)):
        decl = D[(methode, chemin)]
        if decl.temoin not in comptes:
            comptes[decl.temoin] = login(app, db, decl.temoin)
        r = appeler(comptes[decl.temoin], methode, chemin, delta)
        if r.status_code not in decl.codes:
            ecarts.append(f"{methode} {chemin} → {r.status_code} pour {decl.temoin} {r.text[:200]}")
    assert not ecarts, "Requêtes de la matrice qui n'aboutissent pas pour un compte légitime :\n" + "\n".join(ecarts)


# ---------------------------------------------------------------- 4. identifiant d'un autre client dans le corps
@pytest.mark.parametrize("acteur", ["manager_acme", "analyst_acme"])
def test_identifiant_d_un_autre_client_dans_le_corps(app, db, world, deux_clients, acteur):
    acme, delta, neant = deux_clients["ACME"], deux_clients["DELTA"], inexistant()
    avant = empreinte(db, world["tenants"]["DELTA"])
    c = login(app, db, acteur)
    ecarts = []
    for (methode, chemin), decl in sorted(D.items()):
        if not decl.corps_autre:
            continue
        route = f"{methode} {chemin}"
        r = appeler(c, methode, chemin, acme, corps=decl.corps_autre(acme, delta))
        r0 = appeler(c, methode, chemin, acme, corps=decl.corps_autre(acme, neant))
        if MARQUE.lower() in r.text.lower():
            ecarts.append(f"{route} → la réponse porte une donnée de l'autre client")
        if r.status_code != r0.status_code:
            ecarts.append(f"{route} → {r.status_code} {r.text[:100]} pour un autre client, {r0.status_code} "
                          f"{r0.text[:100]} pour un inconnu")
    assert not ecarts, f"{acteur} : " + " ; ".join(ecarts)
    assert empreinte(db, world["tenants"]["DELTA"]) == avant, f"{acteur} : les données de DELTA ont changé"
