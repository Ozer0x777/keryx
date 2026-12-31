"""Partage de l'instance entre clients : analyses, budget d'ingestion, pièces, exports, lecture des indexeurs.
[ADR-0048, section 23 ; PDIS IV.3.8.g ; RFC 6585]"""
import copy
import dataclasses
import os

import pytest
from sqlalchemy import select, update

from keryx import lecture_indexeur, limites, wazuh_findings
from keryx.api import create_app
from keryx.models import AnalyseLlm, Attachment, AuditEntry, Tenant, Ticket

from .conftest import ALERT_CRITICAL, ALERT_NO_MITRE, ingest, login
from .test_analyse_llm import faux_modele, traiter
from .test_plan_manques import REGISTRY, zip_bytes
from .test_wazuh5_findings import finding5, il_y_a, indexer, regler, wapp  # noqa: F401 - fixtures


def _alerte(n: int, modele=ALERT_NO_MITRE) -> dict:
    a = copy.deepcopy(modele)
    return dict(a, id=f"partage.{n}", rule=dict(a["rule"], id=str(101000 + n)))


def _app_llm(settings, **reglages):
    return create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0, **reglages))


def _clients_en_attente(db) -> list[str]:
    db.rollback()
    return sorted(k for k, in db.execute(select(Tenant.key).join(AnalyseLlm, AnalyseLlm.tenant_id == Tenant.id)
                                         .where(AnalyseLlm.statut == "en_attente")))


# ------------------------------------------------------------------------------------------------ analyses
def test_a_priorite_egale_les_clients_sont_servis_a_tour_de_role(settings, db, world, alert):
    app = _app_llm(settings)
    for n in range(4):
        assert ingest(app, world["keys"]["ACME"], alert(_alerte(n))).status_code == 201
    assert ingest(app, world["keys"]["DELTA"], alert(_alerte(10))).status_code == 201
    assert ingest(app, world["keys"]["DELTA"], alert(_alerte(11))).status_code == 201
    ordre = []
    for _ in range(6):
        ref = traiter(app, faux_modele()).ticket_id
        db.rollback()
        ordre.append(db.get(Ticket, ref).ref.split("-")[0])
    assert sorted(ordre[:2]) == sorted(ordre[2:4]) == ["ACME", "DELTA"] and ordre[4:] == ["ACME", "ACME"]


def test_la_criticite_passe_avant_le_tour(settings, db, world, alert):
    app = _app_llm(settings)
    ingest(app, world["keys"]["ACME"], alert(_alerte(0)))
    traiter(app, faux_modele())                                        # ACME vient d'être servi
    ingest(app, world["keys"]["ACME"], alert(_alerte(1, ALERT_CRITICAL)))
    ingest(app, world["keys"]["DELTA"], alert(_alerte(2)))
    premier = traiter(app, faux_modele()).ticket_id
    db.rollback()
    assert db.get(Ticket, premier).ref.startswith("ACME-")


def test_file_d_analyses_bornee_par_client_sauf_tickets_proteges(settings, db, world, alert):
    app = _app_llm(settings, llm_attente_client=2)
    for n in range(4):
        assert ingest(app, world["keys"]["ACME"], alert(_alerte(n))).status_code == 201      # le ticket, lui, est créé
    ingest(app, world["keys"]["DELTA"], alert(_alerte(10)))
    assert _clients_en_attente(db) == ["ACME", "ACME", "DELTA"]
    ingest(app, world["keys"]["ACME"], alert(_alerte(5, ALERT_CRITICAL)))
    assert _clients_en_attente(db) == ["ACME", "ACME", "ACME", "DELTA"]
    # Une demande de l'analyste n'est pas bornée.
    sans = next(t.ref for t in db.scalars(select(Ticket).where(Ticket.ref.like("ACME-%")).order_by(Ticket.seq))
                if not db.scalar(select(AnalyseLlm.id).where(AnalyseLlm.ticket_id == t.id)))
    assert login(app, db, "analyst_acme").post(f"/api/v1/tickets/{sans}/analyses").status_code == 201


# ------------------------------------------------------------------------------------------------ budget de l'instance
def test_budget_epuise_seul_le_client_au_dessus_de_sa_part_attend(monkeypatch):
    t = [0.0]
    monkeypatch.setattr(limites.time, "monotonic", lambda: t[0])
    b = limites.Budget(10)
    assert all(b.admet("bruyant") for _ in range(10)) and not b.admet("bruyant")
    assert [b.admet("calme") for _ in range(6)] == [True] * 5 + [False]      # sa part : 10 / 2 clients
    assert not b.admet("bruyant")
    t[0] = 61
    assert b.admet("bruyant") and b.admet("calme") and len(b._total) == 2    # la fenêtre a tourné
    assert all(limites.Budget(0).admet("x") for _ in range(50))              # 0 : pas de budget


def test_budget_de_l_instance_a_l_ingestion(settings, db, world, alert):
    app = create_app(dataclasses.replace(settings, ingest_instance_limit=4, ingest_reserve=1))
    codes = [ingest(app, world["keys"]["ACME"], alert(_alerte(n))).status_code for n in range(5)]
    assert codes == [201] * 4 + [429]
    assert ingest(app, world["keys"]["DELTA"], alert(_alerte(10))).status_code == 201        # un autre client passe
    r = ingest(app, world["keys"]["ACME"], alert(_alerte(6, ALERT_CRITICAL)))
    assert r.status_code == 201                                                              # part réservée
    r = ingest(app, world["keys"]["ACME"], alert(_alerte(7)))
    assert r.status_code == 429 and r.headers["Retry-After"]
    db.rollback()
    assert db.scalar(select(Tenant.limitation_instance).where(Tenant.key == "ACME")) is True      # pas la limite du client


# ------------------------------------------------------------------------------------------------ pièces
def _deposer(c, ref, contenu):
    return c.post(f"/api/v1/tickets/{ref}/attachments", data=REGISTRY,
                  files={"file": ("p.zip", zip_bytes(content=contenu), "application/zip")})


def test_quota_de_pieces_par_client(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(_alerte(0)))
    ingest(app, world["keys"]["DELTA"], alert(_alerte(1)))
    adm = login(app, db, "admin")
    assert adm.patch("/api/v1/admin/clients/ACME", json={"pieces_max_mo": 0}).status_code == 422
    assert adm.patch("/api/v1/admin/clients/ACME", json={"pieces_max_mo": 1}).json()["pieces_max_mo"] == 1
    db.rollback()
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "client.update").order_by(AuditEntry.seq.desc())).first()
    assert e.details["pieces_max_mo"] == {"avant": None, "apres": 1}
    m = login(app, db, "manager")
    gros = os.urandom(700_000)
    premiere = _deposer(m, "ACME-1", gros)
    assert premiere.status_code == 201
    r = _deposer(m, "ACME-1", os.urandom(700_000))
    assert r.status_code == 413 and "quota" in r.json()["detail"]
    assert _deposer(m, "DELTA-1", gros).status_code == 201                                   # l'autre client n'est pas touché
    vus = {c["key"]: c["pieces_mo"] for c in adm.get("/api/v1/admin/clients").json()["items"]}
    assert 0.6 < vus["ACME"] < 0.8 and 0.6 < vus["DELTA"] < 0.8
    # Une pièce détruite rend sa place ; une preuve externe n'en prend pas.
    a = premiere.json()["id"]
    for etat in ("restitue", "detruit"):
        assert m.post(f"/api/v1/attachments/{a}/lifecycle", json={"lifecycle": etat, "reason": "fin de conservation"}).status_code == 200
    assert _deposer(m, "ACME-1", os.urandom(700_000)).status_code == 201


def test_quota_de_pieces_sur_un_portail(settings, db, world, alert, app):
    """Le portail connaît le quota du client, et compte les pièces dont le contenu est reparti vers la console."""
    from keryx import attachments as att
    from keryx import projection
    ingest(app, world["keys"]["ACME"], alert(_alerte(0)))
    adm = login(app, db, "admin")
    assert adm.patch("/api/v1/admin/clients/ACME", json={"pieces_max_mo": 1}).status_code == 200
    assert _deposer(login(app, db, "manager"), "ACME-1", os.urandom(700_000)).status_code == 201
    db.rollback()
    acme = db.scalars(select(Tenant).where(Tenant.key == "ACME")).one()
    assert next(d for k, _, d in projection.objets(db, acme) if k == "client")["pieces_max_mo"] == 1
    db.execute(update(Attachment).values(storage_name=None))
    portail = dataclasses.replace(settings, mode="portail", portail_client="ACME")
    with pytest.raises(att.AttachmentRejected, match="quota"):
        att.controler_quota(db, portail, acme, 700_000)
    att.controler_quota(db, portail, acme, 100_000)
    att.controler_quota(db, settings, acme, 700_000)                   # console : une pièce sans contenu ne pèse rien
    db.rollback()


# ------------------------------------------------------------------------------------------------ exports
def test_exports_bornes_par_utilisateur(settings, db, world, alert):
    app = create_app(dataclasses.replace(settings, export_user_limit=2))
    ingest(app, world["keys"]["ACME"], alert(_alerte(0)))
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    assert a.get("/api/v1/tickets/ACME-1/rapport.pdf").status_code == 200
    assert a.get("/api/v1/registre?client=ACME&format=csv").status_code == 200
    r = a.get("/api/v1/tickets/ACME-1/rapport.pdf")
    assert r.status_code == 429 and r.headers["Retry-After"] == "60"
    assert a.get("/api/v1/registre?client=ACME&format=csv").status_code == 429
    assert a.get("/api/v1/registre-regles/ACME?format=csv").status_code == 429
    assert a.get("/api/v1/registre?client=ACME").status_code == 200                          # la page, elle, s'affiche
    assert m.get("/api/v1/tickets/ACME-1/rapport.pdf").status_code == 200                    # compté par utilisateur


# ------------------------------------------------------------------------------------------------ lecture des indexeurs
def test_le_premier_client_lu_change_a_chaque_passage(monkeypatch):
    lus = []
    monkeypatch.setattr(lecture_indexeur, "relever_client", lambda voie, sf, s, box, tid, arret: lus.append(tid) or {"lus": 0})
    voie = wazuh_findings.VoieFindings()
    for _ in range(4):
        assert lecture_indexeur.relever_tous(voie, None, None, None, ["a", "b", "c"]) == 3
    assert lus == [*"abc", *"bca", *"cab", *"abc"]
    assert lecture_indexeur.relever_tous(voie, None, None, None, []) == 0


def test_budget_de_temps_la_suite_au_passage_suivant(wapp, db, world, indexer, monkeypatch):  # noqa: F811
    regler(wapp, db, indexer)
    s = wapp.state.settings
    relever = lambda: wazuh_findings.relever_client(wapp.state.SessionLocal, s, wapp.state.box, world["tenants"]["ACME"].id)  # noqa: E731
    relever()                                                          # premier passage : le curseur est posé
    indexer.docs += [finding5(il_y_a(30 - i), f"budget-{i}", "high") for i in range(6)]
    reel, avance = lecture_indexeur.time.monotonic, [0.0]
    traiter_reel = lecture_indexeur._traiter

    def lent(*args, **kw):
        avance[0] += 70                                                # chaque finding « prend » 70 secondes
        return traiter_reel(*args, **kw)

    monkeypatch.setattr(lecture_indexeur, "_traiter", lent)
    monkeypatch.setattr(lecture_indexeur.time, "monotonic", lambda: reel() + avance[0])
    lus = [relever()["lus"] for _ in range(3)]
    assert lus == [2, 2, 2]
    db.rollback()
    assert sum(t.occurrences for t in db.scalars(select(Ticket))) == 6


def test_indexeur_plus_lent_que_le_budget_avance_quand_meme(wapp, db, world, indexer, monkeypatch):  # noqa: F811
    regler(wapp, db, indexer)
    s = wapp.state.settings
    relever = lambda: wazuh_findings.relever_client(wapp.state.SessionLocal, s, wapp.state.box, world["tenants"]["ACME"].id)  # noqa: E731
    relever()
    indexer.docs += [finding5(il_y_a(30 - i), f"lent-{i}", "high") for i in range(3)]
    reel, avance, page = lecture_indexeur.time.monotonic, [0.0], lecture_indexeur.lire_page

    def lente(*args, **kw):
        avance[0] += s.lecture_budget_s + 30                           # une page prend plus que tout le budget
        return page(*args, **kw)

    monkeypatch.setattr(lecture_indexeur, "lire_page", lente)
    monkeypatch.setattr(lecture_indexeur.time, "monotonic", lambda: reel() + avance[0])
    assert relever()["lus"] == 3
