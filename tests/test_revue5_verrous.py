"""Correctifs de la cinquième revue : le travailleur d'analyse n'écrit rien sur un ticket clos pendant l'appel du
modèle, les écritures sur plusieurs tickets verrouillent les lignes dans un ordre stable (ADR-0002), la réouverture
efface le verdict (ADR-0027, décision 6), l'ingestion s'appuie sur TERMINAL_STATUSES, et l'évaluation d'une analyse
d'un autre client répond comme pour une analyse inexistante."""
import dataclasses
import inspect
import uuid

import pytest
from sqlalchemy import select

import keryx.routes_work as routes_work
from keryx import analyse_llm, audit
from keryx import ingest as keryx_ingest
from keryx.api import create_app
from keryx.models import TERMINAL_STATUSES, AnalyseLlm, AuditEntry, Comment, EvaluationLlm, Ticket, TicketEvent

from .conftest import ALERT_NO_MITRE, ALERT_SSH_BRUTEFORCE, ingest, login, session_de_test
from .test_analyse_llm import faux_modele

MOTIF = "Le client signale une reprise de l'activité suspecte."


@pytest.fixture
def app(settings):
    return create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0))


def _ticket(db, ref):
    db.rollback()
    t = db.scalars(select(Ticket).where(Ticket.ref == ref)).one()
    db.refresh(t)
    return t


def _deux_tickets(app, world, alert):
    a = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    b = ingest(app, world["keys"]["ACME"], alert(ALERT_NO_MITRE)).json()["ticket"]
    assert a != b
    return a, b


def _espion(monkeypatch, ordre=None):
    """Note les verrous de ligne pris par les écritures sur plusieurs tickets, en gardant le comportement réel."""
    appels = []
    reel = routes_work.verrouiller_ligne

    def espion(db, modele, ident):
        appels.append(ident)
        if ordre is not None:
            ordre.append("ligne")
        return reel(db, modele, ident)
    monkeypatch.setattr(routes_work, "verrouiller_ligne", espion)
    return appels


# ---------------------------------------------------------------------------------------------- constat 3
@pytest.mark.parametrize("statut", ["faux_positif", "cloture"])
def test_analyse_abandonnee_si_le_ticket_est_clos_pendant_l_appel_du_modele(app, db, world, alert, statut):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    ident = _ticket(db, ref).id
    db.rollback()
    reponse = faux_modele()

    def modele_lent(reglages, messages):
        with session_de_test(app.state.SessionLocal) as autre:             # l'équipe clôt le ticket pendant l'appel du modèle
            autre.get(Ticket, ident).status = statut
            autre.commit()
        return reponse(reglages, messages)
    a = analyse_llm.traiter_suivante(app.state.SessionLocal, app.state.settings, modele_lent)
    assert a.statut == "erreur" and "clos pendant l'analyse" in a.erreur and a.comment_id is None
    assert a.finished_at is not None and a.duree_ms is not None
    db.rollback()
    assert db.scalars(select(Comment).where(Comment.ticket_id == ident)).all() == []
    assert db.scalars(select(TicketEvent).where(TicketEvent.ticket_id == ident, TicketEvent.action == "analyse_llm")).all() == []
    traces = db.scalars(select(AuditEntry).where(AuditEntry.object_id == ref, AuditEntry.action.like("analyse_llm.%"))).all()
    assert "analyse_llm.terminee" not in [x.action for x in traces]
    erreurs = [x for x in traces if x.action == "analyse_llm.erreur"]
    assert len(erreurs) == 1 and "clos pendant l'analyse" in erreurs[0].details["erreur"]
    # la file n'est pas gelée : plus rien en cours
    assert db.scalars(select(AnalyseLlm).where(AnalyseLlm.statut == "en_cours")).all() == []


def test_analyse_verrouille_le_ticket_avant_le_journal_d_audit(app, db, world, alert, monkeypatch):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    ident = _ticket(db, ref).id
    db.rollback()
    ordre = []
    reel_verrou, reel_audit = analyse_llm.verrouiller_ligne, audit.record
    monkeypatch.setattr(analyse_llm, "verrouiller_ligne",
                        lambda s, m, i: (ordre.append(("ligne", m.__name__, i)), reel_verrou(s, m, i))[1])
    monkeypatch.setattr(audit, "record", lambda *args, **kw: (ordre.append(("audit",)), reel_audit(*args, **kw))[1])
    a = analyse_llm.traiter_suivante(app.state.SessionLocal, app.state.settings, faux_modele())
    assert a.statut == "terminee" and a.comment_id is not None
    assert ordre[0] == ("ligne", "Ticket", ident) and ("audit",) in ordre[1:]
    assert [x for x in ordre if x[0] == "ligne"] == [("ligne", "Ticket", ident)]


# ---------------------------------------------------------------------------------------------- constat 4
def test_fusion_verrous_par_identifiant_croissant_quel_que_soit_le_sens(app, db, world, alert, monkeypatch):
    ref_a, ref_b = _deux_tickets(app, world, alert)
    attendu = sorted([_ticket(db, ref_a).id, _ticket(db, ref_b).id])
    db.rollback()
    m = login(app, db, "manager")
    ordre = []
    appels = _espion(monkeypatch, ordre)
    reel_audit = audit.record
    monkeypatch.setattr(audit, "record", lambda *args, **kw: (ordre.append("audit"), reel_audit(*args, **kw))[1])
    # un ticket fusionné avec lui-même : refusé, un seul verrou
    assert m.post(f"/api/v1/tickets/{ref_a}/merge", json={"into": ref_a, "reason": "même ticket"}).status_code == 422
    assert len(appels) == 1 and appels[0] in attendu
    appels.clear()
    ordre.clear()
    assert m.post(f"/api/v1/tickets/{ref_b}/merge", json={"into": ref_a, "reason": "même source"}).status_code == 200
    assert appels == attendu
    assert ordre[:2] == ["ligne", "ligne"] and "audit" in ordre and "ligne" not in ordre[2:]
    appels.clear()
    # sens inverse : mêmes verrous, même ordre ; le contrôle « ticket ouvert » porte sur l'état relu sous verrou
    r = m.post(f"/api/v1/tickets/{ref_a}/merge", json={"into": ref_b, "reason": "sens inverse"})
    assert r.status_code == 409 and appels == attendu
    assert _ticket(db, ref_b).status == "faux_positif" and _ticket(db, ref_a).status == "nouveau"


def test_fusion_refusee_si_un_ticket_est_clos_pendant_l_attente_du_verrou(app, db, world, alert, monkeypatch):
    ref_a, ref_b = _deux_tickets(app, world, alert)
    ident_a = _ticket(db, ref_a).id
    db.rollback()
    m = login(app, db, "manager")
    reel = routes_work.verrouiller_ligne

    def cloture_concurrente(session, modele, ident):
        if ident == ident_a:
            session.get(modele, ident).status = "faux_positif"   # l'autre requête a clos et validé pendant l'attente
            session.flush()
        return reel(session, modele, ident)
    monkeypatch.setattr(routes_work, "verrouiller_ligne", cloture_concurrente)
    r = m.post(f"/api/v1/tickets/{ref_b}/merge", json={"into": ref_a, "reason": "même source"})
    assert r.status_code == 409 and "clos" in r.json()["detail"]
    assert _ticket(db, ref_b).status == "nouveau" and _ticket(db, ref_b).occurrences == 1


def test_fusion_ticket_d_un_autre_client_jamais_verrouille(app, db, world, alert, monkeypatch):
    ref_a = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    ref_d = ingest(app, world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    appels = _espion(monkeypatch)
    a = login(app, db, "analyst_acme")
    assert a.post(f"/api/v1/tickets/{ref_a}/merge", json={"into": ref_d, "reason": "autre client"}).status_code == 404
    assert a.post(f"/api/v1/tickets/{ref_d}/merge", json={"into": ref_a, "reason": "autre client"}).status_code == 404
    assert login(app, db, "admin").post(f"/api/v1/tickets/{ref_a}/merge", json={"into": ref_a, "reason": "admin"}).status_code == 403
    assert appels == []


def test_affectation_en_masse_verrous_par_identifiant_croissant(app, db, world, alert, monkeypatch):
    ref_a, ref_b = _deux_tickets(app, world, alert)
    ref_d = ingest(app, world["keys"]["DELTA"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    ids = {r: _ticket(db, r).id for r in (ref_a, ref_b, ref_d)}
    db.rollback()
    m = login(app, db, "manager")
    ordre = []
    appels = _espion(monkeypatch, ordre)
    reel_audit = audit.record
    monkeypatch.setattr(audit, "record", lambda *args, **kw: (ordre.append("audit"), reel_audit(*args, **kw))[1])
    for refs in ([ref_a, ref_b, ref_d], [ref_d, ref_b, ref_a], [ref_b, ref_a, ref_b, ref_d, "ACME-999"]):
        appels.clear()
        ordre.clear()
        r = m.post("/api/v1/tickets/bulk-assign", json={"refs": refs, "username": "manager"}).json()
        assert appels == sorted(ids.values()), refs
        assert [x["ref"] for x in r["results"]] == list(dict.fromkeys(refs))   # résultats dans l'ordre de la demande
        assert r["done"] == 3
        # après le dernier verrou de ligne, plus aucun autre : seulement le journal d'audit
        dernier = len(ordre) - 1 - ordre[::-1].index("ligne")
        assert "audit" in ordre[dernier:] and ordre.count("ligne") == 3
    # un ticket d'un autre client n'est jamais verrouillé, et son refus n'empêche pas les autres
    appels.clear()
    a = login(app, db, "analyst_acme")
    r = a.post("/api/v1/tickets/bulk-assign", json={"refs": [ref_d, ref_b, ref_a], "username": "analyst_acme"}).json()
    assert [x["ok"] for x in r["results"]] == [False, True, True] and r["results"][0]["error"] == "Ticket introuvable."
    assert appels == sorted([ids[ref_a], ids[ref_b]])
    assert _ticket(db, ref_a).assignee_id == world["users"]["analyst_acme"].id
    assert _ticket(db, ref_d).assignee_id == world["users"]["manager"].id


def test_affectation_en_masse_ticket_clos_pendant_l_attente_du_verrou(app, db, world, alert, monkeypatch):
    ref_a, ref_b = _deux_tickets(app, world, alert)
    ident_a = _ticket(db, ref_a).id
    db.rollback()
    m = login(app, db, "manager")
    reel = routes_work.verrouiller_ligne

    def cloture_concurrente(session, modele, ident):
        if ident == ident_a:
            session.get(modele, ident).status = "cloture"
            session.flush()
        return reel(session, modele, ident)
    monkeypatch.setattr(routes_work, "verrouiller_ligne", cloture_concurrente)
    r = m.post("/api/v1/tickets/bulk-assign", json={"refs": [ref_a, ref_b], "username": "manager"}).json()
    assert [x["ok"] for x in r["results"]] == [False, True] and "clos" in r["results"][0]["error"]
    assert _ticket(db, ref_a).assignee_id is None


# ---------------------------------------------------------------------------------------------- constat 5
def test_reouverture_efface_le_verdict_et_impose_une_requalification(app, db, world, alert):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    a = login(app, db, "analyst_acme")
    base = f"/api/v1/tickets/{ref}"
    assert a.post(base + "/status", json={"status": "en_evaluation"}).status_code == 200
    assert a.post(base + "/qualification", json={"verdict": "faux_positif", "dommages": "limites"}).status_code == 200
    avant = _ticket(db, ref)
    gravite, dommages = avant.gravite, avant.dommages
    assert avant.qualified_at is not None and gravite and dommages == "limites"
    motif_fp = "Alerte sans risque, vérifiée."
    assert a.post(base + "/status", json={"status": "faux_positif", "reason": motif_fp}).status_code == 200

    assert a.post(base + "/status", json={"status": "en_evaluation", "reason": MOTIF}).status_code == 200
    t = _ticket(db, ref)
    assert t.status == "en_evaluation" and t.verdict is None and t.qualified_at is None
    assert t.gravite == gravite and t.dommages == dommages               # le reste de la qualification est gardé
    fiche = a.get(base).json()
    assert fiche["verdict"] is None
    motif = [e for e in fiche["events"] if e["action"] == "motif_reouverture"]
    assert motif[0]["details"] == {"motif": MOTIF, "demande_du_client": False, "ancien_verdict": "faux_positif"}
    # jamais montré au client : ni le motif ni l'ancien verdict de l'événement interne
    vue_client = login(app, db, "client_acme").get(base).json()
    assert "motif_reouverture" not in [e["action"] for e in vue_client["events"]] and "ancien_verdict" not in str(vue_client)

    # plus de reclôture sur l'ancien verdict : ni faux positif ni passage en réponse sans requalifier
    r = a.post(base + "/status", json={"status": "faux_positif", "reason": motif_fp})
    assert r.status_code == 409
    assert a.post(base + "/status", json={"status": "en_reponse"}).status_code == 409
    assert _ticket(db, ref).status == "en_evaluation"
    # après requalification, le cycle reprend
    assert a.post(base + "/qualification", json={"verdict": "faux_positif"}).status_code == 200
    t = _ticket(db, ref)
    assert t.verdict == "faux_positif" and t.qualified_at is not None
    assert a.post(base + "/status", json={"status": "faux_positif", "reason": motif_fp}).status_code == 200


# ---------------------------------------------------------------------------------------------- constat 6
def test_ingestion_statuts_ouverts_tires_de_terminal_statuses(app, db, world, alert):
    source = inspect.getsource(keryx_ingest.ingest_alert)
    assert "not_in(TERMINAL_STATUSES)" in source and "in TERMINAL_STATUSES" in source
    assert '"en_reponse"' not in source                                  # plus de liste de statuts ouverts en dur
    # même comportement : rattachement à un ticket ouvert quel que soit son statut, nouveau ticket s'il est clos
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    n = 0
    for statut in ("en_evaluation", "en_reponse", *TERMINAL_STATUSES):
        t = _ticket(db, ref)
        t.status = statut
        db.commit()
        n += 1
        suivante = alert(ALERT_SSH_BRUTEFORCE)
        suivante["id"] = f"1732113800.{n}"
        r = ingest(app, world["keys"]["ACME"], suivante).json()
        if statut in TERMINAL_STATUSES:
            assert r["status"] == "created" and r["ticket"] != ref, statut
            nouveau = _ticket(db, r["ticket"])                           # écarté pour le tour suivant
            nouveau.status = "faux_positif"
            db.commit()
        else:
            assert r["status"] == "merged" and r["ticket"] == ref, statut


# ---------------------------------------------------------------------------------------------- constat 7
def test_evaluation_meme_reponse_pour_une_analyse_inexistante_ou_d_un_autre_client(app, db, world, alert):
    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))
    a = analyse_llm.traiter_suivante(app.state.SessionLocal, app.state.settings, faux_modele())
    assert a.statut == "terminee"
    autre = login(app, db, "analyst_delta")
    etrangere = autre.post(f"/api/v1/analyses/{a.id}/evaluation", json={"note": 1})
    inexistante = autre.post(f"/api/v1/analyses/{uuid.uuid4()}/evaluation", json={"note": 1})
    assert etrangere.status_code == inexistante.status_code == 404
    assert etrangere.json() == inexistante.json() and etrangere.json()["detail"] == "Analyse introuvable."
    # l'Admin reste refusé par son rôle, et le refus du cloisonnement reste tracé
    assert login(app, db, "admin").post(f"/api/v1/analyses/{a.id}/evaluation", json={"note": 1}).status_code == 403
    db.rollback()
    assert db.scalars(select(EvaluationLlm)).all() == []
    refus = db.scalars(select(AuditEntry).where(AuditEntry.action == "ticket.access_denied",
                                                AuditEntry.actor == "analyst_delta")).all()
    assert len(refus) == 1
    assert login(app, db, "analyst_acme").post(f"/api/v1/analyses/{a.id}/evaluation", json={"note": 1}).status_code == 200
