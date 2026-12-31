"""Réouverture d'un ticket clos par l'équipe (ADR-0027, décision 6), verrou de ligne du ticket pour les écritures et
ordre unique des verrous (ligne du ticket, journal d'audit, file d'analyses)."""
import dataclasses
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from keryx import analyse_llm, audit
from keryx import db as keryx_db
from keryx import ingest as keryx_ingest
from keryx.api import create_app
from keryx.models import AuditEntry, InboxItem, Tenant, Ticket, TicketEvent
from keryx.workflow import TransitionError, check_transition, est_reouverture

from .conftest import ALERT_NO_MITRE, ALERT_SSH_BRUTEFORCE, ingest, login, session_de_test
from .test_attachments import REGISTRY, zip_bytes

MOTIF = "Le client signale une reprise de l'activité suspecte."


def _clos_faux_positif(app, db, world, alert):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    a = login(app, db, "analyst_acme")
    assert a.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation"}).status_code == 200
    assert a.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "faux_positif"}).status_code == 200
    r = a.post(f"/api/v1/tickets/{ref}/status", json={"status": "faux_positif", "reason": "Alerte sans risque, vérifiée."})
    assert r.status_code == 200
    return ref, a


def _ticket(db, ref):
    db.rollback()
    t = db.scalars(select(Ticket).where(Ticket.ref == ref)).one()
    db.refresh(t)
    return t


# ---------------------------------------------------------------------------------------------- réouverture
def test_regles_de_transition_de_la_reouverture():
    for clos in ("faux_positif", "cloture", "retour_experience"):
        assert est_reouverture(clos, "en_evaluation")
        check_transition(clos, "en_evaluation", None, False)          # autorisée, sans condition de verdict
        for cible in ("nouveau", "en_reponse"):
            assert not est_reouverture(clos, cible)
            try:
                check_transition(clos, cible, "vrai_positif_avere", False)
            except TransitionError:
                pass
            else:
                raise AssertionError(f"{clos} vers {cible} aurait dû être refusé")
    assert not est_reouverture("nouveau", "en_evaluation")


def test_demande_du_client_puis_reouverture_par_l_equipe(app, db, world, alert):
    ref, a = _clos_faux_positif(app, db, world, alert)
    c = login(app, db, "client_acme")
    acquitte_le = _ticket(db, ref).acquitted_at
    assert acquitte_le is not None and _ticket(db, ref).closed_at is not None
    assert c.post(f"/api/v1/tickets/{ref}/etat-client", json={"demande": "reouverture"}).status_code == 200
    assert a.get(f"/api/v1/tickets/{ref}").json()["suivi_client"]["demande"] == "reouverture"
    db.rollback()
    cloches_avant = len(db.scalars(select(InboxItem).where(InboxItem.kind == "reponse_soc")).all())

    # le client ne rouvre pas seul ; l'équipe doit donner un motif
    assert c.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation", "reason": MOTIF}).status_code == 403
    assert a.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation"}).status_code == 422
    assert a.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation", "reason": "court"}).status_code == 422
    assert a.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_reponse", "reason": MOTIF}).status_code == 409
    assert a.post(f"/api/v1/tickets/{ref}/status", json={"status": "nouveau", "reason": MOTIF}).status_code == 409
    assert _ticket(db, ref).status == "faux_positif"

    r = a.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation", "reason": MOTIF})
    assert r.status_code == 200 and r.json()["status"] == "en_evaluation"
    t = _ticket(db, ref)
    assert t.status == "en_evaluation" and t.closed_at is None and t.demande_client is None
    assert t.acquitted_at == acquitte_le                                # l'acknowledgement d'origine n'est pas réécrit
    assert t.verdict is None and t.qualified_at is None                 # requalification à refaire
    # l'ancien verdict ne suffit plus à reclore : sans requalification, aucune sortie de l'évaluation
    r = a.post(f"/api/v1/tickets/{ref}/status", json={"status": "faux_positif", "reason": "Alerte sans risque, vérifiée."})
    assert r.status_code == 409 and _ticket(db, ref).status == "en_evaluation"

    # registre : le client voit la réouverture, jamais le motif ; l'équipe voit les deux
    vue_client = c.get(f"/api/v1/tickets/{ref}").json()
    assert vue_client["status"] == "en_evaluation" and vue_client["suivi_client"]["demande"] is None
    statuts = [e for e in vue_client["events"] if e["action"] == "statut"]
    assert statuts[-1]["details"] == {"from": "faux_positif", "to": "en_evaluation", "reouverture": True}
    assert "motif_reouverture" not in [e["action"] for e in vue_client["events"]] and MOTIF not in str(vue_client)
    motif = [e for e in a.get(f"/api/v1/tickets/{ref}").json()["events"] if e["action"] == "motif_reouverture"]
    assert motif and motif[0]["details"] == {"motif": MOTIF, "demande_du_client": True, "ancien_verdict": "faux_positif"}
    db.rollback()
    assert len(db.scalars(select(InboxItem).where(InboxItem.kind == "reponse_soc")).all()) == cloches_avant + 1
    actions = db.scalars(select(AuditEntry.action).where(AuditEntry.object_id == ref)).all()
    assert "ticket.motif_reouverture" in actions and actions.count("ticket.statut") == 3

    # les échanges reprennent, puis le ticket se requalifie et se clôt de nouveau
    assert c.post(f"/api/v1/tickets/{ref}/comments", json={"body_html": "<p>Merci, voici du nouveau.</p>"}).status_code == 201
    assert a.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "vrai_positif_avere"}).status_code == 200
    assert a.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_reponse"}).status_code == 200
    assert a.post(f"/api/v1/tickets/{ref}/status", json={"status": "cloture"}).status_code == 200
    assert _ticket(db, ref).closed_at is not None


def test_reouverture_sans_demande_depuis_cloture_et_retour_d_experience(app, db, world, alert):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    m = login(app, db, "manager")
    m.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation"})
    m.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "vrai_positif_avere"})
    m.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_reponse"})
    assert m.post(f"/api/v1/tickets/{ref}/status", json={"status": "cloture"}).status_code == 200
    r = m.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation", "reason": MOTIF})
    assert r.status_code == 200 and _ticket(db, ref).closed_at is None
    ev = db.scalars(select(TicketEvent).where(TicketEvent.action == "motif_reouverture")).one()
    assert ev.details == {"motif": MOTIF, "demande_du_client": False, "ancien_verdict": "vrai_positif_avere"}
    assert ev.visible_client is False
    # de nouveau jusqu'au retour d'expérience (après requalification), puis réouverture depuis cet état final
    assert m.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_reponse"}).status_code == 409
    assert m.post(f"/api/v1/tickets/{ref}/qualification", json={"verdict": "vrai_positif_avere"}).status_code == 200
    assert m.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_reponse"}).status_code == 200
    assert m.put(f"/api/v1/tickets/{ref}/synthese", json={"rex_html": "<p>Enseignements tirés.</p>"}).status_code == 200
    m.post(f"/api/v1/tickets/{ref}/status", json={"status": "cloture"})
    assert m.post(f"/api/v1/tickets/{ref}/status", json={"status": "retour_experience"}).status_code == 200
    assert _ticket(db, ref).status == "retour_experience"
    assert m.post(f"/api/v1/tickets/{ref}/status", json={"status": "en_evaluation", "reason": MOTIF}).status_code == 200
    assert _ticket(db, ref).status == "en_evaluation"


def test_reouverture_cloisonnee(app, db, world, alert):
    ref, _a = _clos_faux_positif(app, db, world, alert)
    corps = {"status": "en_evaluation", "reason": MOTIF}
    assert login(app, db, "analyst_delta").post(f"/api/v1/tickets/{ref}/status", json=corps).status_code == 404
    assert login(app, db, "client_delta").post(f"/api/v1/tickets/{ref}/status", json=corps).status_code == 403
    assert login(app, db, "admin").post(f"/api/v1/tickets/{ref}/status", json=corps).status_code == 403
    assert _ticket(db, ref).status == "faux_positif"


def test_refus_de_la_demande_de_reouverture_toujours_possible(app, db, world, alert):
    ref, a = _clos_faux_positif(app, db, world, alert)
    c = login(app, db, "client_acme")
    c.post(f"/api/v1/tickets/{ref}/etat-client", json={"demande": "reouverture"})
    r = a.post(f"/api/v1/tickets/{ref}/demande-client/refus", json={"motif": "Aucun élément nouveau depuis la clôture."})
    assert r.status_code == 200 and _ticket(db, ref).status == "faux_positif"


# ---------------------------------------------------------------------------------------------- verrou de ligne
def test_verrou_de_ligne_for_no_key_update_sous_postgresql():
    vus = []

    class FauxResultat:
        def first(self):
            return None

    class FausseSession:
        def scalars(self, requete):
            vus.append(requete)
            return FauxResultat()

    assert keryx_db.verrouiller_ligne(FausseSession(), Ticket, "x") is None
    sql = str(vus[0].compile(dialect=postgresql.dialect()))
    assert sql.rstrip().endswith("FOR NO KEY UPDATE") and "tickets.id = " in sql
    assert vus[0].get_execution_options()["populate_existing"] is True


def _espion(monkeypatch):
    """Compte les verrous de ligne pris par l'API, en gardant le comportement réel."""
    import keryx.api as api
    appels = []
    reel = api.verrouiller_ligne

    def espion(db, modele, ident):
        appels.append((modele.__name__, ident))
        return reel(db, modele, ident)
    monkeypatch.setattr(api, "verrouiller_ligne", espion)
    return appels


def test_les_ecritures_verrouillent_le_ticket_les_lectures_non(app, db, world, alert, monkeypatch):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    a, c = login(app, db, "analyst_acme"), login(app, db, "client_acme")
    ident = _ticket(db, ref).id
    db.rollback()
    appels = _espion(monkeypatch)
    assert a.get(f"/api/v1/tickets/{ref}").status_code == 200
    assert a.get(f"/api/v1/tickets/{ref}/assignables").status_code == 200
    assert c.get(f"/api/v1/tickets/{ref}").status_code == 200
    assert appels == []
    ecritures = [
        (a, "post", f"/api/v1/tickets/{ref}/prise-en-charge", None),
        (a, "post", f"/api/v1/tickets/{ref}/status", {"status": "en_evaluation"}),
        (a, "post", f"/api/v1/tickets/{ref}/qualification", {"verdict": "faux_positif"}),
        (a, "post", f"/api/v1/tickets/{ref}/comments", {"body_html": "<p>note</p>"}),
        (c, "post", f"/api/v1/tickets/{ref}/comments", {"body_html": "<p>réponse</p>"}),
        (c, "post", f"/api/v1/tickets/{ref}/etat-client", {"etat": "en_cours"}),
        (a, "post", f"/api/v1/tickets/{ref}/status", {"status": "faux_positif", "reason": "Alerte sans risque, vérifiée."}),
    ]
    for client, methode, url, corps in ecritures:
        avant = len(appels)
        r = getattr(client, methode)(url, json=corps)
        assert r.status_code in (200, 201), (url, r.text)
        assert appels[avant:] == [("Ticket", ident)], url


def test_ticket_d_un_autre_client_jamais_verrouille(app, db, world, alert, monkeypatch):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    d = login(app, db, "analyst_delta")
    appels = _espion(monkeypatch)
    assert d.post(f"/api/v1/tickets/{ref}/comments", json={"body_html": "<p>x</p>"}).status_code == 404
    assert login(app, db, "admin").post(f"/api/v1/tickets/{ref}/comments", json={"body_html": "<p>x</p>"}).status_code == 403
    assert appels == []


def test_commentaire_refuse_si_le_ticket_est_clos_pendant_l_attente_du_verrou(app, db, world, alert, monkeypatch):
    """Le contrôle « ticket ouvert » porte sur l'état relu sous verrou : une clôture validée entre la lecture et le
    verrou (ce que fait une requête concurrente sous PostgreSQL) refuse le commentaire."""
    import keryx.api as api
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    a = login(app, db, "analyst_acme")
    reel = api.verrouiller_ligne

    def cloture_concurrente(session, modele, ident):
        session.get(modele, ident).status = "faux_positif"      # l'autre requête a clos et validé pendant l'attente
        session.flush()
        return reel(session, modele, ident)
    monkeypatch.setattr(api, "verrouiller_ligne", cloture_concurrente)
    r = a.post(f"/api/v1/tickets/{ref}/comments", json={"body_html": "<p>après la clôture ?</p>", "visible_client": True})
    assert r.status_code == 409 and "clos" in r.json()["detail"]


def test_depot_de_piece_verrouille_apres_l_analyse_et_refuse_si_clos_entre_temps(app, db, world, alert, monkeypatch):
    import keryx.api as api
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    a = login(app, db, "analyst_acme")
    ordre = []
    reel_verrou, reel_scan = api.verrouiller_ligne, api.att.scan
    monkeypatch.setattr(api.att, "scan", lambda *args, **kw: (ordre.append("analyse"), reel_scan(*args, **kw))[1])
    monkeypatch.setattr(api, "verrouiller_ligne", lambda s, m, i: (ordre.append("verrou"), reel_verrou(s, m, i))[1])

    def deposer():
        return a.post(f"/api/v1/tickets/{ref}/attachments", data=REGISTRY,
                      files={"file": ("preuve.zip", zip_bytes(), "application/octet-stream")})
    assert deposer().status_code == 201
    assert ordre == ["analyse", "verrou"]

    def cloture_concurrente(session, modele, ident):
        session.get(modele, ident).status = "cloture"
        session.flush()
        return reel_verrou(session, modele, ident)
    monkeypatch.setattr(api, "verrouiller_ligne", cloture_concurrente)
    r = deposer()
    assert r.status_code == 409 and "clos" in r.json()["detail"]
    assert len(a.get(f"/api/v1/tickets/{ref}").json()["attachments"]) == 1


def test_ingestion_ticket_clos_entre_temps_ouvre_un_nouveau_ticket(app, db, world, alert, monkeypatch):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    reel = keryx_ingest.verrouiller_ligne
    verrous = []

    def cloture_concurrente(session, modele, ident):
        verrous.append(modele.__name__)
        session.get(modele, ident).status = "faux_positif"
        session.flush()
        return reel(session, modele, ident)
    monkeypatch.setattr(keryx_ingest, "verrouiller_ligne", cloture_concurrente)
    suivante = alert(ALERT_SSH_BRUTEFORCE)
    suivante["id"] = "1732113700.1"
    r = ingest(app, world["keys"]["ACME"], suivante).json()
    assert r["status"] == "created" and r["ticket"] != ref and verrous == ["Ticket"]
    assert _ticket(db, ref).occurrences == 1


def test_ingestion_fusion_verrouille_le_ticket_avant_le_journal(app, db, world, alert, monkeypatch):
    ref = ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE)).json()["ticket"]
    ordre = []
    reel_verrou, reel_audit = keryx_ingest.verrouiller_ligne, audit.record
    monkeypatch.setattr(keryx_ingest, "verrouiller_ligne", lambda s, m, i: (ordre.append("ligne"), reel_verrou(s, m, i))[1])
    monkeypatch.setattr(audit, "record", lambda *args, **kw: (ordre.append("audit"), reel_audit(*args, **kw))[1])
    suivante = alert(ALERT_SSH_BRUTEFORCE)
    suivante["id"] = "1732113700.2"
    r = ingest(app, world["keys"]["ACME"], suivante).json()
    assert r["status"] == "merged" and r["ticket"] == ref
    assert ordre.index("ligne") < ordre.index("audit") and _ticket(db, ref).occurrences == 2


def test_ingestion_verrou_du_client_sans_bloquer_les_cles_etrangeres():
    requete = select(Tenant.id).where(Tenant.id == "x").with_for_update(key_share=True)
    assert str(requete.compile(dialect=postgresql.dialect())).rstrip().endswith("FOR NO KEY UPDATE")
    import inspect
    assert "with_for_update(key_share=True)" in inspect.getsource(keryx_ingest.ingest_alert)


# ---------------------------------------------------------------------------------------------- ordre des verrous
def test_file_d_analyses_verrou_d_audit_toujours_avant_celui_de_la_file(settings, db, world, alert, monkeypatch):
    app = create_app(dataclasses.replace(settings, llm_actif=True, llm_poll_s=0))
    pris = []
    monkeypatch.setattr(analyse_llm, "serialize_writes", lambda session, cle: pris.append(cle))
    attendu = [audit.AUDIT_LOCK_ID, analyse_llm.VERROU_FILE]

    ingest(app, world["keys"]["ACME"], alert(ALERT_SSH_BRUTEFORCE))                 # mise en file à l'ingestion
    assert pris == attendu
    S = app.state.SessionLocal
    for action in (analyse_llm.suspendre, analyse_llm.reprendre):
        pris.clear()
        with session_de_test(S) as s:
            assert action(s) == 1
            s.commit()
        assert pris == attendu
    pris.clear()
    with session_de_test(S) as s:
        t = s.scalars(select(Ticket)).one()
        assert analyse_llm.mettre_en_file(s, t, "analyst_acme") is None            # déjà une analyse en attente
        s.commit()
    assert pris == attendu
    pris.clear()

    def modele_injoignable(reglages, messages):
        raise analyse_llm.ModeleInjoignable("arrêt du test")
    try:
        analyse_llm.traiter_suivante(S, app.state.settings, modele_injoignable)
    except analyse_llm.ModeleInjoignable:
        pass
    assert pris[:2] == attendu and analyse_llm.VERROU_FILE not in pris[2:]
    ingest(app, world["keys"]["ACME"], alert(ALERT_NO_MITRE))
