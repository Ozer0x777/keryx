"""Suivi des règles de détection (ADR-0040, lot 7 ; PDIS IV.2.1.i, j, k, l, n, IV.5.1.e, f, IV.3.8.g) : vérification
avant et après le déploiement, retrait d'un réglage vérifié, bulletin d'état des règles (JSON et PDF tracé), registre
des règles exportable, indicateurs du Pilotage, cloisonnement."""
import csv
import hashlib
import io
from datetime import timedelta

from sqlalchemy import select

from keryx.ids import utcnow
from keryx.models import AuditEntry, Reglage

from .conftest import ingest, login
from .test_reglages import REGLE, _alerte, _creer, _statut, _tickets

MOTIF_RETRAIT = "Agent srv-003 décommissionné : exception devenue inutile."


def _deployer(a, m, **champs):
    r = _creer(a, **champs)
    assert r.status_code == 201, r.text
    ref = r.json()["ref"]
    assert _statut(a, ref, "propose").status_code == 200
    assert _statut(m, ref, "valide").status_code == 200
    d = _statut(m, ref, "deploye", version_regles="v42")
    assert d.status_code == 200, d.text
    return ref


def test_verification_avant_apres(app, db, world, alert):
    _tickets(app, world, alert, n=3)                    # srv-001 à srv-003, avant le déploiement
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    ref = _deployer(a, m)
    assert a.get("/api/v1/reglages/ACME-R1/verification").json()["applicable"]
    ingest(app, world["keys"]["ACME"], _alerte(alert, 50, agent="001"))   # après : un autre agent
    v = a.get(f"/api/v1/reglages/{ref}/verification").json()
    assert v["jours"] == 14 and not v["complet"]
    assert v["avant"]["tickets"] == 3 and v["avant"]["alertes"] == 3 and v["avant"]["alertes_visees"] == 1
    assert v["apres"]["alertes"] == 1 and v["apres"]["alertes_visees"] == 0
    # Déclaré vérifié : la comparaison est gardée à l'historique.
    f = _statut(m, ref, "verifie").json()
    assert f["transitions"] == ["valide"]
    det = f["historique"][-1]["details"]["verification"]
    assert det["complet"] is False and det["avant"]["alertes_visees"] == 1
    # Retrait d'un réglage vérifié : motif d'un manager, puis le réglage n'est plus en service.
    assert _statut(a, ref, "valide", motif=MOTIF_RETRAIT).status_code == 409
    assert _statut(m, ref, "valide", motif="court").status_code == 409
    r = _statut(m, ref, "valide", motif=MOTIF_RETRAIT).json()
    assert r["statut"] == "valide" and r["dates"]["verifie"] is None and r["dates"]["deploye"] is None
    assert not a.get(f"/api/v1/reglages/{ref}/verification").json()["applicable"]


def test_bulletin_registre_et_indicateurs(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    ingest(app, world["keys"]["ACME"], _alerte(alert, 60, agent="001", regle="31101"))   # autre règle, vue ce mois-ci
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    r1 = _deployer(a, m)
    r2 = _deployer(a, m, origine="demande_client", definition={"agents": ["srv-001"]})
    db.rollback()
    reg2 = db.scalars(select(Reglage).where(Reglage.ref == r2)).one()
    reg2.demande_client_at = utcnow() - timedelta(days=3)
    db.commit()
    assert _statut(m, r1, "valide", motif=MOTIF_RETRAIT).status_code == 200
    _creer(a, definition={"agents": ["srv-009"]})       # en cours d'examen
    b = a.get("/api/v1/bulletin-regles/ACME").json()
    s = b["resume"]
    assert s["modifiees"] == 3 and s["creees"] == 0 and s["retirees"] == 0
    assert s["par_origine"]["demande_client"]["modifiees"] == 1 and s["par_origine"]["faux_positifs"]["modifiees"] == 2
    assert s["delai_demande_client_j"] == 3.0 and s["reglages_en_service"] == 1
    assert s["reglages_en_cours"] == 2                  # le réglage retiré (validé) et le nouveau
    evs = [(x["reglage"], x["evenement"]) for x in b["changements"]]
    assert (r1, "mise_en_service") in evs and (r1, "retrait") in evs and (r2, "mise_en_service") in evs
    assert next(x for x in b["changements"] if x["evenement"] == "retrait")["motif"] == MOTIF_RETRAIT
    assert {n["regle"] for n in b["nouvelles_regles"]} == {REGLE, "31101"}
    assert b["plus_declenchees"][0]["regle"] in (REGLE, "31101")
    # Période sans changement, période invalide.
    hier = (utcnow() - timedelta(days=40)).date().isoformat()
    vide = a.get("/api/v1/bulletin-regles/ACME", params={"from": hier, "to": hier}).json()
    assert vide["changements"] == [] and vide["resume"]["nouvelles_regles"] == 0
    assert a.get("/api/v1/bulletin-regles/ACME", params={"from": "2026-12-10", "to": "2026-12-01"}).status_code == 422
    assert a.get("/api/v1/bulletin-regles/ACME", params={"from": "2025-01-01", "to": "2026-12-01"}).status_code == 422
    # PDF : marqué, tracé avec son empreinte.
    p = m.get("/api/v1/bulletin-regles/ACME/pdf")
    assert p.status_code == 200 and p.content.startswith(b"%PDF") and p.headers["cache-control"] == "no-store"
    assert hashlib.sha256(p.content).hexdigest() == p.headers["x-keryx-sha256"]
    db.rollback()
    e = db.scalars(select(AuditEntry).where(AuditEntry.action == "reglage.bulletin")).one()
    assert e.details["sha256"] == p.headers["x-keryx-sha256"] and e.details["changements"] == 3
    # Registre : la règle, puis chaque période de mise en service ; un réglage retiré reste avec sa date de retrait.
    g = a.get("/api/v1/registre-regles/ACME").json()
    lignes = [x for x in g["items"] if x["reglage"] == r1]
    assert len(lignes) == 1 and lignes[0]["retire_le"] and lignes[0]["motif_retrait"] == MOTIF_RETRAIT
    assert lignes[0]["version_regles"] == "v42" and lignes[0]["mis_en_service_le"]
    assert any(x["regle"] == "31101" and not x["reglage"] for x in g["items"])
    assert next(x for x in g["items"] if x["reglage"] == r2)["retire_le"] == ""
    c = a.get("/api/v1/registre-regles/ACME", params={"format": "csv"})
    assert c.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(c.text)))
    assert rows[0][0] == "regle" and len(rows) == len(g["items"]) + 1
    db.rollback()
    assert len(db.scalars(select(AuditEntry).where(AuditEntry.action == "reglage.export_registre")).all()) == 2
    # Indicateurs du Pilotage (IV.5.1.e, f).
    ind = m.get("/api/v1/dashboard", params={"client": "ACME"}).json()["indicateurs_pdis"]["regles"]
    assert ind["connues"] == 2 and sum(x["modifiees"] for x in ind["par_mois"]) == 3
    assert ind["delai_demande_client_j"] == {"moyenne": 3.0, "n": 1}


def test_cloisonnement(app, db, world, alert):
    _tickets(app, world, alert, n=1)
    a, m = login(app, db, "analyst_acme"), login(app, db, "manager")
    _deployer(a, m)
    d = login(app, db, "analyst_delta")
    for url in ("/api/v1/bulletin-regles/ACME", "/api/v1/bulletin-regles/ACME/pdf", "/api/v1/registre-regles/ACME",
                "/api/v1/reglages/ACME-R1/verification"):
        assert d.get(url).status_code == 404, url
    for u in ("admin", "client_acme"):
        c = login(app, db, u)
        for url in ("/api/v1/bulletin-regles/ACME", "/api/v1/registre-regles/ACME", "/api/v1/reglages/ACME-R1/verification"):
            assert c.get(url).status_code == 403, (u, url)
    assert d.get("/api/v1/bulletin-regles/DELTA").json()["changements"] == []
