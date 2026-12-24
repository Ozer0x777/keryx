"""Rattrapage contre un vrai Wazuh 4 (ADR-0049), facultatif : ignoré sans KERYX_TEST_WAZUH4 (adresse de l'indexeur,
par exemple https://localhost:19611), KERYX_TEST_WAZUH4_COMPTE (« identifiant:mot de passe » d'un compte qui lit
wazuh-alerts-*) et KERYX_TEST_WAZUH4_ALERTES (copie du fichier alerts.json du manager : ce que le script d'envoi
reçoit, une alerte par ligne). Conteneurs jetables `wazuh/wazuh-indexer:4.14.x` et `wazuh/wazuh-manager:4.14.x`.

Autres variables : KERYX_TEST_WAZUH4_CA (fichier de l'autorité ; sans elle le certificat n'est pas contrôlé),
KERYX_TEST_WAZUH4_SOURCE (source du client, par exemple « manager:wazuh.manager »), KERYX_TEST_WAZUH4_NIVEAU (seuil
de niveau, 7 par défaut), KERYX_TEST_WAZUH4_CHAMP (champ de date, celui de KERYX_WAZUH_TIME_FIELD par défaut).

Ce que l'essai établit : la clé de dédoublonnage (identifiant et manager) est la même pour la ligne d'alerts.json que
le manager envoie et pour le document que l'indexeur rend ; le tri par date puis par `_id` et la reprise par
`search_after` fonctionnent sur wazuh-alerts-* ; une alerte jamais envoyée est rattrapée, une alerte envoyée ne
l'est pas, dans les deux ordres.
"""
import datetime as dt
import json
import os

import pytest
from sqlalchemy import select

from keryx import alerte_wazuh, lecture_indexeur, wazuh_rattrapage
from keryx.api import create_app
from keryx.ids import utcnow
from keryx.models import RawAlert, Tenant

from .conftest import ingest, login

URL, COMPTE = os.environ.get("KERYX_TEST_WAZUH4"), os.environ.get("KERYX_TEST_WAZUH4_COMPTE")
ALERTES = os.environ.get("KERYX_TEST_WAZUH4_ALERTES")


def _ca() -> str | None:
    chemin = os.environ.get("KERYX_TEST_WAZUH4_CA")
    return open(chemin).read() if chemin else None


@pytest.mark.skipif(not (URL and COMPTE and ALERTES), reason="KERYX_TEST_WAZUH4, _COMPTE et _ALERTES non définis")
def test_rattrapage_reel_sans_doublon_dans_les_deux_ordres(settings, db, request, monkeypatch):
    settings.wazuh_allow_loopback = True
    settings.min_rule_level = int(os.environ.get("KERYX_TEST_WAZUH4_NIVEAU", "7"))
    settings.rattrapage_delai_s, settings.rattrapage_fenetre_s = 1, 86400
    if os.environ.get("KERYX_TEST_WAZUH4_CHAMP"):
        settings.wazuh_time_field = os.environ["KERYX_TEST_WAZUH4_CHAMP"]
    monkeypatch.setattr(lecture_indexeur, "PAGES", (7, 1))          # plusieurs pages : la reprise par search_after sert
    app = create_app(settings)
    world = request.getfixturevalue("world")
    ident, _, secret = COMPTE.partition(":")
    adm = login(app, db, "admin")
    r = adm.patch("/api/v1/admin/clients/ACME", json={
        "wazuh_indexer_url": URL, "wazuh_indexer_user": ident, "wazuh_indexer_password": secret,
        **({"wazuh_ca_pem": _ca()} if _ca() else {"wazuh_tls_verify": False}),
        "wazuh_indexer_source": os.environ.get("KERYX_TEST_WAZUH4_SOURCE") or None})
    assert r.status_code == 200, r.text
    tid = world["tenants"]["ACME"].id

    def passer():
        return wazuh_rattrapage.relever_client(app.state.SessionLocal, settings, app.state.box, tid)

    assert passer()["lus"] == 0                                     # premier passage : rien d'antérieur n'est relu
    db.rollback()
    t = db.get(Tenant, tid)
    t.rattrapage_depuis = t.rattrapage_curseur = utcnow() - dt.timedelta(hours=24)
    db.commit()
    # Ce que le manager envoie : les lignes d'alerts.json au-dessus du seuil, hors battement.
    envois = []
    for ligne in open(ALERTES, encoding="utf-8"):
        if ligne.strip():
            a = json.loads(ligne)
            if int(a["rule"]["level"]) >= settings.min_rule_level:
                envois.append(a)
    assert len(envois) >= 4, "trop peu d'alertes au-dessus du seuil dans le fichier"
    cles = [alerte_wazuh.cle_4(a) for a in envois]
    assert all(i and o for i, o in cles) and len(set(cles)) == len(cles)
    avant, apres = envois[0::2], envois[1::2]
    for a in avant:                                                 # la moitié arrive par l'envoi, avant la relecture
        assert ingest(app, world["keys"]["ACME"], a).status_code in (200, 201)
    bilan = passer()
    assert "erreur" not in bilan and bilan["rejetes"] == 0 and bilan["hors_source"] == 0, bilan
    assert bilan["lus"] == len(envois), bilan                       # l'indexeur rend les mêmes alertes que le fichier
    assert bilan["duplicate"] == len(avant) and bilan["rattrapees"] == len(apres), bilan
    for a in apres:                                                 # l'autre moitié arrive par l'envoi après coup
        r = ingest(app, world["keys"]["ACME"], a)
        assert r.status_code == 200 and r.json()["status"] == "duplicate", r.text
    encore = passer()
    assert encore["rattrapees"] == 0 and encore["duplicate"] == len(envois), encore
    db.rollback()
    db.expire_all()
    brutes = db.scalars(select(RawAlert)).all()
    assert sorted((b.wazuh_id, b.origine) for b in brutes) == sorted(cles)
    t = db.get(Tenant, tid)
    assert t.rattrapage_erreur is None and t.rattrapage_total == len(apres) and t.rattrapage_reprise is None
