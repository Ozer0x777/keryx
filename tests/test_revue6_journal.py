"""Correctifs de la revue de la 0.19.0 : journal d'audit, son export syslog et son contrôle automatique.

M2 : un portail ne peut plus forger une ligne du flux syslog ; M3 : le rôle applicatif ne modifie ni ne supprime le
journal, et un socle écrit en base sans entrée scellée de reprise est ignoré ; M4 : après une coupure, l'export
repart du curseur confirmé ; F9 : une reprise n'est plus annulée par un passage du contrôle en cours.
[PDIS IV.3.9.c ; OWASP ASVS 5.0.0 16.4.1, 16.4.2 ; RFC 5424 §6]
"""
import base64
import dataclasses
import hashlib
import hmac

from keryx import audit, export_audit, synchro
from keryx.models import AuditPortail, Portail

from .fake_syslog import RecepteurFlux

PARAMS = (("origine", "portail:ACME:1"), ("verifie", "non"))
FAUSSE = ('<110>1 2026-12-23T09:00:00.000Z console keryx - AUDIT [keryx@32473 seq="424242" actor="admin" '
          'action="client.destruction" object="DELTA" hash="' + "ab" * 32 + '"] {"details_sha256":"' + "cd" * 32 + '"}')


# ---------------------------------------------------------------------------------------------- M2
class _Reponse:
    def __init__(self, items):
        self._items = items

    def raise_for_status(self):
        pass

    def json(self):
        return {"items": self._items}


class _Http:
    def __init__(self, items):
        self.items = items

    def get(self, chemin, params=None, extensions=None):
        return _Reponse(self.items)


def _entree_scellee(cle: bytes, seq: int, prev: str, ts: str, actor="client_acme", action="auth.login_success") -> dict:
    payload = audit._payload(seq, ts, actor, action, None, None, None, {})
    sceau = hmac.new(cle, (prev + audit._canonical(payload)).encode("utf-8"), hashlib.sha256).hexdigest()
    return {"seq": seq, "ts": ts, "actor": actor, "action": action, "object_type": None, "object_id": None,
            "tenant_id": None, "details": {}, "prev_hash": prev, "hash": sceau}


class _Entree:
    """Entrée telle que la lit _ligne_syslog."""
    def __init__(self, **champs):
        self.__dict__.update(dict(seq=7, actor="client_acme", action="auth.login_failed", object_type=None,
                                  object_id=None, details={}, hash="0" * 64, verifie=False), **champs)


def _portail(app, db, world, cle: bytes | None) -> Portail:
    p = Portail(tenant_id=world["tenants"]["ACME"].id, url="https://10.30.0.11:8443",
                adresse="https://acme.portail.exemple.fr")
    db.add(p)
    db.flush()
    if cle is not None:
        p.cle_audit = app.state.box.encrypt(base64.b64encode(cle).decode(), f"portail_audit:{p.id}")
    db.commit()
    return p


def test_m2_entree_de_portail_a_date_forgee_refusee_au_rapatriement(app, db, world):
    """Le portail détient sa clé de scellement : une date qui porte des retours à la ligne est bien scellée. Elle
    est refusée quand même, et le journal de ce portail est marqué rompu."""
    cle = b"k" * 32
    p = _portail(app, db, world, cle)
    ts = "2026-12-23T09:00:00.000Z x x - - -\n" + FAUSSE + "\n<110>1 2026-12-23T09:00:01.000Z"
    n = synchro.rapatrier_audit(app.state.SessionLocal, app.state.box,
                                _Http([_entree_scellee(cle, 1, audit.GENESIS, ts)]), {}, p.id)
    db.expire_all()
    assert n == 0 and db.query(AuditPortail).count() == 0
    assert db.get(Portail, p.id).audit_rompu_seq == 1
    db.rollback()
    # Une entrée bien formée du même portail est toujours acceptée.
    bonne = _entree_scellee(cle, 1, audit.GENESIS, "2026-12-23T09:00:00.000Z")
    assert audit.verifier_sceau(cle, bonne) is True
    assert audit.verifier_sceau(cle, {**bonne, "hash": bonne["hash"].upper()}) is False


def test_m2_ligne_syslog_date_et_sceau_neutralises():
    """Dans les bornes des colonnes de PostgreSQL (32 et 64 caractères) : la date ne coupe plus la ligne, le sceau
    ne ferme plus le bloc structuré avant les paramètres « origine » et « verifie »."""
    texte, _ = audit._ligne_syslog(_Entree(ts="2026-12-23T09:00:00Z\n<110>1 x"), "console", "keryx", 2048, True, PARAMS)
    assert "\n" not in texte and texte.startswith("<110>1 - console keryx - AUDIT [keryx@32473 ")
    sceau = 'aa"] {"details_sha256":"00"} [x@1 y="'
    texte, _ = audit._ligne_syslog(_Entree(ts="2026-12-23T09:00:00.000Z", hash=sceau), "console", "keryx", 2048, True, PARAMS)
    fin = texte.index('"] ')                    # premier guillemet non échappé suivi de la fin du bloc
    bloc = texte[texte.index("[keryx@32473"):fin + 2]
    assert 'origine="portail:ACME:1"' in bloc and 'verifie="non"' in bloc
    assert '\\"\\] {' in bloc                 # guillemet et crochet du faux sceau échappés
    # Une entrée ordinaire sort à l'identique.
    texte, _ = audit._ligne_syslog(_Entree(ts="2026-12-23T09:00:00.000Z"), "console", "keryx", 2048, True, ())
    assert texte.startswith('<110>1 2026-12-23T09:00:00.000Z console keryx - AUDIT [') and 'hash="' + "0" * 64 + '"]' in texte


def test_m2_portail_sans_cle_aucune_ligne_forgee_dans_le_flux(app, db, world, settings):
    """Portail sans clé de scellement déclarée (entrées non vérifiées) : ce qu'il renvoie est copié, puis exporté
    sur une seule ligne, avec son origine."""
    p = _portail(app, db, world, None)
    ts = "2026-12-23T09:00:00Z\n<110>1 x"
    entree = _entree_scellee(b"x" * 32, 1, audit.GENESIS, ts)
    assert synchro.rapatrier_audit(app.state.SessionLocal, app.state.box, _Http([entree]), {}, p.id) == 1
    with RecepteurFlux(cadrage="lf") as r:
        ex = export_audit.Exportateur(dataclasses.replace(settings, syslog_host=r.hote, syslog_port=r.port,
                                                          syslog_transport="tcp", syslog_cadrage="lf", syslog_poll_s=0),
                                      app.state.SessionLocal)
        try:
            assert ex.cycle() is True
            lignes = r.attendre(lambda x: 'origine="portail:ACME:1"' in x, delai=5)
        finally:
            ex.arreter()
    assert all(x.startswith("<110>1 ") and "AUDIT [keryx@32473 " in x for x in lignes), lignes
    assert [x for x in lignes if 'origine="portail:ACME:1"' in x][0].startswith("<110>1 - ")
