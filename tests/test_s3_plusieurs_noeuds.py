"""Stockage objet à plusieurs adresses (ADR-0048, constat A16, section 24) : la perte d'un nœud ne coupe pas l'accès aux
pièces. Nœuds simulés ; l'essai sur trois vrais nœuds Garage est décrit dans docs/deploiement-stockage-garage.md.
[PDIS IV.5.1.e]"""
import http.server
import threading
import time

import pytest

from keryx import s3store
from keryx.s3store import S3Store, StorageError

from .conftest import SECRET_KEY


class Noeud:
    """Un nœud : partage ses objets avec les autres, peut répondre une erreur ou se figer."""

    def __init__(self, objets: dict):
        self.recues, self.statut, self.fige = [], None, threading.Event()
        self.fige.set()
        noeud = self

        class Gestion(http.server.BaseHTTPRequestHandler):
            def _repondre(self):
                corps = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                noeud.recues.append((self.command, self.headers["Host"], self.headers["Authorization"]))
                noeud.fige.wait(20)
                statut, rendu = noeud.statut or 200, b""
                if noeud.statut is None and self.command == "PUT":
                    objets[self.path] = corps
                elif noeud.statut is None and self.command == "GET":
                    statut, rendu = (200, objets[self.path]) if self.path in objets else (404, b"")
                try:
                    self.send_response(statut)
                    self.send_header("Content-Length", str(len(rendu)))
                    self.end_headers()
                    self.wfile.write(rendu)
                except OSError:
                    pass
            do_GET = do_PUT = do_HEAD = do_DELETE = _repondre

            def log_message(self, *a):
                pass
        self.serveur = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gestion)
        self.url = f"http://127.0.0.1:{self.serveur.server_port}"
        threading.Thread(target=self.serveur.serve_forever, daemon=True).start()

    def arreter(self):
        self.fige.set()
        self.serveur.shutdown()
        self.serveur.server_close()


@pytest.fixture
def noeuds():
    objets: dict = {}
    trois = [Noeud(objets) for _ in range(3)]
    yield trois
    for n in trois:
        n.arreter()


def _magasin(noeuds) -> S3Store:
    return S3Store(" , ".join(n.url + "/" for n in noeuds), "seau", "AK", "secret", "garage", SECRET_KEY, allow_http=True)


def test_noeud_arrete_le_suivant_sert_et_reste_choisi(noeuds):
    s = _magasin(noeuds)
    s.put("a/un", b"contenu")
    assert [len(n.recues) for n in noeuds] == [1, 0, 0]                 # une seule adresse sert en temps normal
    noeuds[0].arreter()
    assert s.get("a/un") == b"contenu"
    s.put("a/deux", b"autre")
    assert s.get("a/deux") == b"autre" and len(noeuds[1].recues) == 3 and noeuds[2].recues == []
    # La signature vaut pour l'adresse réellement appelée.
    assert {h for _, h, _ in noeuds[1].recues} == {noeuds[1].url.removeprefix("http://")}


@pytest.mark.parametrize("statut", s3store.NOEUD_EN_DEFAUT)
def test_noeud_en_erreur_interne_le_suivant_est_essaye(noeuds, statut):
    noeuds[0].statut = statut
    s = _magasin(noeuds)
    s.put("a/un", b"contenu")
    assert s.get("a/un") == b"contenu" and len(noeuds[1].recues) == 2


def test_refus_ou_absence_n_est_pas_redemande_ailleurs(noeuds):
    s = _magasin(noeuds)
    with pytest.raises(FileNotFoundError):
        s.get("a/absent")
    noeuds[0].statut = 403
    with pytest.raises(StorageError, match="403"):
        s.get("a/absent")
    assert noeuds[1].recues == noeuds[2].recues == []


def test_noeud_fige_l_attente_est_bornee(noeuds, monkeypatch):
    monkeypatch.setattr(s3store, "DELAI_AVANT_SUIVANT_S", 0.5)
    s = _magasin(noeuds)
    s.put("a/un", b"contenu")
    noeuds[0].fige.clear()
    debut = time.monotonic()
    assert s.get("a/un") == b"contenu" and time.monotonic() - debut < 5


def test_tous_les_noeuds_perdus(noeuds):
    s = _magasin(noeuds)
    for n in noeuds:
        n.statut = 503
    with pytest.raises(StorageError, match="503"):
        s.get("a/un")
    for n in noeuds:
        n.arreter()
    with pytest.raises(StorageError, match="injoignable"):
        s.get("a/un")
    assert s.ping() is False


def test_https_exige_pour_chaque_adresse():
    with pytest.raises(StorageError, match="HTTPS"):
        S3Store("https://g1.test,http://g2.test", "b", "AK", "S", "garage", SECRET_KEY)
    with pytest.raises(StorageError):
        S3Store(" , ", "b", "AK", "S", "garage", SECRET_KEY)
