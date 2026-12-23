"""Faux récepteur syslog local, pour les tests de l'export du journal d'audit. Aucun service externe.

Écoute sur la boucle locale, sur un port libre attribué par le système, et garde les lignes reçues :
- RecepteurUdp : un datagramme par entrée (RFC 5426 §3.1), IPv4 ou IPv6 ;
- RecepteurFlux : TCP (RFC 6587, cadrage par compte d'octets ou par fin de ligne) ou TLS (RFC 5425, TLS 1.2 au
  minimum, certificat de test signé par une autorité privée). Il peut couper ses connexions ou s'arrêter puis
  reprendre sur le même port, pour simuler une panne.
Ce n'est PAS un manager Wazuh : il vérifie ce que Keryx émet (cadrage, taille, contenu, ordre), pas la réception ni
le décodage par un récepteur réel.
"""
from __future__ import annotations

import os
import socket
import ssl
import threading
import time


def ipv6_disponible() -> bool:
    """Vrai si la boucle locale IPv6 est utilisable sur cette machine."""
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


def port_libre(famille: int = socket.AF_INET, type_: int = socket.SOCK_DGRAM) -> int:
    """Port libre de la boucle locale (UDP par défaut), sans récepteur : attribué par le système puis relâché."""
    with socket.socket(famille, type_) as s:
        s.bind(("::1" if famille == socket.AF_INET6 else "127.0.0.1", 0))
        return s.getsockname()[1]


class RecepteurUdp:
    """Récepteur UDP sur la boucle locale. `port=0` : port libre attribué par le système."""

    def __init__(self, famille: int = socket.AF_INET, port: int = 0) -> None:
        self.hote = "::1" if famille == socket.AF_INET6 else "127.0.0.1"
        self._prise = socket.socket(famille, socket.SOCK_DGRAM)
        self._prise.bind((self.hote, port))
        self._prise.settimeout(0.1)
        self.port = self._prise.getsockname()[1]
        self.datagrammes: list[bytes] = []
        self._verrou = threading.Lock()
        self._arret = threading.Event()
        self._fil = threading.Thread(target=self._ecouter, name="faux-syslog", daemon=True)
        self._fil.start()

    def _ecouter(self) -> None:
        while not self._arret.is_set():
            try:
                donnees, _ = self._prise.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                return
            with self._verrou:
                self.datagrammes.append(donnees)

    def lignes(self) -> list[str]:
        with self._verrou:
            return [d.decode("utf-8") for d in self.datagrammes]

    def attendre(self, condition, delai: float = 3.0) -> list[str]:
        """Attend qu'une ligne reçue satisfasse `condition` ; renvoie les lignes reçues (échec du test sinon)."""
        fin = time.monotonic() + delai
        while time.monotonic() < fin:
            lignes = self.lignes()
            if any(condition(ligne) for ligne in lignes):
                return lignes
            time.sleep(0.01)
        raise AssertionError(f"rien de tel reçu en {delai} s ({len(self.lignes())} ligne(s) reçue(s))")

    def fermer(self) -> None:
        self._arret.set()
        self._fil.join(timeout=2)
        self._prise.close()

    def __enter__(self) -> "RecepteurUdp":
        return self

    def __exit__(self, *exc) -> None:
        self.fermer()


class RecepteurFlux:
    """Récepteur TCP ou TLS sur la boucle locale.

    `tls` : dossier où créer l'autorité et le certificat de test (certificat valable pour 127.0.0.1 et localhost) ;
    l'autorité à donner au client est `self.ca`. `cadrage` : « octets » (« LONGUEUR ESPACE MESSAGE », RFC 6587
    §3.4.1 et RFC 5425 §4.3) ou « lf » (RFC 6587 §3.4.2). Un cadre mal formé est gardé dans `self.erreurs`."""

    def __init__(self, tls: str | None = None, cadrage: str = "octets", hote: str = "127.0.0.1", port: int = 0) -> None:
        self.hote, self.cadrage = hote, cadrage
        self.ca: str | None = None
        self._contexte: ssl.SSLContext | None = None
        if tls is not None:
            from .fake_indexer import make_pki
            dossier = str(tls)
            if not os.path.isfile(os.path.join(dossier, "server.pem")):
                make_pki(dossier)
            self._contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._contexte.minimum_version = ssl.TLSVersion.TLSv1_2     # même plancher que le client (RFC 5425 §4.2)
            self._contexte.load_cert_chain(os.path.join(dossier, "server.pem"), os.path.join(dossier, "server.key"))
            self.ca = os.path.join(dossier, "ca.pem")
        self.messages: list[bytes] = []
        self.erreurs: list[str] = []
        self.connexions = 0                       # connexions acceptées (poignée de main TLS réussie comprise)
        self.versions: list[str] = []             # version TLS négociée de chaque connexion
        self._verrou = threading.Lock()
        self._ouvertes: list[socket.socket] = []
        self._arret = threading.Event()
        self._ecoute = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ecoute.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._ecoute.bind((hote, port))
        self._ecoute.listen(8)
        self._ecoute.settimeout(0.1)
        self.port = self._ecoute.getsockname()[1]
        self._fil = threading.Thread(target=self._accepter, name="faux-syslog-flux", daemon=True)
        self._fil.start()

    def _accepter(self) -> None:
        while not self._arret.is_set():
            try:
                prise, _ = self._ecoute.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._servir, args=(prise,), name="faux-syslog-connexion", daemon=True).start()

    def _servir(self, prise: socket.socket) -> None:
        try:
            prise.settimeout(5)
            if self._contexte is not None:
                prise = self._contexte.wrap_socket(prise, server_side=True)
                with self._verrou:
                    self.versions.append(prise.version() or "")
            prise.settimeout(0.1)
        except OSError as exc:                    # poignée de main refusée par le client (certificat non admis)
            with self._verrou:
                self.erreurs.append(f"poignée de main : {exc}")
            prise.close()
            return
        with self._verrou:
            self.connexions += 1
            self._ouvertes.append(prise)
        tampon = b""
        try:
            while not self._arret.is_set():
                try:
                    recu = prise.recv(65536)
                except TimeoutError:
                    continue
                if not recu:
                    return
                tampon = self._decouper(tampon + recu)
        except OSError:
            return
        finally:
            with self._verrou:
                if prise in self._ouvertes:
                    self._ouvertes.remove(prise)
            try:
                prise.close()
            except OSError:
                pass

    def _decouper(self, tampon: bytes) -> bytes:
        while tampon:
            if self.cadrage == "lf":
                fin = tampon.find(b"\n")
                if fin < 0:
                    return tampon
                message, tampon = tampon[:fin], tampon[fin + 1:]
            else:
                espace = tampon.find(b" ")
                if espace < 0:
                    if len(tampon) > 10 or not tampon.isdigit():
                        self._erreur(tampon)
                        return b""
                    return tampon
                if not tampon[:espace].isdigit():
                    self._erreur(tampon)
                    return b""
                longueur = int(tampon[:espace])
                if len(tampon) < espace + 1 + longueur:
                    return tampon
                message, tampon = tampon[espace + 1:espace + 1 + longueur], tampon[espace + 1 + longueur:]
            with self._verrou:
                self.messages.append(message)
        return tampon

    def _erreur(self, tampon: bytes) -> None:
        with self._verrou:
            self.erreurs.append(f"cadre mal formé : {tampon[:40]!r}")

    def lignes(self) -> list[str]:
        with self._verrou:
            return [m.decode("utf-8") for m in self.messages]

    def attendre(self, condition, delai: float = 3.0) -> list[str]:
        """Attend qu'une ligne reçue satisfasse `condition` ; renvoie les lignes reçues (échec du test sinon)."""
        fin = time.monotonic() + delai
        while time.monotonic() < fin:
            lignes = self.lignes()
            if any(condition(ligne) for ligne in lignes):
                return lignes
            time.sleep(0.01)
        raise AssertionError(f"rien de tel reçu en {delai} s ({len(self.lignes())} ligne(s) reçue(s))")

    def couper(self) -> None:
        """Ferme les connexions ouvertes, sans arrêter l'écoute (redémarrage du récepteur, coupure du réseau)."""
        with self._verrou:
            ouvertes, self._ouvertes = self._ouvertes, []
        for prise in ouvertes:
            try:
                prise.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                prise.close()
            except OSError:
                pass

    def fermer(self) -> None:
        self._arret.set()
        self._fil.join(timeout=2)
        self._ecoute.close()
        self.couper()

    def __enter__(self) -> "RecepteurFlux":
        return self

    def __exit__(self, *exc) -> None:
        self.fermer()
