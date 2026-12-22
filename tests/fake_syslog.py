"""Faux récepteur syslog local, pour les tests de l'export du journal d'audit. Aucun service externe.

Écoute en UDP sur la boucle locale (IPv4 ou IPv6), sur un port libre attribué par le système, et garde les
datagrammes reçus. Ce n'est PAS un manager Wazuh : il vérifie ce que Keryx émet (une entrée par datagramme,
RFC 5426 §3.1 ; taille ; contenu), pas la réception ni le décodage par un récepteur réel.
"""
from __future__ import annotations

import socket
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


def port_libre(famille: int = socket.AF_INET) -> int:
    """Port UDP libre de la boucle locale, sans récepteur : attribué par le système puis relâché."""
    with socket.socket(famille, socket.SOCK_DGRAM) as s:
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
