"""Relais TCP de l'interface de synchronisation d'un portail (kit Docker, docs/deploiement-portail.md).

Sur un portail, le conteneur de Keryx n'est que sur des réseaux Docker internes : il n'a aucune route vers
l'extérieur (PDIS IV.3.10). Or Docker ne publie un port que depuis un réseau non interne. Ce relais est le seul
conteneur placé sur ce réseau-là : il écoute le port publié et recopie les octets, dans les deux sens, vers
l'interface de synchronisation de Keryx, sur un réseau interne qu'ils partagent.

Il ne déchiffre rien : le TLS mutuel est établi de bout en bout entre la console et Keryx, qui seul détient le
certificat et la clé du portail. Il ne détient aucun secret, ne monte aucun volume, ne joint ni la base ni les pièces,
et ne sait ouvrir de connexion que vers la cible donnée au démarrage. Bibliothèque standard seulement.

Lancement : python -m keryx.relais   (KERYX_RELAIS_CIBLE=keryx:8443, KERYX_RELAIS_PORT=8443, KERYX_RELAIS_ECOUTE=0.0.0.0)
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import signal
import sys

log = logging.getLogger("keryx.relais")

MAX_CONNEXIONS = 64            # connexions relayées en même temps ; au-delà, la connexion est fermée aussitôt
TAMPON = 64 * 1024             # octets lus à la fois ; l'écriture attend que le destinataire suive (drain)
DELAI_PREMIER_OCTET_S = 10     # la cible n'est jointe qu'au premier octet reçu : un balayage de ports ne l'atteint pas
DELAI_CONNEXION_S = 5
DELAI_INACTIVITE_S = 120       # sans octet dans aucun sens : connexion fermée (la console attend 60 s au plus)

_HOTE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def lire_cible(valeur: str) -> tuple[str, int]:
    """« hôte:port » de la cible. Lève ValueError si la valeur n'a pas cette forme."""
    hote, sep, port = (valeur or "").strip().rpartition(":")
    if not sep or not _HOTE.match(hote) or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("cible du relais attendue sous la forme hôte:port")
    return hote, int(port)


class Relais:
    """Relais d'un port d'écoute vers une seule cible."""

    def __init__(self, hote: str, port: int, max_connexions: int = MAX_CONNEXIONS,
                 inactivite_s: float = DELAI_INACTIVITE_S, premier_octet_s: float = DELAI_PREMIER_OCTET_S):
        self.hote, self.port = hote, port
        self.max_connexions, self.inactivite_s, self.premier_octet_s = max_connexions, inactivite_s, premier_octet_s
        self.en_cours = 0
        self.refusees = 0

    async def demarrer(self, ecoute: str, port: int) -> asyncio.Server:
        return await asyncio.start_server(self._servir, ecoute, port, limit=TAMPON, backlog=32)

    async def _servir(self, lecteur: asyncio.StreamReader, ecrivain: asyncio.StreamWriter) -> None:
        if self.en_cours >= self.max_connexions:
            self.refusees += 1
            if self.refusees == 1 or self.refusees % 100 == 0:
                log.warning("Connexions simultanées au maximum (%d) : %d refusée(s).", self.max_connexions, self.refusees)
            await _fermer(ecrivain)
            return
        self.en_cours += 1
        aval = None
        try:
            # Rien n'est ouvert vers la cible tant que l'appelant n'a rien envoyé.
            premier = await asyncio.wait_for(lecteur.read(TAMPON), self.premier_octet_s)
            if not premier:
                return
            lecteur_aval, aval = await asyncio.wait_for(
                asyncio.open_connection(self.hote, self.port, limit=TAMPON), DELAI_CONNEXION_S)
            aval.write(premier)
            await aval.drain()
            activite = [asyncio.get_running_loop().time()]
            copies = [asyncio.ensure_future(_copier(lecteur, aval, activite)),
                      asyncio.ensure_future(_copier(lecteur_aval, ecrivain, activite))]
            try:
                await self._surveiller(copies, activite)
            finally:
                for c in copies:
                    c.cancel()
                await asyncio.gather(*copies, return_exceptions=True)
        except (TimeoutError, asyncio.TimeoutError):
            pass
        except OSError as exc:
            log.warning("Cible %s:%d : %s.", self.hote, self.port, type(exc).__name__)
        finally:
            self.en_cours -= 1
            await _fermer(ecrivain)
            if aval is not None:
                await _fermer(aval)

    async def _surveiller(self, copies: list, activite: list) -> None:
        """Rend la main quand les deux sens sont finis, ou quand plus rien ne passe depuis inactivite_s."""
        boucle = asyncio.get_running_loop()
        en_attente = set(copies)
        while en_attente:
            reste = activite[0] + self.inactivite_s - boucle.time()
            if reste <= 0:
                return
            finies, en_attente = await asyncio.wait(en_attente, timeout=reste, return_when=asyncio.FIRST_COMPLETED)
            if any(c.exception() is not None for c in finies if not c.cancelled()):
                return


async def _copier(lecteur: asyncio.StreamReader, ecrivain: asyncio.StreamWriter, activite: list) -> None:
    boucle = asyncio.get_running_loop()
    while True:
        donnees = await lecteur.read(TAMPON)
        if not donnees:
            break
        activite[0] = boucle.time()
        ecrivain.write(donnees)
        await ecrivain.drain()
        activite[0] = boucle.time()
    # Fin de l'envoi dans ce sens : l'autre sens peut encore finir (fermeture propre du TLS).
    if ecrivain.can_write_eof():
        with contextlib.suppress(OSError):
            ecrivain.write_eof()


async def _fermer(ecrivain: asyncio.StreamWriter) -> None:
    with contextlib.suppress(Exception):
        ecrivain.close()
        await asyncio.wait_for(ecrivain.wait_closed(), 2)


async def _tourner(ecoute: str, port: int, cible: tuple[str, int]) -> None:  # pragma: no cover - boucle du processus
    relais = Relais(*cible)
    serveur = await relais.demarrer(ecoute, port)
    arret = asyncio.Event()
    boucle = asyncio.get_running_loop()
    for s in (signal.SIGTERM, signal.SIGINT):
        boucle.add_signal_handler(s, arret.set)
    log.info("Relais de synchronisation : %s:%d vers %s:%d.", ecoute, port, *cible)
    async with serveur:
        await arret.wait()
    log.info("Relais de synchronisation arrêté.")


def main() -> int:  # pragma: no cover - lancement du processus
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s", stream=sys.stdout)
    try:
        cible = lire_cible(os.environ.get("KERYX_RELAIS_CIBLE", "keryx:8443"))
        port = int(os.environ.get("KERYX_RELAIS_PORT", "8443"))
    except ValueError as exc:
        print(f"Relais de synchronisation : {exc}.", file=sys.stderr)
        return 2
    asyncio.run(_tourner(os.environ.get("KERYX_RELAIS_ECOUTE", "0.0.0.0"), port, cible))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
