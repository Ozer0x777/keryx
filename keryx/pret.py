"""Sonde de disponibilité `/readyz` (ADR-0048, lot 2, constat A3) : la base répond-elle, et son schéma est-il celui
que ce code attend ?

`/healthz` dit que le processus vit ; `/readyz` dit qu'il peut servir. La route est publique, comme `/healthz` : elle
ne rend qu'un état, jamais la cause (le message du pilote peut nommer un hôte ou un rôle), qui va au journal du
serveur. Pour qu'elle ne serve pas à charger la base ni à retenir des fils du serveur :

- le résultat est gardé `CACHE_S` secondes : au plus un contrôle par processus dans cet intervalle, quel que soit le
  nombre de requêtes ;
- un seul contrôle tourne à la fois, dans un fil à lui ; les requêtes arrivées entre-temps attendent son résultat
  sans tenir de fil, `DELAI_S` secondes au plus, puis répondent « indisponible ».
[PDIS IV.5.1.e : taux de disponibilité des dispositifs ; OWASP ASVS 5.0.0 16.5.2, repris de l'ADR-0048 section 2]"""
from __future__ import annotations

import asyncio
import functools
import logging
import threading
import time
from pathlib import Path

log = logging.getLogger("keryx")

DELAI_S = 3.0      # attente maximale d'une réponse de la base, par requête
CACHE_S = 2.0      # durée de validité d'un résultat


@functools.lru_cache(maxsize=1)
def niveau_attendu() -> str | None:
    """Révision du schéma que ce code attend : la tête des migrations livrées avec lui. None quand le dossier des
    migrations n'accompagne pas le code (le niveau n'est alors pas contrôlé)."""
    dossier = Path(__file__).resolve().parent.parent / "migrations"
    if not (dossier / "env.py").is_file():
        return None
    from alembic.script import ScriptDirectory
    return ScriptDirectory(str(dossier)).get_current_head()


class SondeBase:
    def __init__(self, engine, schema: bool = True, delai_s: float = DELAI_S, cache_s: float = CACHE_S):
        # schema : contrôler aussi le niveau du schéma (faux quand il est créé d'après les modèles, dans les tests).
        self.engine, self.schema, self.delai_s, self.cache_s = engine, schema, delai_s, cache_s
        self._verrou = threading.Lock()
        self._etat: bool | None = None
        self._quand = 0.0
        self._en_cours = False
        self._attente: list = []

    def interroger(self) -> bool:
        """Un contrôle, sans cache : une requête courte. Lève l'erreur de la base si elle ne répond pas."""
        attendu = niveau_attendu() if self.schema else None
        with self.engine.connect() as connexion:
            try:
                if attendu is None:
                    connexion.exec_driver_sql("SELECT 1")
                    return True
                niveau = connexion.exec_driver_sql("SELECT version_num FROM alembic_version").scalar()
            finally:
                connexion.rollback()
        if niveau != attendu:
            raise RuntimeError(f"schéma au niveau {niveau}, attendu {attendu}")
        return True

    def _controler(self) -> None:
        try:
            etat = self.interroger()
            cause = ""
        except Exception as exc:  # noqa: BLE001 - toute panne de la base donne « indisponible »
            etat = False
            cause = str(exc) if isinstance(exc, RuntimeError) else type(getattr(exc, "orig", None) or exc).__name__
        with self._verrou:
            avant, self._etat, self._quand, self._en_cours = self._etat, etat, time.monotonic(), False
            attente, self._attente = self._attente, []
        if etat is False and avant is not False:
            log.warning("/readyz : indisponible (%s)", cause)
        elif etat and avant is False:
            log.info("/readyz : de nouveau prêt")
        for rendre in attente:
            rendre(etat)

    async def prete(self) -> bool:
        boucle = asyncio.get_running_loop()
        futur = boucle.create_future()

        def rendre(etat: bool) -> None:
            def poser() -> None:
                if not futur.done():
                    futur.set_result(etat)
            try:
                boucle.call_soon_threadsafe(poser)
            except RuntimeError:        # boucle fermée : la requête est déjà partie
                pass

        with self._verrou:
            if self._etat is not None and time.monotonic() - self._quand < self.cache_s:
                return self._etat
            self._attente.append(rendre)
            if not self._en_cours:
                self._en_cours = True
                threading.Thread(target=self._controler, name="keryx-readyz", daemon=True).start()
        try:
            return await asyncio.wait_for(futur, self.delai_s)
        except TimeoutError:
            return False
