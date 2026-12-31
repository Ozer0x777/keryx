"""Limitation de débit [RFC 6585 : 429] : fenêtre glissante par clé, en mémoire ou en base.

L'application choisit l'une ou l'autre à sa construction (fonction limiter de keryx/api.py) : en base dès que
plusieurs processus doivent partager la même limite (PostgreSQL), en mémoire sinon.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import timedelta

from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session as DbSession

from .ids import utcnow
from .models import RateHit


VERROU_DEBIT = 0x6B7278      # classe des verrous consultatifs des limites de débit (PostgreSQL)


class RateLimiter:
    """Fenêtre glissante en mémoire, par clé. Suffisant pour un processus ; à mutualiser
    (Redis ou base) si plusieurs workers sont lancés."""

    def __init__(self, limit: int, window_s: int):
        self.limit, self.window = limit, window_s
        self.hits: dict[str, deque] = defaultdict(deque)

    def _file(self, key: str, now: float) -> deque:
        if len(self.hits) > 5000:  # purge des clés expirées (identifiants choisis par l'appelant)
            for k in [k for k, v in self.hits.items() if not v or now - v[-1] > self.window]:
                del self.hits[k]
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def allow(self, key: str, db: DbSession | None = None, limit: int | None = None) -> bool:
        """`db` : ignoré (même signature que DbRateLimiter). `limit` : limite propre à cette clé."""
        now = time.monotonic()
        q = self._file(key, now)
        if len(q) >= (self.limit if limit is None else limit):
            return False
        q.append(now)
        return True

    # Compte des seuls échecs : l'appelant lit le compte avant d'agir (`compte`, `atteint`) et n'inscrit un passage
    # qu'après un échec (`noter`). Un essai réussi ne consomme rien.
    def compte(self, key: str, db: DbSession | None = None) -> int:
        n = len(self._file(key, time.monotonic()))
        if not n:
            self.hits.pop(key, None)        # une simple lecture ne garde pas de clé vide
        return n

    def atteint(self, key: str, db: DbSession | None = None) -> bool:
        return self.compte(key) >= self.limit

    def noter(self, key: str, db: DbSession | None = None) -> None:
        now = time.monotonic()
        self._file(key, now).append(now)


class DbRateLimiter:
    """Même contrat que RateLimiter, mais le compte vit en base : plusieurs processus partagent la même limite.
    Sous PostgreSQL, le compte et l'inscription d'un passage se font sous un verrou consultatif propre à la clé :
    des requêtes simultanées ne dépassent pas la limite. SQLite sérialise déjà les écritures.

    Les routes passent la session de la requête (`db`) : le compte est écrit et validé dans cette session. Sur SQLite,
    elle tient déjà le verrou d'écriture dès sa première lecture (BEGIN IMMEDIATE) ; une seconde session attendrait ce
    verrou 15 s puis échouerait (erreur 500). Sans `db`, le limiteur ouvre sa propre session : à n'utiliser que si
    l'appelant n'a aucune transaction en cours."""

    def __init__(self, session_factory, name: str, limit: int, window_s: int):
        self.sf, self.name, self.limit, self.window = session_factory, name, limit, window_s
        self.calls = 0

    def _compte(self, db: DbSession, k: str, now) -> int:
        """Sous le verrou de la clé : retire les passages sortis de la fenêtre, rend le nombre de ceux qui restent."""
        if db.get_bind().dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(:classe, hashtext(:k))"), {"classe": VERROU_DEBIT, "k": k})
        db.execute(delete(RateHit).where(RateHit.key == k, RateHit.ts < now - timedelta(seconds=self.window)))
        return db.scalar(select(func.count()).select_from(RateHit).where(RateHit.key == k)) or 0

    def compte(self, key: str, db: DbSession | None = None) -> int:
        """Passages comptés pour cette clé dans la fenêtre, sans en inscrire."""
        own = db is None
        if own:
            db = self.sf()
        try:
            n = self._compte(db, f"{self.name}:{key}"[:200], utcnow())
            db.commit()
            return n
        finally:
            if own:
                db.close()

    def atteint(self, key: str, db: DbSession | None = None) -> bool:
        return self.compte(key, db) >= self.limit

    def noter(self, key: str, db: DbSession | None = None) -> None:
        """Inscrit un passage sans condition (échec constaté par l'appelant), validé tout de suite."""
        own = db is None
        if own:
            db = self.sf()
        try:
            db.add(RateHit(key=f"{self.name}:{key}"[:200], ts=utcnow()))
            db.commit()
        finally:
            if own:
                db.close()

    def allow(self, key: str, db: DbSession | None = None, limit: int | None = None) -> bool:
        k = f"{self.name}:{key}"[:200]
        now = utcnow()
        own = db is None
        if own:
            db = self.sf()
        try:
            n = self._compte(db, k, now)
            ok = n < (self.limit if limit is None else limit)
            if ok:
                db.add(RateHit(key=k, ts=now))
            self.calls += 1
            if self.calls % 500 == 0:  # ménage global : plus rien de plus vieux qu'une heure
                db.execute(delete(RateHit).where(RateHit.ts < now - timedelta(hours=1)))
            db.commit()  # validé tout de suite : le passage compte même si la requête échoue ensuite
            return ok
        finally:
            if own:
                db.close()
