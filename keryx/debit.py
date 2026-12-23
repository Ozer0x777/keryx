"""Limitation de débit [RFC 6585 : 429] : fenêtre glissante par clé, en mémoire ou en base.

L'application choisit l'une ou l'autre à sa construction (fonction limiter de keryx/api.py) : en base dès que
plusieurs processus doivent partager la même limite (PostgreSQL), en mémoire sinon.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session as DbSession

from .ids import utcnow
from .models import RateHit


class RateLimiter:
    """Fenêtre glissante en mémoire, par clé. Suffisant pour un processus ; à mutualiser
    (Redis ou base) si plusieurs workers sont lancés."""

    def __init__(self, limit: int, window_s: int):
        self.limit, self.window = limit, window_s
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str, db: DbSession | None = None) -> bool:  # db : ignoré (même signature que DbRateLimiter)
        now = time.monotonic()
        if len(self.hits) > 5000:  # purge des clés expirées (identifiants choisis par l'appelant)
            for k in [k for k, v in self.hits.items() if not v or now - v[-1] > self.window]:
                del self.hits[k]
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


class DbRateLimiter:
    """Même contrat que RateLimiter, mais le compte vit en base : plusieurs processus partagent la même limite.
    Approximatif sous forte concurrence (deux requêtes simultanées peuvent dépasser la limite d'une unité).

    Les routes passent la session de la requête (`db`) : le compte est écrit et validé dans cette session. Sur SQLite,
    elle tient déjà le verrou d'écriture dès sa première lecture (BEGIN IMMEDIATE) ; une seconde session attendrait ce
    verrou 15 s puis échouerait (erreur 500). Sans `db`, le limiteur ouvre sa propre session : à n'utiliser que si
    l'appelant n'a aucune transaction en cours."""

    def __init__(self, session_factory, name: str, limit: int, window_s: int):
        self.sf, self.name, self.limit, self.window = session_factory, name, limit, window_s
        self.calls = 0

    def allow(self, key: str, db: DbSession | None = None) -> bool:
        k = f"{self.name}:{key}"[:200]
        now = utcnow()
        own = db is None
        if own:
            db = self.sf()
        try:
            db.execute(delete(RateHit).where(RateHit.key == k, RateHit.ts < now - timedelta(seconds=self.window)))
            n = db.scalar(select(func.count()).select_from(RateHit).where(RateHit.key == k)) or 0
            ok = n < self.limit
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
