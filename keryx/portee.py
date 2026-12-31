"""Portée de session et filtre de l'ORM : seconde barrière du cloisonnement par client (ADR-0044).

Chaque session SQLAlchemy annonce, dans `session.info`, pour qui elle travaille :

- un compte de l'équipe ou un compte client : les clients auxquels il est affecté ;
- le rôle Admin : tous les clients pour les tables qu'il administre (`ADMIN_TOUS_CLIENTS`), aucun pour le contenu
  des tickets, qu'il ne lit pas (PDIS IV.3.9.d à h) ;
- le système : une tâche de fond, une commande en ligne, l'ingestion, la synchronisation, qui l'annoncent avec un
  motif. Aucun filtre.

Un écouteur `do_orm_execute` ajoute alors à toute requête de l'ORM (lecture, comptage, chargement d'une relation,
UPDATE et DELETE en masse) la condition « client dans la portée » sur chaque table qui porte un `tenant_id`. Un
écouteur `before_flush` refuse l'écriture d'un objet d'un client hors de la portée. Une session qui n'a rien
annoncé ne lit et n'écrit que les tables communes : toute requête sur une table à client y lève `PorteeAbsente`,
pour qu'un oubli se voie en test au lieu de devenir une fuite.

Les filtres écrits dans les routes restent la première barrière. Ce module ne couvre ni le SQL brut (`text()`), ni
les tables filles sans `tenant_id` (commentaires, événements), protégées par le chargement de leur ticket : la
Row-Level Security de PostgreSQL les couvre (keryx/rls.py, ADR-0045). Sous PostgreSQL, ce module lui transmet la portée
de la session à chaque transaction, par des réglages de transaction (`transmettre`). [PDIS IV.3.8.g ; PRIS IV.3.d]
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass

from sqlalchemy import event, false, or_, select, text
from sqlalchemy.orm import Session, with_loader_criteria
from sqlalchemy.sql import visitors
from sqlalchemy.sql.expression import TableClause

CLE = "portee"
CLE_ECRITURES = "portee_ecritures"   # portée qui juge les écritures pendant un élargissement en lecture seule
CLIENTS, ADMIN, SYSTEME = "clients", "admin", "systeme"
# Row-Level Security de PostgreSQL (ADR-0045) : réglages de transaction lus par les politiques (keryx/rls.py), et
# dernier couple transmis à la base dans la transaction en cours de la session.
REGLAGE_PORTEE, REGLAGE_CLIENTS = "keryx.portee", "keryx.clients"
CLE_TRANSMIS = "portee_transmise"
_TRANSMETTRE = text(f"SELECT set_config('{REGLAGE_PORTEE}', :portee, true), set_config('{REGLAGE_CLIENTS}', :clients, true)")

# Tables qui portent un tenant_id et que le filtre laisse de côté, avec la raison.
HORS_FILTRE = {
    "user_tenants": "table des droits : elle sert à calculer la portée et à désigner l'équipe d'un client ; elle ne "
                    "contient aucune donnée de client",
}
# Tables dont les lignes sans client sont communes à tous : lisibles dans toute portée déclarée, en plus des lignes
# des clients de la portée. Qui peut écrire une ligne commune reste décidé par la route (ADR-0041, décision 2).
COMMUNES = {
    "templates": "modèles de réponse communs",
    "timestamps": "tokens de timestamp des points de contrôle de l'audit log",
    "audit_log": "entrées du journal sans client (connexions, comptes, refus d'accès)",
}
# Tables sans client certain, donc fermées à toute portée sauf celle du système : la route qui les lit l'annonce avec son
# motif et vérifie elle-même les droits du compte. La Row-Level Security applique la même règle (keryx/rls.py).
FERMEES = {
    "alertes_a_attribuer": "alertes d'un serveur partagé dont le client n'est pas certain (ADR-0056)",
}
# Tables jamais contrôlées à l'écriture : le journal d'audit est une chaîne unique, écrite par toute session, y
# compris pour tracer un refus.
ECRITURE_LIBRE = frozenset({"audit_log"})
# Tables que le rôle Admin lit et écrit pour tous les clients, avec la fonction d'administration qui le demande.
# Toute autre table à client lui est fermée : une table ajoutée au modèle l'est donc par défaut.
ADMIN_TOUS_CLIENTS = {
    "api_keys": "clés d'ingestion des managers Wazuh : création, rotation, révocation, sources silencieuses",
    "portails": "portails séparés : déclaration, état, réinitialisation",
    "sync_versions": "versions envoyées aux portails, oubliées à la réinitialisation d'un portail",
    "audit_portails": "copie du journal des portails : activation des comptes client",
    "audit_log": "audit log de l'instance ; les détails qui touchent au contenu sont masqués par la route",
}


class PorteeAbsente(RuntimeError):
    """Requête ou écriture sur une table à client dans une session qui n'a annoncé aucune portée."""


class HorsPortee(RuntimeError):
    """Écriture d'un objet d'un client hors de la portée de la session, ou requête que le filtre ne sait pas borner."""


@dataclass(frozen=True)
class Portee:
    genre: str
    clients: frozenset[str] = frozenset()
    motif: str = ""

    def admet(self, table: str, tenant_id: str | None) -> bool:
        """Une ligne de ce client, dans cette table, est-elle dans la portée ?"""
        if self.genre == SYSTEME:
            return True
        if tenant_id is None:
            return table in COMMUNES
        if self.genre == ADMIN:
            return table in ADMIN_TOUS_CLIENTS
        return tenant_id in self.clients


def portee_clients(tenant_ids) -> Portee:
    return Portee(CLIENTS, frozenset(tenant_ids))


def clients_visibles(user) -> list[str]:
    """Clients dont le compte lit le contenu : ceux auxquels il est affecté ; aucun pour l'Admin, qui ne lit aucun
    ticket [PDIS IV.3.8.g, IV.3.9]. Première barrière : les routes s'en servent pour leurs propres contrôles."""
    if user.role == "admin":
        return []
    return [t.id for t in user.tenants]


def portee_utilisateur(user) -> Portee:
    """Portée d'un compte, seconde barrière : les clients auxquels il est affecté, lus sur le compte lui-même et non
    par `clients_visibles` (une erreur dans l'une ne doit pas emporter l'autre). L'Admin garde ses tables."""
    if user.role == "admin":
        return Portee(ADMIN)
    return portee_clients(t.id for t in user.tenants)


def reglages(portee: Portee | None) -> tuple[str, str]:
    """Valeurs de keryx.portee et keryx.clients pour une portée de session ; vides : aucune portée, aucune ligne."""
    if portee is None:
        return "", ""
    if portee.genre == CLIENTS:
        return CLIENTS, ",".join(sorted(portee.clients))
    return portee.genre, ""


def transmettre(db: Session, connexion=None, tolerant: bool = False) -> None:
    """PostgreSQL : annonce à la base la portée de la session pour la transaction en cours (ADR-0045). Les politiques
    de Row-Level Security lisent ces réglages. `set_config(..., true)` équivaut à SET LOCAL : la valeur disparaît à
    la fin de la transaction et ne reste donc jamais sur une connexion rendue au pool. Sans transaction ouverte, rien
    n'est envoyé : l'écouteur `after_begin` le fera à son ouverture. Sans effet sous SQLite.

    `tolerant` : pour rendre une portée après une erreur ; si la transaction est déjà condamnée, l'envoi est
    abandonné sans masquer l'erreur d'origine (plus rien ne s'y exécutera, et la suivante repart sans portée)."""
    if getattr(getattr(db.bind, "dialect", None), "name", None) != "postgresql":
        return
    voulu = reglages(db.info.get(CLE))
    if db.info.get(CLE_TRANSMIS) == voulu:
        return
    try:
        if connexion is None:
            if not db.in_transaction():
                return
            connexion = db.connection()
            if db.info.get(CLE_TRANSMIS) == voulu:      # la transaction vient de s'ouvrir : after_begin a transmis
                return
        connexion.execute(_TRANSMETTRE, {"portee": voulu[0], "clients": voulu[1]})
    except Exception:
        db.info.pop(CLE_TRANSMIS, None)
        if not tolerant:
            raise
        return
    db.info[CLE_TRANSMIS] = voulu


def _transaction_ouverte(session: Session, transaction, connexion) -> None:
    if not transaction.nested:
        # Connexion neuve ou rendue au pool : les réglages de la transaction précédente ont disparu avec elle.
        session.info[CLE_TRANSMIS] = ("", "")
    transmettre(session, connexion)


def _transaction_finie(session: Session, _transaction) -> None:
    # Fin d'une transaction ou d'un point de reprise : un retour en arrière a pu rendre aux réglages leur valeur
    # d'avant. L'état transmis n'est plus connu ; il est renvoyé à la prochaine requête.
    session.info.pop(CLE_TRANSMIS, None)


# Posés sur toute session, et non sur les seules fabriques filtrées : une session qui a annoncé une portée la
# transmet à la base, d'où qu'elle vienne. Sans cela, elle ne lirait aucune ligne sous PostgreSQL.
event.listen(Session, "after_begin", _transaction_ouverte)
event.listen(Session, "after_transaction_end", _transaction_finie)


def declarer(db: Session, portee: Portee) -> Portee:
    db.info[CLE] = portee
    transmettre(db)
    return portee


def declarer_utilisateur(db: Session, user) -> Portee:
    return declarer(db, portee_utilisateur(user))


def declarer_systeme(db: Session, motif: str) -> Session:
    """Annonce une session du système (tâche de fond, commande en ligne, ingestion, synchronisation). Le motif est
    obligatoire : il dit, à la lecture du code, pourquoi cette session voit tous les clients."""
    if not motif:
        raise ValueError("Portée système : motif obligatoire.")
    db.info[CLE] = Portee(SYSTEME, motif=motif)
    transmettre(db)
    return db


def session_systeme(fabrique, motif: str) -> Session:
    """Ouvre une session du système. S'emploie comme `fabrique()`, y compris dans un `with`."""
    return declarer_systeme(fabrique(), motif)


def courante(db: Session) -> Portee | None:
    return db.info.get(CLE)


@contextmanager
def systeme(db: Session, motif: str, ecriture: bool = False):
    """Élargit la portée d'une session le temps d'un bloc, pour une opération qui dépasse à dessein les clients du
    compte (numérotation commune à l'instance, décompte de l'Admin, chaîne du journal). Le motif est obligatoire.

    Par défaut seules les lectures sont élargies : une écriture envoyée pendant le bloc reste jugée par la portée
    d'origine. `ecriture=True` élargit aussi les écritures du bloc : ce qui attendait dans la session est envoyé à
    la base avant, sous la portée d'origine, et les écritures du bloc le sont avant de la rendre.

    Sous PostgreSQL, la portée système est transmise à la base pour la durée du bloc (Row-Level Security) : la base
    ne distingue pas lectures et écritures, le contrôle des écritures du bloc reste celui de ce module."""
    if not motif:
        raise ValueError("Portée système : motif obligatoire.")
    absent = object()
    avant, ecritures_avant = db.info.get(CLE, absent), db.info.get(CLE_ECRITURES, absent)
    if ecriture:
        db.flush()
        db.info.pop(CLE_ECRITURES, None)
    elif ecritures_avant is absent:
        db.info[CLE_ECRITURES] = (None if avant is absent else avant,)
    declarer_systeme(db, motif)
    try:
        yield db
        if ecriture:
            db.flush()
    finally:
        for cle, valeur in ((CLE, avant), (CLE_ECRITURES, ecritures_avant)):
            if valeur is absent:
                db.info.pop(cle, None)
            else:
                db.info[cle] = valeur
        transmettre(db, tolerant=True)


class Filtre:
    """Filtre d'une fabrique de sessions : tables à client d'un modèle déclaratif, critères, contrôles."""

    def __init__(self, base) -> None:
        self._base = base
        self._classes: dict[str, type] | None = None
        self._filles: dict[str, tuple] = {}
        self._atteintes: dict[str, frozenset[str]] = {}

    def classes(self) -> dict[str, type]:
        """Classes filtrées, par nom de table : toutes celles qui portent un tenant_id, sauf HORS_FILTRE."""
        if not self._classes:
            self._recenser()
        return self._classes

    def filles(self) -> dict[str, tuple]:
        """Tables filles filtrées, par nom : (classe, colonne qui désigne la ligne parente, table parente)."""
        self.classes()
        return self._filles

    def _recenser(self) -> None:
        from . import rls       # import tardif : rls importe ce module
        mappers = list(self._base.registry.mappers)
        classes = {m.local_table.name: m.class_ for m in mappers
                   if "tenant_id" in m.local_table.c and m.local_table.name not in HORS_FILTRE}
        # Tables filles (sans tenant_id) : le client est celui de la ligne parente, comme pour la Row-Level Security.
        filles = {m.local_table.name: (m.class_, m.local_table.c[rls.FILLES[m.local_table.name][1]],
                                       classes[rls.FILLES[m.local_table.name][0]].__table__)
                  for m in mappers if m.local_table.name in rls.FILLES and rls.FILLES[m.local_table.name][0] in classes}
        # Pour chaque table du modèle : les tables à client qu'une requête sur elle peut charger, elle-même et celles
        # de ses relations, de proche en proche. Un chargement joint (joinedload) n'écrit la table de la relation
        # dans la requête qu'à la compilation : il faut la connaître avant.
        voisines = {m.local_table.name: {r.mapper.local_table.name for r in m.relationships} for m in mappers}
        atteintes = {}
        for table in voisines:
            vues, a_voir = {table}, [table]
            while a_voir:
                for suivante in voisines.get(a_voir.pop(), ()):
                    if suivante not in vues:
                        vues.add(suivante)
                        a_voir.append(suivante)
            atteintes[table] = frozenset(vues & (set(classes) | set(filles) | set(FERMEES)))
        # Posés ensemble, les relations d'abord : un autre fil ne voit jamais un recensement à moitié fait.
        self._atteintes, self._filles, self._classes = atteintes, filles, classes

    def tables_de(self, statement) -> set[str]:
        """Tables à client, et leurs tables filles, que la requête lit ou modifie : celles qu'elle nomme,
        sous-requêtes comprises, et celles des relations de ses classes."""
        self.classes()
        atteintes, tables = self._atteintes, set()
        for element in visitors.iterate(statement):
            if isinstance(element, TableClause) and element.name in atteintes:
                tables |= atteintes[element.name]
        return tables

    @staticmethod
    def critere(classe, table: str, portee: Portee):
        """Condition « client dans la portée » d'une table, ou None si la portée admet tous ses clients."""
        return Filtre.critere_colonne(classe.tenant_id, table, portee)

    @staticmethod
    def critere_fille(colonne, parente, portee: Portee | None):
        """Condition d'une table fille : sa ligne parente est dans la portée. Sans portée : aucune ligne, comme
        sous la Row-Level Security. None si la portée admet tous les clients de la table parente."""
        if portee is None:
            return false()
        critere = Filtre.critere_colonne(parente.c.tenant_id, parente.name, portee)
        if critere is None:
            return None
        return colonne.in_(select(parente.c.id).where(critere))

    @staticmethod
    def critere_colonne(col, table: str, portee: Portee):
        if portee.genre == ADMIN:
            if table in ADMIN_TOUS_CLIENTS:
                return None
            return col.is_(None) if table in COMMUNES else false()
        dans = col.in_(sorted(portee.clients)) if portee.clients else false()
        return or_(col.is_(None), dans) if table in COMMUNES else dans

    def sur_execution(self, etat) -> None:
        transmettre(etat.session)
        portee = etat.session.info.get(CLE)
        if CLE_ECRITURES in etat.session.info and not etat.is_select:
            portee = etat.session.info[CLE_ECRITURES][0]     # élargissement en lecture seule
        if portee is not None and portee.genre == SYSTEME:
            return
        if etat.is_column_load:
            return      # relecture d'un objet déjà dans la session : il a passé le filtre à son chargement
        tables = self.tables_de(etat.statement)
        if not tables:
            return
        if fermees := tables & set(FERMEES):
            raise HorsPortee(f"Requête sur {', '.join(sorted(fermees))} : réservée à la portée système.")
        # Tables filles (commentaires, événements d'un ticket, chaîne de possession...) : une requête de l'ORM qui
        # les lit sans leur table parente reçoit le critère « ligne parente dans la portée ». Hors de l'ORM
        # (SQL brut), rien ne peut être ajouté ici : seule la Row-Level Security de PostgreSQL les borne alors.
        filles = self._filles
        if etat.is_orm_statement and not etat.is_insert:
            options = []
            for table in sorted(tables & set(filles)):
                classe, colonne, parente = filles[table]
                critere = self.critere_fille(colonne, parente, portee)
                if critere is not None:
                    options.append(with_loader_criteria(classe, critere, include_aliases=True))
            if options:
                etat.statement = etat.statement.options(*options)
        tables -= set(filles)
        if not tables:
            return
        noms = ", ".join(sorted(tables))
        if portee is None:
            raise PorteeAbsente(f"Session sans portée déclarée : requête sur {noms}. Annoncer la portée du compte "
                                "(current_user) ou la portée système avec son motif (keryx/portee.py).")
        if not etat.is_orm_statement:
            raise HorsPortee(f"Requête hors de l'ORM sur {noms} : le filtre par client ne peut pas la borner. "
                             "L'écrire avec les classes du modèle, ou la lancer en portée système.")
        if etat.is_insert:
            raise HorsPortee(f"Insertion en masse dans {noms} hors de la portée système.")
        classes = self.classes()
        options = []
        for table in sorted(tables):
            critere = self.critere(classes[table], table, portee)
            if critere is not None:
                options.append(with_loader_criteria(classes[table], critere, include_aliases=True))
        if options:
            etat.statement = etat.statement.options(*options)

    def avant_ecriture(self, session, _contexte, _instances) -> None:
        transmettre(session)
        portee = session.info.get(CLE)
        if CLE_ECRITURES in session.info:
            portee = session.info[CLE_ECRITURES][0]
        if portee is not None and portee.genre == SYSTEME:
            return
        classes = self.classes()
        for objet in (*session.new, *session.dirty, *session.deleted):
            table = getattr(objet, "__tablename__", None)
            if table in FERMEES:
                raise HorsPortee(f"Écriture dans {table} : réservée à la portée système.")
            if table not in classes or table in ECRITURE_LIBRE or classes[table] is not type(objet):
                continue
            if objet in session.dirty and not session.is_modified(objet):
                continue
            if portee is None:
                raise PorteeAbsente(f"Session sans portée déclarée : écriture dans {table}. Annoncer la portée du "
                                    "compte (current_user) ou la portée système avec son motif (keryx/portee.py).")
            if not portee.admet(table, objet.tenant_id):
                raise HorsPortee(f"Écriture dans {table} pour un client hors de la portée de la session.")


def installer(fabrique, base=None) -> Filtre:
    """Pose le filtre sur une fabrique de sessions. `base` : modèle déclaratif (par défaut celui de Keryx)."""
    if base is None:
        from . import models  # noqa: F401 - toutes les tables doivent être déclarées avant le premier recensement
        from .db import Base
        base = Base
    filtre = Filtre(base)
    event.listen(fabrique, "do_orm_execute", filtre.sur_execution)
    event.listen(fabrique, "before_flush", filtre.avant_ecriture)
    return filtre
