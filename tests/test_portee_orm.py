"""Portée de session et filtre de l'ORM (ADR-0044 ; PDIS IV.3.8.g, PRIS IV.3.d).

1. Mécanique, sur un petit modèle à part : une session sans portée lève ; lectures, comptages, sous-requêtes,
   chargements de relation, UPDATE et DELETE en masse sont bornés aux clients de la portée ; une écriture hors portée
   est refusée ; un élargissement se déclare, avec son motif.
2. Sur l'application : recensement des tables à client ; portée posée par l'authentification ; portée système des
   tâches de fond ; lectures communes à l'instance (numérotation des règles, chaîne du journal).
Le contrôle par mutation (route privée de son filtre) est dans `test_portee_mutation.py`.
(Auto-contrôle : ne remplace pas un test d'intrusion.)"""
import pytest
from sqlalchemy import ForeignKey, delete, exists, event, func, insert, select, update
from sqlalchemy.orm import DeclarativeBase, Mapped, aliased, joinedload, mapped_column, relationship, selectinload, sessionmaker

from keryx import analyse_llm, astreinte, audit, notify, portee, reglages, routes_parc
from keryx import models as M
from keryx.db import Base, make_engine
from keryx.security import SecretBox

from .conftest import ALERT_SSH_BRUTEFORCE, ingest, login


# ---------------------------------------------------------------- 1. mécanique, sur un modèle à part
class Banc(DeclarativeBase):
    pass


class Dossier(Banc):
    __tablename__ = "dossiers"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str]
    nom: Mapped[str]
    feuilles: Mapped[list["Feuille"]] = relationship()


class Feuille(Banc):
    __tablename__ = "feuilles"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str]
    dossier_id: Mapped[int] = mapped_column(ForeignKey("dossiers.id"))
    texte: Mapped[str] = mapped_column(default="")


class Etiquette(Banc):
    """Table fille sans tenant_id : hors du filtre."""
    __tablename__ = "etiquettes"
    id: Mapped[int] = mapped_column(primary_key=True)
    dossier_id: Mapped[int] = mapped_column(ForeignKey("dossiers.id"))


class Gabarit(Banc):
    """Même nom de table que les modèles de réponse : les lignes sans client sont communes."""
    __tablename__ = "templates"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str | None]


@pytest.fixture
def banc(tmp_path):
    moteur = make_engine(f"sqlite:///{tmp_path}/banc.db", immediate=False)
    Banc.metadata.create_all(moteur)
    fabrique = sessionmaker(bind=moteur, autoflush=False, expire_on_commit=False)
    portee.installer(fabrique, base=Banc)
    with portee.session_systeme(fabrique, "jeu de données du test") as s:
        s.add_all([Dossier(id=1, tenant_id="a", nom="a1"), Dossier(id=2, tenant_id="b", nom="b1"),
                   Dossier(id=3, tenant_id="a", nom="a2"),
                   # La feuille 2 est celle d'un autre client rangée par erreur dans un dossier du client a.
                   Feuille(id=1, tenant_id="a", dossier_id=1), Feuille(id=2, tenant_id="b", dossier_id=1),
                   Feuille(id=3, tenant_id="b", dossier_id=2),
                   Etiquette(id=1, dossier_id=1), Etiquette(id=2, dossier_id=2),
                   Gabarit(id=1, tenant_id=None), Gabarit(id=2, tenant_id="a"), Gabarit(id=3, tenant_id="b")])
        s.commit()
    return fabrique


def session_du_client(fabrique, *clients):
    s = fabrique()
    portee.declarer(s, portee.portee_clients(clients))
    return s


def test_session_sans_portee_leve(banc):
    with banc() as s:
        for requete in (select(Dossier), select(func.count()).select_from(Feuille), select(Dossier.nom),
                        select(Etiquette).where(Etiquette.dossier_id.in_(select(Dossier.id))),
                        update(Feuille).values(texte="x"), delete(Feuille), select(Gabarit)):
            with pytest.raises(portee.PorteeAbsente, match="sans portée déclarée"):
                s.execute(requete)
        with pytest.raises(portee.PorteeAbsente):
            s.get(Dossier, 1)
        s.add(Dossier(id=9, tenant_id="a", nom="x"))
        with pytest.raises(portee.PorteeAbsente, match="écriture dans dossiers"):
            s.flush()
        s.rollback()
        # Une table sans client reste lisible et inscriptible sans portée (connexion, limite de débit, journal).
        assert len(s.scalars(select(Etiquette)).all()) == 2
        s.add(Etiquette(id=3, dossier_id=1))
        s.flush()


def test_lectures_bornees_aux_clients_de_la_portee(banc):
    with session_du_client(banc, "a") as s:
        assert [d.id for d in s.scalars(select(Dossier).order_by(Dossier.id))] == [1, 3]
        assert s.scalars(select(Dossier.nom).order_by(Dossier.id)).all() == ["a1", "a2"]
        assert s.scalar(select(func.count()).select_from(Dossier)) == 2
        assert s.scalar(select(func.count(Feuille.id))) == 1
        assert s.execute(select(Feuille.tenant_id, func.count()).group_by(Feuille.tenant_id)).all() == [("a", 1)]
        assert s.get(Dossier, 2) is None and s.get(Dossier, 1).nom == "a1"
        # Sous-requêtes, EXISTS, alias, jointures, unions : chaque occurrence de la table est bornée.
        assert s.scalars(select(Etiquette.id).where(Etiquette.dossier_id.in_(select(Dossier.id)))).all() == [1]
        assert s.scalars(select(Etiquette.id).where(exists().where(Dossier.id == Etiquette.dossier_id))).all() == [1]
        autre = aliased(Dossier)
        assert s.scalars(select(autre.id).order_by(autre.id)).all() == [1, 3]
        assert s.execute(select(Etiquette.id, Dossier.id).join(Dossier, Dossier.id == Etiquette.dossier_id)).all() == [(1, 1)]
        assert s.execute(select(Etiquette.id, Dossier.id).outerjoin(Dossier, Dossier.id == Etiquette.dossier_id)
                         .order_by(Etiquette.id)).all() == [(1, 1), (2, None)]
        assert sorted(s.execute(select(Dossier.id).union_all(select(Feuille.id))).all()) == [(1,), (1,), (3,)]
        sous = select(Dossier.id).subquery()
        assert s.scalars(select(sous.c.id).order_by(sous.c.id)).all() == [1, 3]
        assert s.execute(select(Etiquette.id, select(func.count()).select_from(Feuille)
                                .where(Feuille.dossier_id == Etiquette.dossier_id).scalar_subquery())
                         .order_by(Etiquette.id)).all() == [(1, 1), (2, 0)]
        assert s.query(Dossier).count() == 2
    with session_du_client(banc, "a", "b") as s:
        assert s.scalar(select(func.count()).select_from(Dossier)) == 3
    with session_du_client(banc) as s:                       # compte sans client : rien, sans erreur
        assert s.scalars(select(Dossier)).all() == [] and s.scalar(select(func.count()).select_from(Feuille)) == 0


@pytest.mark.parametrize("chargement", [None, selectinload, joinedload])
def test_chargement_de_relation_filtre(banc, chargement):
    with session_du_client(banc, "a") as s:
        requete = select(Dossier).where(Dossier.id == 1)
        if chargement:
            requete = requete.options(chargement(Dossier.feuilles))
        dossier = s.scalars(requete).unique().one()
        assert [f.id for f in dossier.feuilles] == [1]       # la feuille du client b n'est pas chargée
    with portee.session_systeme(banc, "témoin") as s:
        assert [f.id for f in s.get(Dossier, 1).feuilles] == [1, 2]


def test_relation_chargee_apres_coup_dans_une_session_sans_portee(banc):
    with portee.session_systeme(banc, "témoin") as s:
        dossier = s.get(Dossier, 1)
        s.info.pop(portee.CLE)
        with pytest.raises(portee.PorteeAbsente):
            len(dossier.feuilles)


def test_modifications_en_masse_bornees(banc):
    with session_du_client(banc, "a") as s:
        assert s.execute(update(Feuille).values(texte="vu")).rowcount == 1
        assert s.execute(update(Feuille).where(Feuille.id == 3).values(texte="vu")).rowcount == 0
        assert s.execute(delete(Etiquette).where(Etiquette.dossier_id.in_(select(Dossier.id)))
                         .execution_options(synchronize_session=False)).rowcount == 1
        assert s.execute(delete(Feuille)).rowcount == 1
        s.commit()
    with portee.session_systeme(banc, "témoin") as s:
        assert [(f.id, f.texte) for f in s.scalars(select(Feuille).order_by(Feuille.id))] == [(2, ""), (3, "")]
        assert s.scalars(select(Etiquette.id)).all() == [2]


def test_requete_que_le_filtre_ne_sait_pas_borner_refusee(banc):
    with session_du_client(banc, "a") as s:
        with pytest.raises(portee.HorsPortee, match="hors de l'ORM"):
            s.execute(select(Dossier.__table__))
        with pytest.raises(portee.HorsPortee, match="Insertion en masse"):
            s.execute(insert(Dossier).values(id=8, tenant_id="b", nom="x"))
    with portee.session_systeme(banc, "témoin") as s:
        assert len(s.execute(select(Dossier.__table__)).all()) == 3


def test_ecriture_hors_portee_refusee(banc):
    with session_du_client(banc, "a") as s:
        s.add(Dossier(id=10, tenant_id="a", nom="à moi"))
        s.flush()
        s.add(Dossier(id=11, tenant_id="b", nom="chez un autre"))
        with pytest.raises(portee.HorsPortee, match="Écriture dans dossiers"):
            s.flush()
        s.rollback()
        mien = s.get(Dossier, 1)
        mien.tenant_id = "b"                                  # un objet ne change pas de client
        with pytest.raises(portee.HorsPortee):
            s.flush()
        s.rollback()
    with portee.session_systeme(banc, "témoin") as s:
        etranger = s.get(Dossier, 2)
        s.expunge(etranger)
    with session_du_client(banc, "a") as s:
        s.delete(s.merge(etranger, load=False))               # objet d'un autre client arrivé par un autre chemin
        with pytest.raises(portee.HorsPortee):
            s.flush()


def test_lignes_communes_lisibles_dans_toute_portee_declaree(banc):
    with session_du_client(banc, "a") as s:
        assert s.scalars(select(Gabarit.id).order_by(Gabarit.id)).all() == [1, 2]
    with session_du_client(banc) as s:
        assert s.scalars(select(Gabarit.id)).all() == [1]
        s.add(Gabarit(id=4, tenant_id=None))                  # qui peut écrire une ligne commune : affaire de la route
        s.flush()
    s = banc()
    portee.declarer(s, portee.Portee(portee.ADMIN))
    with s:
        assert s.scalars(select(Gabarit.id)).all() == [1]     # table hors de celles que l'Admin administre
        assert s.scalars(select(Dossier.id)).all() == []


def test_elargissement_declare_avec_motif(banc):
    with session_du_client(banc, "a") as s:
        origine = portee.courante(s)
        with pytest.raises(ValueError):
            with portee.systeme(s, ""):
                pass
        with portee.systeme(s, "décompte commun à l'instance"):
            assert s.scalar(select(func.max(Dossier.id))) == 3
            # Lecture seule par défaut : une écriture reste jugée par la portée du compte.
            assert s.execute(update(Feuille).where(Feuille.id == 3).values(texte="x")).rowcount == 0
            with portee.systeme(s, "second motif"):
                assert portee.courante(s).motif == "second motif"
            assert portee.courante(s).motif == "décompte commun à l'instance"
            s.add(Dossier(id=12, tenant_id="b", nom="x"))
            with pytest.raises(portee.HorsPortee):
                s.flush()
            s.rollback()
        assert portee.courante(s) is origine and portee.CLE_ECRITURES not in s.info
        assert s.scalar(select(func.max(Dossier.id))) == 3 and s.get(Dossier, 2) is None
        with pytest.raises(RuntimeError, match="panne"):
            with portee.systeme(s, "bloc interrompu", ecriture=True):
                raise RuntimeError("panne")
        assert portee.courante(s) is origine                  # la portée d'origine revient même après une erreur
        s.add(Dossier(id=13, tenant_id="b", nom="avant le bloc"))
        with pytest.raises(portee.HorsPortee):                # ce qui attendait est jugé par la portée d'origine
            with portee.systeme(s, "écriture élargie", ecriture=True):
                pass
        s.rollback()
        with portee.systeme(s, "écriture élargie", ecriture=True):
            s.add(Dossier(id=14, tenant_id="b", nom="dans le bloc"))
            assert s.execute(update(Feuille).where(Feuille.id == 3).values(texte="x")).rowcount == 1
        s.commit()
        assert s.get(Dossier, 14) is None
    with banc() as s:                                         # session sans portée : même règle
        with portee.systeme(s, "lecture commune"):
            assert s.scalar(select(func.count()).select_from(Dossier)) == 4
        assert portee.courante(s) is None
        with pytest.raises(portee.PorteeAbsente):
            s.scalar(select(func.count()).select_from(Dossier))


# ---------------------------------------------------------------- 2. sur l'application
# Tables à client filtrées. Une table ajoutée au modèle avec un tenant_id est filtrée d'office : l'inscrire ici après
# avoir décidé si l'Admin l'administre (ADMIN_TOUS_CLIENTS) et si ses lignes sans client sont communes (COMMUNES).
TABLES_FILTREES = {
    "actions_client", "alertes_ecartees", "analyses_llm", "api_keys", "attachments", "audit_log", "audit_portails",
    "contextes_client", "crisis_entries", "envois_regles", "hash_lookups", "logs_analyse", "mesures_endiguement", "notifications",
    "observables", "portail_mesures", "portails", "raw_alerts", "reglages", "regles_client", "saisies_rejouees",
    "sync_versions", "templates", "ticket_links", "tickets", "timestamps", "wazuh_agent_events", "wazuh_agents"}


def test_tables_a_client_recensees():
    avec_client = {t.name for t in Base.metadata.sorted_tables if "tenant_id" in t.c}
    assert set(portee.Filtre(Base).classes()) == TABLES_FILTREES
    assert avec_client - TABLES_FILTREES == set(portee.HORS_FILTRE) == {"user_tenants"}
    assert set(portee.COMMUNES) <= TABLES_FILTREES and set(portee.ADMIN_TOUS_CLIENTS) <= TABLES_FILTREES
    assert portee.ECRITURE_LIBRE <= TABLES_FILTREES
    # Une ligne sans client n'existe que dans les tables déclarées communes.
    sans_client = {t.name for t in Base.metadata.sorted_tables if "tenant_id" in t.c and t.c.tenant_id.nullable}
    assert sans_client == set(portee.COMMUNES)
    # Le contenu des tickets n'est jamais ouvert à l'Admin.
    assert not set(portee.ADMIN_TOUS_CLIENTS) & {"tickets", "attachments", "raw_alerts", "observables", "analyses_llm",
                                                 "logs_analyse", "crisis_entries", "notifications", "reglages"}


def test_session_de_l_application_sans_portee(app, db, world):
    assert ingest(app, world["keys"]["ACME"], ALERT_SSH_BRUTEFORCE).status_code == 201
    with app.state.SessionLocal() as s:
        for modele in (M.Ticket, M.RawAlert, M.Attachment, M.Notification, M.ApiKey, M.Template, M.AuditEntry):
            with pytest.raises(portee.PorteeAbsente):
                s.scalars(select(modele)).all()
        # Ce dont la connexion a besoin se lit sans portée ; le journal s'écrit depuis toute session.
        assert s.scalars(select(M.User).where(M.User.username == "analyst_acme")).one().tenants[0].key == "ACME"
        audit.record(s, "essai", "essai.sans_portee")
        s.commit()
        assert audit.verify_chain(s) == (True, None)


def portees_vues(app, action) -> list:
    """Portées des sessions qui interrogent une table à client pendant l'action."""
    vues = []

    def note(etat):
        if not etat.is_column_load and portee.Filtre(Base).tables_de(etat.statement):
            vues.append(portee.courante(etat.session))
    event.listen(app.state.SessionLocal, "do_orm_execute", note)
    try:
        action()
    finally:
        event.remove(app.state.SessionLocal, "do_orm_execute", note)
    return vues


def test_portee_posee_par_l_authentification(app, db, world):
    acme, delta = world["tenants"]["ACME"], world["tenants"]["DELTA"]
    assert ingest(app, world["keys"]["ACME"], ALERT_SSH_BRUTEFORCE).status_code == 201
    attendu = {"analyst_acme": portee.portee_clients([acme.id]), "client_acme": portee.portee_clients([acme.id]),
               "manager": portee.portee_clients([acme.id, delta.id]), "admin": portee.Portee(portee.ADMIN)}
    for compte, voulue in attendu.items():
        c = login(app, db, compte)
        chemin = "/api/v1/admin/clients" if compte == "admin" else "/api/v1/tickets"
        vues = portees_vues(app, lambda c=c, chemin=chemin: c.get(chemin).raise_for_status())
        # Hors des élargissements déclarés (chaîne du journal, décompte de l'Admin), la portée est celle du compte.
        assert vues and {p for p in vues if p.genre != portee.SYSTEME} <= {voulue}, compte
        assert any(p == voulue for p in vues) or compte == "admin"
    # L'ingestion s'annonce : portée système, avec son motif.
    vues = portees_vues(app, lambda: ingest(app, world["keys"]["DELTA"], ALERT_SSH_BRUTEFORCE))
    assert {p.genre for p in vues} == {portee.SYSTEME}
    assert {"authentification de la clé d'ingestion", "ingestion"} <= {p.motif for p in vues}


def test_requete_sans_filtre_dans_la_portee_d_un_compte(app, db, world):
    """Ce qu'une route verrait si elle oubliait son filtre : rien d'un autre client."""
    for cle in ("ACME", "DELTA"):
        assert ingest(app, world["keys"][cle], ALERT_SSH_BRUTEFORCE).status_code == 201
    acme, delta = world["tenants"]["ACME"], world["tenants"]["DELTA"]
    db.add_all([M.Template(tenant_id=None, kind="commentaire", name="commun", body_html="", created_by="t"),
                M.Template(tenant_id=acme.id, kind="commentaire", name="acme", body_html="", created_by="t"),
                M.Template(tenant_id=delta.id, kind="commentaire", name="delta", body_html="", created_by="t")])
    db.commit()

    def session_de(compte: str):
        s = app.state.SessionLocal()
        portee.declarer_utilisateur(s, s.get(M.User, world["users"][compte].id))
        return s

    for compte in ("analyst_acme", "client_acme"):
        with session_de(compte) as s:
            assert [t.ref for t in s.scalars(select(M.Ticket))] == ["ACME-1"]
            assert s.scalar(select(func.count()).select_from(M.RawAlert)) == 1
            assert s.scalars(select(M.Ticket).where(M.Ticket.ref == "DELTA-1")).first() is None
            assert {o.tenant_id for o in s.scalars(select(M.Observable))} == {acme.id}
            assert {n.tenant_id for n in s.scalars(select(M.Notification))} <= {acme.id}
            assert s.scalars(select(M.Template.name).order_by(M.Template.name)).all() == ["acme", "commun"]
            assert {e.tenant_id for e in s.scalars(select(M.AuditEntry))} <= {None, acme.id}
            assert s.scalars(select(M.ApiKey)).one().tenant_id == acme.id
    with session_de("manager") as s:
        assert sorted(t.ref for t in s.scalars(select(M.Ticket))) == ["ACME-1", "DELTA-1"]
    with session_de("admin") as s:
        # L'Admin : aucune ligne de contenu, toutes les lignes des tables qu'il administre.
        for modele in (M.Ticket, M.RawAlert, M.Observable, M.Notification):
            assert s.scalars(select(modele)).all() == [], modele.__name__
        assert s.scalars(select(M.Template.name)).all() == ["commun"]
        assert len(s.scalars(select(M.ApiKey)).all()) == 2
        assert {e.tenant_id for e in s.scalars(select(M.AuditEntry))} >= {acme.id, delta.id}
        t = db.scalars(select(M.Ticket).where(M.Ticket.ref == "DELTA-1")).one()
        s.add(M.Notification(tenant_id=delta.id, ticket_id=t.id, channel="email", recipient="x@example.org",
                             content="x", status="en_attente"))
        with pytest.raises(portee.HorsPortee):
            s.flush()


def test_lectures_communes_a_l_instance_malgre_la_portee(app, db, world):
    """La numérotation des règles Wazuh et la chaîne du journal se lisent sur tous les clients, à dessein."""
    acme, delta = world["tenants"]["ACME"], world["tenants"]["DELTA"]
    assert ingest(app, world["keys"]["DELTA"], ALERT_SSH_BRUTEFORCE).status_code == 201      # entrées de DELTA au journal
    db.add(M.Reglage(tenant_id=delta.id, seq=1, ref="DELTA-R1", type="niveau", application="wazuh_manuel",
                     origine="autre", cree_par="t", numero_wazuh=reglages.PLAGE_WAZUH[0] + 41))
    db.commit()
    with app.state.SessionLocal() as s:
        portee.declarer(s, portee.portee_clients([acme.id]))
        assert s.scalars(select(M.Reglage)).all() == []
        assert reglages.numero_suivant(s) == reglages.PLAGE_WAZUH[0] + 42     # sinon : numéro déjà pris chez DELTA
        assert audit.verify_chain(s) == (True, None)
        seq, _sceau = audit.head(s)
        entree = audit.record(s, "analyst_acme", "essai.chaine", None, None, acme.id)
        s.commit()
        assert entree.seq == seq + 1
        assert portee.courante(s) == portee.portee_clients([acme.id])
    assert audit.verify_chain(db) == (True, None)


def test_taches_de_fond_en_portee_systeme(app, db, world, monkeypatch):
    """Chaque tâche de fond ouvre ses sessions en portée système, avec un motif ; elles traitent tous les clients."""
    for cle in ("ACME", "DELTA"):
        assert ingest(app, world["keys"][cle], ALERT_SSH_BRUTEFORCE).status_code == 201
    motifs = []
    ouvrir = portee.session_systeme

    def espion(fabrique, motif):
        motifs.append(motif)
        return ouvrir(fabrique, motif)
    monkeypatch.setattr(portee, "session_systeme", espion)
    fabrique, reglage = app.state.SessionLocal, app.state.settings
    notify.retry_failed(fabrique, reglage)
    astreinte.tick(fabrique, reglage)
    reglages.balayer(fabrique)
    routes_parc.poll_all(fabrique, reglage, SecretBox(reglage.secret_key))
    analyse_llm.traiter_suivante(fabrique, reglage)
    notify.send_pending(fabrique, reglage, [n.id for n in db.scalars(select(M.Notification))])
    assert {"notifications par mail", "astreinte", "threshold de false positives des rules", "relevé du parc d'agents",
            "analyse par le modèle local", "boîte d'envoi des notifications"} <= set(motifs)
    # Les notifications des deux clients ont été traitées : la tâche n'est bornée à aucun client.
    db.rollback()
    assert {n.tenant_id for n in db.scalars(select(M.Notification).where(M.Notification.status != "en_attente"))} == {
        world["tenants"]["ACME"].id, world["tenants"]["DELTA"].id}
