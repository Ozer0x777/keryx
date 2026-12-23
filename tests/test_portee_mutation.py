"""Contrôle par mutation du filtre de l'ORM (ADR-0044 ; PDIS IV.3.8.g, PRIS IV.3.d).

La fonction d'accès commune aux routes est privée de son filtre, comme le ferait une erreur de programmation. Avec
le filtre de l'ORM, la matrice de cloisonnement passe toujours ; le filtre de l'ORM neutralisé à son tour, la même
mutation laisse lire le ticket et la pièce d'un autre client : c'est donc bien lui qui tient.
(Auto-contrôle : ne remplace pas un test d'intrusion.)"""
import pytest

from keryx import portee
from keryx.api import create_app

from . import test_cloisonnement_matrice as matrice
from .conftest import login


@pytest.fixture
def app(settings):
    # Mêmes fonctions facultatives que la matrice : sans elles, leurs routes refusent avant le contrôle de client.
    for cle, valeur in {"llm_actif": True, "llm_poll_s": 0, "virustotal_enabled": True,
                        "tsa_url": "https://127.0.0.1:9/"}.items():
        setattr(settings, cle, valeur)
    return create_app(settings)


@pytest.fixture
def deux_clients(app, db, world):
    return matrice.semer(app, db, world)


@pytest.fixture
def filtre_des_routes_retire(monkeypatch, world):
    """Mutation : la fonction d'accès commune aux routes (tickets, pièces, jetons d'horodatage) répond « tous les
    clients » à tout compte. Le contrôle de client de load_ticket et de load_attachment ne refuse plus rien."""
    tous = [t.id for t in world["tenants"].values()]
    monkeypatch.setattr(portee, "clients_visibles", lambda user: tous)


@pytest.mark.parametrize("acteur", ["manager_acme", "analyst_acme", "client_acme"])
def test_route_privee_de_son_filtre_le_filtre_de_l_orm_tient(app, db, world, deux_clients, filtre_des_routes_retire, acteur):
    """La matrice complète, rejouée avec la mutation : aucune route ne rend un objet de DELTA, la réponse reste celle
    d'un objet inexistant, les données de DELTA ne changent pas."""
    matrice.test_aucun_compte_d_un_client_n_atteint_un_objet_d_un_autre(app, db, world, deux_clients, acteur)
    c = login(app, db, acteur)
    delta = deux_clients["DELTA"]
    assert c.get(f"/api/v1/tickets/{delta['ref']}").status_code == 404
    assert c.get(f"/api/v1/attachments/{delta['attachment_id']}/content").status_code == 404
    assert c.get(f"/api/v1/tickets/{deux_clients['ACME']['ref']}").status_code == 200      # son client : inchangé


def test_la_mutation_fuit_sans_le_filtre_de_l_orm(app, db, world, deux_clients, filtre_des_routes_retire, monkeypatch):
    """Témoin : la même mutation, le filtre de l'ORM neutralisé (toute session de compte passe en portée système),
    laisse lire le ticket et la pièce d'un autre client. C'est donc bien le filtre de l'ORM qui tient ci-dessus."""
    monkeypatch.setattr(portee, "declarer_utilisateur",
                        lambda session, user: portee.declarer_systeme(session, "témoin : filtre neutralisé"))
    c = login(app, db, "analyst_acme")
    delta = deux_clients["DELTA"]
    r = c.get(f"/api/v1/tickets/{delta['ref']}")
    assert r.status_code == 200 and matrice.MARQUE.lower() in r.text.lower()
    assert c.get(f"/api/v1/attachments/{delta['attachment_id']}/custody").status_code == 200
