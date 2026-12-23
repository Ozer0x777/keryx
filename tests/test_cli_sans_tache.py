"""Une commande en ligne ne démarre aucune tâche de fond : un fil lancé par `keryx synchroniser` mourrait avec la
commande au milieu de son travail (une analyse du modèle local prise puis abandonnée bloque la file et finit en erreur).
L'application y est construite avec tous les intervalles à zéro et les tâches réglées sur « aucune »
(keryx.config.sans_taches_de_fond). Depuis l'ADR-0043, construire l'application ne démarre plus aucun fil : les tâches
du registre (keryx/taches.py) ne démarrent qu'avec le serveur de l'API ou avec `keryx worker`."""
import dataclasses
import threading

from keryx import cli, taches
from keryx.api import create_app
from keryx.config import INTERVALLES_TACHES, mode_taches, sans_taches_de_fond

from .conftest import SECRET_KEY


def _nouveaux(avant: set) -> set[str]:
    """Fils de tâches démarrés depuis le relevé `avant` (d'autres tests de la suite laissent tourner leurs fils)."""
    return {t.name for t in threading.enumerate()
            if t not in avant and (t.name.startswith("tache") or t.name == "export-audit")}


def test_synchroniser_ne_demarre_aucune_tache(app, settings, monkeypatch, capsys):
    avant = set(threading.enumerate())
    monkeypatch.setenv("KERYX_DATABASE_URL", settings.database_url)
    monkeypatch.setenv("KERYX_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("KERYX_ATTACHMENTS_DIR", settings.attachments_dir)
    monkeypatch.setenv("KERYX_WEB_DIST", settings.web_dist)
    monkeypatch.setenv("KERYX_COOKIE_SECURE", "false")
    monkeypatch.setenv("KERYX_MODE", "console")
    monkeypatch.setenv("KERYX_LLM_ACTIF", "true")
    monkeypatch.setenv("KERYX_SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("KERYX_SYSLOG_HOST", "127.0.0.1")
    monkeypatch.setenv("KERYX_SYSLOG_POLL_S", "3600")
    for nom in ("KERYX_LLM_POLL_S", "KERYX_SYNC_INTERVAL_S", "KERYX_NOTIFY_RETRY_S", "KERYX_ASTREINTE_TICK_S",
                "KERYX_REGLAGES_SEUIL_S", "KERYX_WAZUH_AGENTS_POLL_S", "KERYX_AUDIT_CONTROLE_S"):
        monkeypatch.setenv(nom, "3600")
    assert cli.main(["synchroniser"]) == 0          # aucun portail déclaré : rien à synchroniser
    capsys.readouterr()
    assert _nouveaux(avant) == set()


def test_application_sans_tache_de_fond(settings):
    """Tout est activé, chaque intervalle est non nul : la copie « sans tâche » ne démarre aucun fil."""
    actif = dataclasses.replace(settings, mode="console", llm_actif=True, smtp_host="127.0.0.1", syslog_host="127.0.0.1",
                                **dict.fromkeys(INTERVALLES_TACHES, 3600))
    sans = sans_taches_de_fond(actif)
    assert all(getattr(sans, k) == 0 for k in INTERVALLES_TACHES) and sans.llm_actif and sans.mode == "console"
    assert all(getattr(actif, k) == 3600 for k in INTERVALLES_TACHES)          # l'original n'est pas modifié
    assert mode_taches(sans) == "aucune"
    # Chaque tâche du registre a son intervalle dans INTERVALLES_TACHES, sauf la relève des demandes (mode worker).
    complet = taches.registre(dataclasses.replace(actif, taches="worker"))
    assert all(t.active for t in complet)
    assert not any(t.active for t in taches.registre(sans_taches_de_fond(dataclasses.replace(actif, taches="worker"))))
    avant = set(threading.enumerate())
    app = create_app(sans)
    assert _nouveaux(avant) == set() and app.state.taches.actives() == []
    # Même servie (cycle de vie complet), l'application « sans tâche » ne démarre rien.
    from fastapi.testclient import TestClient
    with TestClient(app):
        assert _nouveaux(avant) == set()
