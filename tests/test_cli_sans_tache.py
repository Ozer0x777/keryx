"""Une commande en ligne ne démarre aucune tâche de fond : un fil lancé par `keryx synchroniser` mourrait avec la
commande au milieu de son travail (une analyse du modèle local prise puis abandonnée bloque la file et finit en erreur).
L'application y est construite avec tous les intervalles à zéro (keryx.config.sans_taches_de_fond)."""
import dataclasses
import threading

from keryx import cli
from keryx.api import create_app
from keryx.config import INTERVALLES_TACHES, sans_taches_de_fond

from .conftest import SECRET_KEY

TACHES = {"notify-retry", "astreinte", "seuil-reglages", "parc-wazuh", "analyse-llm", "synchro-portails", "export-audit"}


def _nouveaux(avant: set) -> set[str]:
    """Fils démarrés depuis le relevé `avant` (d'autres tests de la suite laissent tourner leurs propres fils)."""
    return {t.name for t in threading.enumerate() if t not in avant}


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
                "KERYX_REGLAGES_SEUIL_S", "KERYX_WAZUH_AGENTS_POLL_S"):
        monkeypatch.setenv(nom, "3600")
    assert cli.main(["synchroniser"]) == 0          # aucun portail déclaré : rien à synchroniser
    capsys.readouterr()
    assert not _nouveaux(avant) & TACHES


def test_application_sans_tache_de_fond(settings):
    """Tout est activé, chaque intervalle est non nul : la copie « sans tâche » ne démarre aucun fil."""
    actif = dataclasses.replace(settings, mode="console", llm_actif=True, smtp_host="127.0.0.1", syslog_host="127.0.0.1",
                                **dict.fromkeys(INTERVALLES_TACHES, 3600))
    sans = sans_taches_de_fond(actif)
    assert all(getattr(sans, k) == 0 for k in INTERVALLES_TACHES) and sans.llm_actif and sans.mode == "console"
    assert all(getattr(actif, k) == 3600 for k in INTERVALLES_TACHES)          # l'original n'est pas modifié
    avant = set(threading.enumerate())
    create_app(sans)
    assert _nouveaux(avant) == set()
