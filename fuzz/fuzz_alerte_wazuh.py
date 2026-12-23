"""Cible de fuzzing : lecture d'une alerte Wazuh, donnée non fiable (keryx/alerte_wazuh.py, keryx/ingest.py,
PDIS IV.2.1.w). Les deux formats passent par la même lecture : alerte Wazuh 4.x et finding Wazuh 5 (ADR-0047).

Entrée : octets interprétés comme JSON quand c'est possible, sinon comme valeurs aléatoires réparties dans les
champs d'une alerte 4.x ou, une fois sur deux, d'un finding. Propriétés : seule AlertRejected peut être levée ; le corps du ticket respecte la liste
blanche HTML (fuzz/commun.py) ; le titre est borné et tient sur une ligne ; la classification est bornée ; la date
de détection est toujours une date avec fuseau.
Lancer : python fuzz/fuzz_alerte_wazuh.py -max_total_time=60 (Atheris, voir fuzz/README.md).
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fuzz.commun import Defaut, verifier_html  # noqa: E402
from keryx.ids import parse_wazuh_timestamp  # noqa: E402
from keryx import alerte_wazuh  # noqa: E402
from keryx.ingest import TITLE_MAX, AlertRejected, build_body, short_title  # noqa: E402
from keryx.observables import extraire  # noqa: E402

CHAMPS = ("rule", "agent", "data", "decoder", "timestamp", "location", "id", "full_log")


def _alerte(donnees: bytes):
    """JSON si l'entrée en est ; sinon une alerte dont chaque champ reçoit un morceau de l'entrée."""
    texte = donnees.decode("utf-8", errors="replace")
    try:
        return json.loads(texte)
    except (ValueError, RecursionError):
        pass
    morceaux = texte.split("\x00")
    if len(donnees) % 2:
        # Finding Wazuh 5, dans son enveloppe de recherche : mêmes morceaux, répartis dans le Wazuh Common Schema.
        niveau = alerte_wazuh.NIVEAUX_5[len(morceaux) % len(alerte_wazuh.NIVEAUX_5)]
        m = (morceaux + [texte] * 4)[:5]
        return {"_index": m[1], "_id": m[2], "_source": {
            "@timestamp": m[3], "message": texte, "event": {"original": texte, "doc_id": m[4]},
            "source": {"ip": m[1]}, "user": {"name": m[2]},
            "wazuh": {"rule": {"id": morceaux[0][:64], "level": niveau, "title": texte, "tags": morceaux,
                               "mitre": {"technique": {"id": morceaux, "name": morceaux[:1]}, "tactic": {"name": morceaux}},
                               "compliance": {"pci_dss": morceaux[1:3]}},
                      "agent": {"id": m[1], "name": m[2], "groups": morceaux, "host": {"ip": [m[3]]}},
                      "cluster": {"name": m[4], "node": m[1]}, "integration": {"name": m[2]},
                      "protocol": {"location": m[3]}, "space": {"name": m[4]}}}}
    alerte = {"rule": {"id": morceaux[0][:10], "level": len(morceaux), "description": texte,
                       "groups": morceaux, "pci_dss": morceaux[1:3]}}
    for champ, valeur in zip(CHAMPS[1:], morceaux[1:], strict=False):
        alerte[champ] = {"name": valeur, "id": valeur, "ip": valeur, "srcip": valeur} if champ in ("agent", "data", "decoder") else valeur
    return alerte


def verifier(donnees: bytes) -> None:
    alerte = _alerte(donnees)
    if not isinstance(alerte, dict):
        return  # refusé avant la lecture par le schéma de la route d'ingestion
    try:
        a = alerte_wazuh.lire(alerte)  # comme ingest_alert
    except AlertRejected:
        return
    if a.battement:
        return  # battement de cœur : jamais de ticket
    corps = build_body(a)
    verifier_html(corps)
    if "\x00" in corps:
        raise Defaut("caractère nul dans le corps (refusé par PostgreSQL)")
    if a.format == alerte_wazuh.FORMAT_5 and a.niveau_origine not in alerte_wazuh.NIVEAUX_5:
        raise Defaut(f"niveau de finding hors de l'échelle : {a.niveau_origine!r}")
    if len(a.rule_id) > 64 or len(a.niveau_origine) > 16 or (a.wazuh_id is not None and len(a.wazuh_id) > 64):
        raise Defaut("identifiant ou niveau plus long que sa colonne")
    extraire(alerte)                                # éléments relevés : ne lève jamais
    titre = short_title(a.description, a.agent_name)
    if any(c < " " or "\x7f" <= c < "\xa0" or "\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069"
           or "\ud800" <= c <= "\udfff" for c in titre):
        raise Defaut(f"caractère de contrôle dans le titre : {titre[:80]!r}")
    if len(titre) > TITLE_MAX + 1 + len(" — ") + 200:
        raise Defaut(f"titre trop long : {len(titre)} caractères")
    classes = a.classification
    if len(classes) > 50 * 7 or any(len(c) > 140 or "\x00" in c for c in classes):
        raise Defaut("classification non bornée ou avec caractère nul")
    date = parse_wazuh_timestamp(a.horodatage)
    if date.tzinfo is None:
        raise Defaut("date de détection sans fuseau")


if __name__ == "__main__":
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, verifier)
    atheris.Fuzz()
