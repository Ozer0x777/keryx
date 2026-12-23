"""Réglages des règles pour un client en Wazuh 5 (ADR-0040, complément du 23/12/2026) : aperçu de la règle, fichier du
client et envoi par l'API Content Manager. Les routes sont celles du générateur 4.x (routes_regles.py), qui choisit ce
module d'après la version du manager du client ; le circuit de validation, le registre et le bulletin sont les mêmes.

[PDIS IV.2.1.i, m, n, o : règles par client, validation avant mise en œuvre, historique, retour arrière ; IV.3.8.g :
cloisonnement] Keryx lit les règles avec le compte de lecture de l'indexeur du client. Il n'écrit qu'avec le compte
d'écriture des règles, sur un indexeur déclaré dédié au client, avec l'accord écrit du client, et la mise en service
reste la décision d'un manager.
"""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from . import alerte_wazuh, audit, reglages, wazuh_regles5 as w5, wazuh_sigma, wazuh_xml
from . import wazuh_agents as wa
from . import wazuh_context as wz
from .ids import utcnow
from .models import EnvoiRegles, RawAlert, Reglage, Tenant, Ticket, User

SUFFIXE = "_wazuh5.json"


def creer(ctx, o) -> SimpleNamespace:
    """`o` : outils communs aux deux versions, définis par routes_regles (verrou, vue d'un envoi, déclaration du
    déploiement, retour des réglages)."""
    settings, box = ctx.settings, ctx.box
    message = wazuh_xml.message

    def est(t: Tenant) -> bool:
        return wz.version_wazuh(t) == "5"       # choix de la Politique, version du manager, puis format des alertes

    def partage(db: DbSession, t: Tenant) -> str | None:
        """Raison de tenir l'indexeur du client pour partagé, ou None. Partagé par défaut, comme en 4.x."""
        raison = reglages.manager_partage(db, t)
        if raison is None and t.wazuh_indexer_url and db.scalar(select(func.count()).select_from(Tenant).where(
                Tenant.id != t.id, Tenant.wazuh_indexer_url == t.wazuh_indexer_url)):
            raison = "Un autre client lit le même indexeur Wazuh."
        return raison

    def _config(t: Tenant, compte: str) -> wa.ApiConfig:
        if not t.wazuh_indexer_url:
            raise HTTPException(409, "Adresse de l'indexeur Wazuh non configurée (Administration).")
        champs = ("wazuh_indexer_user", "wazuh_indexer_password") if compte == "lecture" else \
            ("wazuh_regles_user", "wazuh_regles_password")
        if not (getattr(t, champs[0]) and getattr(t, champs[1])):
            raise HTTPException(409, "Compte de lecture de l'indexeur Wazuh non configuré (Administration)." if compte == "lecture"
                                else "Compte d'écriture des règles non configuré (Administration).")
        try:
            endpoint = wz.parse_indexer_url(t.wazuh_indexer_url, settings.wazuh_allow_loopback)
        except wz.ConfigError as exc:
            raise HTTPException(409, f"Le réglage de l'indexeur Wazuh de ce client est refusé : {exc}") from exc
        try:
            ident, secret = (box.decrypt(getattr(t, c), f"{c}:{t.id}") for c in champs)
        except Exception:  # noqa: BLE001 - clé maîtresse changée : le compte n'est plus déchiffrable
            raise HTTPException(409, "Le compte de l'indexeur Wazuh n'est plus lisible : un Admin doit le ressaisir.") from None
        return wa.ApiConfig(endpoint=endpoint, username=ident, password=secret, tls_verify=t.wazuh_tls_verify,
                            ca_pem=t.wazuh_ca_pem, allow_loopback=settings.wazuh_allow_loopback)

    def _lire(t: Tenant, ids: set) -> dict:
        ids = {x for x in ids if wazuh_sigma.UUID.match(x or "")}
        if not ids:
            return {}
        s = w5.Session(_config(t, "lecture"))
        try:
            return w5.lire(s, sorted(ids))
        except w5.Refus as exc:
            raise HTTPException(409, exc.message) from exc
        except wa.ApiError as exc:
            raise HTTPException(502, exc.message) from exc
        finally:
            s.close()

    def regle_connue(t: Tenant, rule_id: str) -> bool:
        """La règle existe-t-elle dans l'indexeur du client ? Sert à ouvrir un réglage sur une règle Wazuh 5 qui n'a
        pas encore produit de ticket dans Keryx."""
        return rule_id in _lire(t, {rule_id})

    def _generer(db: DbSession, user: User, t: Tenant, items: list[Reglage], autres_regles: set = frozenset()):
        """(résultats par règle, raison du partage). Les réglages sont regroupés par règle de l'indexeur : une règle
        peut être connue par son identifiant Content Manager et par celui de ses alertes."""
        raison = partage(db, t)
        lues = _lire(t, {r.rule_id for r in items} | set(autres_regles))
        groupes: dict[str, dict] = {}
        for r in sorted(items, key=lambda r: r.seq):
            lue = lues.get(r.rule_id)
            g = groupes.setdefault(lue["id"] if lue else f"?{r.rule_id}", {"rule_id": r.rule_id, "lue": lue, "items": []})
            g["items"].append(r)
        for rid in sorted(autres_regles):
            lue = lues.get(rid)
            if lue:
                groupes.setdefault(lue["id"], {"rule_id": rid, "lue": lue, "items": []})
        agents = reglages.agents_client(db, t)
        visibles = {x.key for x in user.tenants}
        return [wazuh_sigma.regle(g["rule_id"], g["lue"], g["items"], cle=t.key, partage=raison is not None,
                                  groupe=t.wazuh_api_group, agents_client=agents, cles_visibles=visibles)
                for _, g in sorted(groupes.items())], raison

    def _du_fichier(db: DbSession, t: Tenant) -> tuple[list[Reglage], set]:
        """Réglages du fichier, et règles d'autres réglages du client : un réglage retiré ou abandonné après sa mise en
        service peut avoir laissé sa marque dans une règle, que la génération retire."""
        tous = db.scalars(select(Reglage).where(Reglage.tenant_id == t.id, Reglage.application == "wazuh_manuel")
                          .order_by(Reglage.seq)).all()
        items = [r for r in tous if r.statut in wazuh_sigma.STATUTS_FICHIER]
        vus = {r.rule_id for r in items}
        return items, {r.rule_id for r in tous if r.statut == "abandonne" and r.valide_par and r.rule_id
                       and r.rule_id not in vus and wazuh_sigma.UUID.match(r.rule_id)}

    def construire(db: DbSession, user: User, t: Tenant):
        """Fichier `keryx_<CLE>_wazuh5.json` du client : une requête par règle à modifier. Rend (vue, résultats)."""
        items, autres = _du_fichier(db, t)
        sans_regle = [r for r in items if not r.rule_id]
        resultats, raison = _generer(db, user, t, [r for r in items if r.rule_id], autres)
        par_ref = {r.ref: r for r in items}
        inclus, exclus = [], [{"ref": r.ref, "type": r.type, "statut": r.statut, "rule_id": None, "numero": None,
                               **o.raison(message(wazuh_xml.A_LA_MAIN))} for r in sans_regle]
        for res in resultats:
            for ref, avert in res.inclus:
                r = par_ref[ref]
                inclus.append({"ref": ref, "type": r.type, "statut": r.statut, "rule_id": r.rule_id, "numero": None,
                               "avertissements": avert})
            for ref, msg in res.exclus:
                r = par_ref[ref]
                exclus.append({"ref": ref, "type": r.type, "statut": r.statut, "rule_id": r.rule_id, "numero": None,
                               **o.raison(msg)})
        ordre = {r.ref: r.seq for r in items}
        inclus.sort(key=lambda x: ordre[x["ref"]])
        exclus.sort(key=lambda x: ordre[x["ref"]])
        contenu, sha = wazuh_sigma.fichier(t.key, resultats)
        nom = wazuh_sigma.nom_fichier(t.key)
        vue = {"client": t.key, "format": wazuh_sigma.FORMAT, "nom": nom, "contenu": contenu, "sha256": sha,
               "version_suggeree": f"{nom} {sha[:12]}", "partage": raison, "version_wazuh": t.wazuh_manager_version,
               "dedie_declare": bool(t.wazuh_manager_dedie), "inclus": inclus, "exclus": exclus,
               "regles": [{"id": res.id, "rule_id": res.rule_id, "titre": res.titre, "reglages": [x for x, _ in res.inclus],
                           "retrait": res.retrait, "a_jour": res.a_jour} for res in resultats if res.resource is not None]}
        return vue, resultats

    def apercu(db: DbSession, user: User, r: Reglage, t: Tenant) -> dict:
        """Règle Wazuh 5 du réglage : la règle de l'indexeur telle qu'elle sera une fois ce réglage en service, avec
        les autres réglages du fichier qui portent sur elle."""
        base = {"format": wazuh_sigma.FORMAT, "fichier": wazuh_sigma.nom_fichier(t.key),
                "dans_fichier": r.statut in wazuh_sigma.STATUTS_FICHIER, "numero": None, "provisoire": False,
                "xml": None, "regle": None, "regle_id": None, "titre": None, "avertissements": [], "partage": None}
        if r.application != "wazuh_manuel":
            return {**base, "dans_fichier": False, "disponible": False, "generable": False,
                    **o.raison(message("Exception appliquée par Keryx à l'ingestion : aucune règle Wazuh."))}
        if not r.rule_id:
            return {**base, "disponible": True, "generable": False, **o.raison(message(wazuh_xml.A_LA_MAIN))}
        items = [x for x in _du_fichier(db, t)[0] if x.rule_id]
        if r.id not in {x.id for x in items}:
            items.append(r)
        try:
            resultats, raison = _generer(db, user, t, items)
        except HTTPException as exc:
            return {**base, "disponible": False, "generable": False, **o.raison(message(str(exc.detail)))}
        for res in resultats:
            for ref, avert in res.inclus:
                if ref == r.ref:
                    return {**base, "disponible": True, "generable": True, **o.raison(None), "partage": raison,
                            "regle": res.json(), "regle_id": res.id, "titre": res.titre, "avertissements": avert}
            for ref, msg in res.exclus:
                if ref == r.ref:
                    return {**base, "disponible": True, "generable": False, **o.raison(msg), "partage": raison}
        return {**base, "disponible": True, "generable": False, **o.raison(message(wazuh_xml.A_LA_MAIN))}   # pragma: no cover

    # ------------------------------------------------------------------ envoi par l'API Content Manager
    def raisons_envoi(db: DbSession, t: Tenant) -> list[dict]:
        """Ce qui empêche Keryx d'écrire dans l'indexeur du client ; vide : envoi possible. Mêmes garde-fous qu'en 4.x."""
        out = []
        raison = partage(db, t)
        if raison:
            out.append(message("Wazuh tenu pour partagé : {raison} Keryx n'écrit que dans un indexeur dédié au client (un "
                               "compte qui écrit des règles agit sur les règles de tous les clients de l'indexeur).",
                               raison=raison))
        if not t.wazuh_indexer_url:
            out.append(message("Adresse de l'indexeur Wazuh non configurée (Administration)."))
        if not t.wazuh_regles_accord:
            out.append(message("Accord écrit du client non enregistré (Administration)."))
        if not (t.wazuh_regles_user and t.wazuh_regles_password):
            out.append(message("Compte d'écriture des règles non configuré (Administration)."))
        return out

    def _echantillons(db: DbSession, t: Tenant, resultats: list) -> list[tuple]:
        """Événements Wazuh 5 conservés à rejouer : pour chaque réglage, jusqu'à 5 événements qu'il vise et 5 autres de
        la même règle, sur 90 jours. Rend (réglage, visé, événement, agent, identifiant de la règle)."""
        out: list[tuple] = []
        for res in resultats:
            refs = [ref for ref, _ in res.inclus]
            if res.resource is None or not refs:
                continue
            for r in db.scalars(select(Reglage).where(Reglage.tenant_id == t.id, Reglage.ref.in_(refs)).order_by(Reglage.seq)):
                vises, autres = [], []
                for p in db.scalars(select(RawAlert.payload).join(Ticket, RawAlert.ticket_id == Ticket.id).where(
                        Ticket.tenant_id == t.id, Ticket.rule_id == r.rule_id,
                        RawAlert.received_at >= utcnow() - o.REJEU_FENETRE).order_by(RawAlert.received_at.desc()).limit(200)):
                    try:
                        ev = json.loads(p)
                    except ValueError:
                        continue
                    ev = alerte_wazuh.corps(ev)        # finding conservé avec son enveloppe de recherche (ADR-0047)
                    if not isinstance(ev.get("wazuh"), dict):
                        continue                       # alerte Wazuh 4.x : elle ne se rejoue pas dans Wazuh 5
                    vise = r.type != "exception" or wazuh_sigma.vise(r.definition, ev)
                    agent = ev["wazuh"].get("agent") if isinstance(ev["wazuh"].get("agent"), dict) else {}
                    ev = {**ev, "wazuh": {k: v for k, v in ev["wazuh"].items() if k != "rule"}}
                    lot = vises if vise else autres
                    if len(lot) < w5.REJEU_PAR_REGLAGE:
                        lot.append((r, vise, ev, str(agent.get("name") or "")[:200], res.id))
                    if len(vises) >= w5.REJEU_PAR_REGLAGE and len(autres) >= w5.REJEU_PAR_REGLAGE:
                        break
                out += vises + autres
        return out[:w5.REJEU_MAX]

    def _essayer(s: w5.Session, lots: list[tuple], refs: list[str], plan: dict) -> dict:
        details, c = [], {"ok": 0, "ko": 0, "non_concluant": 0}
        integ = w5.integrations(s, sorted({x[4] for x in lots})) if lots else {}
        for r, vise, ev, agent, ident in lots:
            if ident not in integ:
                continue
            avant = w5.tester(s, "custom", integ[ident], ev, ident)
            apres = w5.tester(s, "test", integ[ident], ev, ident)
            v = w5.verdict(r.type, vise, (r.definition or {}).get("niveau_cible"), avant, apres)
            c[v] += 1
            details.append({"reglage": r.ref, "numero": None, "vise": vise, "agent": agent,
                            "regle_obtenue": ident if apres["detecte"] else None, "niveau": apres["niveau"], "verdict": v})
        rejoues = {d["reglage"] for d in details}
        return {"rejouees": len(details), **c, "sans_alerte": [x for x in refs if x not in rejoues], "details": details,
                "relues": len(plan), "ecrites": sorted(plan)}

    def _plan(e: EnvoiRegles) -> dict:
        """Règles écrites par cet envoi, relues dans le fichier qu'il a gardé."""
        ecrites = set((e.essai or {}).get("ecrites") or [])
        regles = json.loads(e.contenu)["regles"] if e.contenu else []
        return {x["id"]: x["requete"]["corps"]["resource"] for x in regles if x["id"] in ecrites}

    def envoyer(db: DbSession, user: User, t: Tenant) -> dict:
        """Écrit les règles du fichier dans l'espace Draft de l'indexeur, les promeut dans l'espace Test, les relit et
        les essaie sur les événements conservés. Rien ne change en service : la promotion vers l'espace Custom reste
        la décision d'un manager. Essai refusé ou erreur : les règles d'avant sont remises."""
        raisons = raisons_envoi(db, t)
        if raisons:
            raise HTTPException(409, raisons[0]["texte"])
        vue, resultats = construire(db, user, t)
        o.liberer_perimes(db, t)
        envois = o.envois_de(db, t)
        if envois and envois[0].statut == "depose" and envois[0].fichier.endswith(SUFFIXE):
            raise HTTPException(409, "Un envoi attend sa mise en service : le mettre en service ou l'annuler avant un "
                                     "nouvel envoi.")
        refs = [x["ref"] for x in vue["inclus"]]
        plan = {res.id: res.resource for res in resultats if res.resource is not None and not res.a_jour}
        actuelles = {res.id: res.actuelle for res in resultats if res.id in plan}
        e = EnvoiRegles(tenant_id=t.id, statut="en_cours", par=user.username, fichier=vue["nom"], sha256=vue["sha256"],
                        contenu=vue["contenu"], reglages=refs, essai={}, deployes=[])
        cfg = _config(t, "ecriture")
        db.add(e)
        o.prendre(db, e, t)
        lots = _echantillons(db, t, resultats)
        s = w5.Session(cfg, w5.ENVOI_TIMEOUT_S, "d'écriture des règles")
        avant, remis = None, False
        try:
            e.version_wazuh = t.wazuh_manager_version
            avant = w5.precedent(s, plan, actuelles)
            e.precedent = json.dumps({"format": wazuh_sigma.FORMAT, "regles": avant}, ensure_ascii=False, sort_keys=True)
            e.precedent_sha256 = hashlib.sha256(e.precedent.encode()).hexdigest()
            w5.deposer(s, plan)
            e.essai = _essayer(s, lots, refs, plan)
            if e.essai["ko"]:
                w5.remettre(s, avant, False)
                remis = True
                e.statut, e.message = "refuse", ("Essai refusé : la règle modifiée détecte encore un événement visé, ou ne "
                                                 "détecte plus un événement qu'elle ne vise pas. Les règles d'avant ont "
                                                 "été remises.")
            else:
                e.statut = "depose"
        except (wa.ApiError, w5.Refus) as exc:
            texte = exc.message
            if avant is not None and not remis:
                try:
                    w5.remettre(s, avant, False)
                    texte += " Les règles d'avant ont été remises."
                except (wa.ApiError, w5.Refus) as exc2:
                    texte += f" Les règles d'avant N'ONT PAS pu être remises ({exc2.message}) : vérifier l'indexeur."
            e.statut, e.message = "erreur", texte
        except Exception:
            if avant is not None and not remis:
                try:
                    w5.remettre(s, avant, False)
                except Exception:  # noqa: BLE001 - l'erreur d'origine prime
                    pass
            db.rollback()
            e = db.get(EnvoiRegles, e.id)
            e.statut, e.message, e.verrou = "erreur", "Erreur interne pendant l'envoi : vérifier les règles dans l'indexeur.", None
            db.commit()
            raise
        finally:
            s.close()
        e.verrou, e.updated_at = None, utcnow()
        audit.record(db, user.username, "reglage.envoi_wazuh", "tenant", t.key, t.id,
                     {"fichier": e.fichier, "format": wazuh_sigma.FORMAT, "sha256": e.sha256,
                      "precedent_sha256": e.precedent_sha256, "statut": e.statut, "reglages": refs,
                      "regles": sorted(plan), "version_wazuh": e.version_wazuh,
                      "essai": {k: e.essai.get(k) for k in ("rejouees", "ok", "ko", "non_concluant", "relues")} if e.essai else None,
                      **({"message": e.message} if e.message else {})})
        ctx.commit(db)
        return o.vue_envoi(e, True)

    def mettre_en_service(db: DbSession, user: User, t: Tenant, ident: str) -> dict:
        """Promeut les règles de l'espace Test dans l'espace Custom : décision d'un manager, après l'essai. Les réglages
        validés du fichier sont alors déclarés déployés, avec le nom et l'empreinte du fichier comme version."""
        raisons = raisons_envoi(db, t)
        if raisons:
            raise HTTPException(409, raisons[0]["texte"])
        o.liberer_perimes(db, t)
        e = o.dernier_envoi(db, t, ident, ("depose",))
        cfg = _config(t, "ecriture")
        o.prendre(db, e, t)
        s = w5.Session(cfg, w5.ENVOI_TIMEOUT_S, "d'écriture des règles")
        try:
            w5.mettre_en_service(s, _plan(e))
        except (wa.ApiError, w5.Refus) as exc:
            e.verrou, e.updated_at = None, utcnow()
            audit.record(db, user.username, "reglage.recharge_wazuh", "tenant", t.key, t.id,
                         {"envoi": e.id, "format": wazuh_sigma.FORMAT, "sha256": e.sha256, "erreur": exc.message})
            ctx.commit(db)
            raise HTTPException(409 if isinstance(exc, w5.Refus) or exc.reason in ("droits", "refus") else 502, exc.message) from exc
        finally:
            s.close()
        now = utcnow()
        t = db.get(Tenant, t.id)
        e.statut, e.message, e.recharge_par, e.recharge_at = "recharge", None, user.username, now
        o.declarer_deploye(db, t, e, user.username, now)
        e.verrou, e.updated_at = None, now
        audit.record(db, user.username, "reglage.recharge_wazuh", "tenant", t.key, t.id,
                     {"envoi": e.id, "format": wazuh_sigma.FORMAT, "sha256": e.sha256, "deployes": e.deployes})
        ctx.commit(db)
        return o.vue_envoi(e, True)

    def annuler(db: DbSession, user: User, t: Tenant, ident: str) -> dict:
        """Retour arrière : les règles d'avant l'envoi sont remises dans les espaces Draft et Test, et dans l'espace
        Custom si l'envoi avait été mis en service ; les réglages qu'il avait déployés repassent en « validé »."""
        o.liberer_perimes(db, t)
        e = o.dernier_envoi(db, t, ident, ("depose", "recharge"))
        cfg = _config(t, "ecriture")
        o.prendre(db, e, t)
        en_service = e.statut == "recharge"
        avant = json.loads(e.precedent)["regles"] if e.precedent else {}
        s = w5.Session(cfg, w5.ENVOI_TIMEOUT_S, "d'écriture des règles")
        try:
            w5.remettre(s, avant, en_service)
        except (wa.ApiError, w5.Refus) as exc:
            e.verrou, e.updated_at = None, utcnow()
            ctx.commit(db)
            raise HTTPException(502, exc.message) from exc
        finally:
            s.close()
        now = utcnow()
        t = db.get(Tenant, t.id)
        o.retour_reglages(db, t, e, user.username, now, en_service,
                          "Retour arrière de l'envoi des règles : règles précédentes remises dans l'indexeur Wazuh.")
        e.statut, e.annule_par, e.annule_at = "annule", user.username, now
        e.verrou, e.updated_at = None, now
        audit.record(db, user.username, "reglage.retour_wazuh", "tenant", t.key, t.id,
                     {"envoi": e.id, "format": wazuh_sigma.FORMAT, "sha256_retire": e.sha256,
                      "sha256_remis": e.precedent_sha256, "recharge": en_service})
        ctx.commit(db)
        return o.vue_envoi(e, True)

    return SimpleNamespace(est=est, partage=partage, regle_connue=regle_connue, construire=construire, apercu=apercu,
                           raisons_envoi=raisons_envoi, envoyer=envoyer, mettre_en_service=mettre_en_service,
                           annuler=annuler, SUFFIXE=SUFFIXE)
