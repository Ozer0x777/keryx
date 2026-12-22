"""Horodatage de confiance RFC 3161 : demande à une autorité d'horodatage (TSA) et vérification de la réponse.

[RFC 3161 ; ISO/IEC 27037 ; plan : horodatage des pièces et des points de contrôle d'audit] Seule l'empreinte d'un message
« keryx-v1:<type>:<id>:<sha256> » quitte Keryx, jamais le contenu. La réponse est vérifiée (signature, chaîne jusqu'aux
certificats d'autorité configurés, empreinte et nonce de la demande) avant d'être conservée ; elle peut être revérifiée
à tout moment, hors ligne, avec les mêmes certificats.
"""
from __future__ import annotations

import datetime as dt
import logging
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from rfc3161_client import (HashAlgorithm, PKIStatus, TimestampRequestBuilder, VerifierBuilder, decode_timestamp_response)
from rfc3161_client.errors import VerificationError

log = logging.getLogger("keryx.horodatage")

HTTP_TIMEOUT = 10.0
DELAI_TOTAL_S = 30.0                 # échéance de la lecture de la réponse, en plus du délai par opération
REPONSE_MAX_OCTETS = 64 * 1024       # un jeton d'horodatage, certificats compris, tient en quelques kilo-octets


class TimestampError(Exception):
    """Erreur d'horodatage : le message est destiné à l'utilisateur."""


def message_for(object_type: str, object_id: str, digest: str) -> bytes:
    return f"keryx-v1:{object_type}:{object_id}:{digest}".encode()


def load_authorities(pem_path: str | None) -> tuple[list[x509.Certificate], list[x509.Certificate]]:
    """Renvoie (racines, intermédiaires) lus dans un fichier PEM : un certificat auto-signé est une racine."""
    if not pem_path:
        raise TimestampError("Certificats de l'autorité d'horodatage non configurés (KERYX_TSA_CA_FILE).")
    try:
        with open(pem_path, "rb") as f:
            certs = x509.load_pem_x509_certificates(f.read())
    except (OSError, ValueError) as exc:
        raise TimestampError("Certificats de l'autorité d'horodatage illisibles.") from exc
    roots = [c for c in certs if c.issuer == c.subject]
    if not roots:
        raise TimestampError("Aucun certificat racine dans le fichier de l'autorité d'horodatage.")
    return roots, [c for c in certs if c.issuer != c.subject]


def _verifier(request, roots, intermediates, policy_oid: str | None = None):
    b = VerifierBuilder.from_request(request) if request is not None else VerifierBuilder()
    if policy_oid:
        b = b.policy_id(x509.ObjectIdentifier(policy_oid))   # la réponse doit porter la politique attendue
    for r in roots:
        b = b.add_root_certificate(r)
    for i in intermediates:
        b = b.add_intermediate_certificate(i)
    return b.build()


# ---------------------------------------------------------------- vérification de secours par OpenSSL
# Certaines autorités (dont Certum, autorité de l'UE essayée) produisent des réponses dont l'ensemble de certificats n'est
# pas dans l'ordre DER canonique : le décodeur strict de rfc3161-client les refuse, OpenSSL les valide. Dans ce cas, la
# vérification passe par `openssl ts -verify` (l'outil doit être installé), à la date attestée (-attime).
# L'heure peut porter des fractions de seconde (« 12:34:56.789 ») : elles sont acceptées et ignorées (seconde entière).
_TIME = re.compile(r"Time stamp:\s+(\w{3})\s+(\d+)\s+(\d\d:\d\d:\d\d)(?:\.\d+)?\s+(\d{4})")
_SERIAL = re.compile(r"Serial number:\s+(\S+)")


def _decimal_serial(text: str) -> str:
    """Numéro de série en décimal, comme sur le chemin du décodeur strict (OpenSSL l'affiche en hexadécimal, « 0x… »)."""
    m = _SERIAL.search(text)
    if not m:
        return "?"
    raw = m.group(1)
    try:
        return str(int(raw, 16)) if raw.lower().startswith("0x") else str(int(raw))
    except ValueError:
        return raw


def _openssl(*args: str) -> subprocess.CompletedProcess:
    exe = shutil.which("openssl")
    if not exe:
        raise TimestampError("Réponse non décodable par le décodeur strict et OpenSSL introuvable (installer le paquet openssl).")
    return subprocess.run([exe, *args], capture_output=True, text=True, timeout=30)


def _openssl_verify(token: bytes, message: bytes | None, request: bytes | None, ca_file: str, policy_oid: str | None) -> dict:
    with tempfile.TemporaryDirectory() as d:
        tok = os.path.join(d, "r.tsr")
        open(tok, "wb").write(token)
        text = _openssl("ts", "-reply", "-in", tok, "-text")
        m = _TIME.search(text.stdout)
        if text.returncode != 0 or not m:
            raise TimestampError("Réponse de l'autorité d'horodatage illisible.")
        when = dt.datetime.strptime(" ".join(m.groups()), "%b %d %H:%M:%S %Y").replace(tzinfo=dt.timezone.utc)
        serial = _decimal_serial(text.stdout)
        policy_found = (re.search(r"Policy OID:\s+(\S+)", text.stdout) or [None, ""])[1]
        args = ["ts", "-verify", "-in", tok, "-CAfile", ca_file, "-attime", str(int(when.timestamp()))]
        if request is not None:
            q = os.path.join(d, "q.tsq")
            open(q, "wb").write(request)
            args += ["-queryfile", q]
        else:
            msg = os.path.join(d, "m.bin")
            open(msg, "wb").write(message or b"")
            args += ["-data", msg]
        if policy_oid:
            # « openssl ts -verify » ne contrôle pas la politique : on la compare nous-mêmes (OID numérique obligatoire,
            # sinon on refuse plutôt que de supposer).
            found = (re.search(r"Policy OID:\s+(\S+)", text.stdout) or [None, ""])[1]
            if not re.fullmatch(r"\d+(\.\d+)+", found):
                raise TimestampError("Politique d'horodatage non vérifiable (identifiant non numérique dans la réponse).")
            if found != policy_oid:
                raise TimestampError(f"Politique d'horodatage inattendue : {found} (attendu : {policy_oid}).")
        v = _openssl(*args)
        if "Verification: OK" not in v.stdout + v.stderr:
            # Le détail d'OpenSSL (qui peut citer des chemins de fichiers du serveur) va au journal, pas à l'utilisateur.
            log.warning("openssl ts -verify a refusé le jeton : %s", (v.stderr.strip().splitlines() or ["sans détail"])[-1][:300])
            raise TimestampError("Réponse de l'autorité d'horodatage non valide : vérification refusée par OpenSSL.")
    return {"gen_time": when, "serial": serial, "policy": policy_found}


def controler_reglage(settings) -> None:
    """Contrôle KERYX_TSA_URL, au démarrage et avant chaque demande. https obligatoire ; http:// seulement avec
    KERYX_TSA_ALLOW_HTTP (certaines autorités publiques ne répondent qu'en clair) et sans aucun identifiant, qui
    partirait en clair. Lève TimestampError. [OWASP ASVS 5.0.0, 12.3.1, lu par extraits : à relire avant inscription]"""
    v = (settings.tsa_url or "").strip()
    try:
        u = urlsplit(v)
        port = u.port
    except ValueError:
        raise TimestampError("KERYX_TSA_URL invalide.") from None
    if port is not None and not 1 <= port <= 65535:
        raise TimestampError("KERYX_TSA_URL invalide.")
    if u.scheme not in ("http", "https"):
        raise TimestampError("KERYX_TSA_URL doit commencer par https://.")
    if any(ord(c) <= 32 or ord(c) == 127 for c in v) or not u.hostname:
        raise TimestampError("KERYX_TSA_URL invalide.")
    if "@" in u.netloc:
        raise TimestampError("KERYX_TSA_URL ne doit pas contenir d'identifiants : les régler par KERYX_TSA_USER et "
                             "KERYX_TSA_PASSWORD, ou KERYX_TSA_BEARER.")
    if u.scheme == "https":
        return
    if not settings.tsa_allow_http:
        raise TimestampError("KERYX_TSA_URL doit être en https (http:// : seulement avec KERYX_TSA_ALLOW_HTTP=true, pour "
                             "une autorité qui ne répond qu'en clair, et sans identifiant).")
    if settings.tsa_user or settings.tsa_password or settings.tsa_bearer:
        raise TimestampError("KERYX_TSA_URL en http:// est refusée avec KERYX_TSA_USER, KERYX_TSA_PASSWORD ou "
                             "KERYX_TSA_BEARER : ces identifiants partiraient en clair. Passer l'adresse en https ou "
                             "retirer les identifiants.")


def _contexte_tls(settings=None) -> ssl.SSLContext:
    """Contexte TLS explicite : autorités du système d'exploitation, ou le fichier désigné par SSL_CERT_FILE (dans le
    kit Docker : KERYX_CA_BUNDLE), nom d'hôte vérifié, TLS 1.2 au minimum. Il remplace la lecture de l'environnement par
    httpx (trust_env), coupée pour ne plus lire HTTP(S)_PROXY."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if settings is not None and settings.tsa_client_cert:
        try:
            ctx.load_cert_chain(settings.tsa_client_cert, settings.tsa_client_key or None)
        except (OSError, ssl.SSLError) as exc:
            raise TimestampError("Certificat client de l'horodatage illisible (KERYX_TSA_CLIENT_CERT, "
                                 "KERYX_TSA_CLIENT_KEY).") from exc
    return ctx


def _client(settings=None, **kwargs) -> httpx.Client:
    """Ni mandataire d'environnement, ni fichier .netrc, ni redirection suivie."""
    return httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=False, trust_env=False, verify=_contexte_tls(settings),
                        **kwargs)


def make_client(settings) -> httpx.Client:
    """Client HTTP vers l'autorité, avec l'authentification configurée (Basic, Bearer ou certificat client)."""
    if settings.tsa_url:
        controler_reglage(settings)
    kwargs: dict = {}
    if settings.tsa_user and settings.tsa_password:
        kwargs["auth"] = httpx.BasicAuth(settings.tsa_user, settings.tsa_password)
    elif settings.tsa_bearer:
        kwargs["headers"] = {"Authorization": f"Bearer {settings.tsa_bearer}"}
    return _client(settings, **kwargs)


def _lire_borne(r: httpx.Response, echeance: float) -> bytes:
    """Lit la réponse sans dépasser REPONSE_MAX_OCTETS ni l'échéance : une autorité usurpée ne sature pas la mémoire."""
    trop = TimestampError("La réponse de l'autorité d'horodatage dépasse la taille admise.")
    annonce = r.headers.get("content-length")
    if annonce and annonce.isdigit() and int(annonce) > REPONSE_MAX_OCTETS:
        raise trop
    recu = bytearray()
    for morceau in r.iter_raw(16384):
        recu += morceau
        if len(recu) > REPONSE_MAX_OCTETS:
            raise trop
        if time.monotonic() > echeance:
            raise TimestampError("L'autorité d'horodatage n'a pas répondu dans le délai imparti.")
    return bytes(recu)


def stamp(tsa_url: str, message: bytes, ca_file: str | None, http: httpx.Client | None = None,
          policy_oid: str | None = None) -> dict:
    roots, inter = load_authorities(ca_file)
    request = (TimestampRequestBuilder().data(message).hash_algorithm(HashAlgorithm.SHA256)
               .nonce(nonce=True).cert_request(cert_request=True).build())
    client = http or _client()
    echeance = time.monotonic() + DELAI_TOTAL_S
    try:
        with client.stream("POST", tsa_url, content=request.as_bytes(),
                           headers={"Content-Type": "application/timestamp-query", "Accept-Encoding": "identity"}) as r:
            statut = r.status_code
            corps = _lire_borne(r, echeance) if statut == 200 else b""
    except httpx.HTTPError as exc:
        raise TimestampError("L'autorité d'horodatage est injoignable.") from exc
    finally:
        if http is None:  # client créé ici : fermé ici ; un client fourni est fermé par l'appelant
            client.close()
    if statut in (401, 403):
        raise TimestampError("L'autorité d'horodatage refuse l'authentification (vérifier KERYX_TSA_USER / _PASSWORD / _BEARER / certificat client).")
    if statut != 200:
        raise TimestampError(f"L'autorité d'horodatage a répondu {statut}.")
    try:
        response = decode_timestamp_response(corps)
    except ValueError:
        # Décodage strict refusé (encodage DER non canonique) : vérification de secours par OpenSSL, au besoin
        v = _openssl_verify(corps, None, request.as_bytes(), ca_file, policy_oid)
        return {"token": corps, "gen_time": v["gen_time"], "serial": v["serial"], "policy": v["policy"]}
    if response.status not in (PKIStatus.GRANTED, PKIStatus.GRANTED_WITH_MODS):
        raise TimestampError("L'autorité d'horodatage a refusé la demande.")
    try:
        _verifier(request, roots, inter, policy_oid).verify_message(response, message)
    except (VerificationError, ValueError) as exc:
        raise TimestampError(f"Réponse de l'autorité d'horodatage non valide : {exc}") from exc
    info = response.tst_info
    gen = info.gen_time if info.gen_time.tzinfo else info.gen_time.replace(tzinfo=dt.timezone.utc)
    return {"token": response.as_bytes(), "gen_time": gen, "serial": str(info.serial_number), "policy": str(info.policy)}


def verify(token: bytes, message: bytes, ca_file: str | None, policy_oid: str | None = None) -> dt.datetime:
    """Revérifie un jeton conservé (signature et chaîne) et renvoie l'heure attestée. Lève TimestampError sinon."""
    roots, inter = load_authorities(ca_file)
    try:
        response = decode_timestamp_response(token)
    except ValueError:
        return _openssl_verify(token, message, None, ca_file, policy_oid)["gen_time"]
    try:
        _verifier(None, roots, inter, policy_oid).verify_message(response, message)
    except (VerificationError, ValueError) as exc:
        raise TimestampError(f"Jeton d'horodatage non valide : {exc}") from exc
    t = response.tst_info.gen_time
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
