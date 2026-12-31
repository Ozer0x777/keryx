"""Stockage objet compatible S3 (MinIO, Garage, Scaleway, OVHcloud…) pour les pièces jointes. [plan : stockage objet]

Client minimal (PUT, GET, DELETE, HEAD) avec signature AWS Signature Version 4, sans dépendance supplémentaire.
Les objets sont chiffrés AVANT envoi (AES-256-GCM, clé dérivée de KERYX_SECRET_KEY, chemin de l'objet lié aux données
authentifiées) : le serveur d'objets ne voit jamais le contenu des pièces, et un objet déplacé ne se déchiffre pas.
L'adresse du serveur doit être en HTTPS (HTTP seulement avec KERYX_S3_ALLOW_HTTP, essais locaux). Plusieurs adresses,
séparées par des virgules, désignent les nœuds d'une même grappe : la première qui répond sert (ADR-0048, constat A16).
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import os
from urllib.parse import quote, urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import sortie_http

HTTP_TIMEOUT = 30.0                    # connexion (TCP puis TLS)
HTTP_TIMEOUT_PLUSIEURS = 5.0           # même délai quand une autre adresse peut répondre : un nœud éteint ne répond rien
DELAI_AVANT_SUIVANT_S = 20.0          # échange entier, tant qu'il reste une autre adresse : un nœud figé accepte et se tait
NOEUD_EN_DEFAUT = (500, 502, 503, 504)  # le nœud répond mais ne sert pas : essayer le suivant
DELAI_TOTAL_S = 300.0                  # échange entier, envoi ou lecture d'une pièce compris
REPONSE_MAX_OCTETS = 64 * 1024 * 1024  # un objet lu : au-delà de toute pièce admise (20 Mo), chiffrement compris
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


class StorageError(Exception):
    pass


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sign_v4(method: str, url: str, headers: dict, payload_hash: str, access_key: str, secret_key: str,
            region: str, now: dt.datetime | None = None, service: str = "s3") -> dict:
    """Renvoie les en-têtes à envoyer (dont Authorization), selon AWS Signature Version 4."""
    now = now or dt.datetime.now(dt.timezone.utc)
    amz_date, date = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    u = urlparse(url)
    hdrs = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    hdrs.update({"host": u.netloc, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date})
    names = sorted(hdrs)
    canonical_query = "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted(
        (kv.split("=", 1) if "=" in kv else (kv, "")) for kv in u.query.split("&") if kv)) if u.query else ""
    canonical = "\n".join([method, u.path or "/", canonical_query,
                           "".join(f"{n}:{hdrs[n]}\n" for n in names), ";".join(names), payload_hash])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret_key).encode(), date), region), service), "aws4_request")
    signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    hdrs["authorization"] = (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={';'.join(names)}, "
                             f"Signature={signature}")
    return hdrs


class S3Store:
    def __init__(self, endpoint: str, bucket: str, access_key: str, secret_key: str, region: str, master_key_b64: str,
                 prefix: str = "", allow_http: bool = False, http: sortie_http.ClientSortie | None = None):
        self.endpoints = [e.strip().rstrip("/") for e in endpoint.split(",") if e.strip()]
        if not self.endpoints or any((s := urlparse(e).scheme) != "https" and not (allow_http and s == "http")
                                     for e in self.endpoints):
            raise StorageError("L'adresse du stockage objet doit être en HTTPS.")
        self.bucket, self.region = bucket, region
        self._courante = 0                 # dernière adresse qui a répondu ; une course entre fils est sans conséquence
        self.access_key, self.secret_key, self.prefix = access_key, secret_key, prefix.strip("/")
        # Sortie commune (ADR-0042) : ni mandataire d'environnement, ni redirection, échange et réponse bornés.
        self.http = http or sortie_http.ClientSortie(delai_s=DELAI_TOTAL_S, delai_connexion_s=HTTP_TIMEOUT if len(self.endpoints) == 1 else HTTP_TIMEOUT_PLUSIEURS,
                                                     max_octets=REPONSE_MAX_OCTETS)
        self._aes = AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"keryx-object-store-v1")
                           .derive(base64.b64decode(master_key_b64)))

    def key_for(self, sub: str, name: str) -> str:
        return "/".join(p for p in (self.prefix, sub, name[:2], name) if p)

    def _url(self, key: str = "", endpoint: str | None = None) -> str:
        return f"{endpoint or self.endpoints[self._courante]}/{quote(self.bucket)}" + (f"/{quote(key, safe='/-_.~')}" if key else "")

    def _request(self, method: str, key: str, body: bytes = b"") -> sortie_http.Reponse:
        """Un échange, sur la dernière adresse qui a répondu, puis sur les autres. Chaque opération peut être refaite
        sans dommage : même objet, même contenu. Un refus (403) ou une absence (404) est la réponse de la grappe
        entière et n'est pas redemandé ailleurs."""
        n, depart, derniere = len(self.endpoints), self._courante, None
        for i in range(n):
            rang = (depart + i) % n
            try:
                r = self._echange(method, self._url(key, self.endpoints[rang]), body,
                                  DELAI_AVANT_SUIVANT_S if i < n - 1 else None)
            except StorageError:
                if i == n - 1 and derniere is None:
                    raise
                continue
            if r.statut not in NOEUD_EN_DEFAUT:
                self._courante = rang
                return r
            derniere = r
        return derniere

    def _echange(self, method: str, url: str, body: bytes, delai_s: float | None = None) -> sortie_http.Reponse:
        headers = sign_v4(method, url, {}, hashlib.sha256(body).hexdigest() if body else EMPTY_SHA256,
                          self.access_key, self.secret_key, self.region)
        try:
            return self.http.requete(method, url, corps=body or None, en_tetes=headers, delai_s=delai_s)
        except sortie_http.RedirectionRefusee as exc:     # jamais suivie : la signature ne vaut que pour l'adresse réglée
            return sortie_http.Reponse(exc.statut, {}, b"")
        except sortie_http.ErreurSortie as exc:
            raise StorageError("Stockage objet injoignable.") from exc

    def put(self, key: str, content: bytes) -> None:
        nonce = os.urandom(12)
        blob = nonce + self._aes.encrypt(nonce, content, key.encode())
        r = self._request("PUT", key, blob)
        if r.statut not in (200, 201):
            raise StorageError(f"Écriture refusée par le stockage objet ({r.statut}).")

    def get(self, key: str) -> bytes:
        r = self._request("GET", key)
        if r.statut == 404:
            raise FileNotFoundError(key)
        if r.statut != 200:
            raise StorageError(f"Lecture refusée par le stockage objet ({r.statut}).")
        try:
            return self._aes.decrypt(r.corps[:12], r.corps[12:], key.encode())
        except Exception as exc:  # InvalidTag : objet altéré ou déplacé
            raise StorageError("Objet corrompu ou déplacé : déchiffrement impossible.") from exc

    def exists(self, key: str) -> bool:
        """Présence de l'objet (HEAD), sans le lire ni le déchiffrer."""
        r = self._request("HEAD", key)
        if r.statut == 404:
            return False
        if r.statut != 200:
            raise StorageError(f"Consultation refusée par le stockage objet ({r.statut}).")
        return True

    def delete(self, key: str) -> None:
        r = self._request("DELETE", key)
        if r.statut not in (200, 204, 404):
            raise StorageError(f"Suppression refusée par le stockage objet ({r.statut}).")

    def ping(self) -> bool:
        try:
            return self._request("HEAD", "").statut == 200
        except StorageError:
            return False
