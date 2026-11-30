"""Autorité interne de synchronisation console et portails (ADR-0027, décision 4 ; ADR-0037).

Authentification mutuelle des machines (PDIS IV.3.8.c, IV.3.13.c) par TLS mutuel :

- une autorité dédiée, qui ne signe que ces certificats (clé ECDSA P-256 hors ligne après usage, conseillé) ;
- le certificat de la console : usage étendu « authentification client » seulement ;
- un certificat par portail : usage étendu « authentification serveur » seulement, nom DNS `<clé>.portail.keryx` qui
  porte la clé du client.

OpenSSL contrôle l'usage étendu à chaque connexion : le certificat d'un portail ne peut pas servir à se présenter comme
la console auprès d'un autre portail, et la console n'accepte que le portail dont le nom porte la clé du client attendu
(ACME ne répond jamais à la place de DELTA, même si la console se trompe d'adresse).
"""
from __future__ import annotations

import datetime as dt
import os
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SUFFIXE = "portail.keryx"
DUREE_AUTORITE = 3650
DUREE_CERTIFICAT = 825


def nom_portail(cle_client: str) -> str:
    """Nom DNS attendu dans le certificat du portail d'un client (clé en minuscules)."""
    cle = cle_client.strip().lower()
    if not cle or not all(c.isalnum() or c == "-" for c in cle):
        raise ValueError("Clé de client invalide.")
    return f"{cle}.{SUFFIXE}"


def _ecrire(path: str, data: bytes) -> None:
    """Fichier neuf (jamais écrasé), lisible par son seul propriétaire, certificats compris : le kit les donne ensuite
    au compte du conteneur de Keryx (install.sh)."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _cle() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _pem_cle(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _maintenant() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)


def creer_autorite(dossier: str, nom: str = "Keryx synchronisation") -> tuple[str, str]:
    """Crée `autorite.pem` et `autorite.key` dans `dossier` (refuse d'écraser)."""
    k = _cle()
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    debut = _maintenant()
    cert = (x509.CertificateBuilder().subject_name(sujet).issuer_name(sujet).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(debut - dt.timedelta(minutes=5))
            .not_valid_after(debut + dt.timedelta(days=DUREE_AUTORITE))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
            .sign(k, hashes.SHA256()))
    pem, key = os.path.join(dossier, "autorite.pem"), os.path.join(dossier, "autorite.key")
    _ecrire(key, _pem_cle(k))
    _ecrire(pem, cert.public_bytes(serialization.Encoding.PEM))
    return pem, key


def _charger_autorite(dossier: str):
    with open(os.path.join(dossier, "autorite.pem"), "rb") as f:
        ca = x509.load_pem_x509_certificate(f.read())
    with open(os.path.join(dossier, "autorite.key"), "rb") as f:
        k = serialization.load_pem_private_key(f.read(), password=None)
    return ca, k


def _emettre(dossier: str, nom_fichier: str, cn: str, usage, dns: str | None) -> tuple[str, str]:
    ca, ca_key = _charger_autorite(dossier)
    k = _cle()
    debut = _maintenant()
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(ca.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(debut - dt.timedelta(minutes=5)).not_valid_after(debut + dt.timedelta(days=DUREE_CERTIFICAT))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_agreement=True, key_cert_sign=False, crl_sign=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([usage]), critical=True)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if dns:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
    cert = b.sign(ca_key, hashes.SHA256())
    pem, key = os.path.join(dossier, f"{nom_fichier}.pem"), os.path.join(dossier, f"{nom_fichier}.key")
    _ecrire(key, _pem_cle(k))
    _ecrire(pem, cert.public_bytes(serialization.Encoding.PEM))
    return pem, key


def emettre_console(dossier: str) -> tuple[str, str]:
    return _emettre(dossier, "console", "keryx-console", ExtendedKeyUsageOID.CLIENT_AUTH, None)


def emettre_portail(dossier: str, cle_client: str) -> tuple[str, str]:
    nom = nom_portail(cle_client)
    return _emettre(dossier, f"portail-{cle_client.strip().lower()}", nom, ExtendedKeyUsageOID.SERVER_AUTH, nom)


def _durcir(ctx: ssl.SSLContext) -> ssl.SSLContext:
    # Liaison interne entre deux composants Keryx : TLS 1.3 seulement (RFC 9325 : 1.3 à préférer).
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def contexte_console(autorite: str, cert: str, cle: str) -> ssl.SSLContext:
    """Contexte TLS de la console, cliente : présente son certificat, vérifie celui du portail et son nom."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=autorite)
    ctx.load_cert_chain(cert, cle)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return _durcir(ctx)


def contexte_portail(autorite: str, cert: str, cle: str) -> ssl.SSLContext:
    """Contexte TLS du portail, serveur : exige un certificat client signé par l'autorité et marqué « client »."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, cle)
    ctx.load_verify_locations(cafile=autorite)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return _durcir(ctx)
