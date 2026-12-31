"""Pièces jointes et preuves.

[PRIS VI.5.3.c] registre de collecte : description, date/heure, méthode, sensibilité ;
[PRIS VI.2.4] conservation / restitution / destruction tracées ;
[PRIS IV.3.q] codes malveillants : jamais supprimés, isolés, jamais servis au client ;
[ISO/IEC 27037, RFC 3227] intégrité (SHA-256) et chaîne de possession.
Règles : 20 Mo maximum, archives jamais extraites sur disque (seulement lues en mémoire pour vérifier qu'elles sont
analysables, dans la limite d'une taille décompressée et d'un taux de compression), stockage hors racine web sous nom
aléatoire, images ré-encodées (métadonnées supprimées), SVG refusé. La décompression est bornée par dépôt, tous niveaux
d'imbrication confondus (ADR-0008, complément du 21/12/2026).
"""
from __future__ import annotations

import hashlib
import io
import logging
import os
import socket
import struct
import warnings
import zipfile
import zlib
from dataclasses import dataclass

from PIL import Image
from sqlalchemy import func, select

from .config import Settings
from .ids import uuid7
from .models import Attachment

log = logging.getLogger("keryx.attachments")

ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")
IMAGE_FORMATS = {"PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp"}
MAX_IMAGE_PIXELS = 40_000_000
# Archive très compressée : le contrôle « analysable » lit chaque entrée en entier. Sans plafond, quelques mégaoctets
# déposés suffisent à occuper le processeur plusieurs secondes à chaque dépôt. Les tailles sont celles déclarées par
# l'archive, et la lecture d'une entrée s'arrête à sa taille déclarée : le plafond borne donc bien le travail.
# MAX_DECOMPRESSE vaut pour une archive prise seule (répertoire central) et, cumulé, pour tout un dépôt : les archives
# imbriquées puisent dans le même budget (voir BudgetDecompression), sinon des dizaines d'archives qui passent chacune
# le contrôle feraient décompresser des dizaines de gigaoctets pour un dépôt de 20 Mo.
MAX_DECOMPRESSE = 100 * 1024 * 1024      # octets décompressés par dépôt, tous niveaux d'imbrication confondus
MAX_TAUX_COMPRESSION = 100               # taille décompressée / taille de l'archive
SEUIL_TAUX = 10 * 1024 * 1024            # en dessous, le taux n'est pas regardé (un petit fichier très régulier)
MAX_ENTREES = 10_000                     # par archive, et cumulé par dépôt
MAX_IMBRIQUEE = 50 * 1024 * 1024         # une archive imbriquée plus grosse n'est pas ouverte (ni gardée en mémoire)
BLOC_LECTURE = 1024 * 1024
TROP_VOLUMINEUSE = "archive trop volumineuse une fois décompressée"


class AttachmentRejected(ValueError):
    pass


@dataclass
class Prepared:
    kind: str            # fichier | image
    content: bytes       # octets à stocker
    content_type: str
    sha256: str          # empreinte des octets stockés
    original_sha256: str  # empreinte des octets reçus


def sniff(data: bytes) -> str:
    if data.startswith(ZIP_MAGIC):
        return "zip"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return "inconnu"


def _reencode_image(data: bytes) -> tuple[bytes, str]:
    """Décode puis ré-encode l'image : supprime EXIF et toute donnée cachée après l'image."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        try:
            img = Image.open(io.BytesIO(data))
            fmt = img.format
            if fmt not in IMAGE_FORMATS:
                raise AttachmentRejected("Format d'image non accepté (PNG, JPEG ou WebP).")
            if img.width * img.height > MAX_IMAGE_PIXELS:
                raise AttachmentRejected("Image trop grande.")
            img.load()
        except (Image.DecompressionBombWarning, Image.DecompressionBombError) as exc:
            raise AttachmentRejected("Image trop grande.") from exc
        except AttachmentRejected:
            raise
        except Exception as exc:  # Pillow lève des exceptions variées sur un fichier corrompu
            raise AttachmentRejected("Image illisible ou corrompue.") from exc
    out = io.BytesIO()
    if fmt == "JPEG":
        img.convert("RGB").save(out, format="JPEG", quality=90)
    elif fmt == "PNG":
        clean = img.convert("RGBA") if img.mode in ("P", "LA", "RGBA") else img.convert("RGB")
        clean.save(out, format="PNG")
    else:
        img.convert("RGBA").save(out, format="WEBP", quality=90)
    return out.getvalue(), IMAGE_FORMATS[fmt]


def depassement_archive(data: bytes) -> str | None:
    """Motif pour lequel une archive ZIP est trop coûteuse à contrôler, ou None. Ne lit que son répertoire central,
    sans rien décompresser. Une archive illisible renvoie None : elle est traitée comme « non analysable »."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, ValueError, OSError):
        return None
    if len(infos) > MAX_ENTREES:
        return f"elle contient {len(infos)} entrées ({MAX_ENTREES} au plus)"
    total = sum(i.file_size for i in infos)
    if total > MAX_DECOMPRESSE:
        return (f"son contenu décompressé ferait {total // (1024 * 1024)} Mo "
                f"({MAX_DECOMPRESSE // (1024 * 1024)} Mo au plus)")
    if total > SEUIL_TAUX and total > MAX_TAUX_COMPRESSION * max(1, len(data)):
        return (f"son taux de compression est anormal (contenu {total // max(1, len(data))} fois plus gros que "
                f"l'archive, {MAX_TAUX_COMPRESSION} au plus)")
    return None


def controler_quota(db, settings: Settings, tenant, ajout: int) -> None:
    """Volume des pièces gardées par client (ADR-0048, section 23). Une pièce détruite ou une preuve externe ne compte pas.
    Sur un portail, le contenu déposé repart vers la console : le poids des pièces se lit sur leurs lignes."""
    quota = tenant.pieces_max_mo or settings.pieces_client_max_mo
    if not quota:
        return
    gardee = Attachment.kind != "preuve_externe" if settings.mode == "portail" else Attachment.storage_name.is_not(None)
    pris = db.scalar(select(func.sum(Attachment.size)).where(
        Attachment.tenant_id == tenant.id, gardee, Attachment.lifecycle != "detruit")) or 0
    if pris + ajout > quota * 1024 * 1024:
        raise AttachmentRejected(f"Fichier refusé, quota de pièces de ce client atteint ({quota} Mo) : prévenir l'Admin, ou "
                                 "déclarer une preuve externe.")


def prepare(data: bytes, settings: Settings, max_bytes: int | None = None) -> Prepared:
    limit = min(max_bytes or settings.max_attachment_bytes, settings.max_attachment_bytes)
    if not data:
        raise AttachmentRejected("Fichier vide.")
    if len(data) > limit:
        raise AttachmentRejected(f"Fichier trop volumineux ({limit // (1024 * 1024)} Mo maximum) : déclarer une preuve externe.")
    original = hashlib.sha256(data).hexdigest()
    kind = sniff(data)
    if kind == "zip":
        motif = depassement_archive(data)
        if motif:
            raise AttachmentRejected(f"Archive refusée : {motif}. La scinder, ou déclarer une preuve externe.")
        return Prepared("fichier", data, "application/zip", original, original)
    if kind in ("png", "jpeg", "webp"):
        content, ctype = _reencode_image(data)
        return Prepared("image", content, ctype, hashlib.sha256(content).hexdigest(), original)
    raise AttachmentRejected("Type de fichier non accepté : archive ZIP, PNG, JPEG ou WebP uniquement.")


# ---------------------------------------------------------------- fichiers que l'antivirus ne peut pas analyser
# PDIS IV.3.13.a : « traitement spécifique pour les fichiers chiffrés ou ne pouvant être analysés ». Une archive
# chiffrée (ou une archive chiffrée dans une archive) échappe à l'antivirus, qui la déclarerait saine sans en avoir vu
# le contenu ; une archive endommagée ne s'analyse pas non plus. Ces pièces suivent le traitement de la quarantaine :
# stockées à part, jamais remises en clair au client, téléchargées par l'équipe dans une archive chiffrée, tracées.
ISOLES = ("quarantaine", "non_analysable")
PROFONDEUR_MAX = 3


def isole(status: str | None) -> bool:
    return status in ISOLES


class BudgetDecompression:
    """Ce qu'un dépôt peut faire décompresser, tous niveaux d'imbrication confondus : un seul objet, partagé par la
    récursion de non_analysable. Deux comptes, pour ne pas se fier au seul répertoire central : les tailles déclarées
    (refus avant toute lecture) et les octets réellement décompressés (refus pendant la lecture)."""

    def __init__(self, octets: int | None = None, entrees: int | None = None):
        self.octets = MAX_DECOMPRESSE if octets is None else octets
        self.entrees = MAX_ENTREES if entrees is None else entrees
        self.declares = self.lus = self.vues = 0

    def annoncer(self, infos) -> bool:
        """Compte les entrées et les tailles déclarées d'une archive avant de la lire ; False si le budget est dépassé."""
        self.vues += len(infos)
        self.declares += sum(i.file_size for i in infos)
        return self.declares <= self.octets and self.vues <= self.entrees

    def lire(self, n: int) -> bool:
        """Compte n octets décompressés ; False si le budget est dépassé."""
        self.lus += n
        return self.lus <= self.octets


def est_archive(content: bytes) -> bool:
    """Une archive ZIP se lit par son répertoire central, en fin de fichier : ses premiers octets ne décident pas.
    Vrai aussi pour ce qui commence comme une archive sans en être une (il sera dit illisible)."""
    return content.startswith(ZIP_MAGIC) or zipfile.is_zipfile(io.BytesIO(content))


PRECEDEE = "archive précédée de données"


def non_analysable(content: bytes, kind: str, profondeur: int = 0, budget: BudgetDecompression | None = None) -> str | None:
    """Motif pour lequel une pièce ne peut pas être analysée, ou None. Ne lit que les archives ZIP. budget : celui du
    dépôt, transmis tel quel aux archives imbriquées (créé ici pour l'archive déposée). Une archive est reconnue à son
    répertoire central, pour la pièce comme pour chacune de ses entrées : quelques octets placés devant une archive
    chiffrée ne la font plus passer pour un fichier ordinaire. Une archive qui a des entrées mais ne commence pas par
    une entrée (octets placés devant, exécutable auto-extractible) est isolée : les outils ne la lisent pas tous de la
    même façon."""
    if kind != "fichier" or not est_archive(content):
        return None                       # seules les archives ZIP sont ouvertes ; le reste va à l'antivirus seul
    budget = budget or BudgetDecompression()
    # Avant toute décompression : une archive (ou une archive imbriquée) au-delà des plafonds n'est pas lue.
    if depassement_archive(content):
        return TROP_VOLUMINEUSE
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as z:
            infos = z.infolist()
            if any(i.flag_bits & 0x1 for i in infos):
                return "archive chiffrée"
            if infos and not content.startswith(b"PK\x03\x04"):
                return PRECEDEE
            if not budget.annoncer(infos):   # cumul du dépôt, sur les tailles déclarées : rien n'est encore lu
                return TROP_VOLUMINEUSE
            for i in infos:
                # Une seule lecture par entrée : elle vérifie son intégrité (CRC) et, si c'est une archive, la garde
                # pour l'ouvrir à son tour. Chaque bloc décompressé est compté dans le budget du dépôt.
                ouvrir = profondeur + 1 < PROFONDEUR_MAX and i.file_size <= MAX_IMBRIQUEE
                blocs: list[bytes] = []
                try:
                    with z.open(i) as f:
                        while bloc := f.read(BLOC_LECTURE):
                            if not budget.lire(len(bloc)):
                                return TROP_VOLUMINEUSE
                            if ouvrir:       # gardée entière : c'est sa fin qui dit si l'entrée est une archive
                                blocs.append(bloc)
                except (zipfile.BadZipFile, zlib.error):
                    return "archive endommagée"
                interne = b"".join(blocs) if blocs else b""
                if interne and est_archive(interne):
                    motif = non_analysable(interne, "fichier", profondeur + 1, budget)
                    if motif:
                        return f"{motif} (dans « {i.filename[:80]} »)"
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, ValueError, OSError):
        return "archive illisible"
    return None


# ---------------------------------------------------------------- antivirus (clamd, protocole INSTREAM)
def scan(data: bytes, settings: Settings) -> tuple[str, str | None]:
    """Renvoie (statut, détail). Sans ClamAV configuré ou en cas d'erreur : « non_analyse »."""
    if not settings.clamav_host:
        return "non_analyse", "ClamAV non configuré"
    try:
        with socket.create_connection((settings.clamav_host, settings.clamav_port), timeout=30) as s:
            s.sendall(b"zINSTREAM\0")
            for i in range(0, len(data), 64 * 1024):
                chunk = data[i:i + 64 * 1024]
                s.sendall(struct.pack(">I", len(chunk)) + chunk)
            s.sendall(struct.pack(">I", 0))
            reply = b""
            while not reply.endswith(b"\0"):
                part = s.recv(4096)
                if not part:
                    break
                reply += part
    except OSError as exc:
        log.error("ClamAV injoignable (%s) : pièce stockée sans analyse", type(exc).__name__)
        return "non_analyse", f"ClamAV injoignable ({type(exc).__name__})"
    text = reply.rstrip(b"\0").decode("utf-8", "replace")
    if text.endswith("OK"):
        return "sain", None
    if text.endswith("FOUND"):
        return "quarantaine", text.split(":", 1)[-1].replace("FOUND", "").strip()[:200]
    log.error("Réponse ClamAV inattendue : pièce stockée sans analyse (%s)", text[:100])
    return "non_analyse", f"Réponse ClamAV inattendue : {text[:100]}"


# ---------------------------------------------------------------- stockage
def _path(settings: Settings, storage_name: str, quarantined: bool) -> str:
    sub = "quarantaine" if quarantined else "fichiers"
    return os.path.join(settings.attachments_dir, sub, storage_name[:2], storage_name)


def quarantine_archive(content: bytes, password: str) -> bytes:
    """Ré-archive un fichier détecté comme malveillant dans un ZIP chiffré (AES-256) : jamais déposé en clair sur disque,
    jamais exécuté ni analysé par mégarde. Le contenu d'origine est conservé tel quel sous le nom « echantillon.bin »."""
    import pyzipper
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_STORED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(password.encode())
        z.writestr("echantillon.bin", content)
    return buf.getvalue()


_STORES: dict[int, object] = {}


def object_store(settings: Settings):
    """Client du stockage objet (créé une fois par configuration), ou None pour le stockage sur disque."""
    if settings.storage_backend != "s3":
        return None
    if id(settings) not in _STORES:
        from .s3store import S3Store, StorageError
        need = (settings.s3_endpoint, settings.s3_bucket, settings.s3_access_key, settings.s3_secret_key)
        if not all(need) or not settings.secret_key:
            raise StorageError("Stockage objet incomplet : KERYX_S3_ENDPOINT, _BUCKET, _ACCESS_KEY et _SECRET_KEY requis.")
        _STORES[id(settings)] = S3Store(settings.s3_endpoint, settings.s3_bucket, settings.s3_access_key,
                                        settings.s3_secret_key, settings.s3_region, settings.secret_key,
                                        settings.s3_prefix, settings.s3_allow_http)
    return _STORES[id(settings)]


def _object_key(store, storage_name: str, quarantined: bool) -> str:
    return store.key_for("quarantaine" if quarantined else "fichiers", storage_name)


def store(settings: Settings, content: bytes, quarantined: bool) -> str:
    if quarantined:
        content = quarantine_archive(content, settings.quarantine_password)
    storage_name = uuid7().replace("-", "")
    objects = object_store(settings)
    if objects is not None:
        objects.put(_object_key(objects, storage_name, quarantined), content)
        return storage_name
    path = _path(settings, storage_name, quarantined)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(content)
    return storage_name


def read(settings: Settings, storage_name: str, quarantined: bool) -> bytes:
    objects = object_store(settings)
    if objects is not None:
        return objects.get(_object_key(objects, storage_name, quarantined))
    with open(_path(settings, storage_name, quarantined), "rb") as f:
        return f.read()


def destroy(settings: Settings, storage_name: str, quarantined: bool) -> None:
    objects = object_store(settings)
    if objects is not None:
        objects.delete(_object_key(objects, storage_name, quarantined))
        return
    path = _path(settings, storage_name, quarantined)
    if os.path.exists(path):
        os.remove(path)


def safe_filename(name: str) -> str:
    name = os.path.basename((name or "fichier").replace("\\", "/"))
    cleaned = "".join(c for c in name if c.isprintable() and c not in '"<>:|?*;')
    return (cleaned or "fichier")[:200]
