"""Sauvegarde chiffrée et restauration. [PDIS IV.3.6 sauvegardes protégées et testées ; ISO/IEC 27002 8.13]

Archive = base SQLite (copie cohérente via l'API de sauvegarde en ligne) + dossier des pièces + manifeste des
empreintes, le tout chiffré par blocs en AES-256-GCM (construction STREAM : un compteur dans le nonce et un
indicateur de dernier bloc, donc toute troncature, permutation ou modification est détectée).
La clé de chiffrement est dérivée de KERYX_SECRET_KEY (HKDF) : conserver cette clé hors de la sauvegarde.
PostgreSQL : la base est exportée avec `pg_dump --format=custom` (l'outil doit être installé et dans le PATH,
ou indiqué par KERYX_PG_DUMP) ; la restauration utilise `pg_restore` vers une base VIDE dont l'URL est donnée, avec
le rôle propriétaire du schéma (il crée les tables et leurs politiques de Row-Level Security, ADR-0045).
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import sqlite3
import shutil
import struct
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"KXBK1"
CHUNK = 1024 * 1024
TAG = 16


class BackupError(Exception):
    pass


def _key(secret_key_b64: str, salt: bytes) -> bytes:
    master = base64.b64decode(secret_key_b64)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"keryx-backup-v1").derive(master)


def _nonce(i: int, last: bool) -> bytes:
    return i.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def encrypt_stream(src, dst, secret_key_b64: str) -> None:
    salt = os.urandom(16)
    aes = AESGCM(_key(secret_key_b64, salt))
    dst.write(MAGIC + salt)
    i = 0
    buf = src.read(CHUNK)
    while True:
        nxt = src.read(CHUNK)
        last = not nxt
        ct = aes.encrypt(_nonce(i, last), buf, MAGIC + i.to_bytes(8, "big"))
        dst.write(struct.pack(">I", len(ct)) + ct)
        if last:
            return
        buf, i = nxt, i + 1


def decrypt_stream(src, dst, secret_key_b64: str) -> None:
    head = src.read(len(MAGIC) + 16)
    if len(head) != len(MAGIC) + 16 or head[:len(MAGIC)] != MAGIC:
        raise BackupError("Fichier de sauvegarde Keryx invalide.")
    aes = AESGCM(_key(secret_key_b64, head[len(MAGIC):]))
    i, seen_last = 0, False
    while True:
        raw = src.read(4)
        if not raw:
            break
        if seen_last or len(raw) != 4:
            raise BackupError("Sauvegarde corrompue ou tronquée.")
        (n,) = struct.unpack(">I", raw)
        if not TAG <= n <= CHUNK + TAG:
            raise BackupError("Sauvegarde corrompue (taille de bloc).")
        ct = src.read(n)
        if len(ct) != n:
            raise BackupError("Sauvegarde tronquée.")
        peek = src.read(1)
        last = not peek
        if peek:
            src.seek(-1, os.SEEK_CUR)
        try:
            dst.write(aes.decrypt(_nonce(i, last), ct, MAGIC + i.to_bytes(8, "big")))
        except Exception as exc:  # InvalidTag : mauvaise clé ou archive altérée
            raise BackupError("Déchiffrement impossible : mauvaise clé ou sauvegarde altérée.") from exc
        seen_last, i = last, i + 1
    if not seen_last:
        raise BackupError("Sauvegarde vide ou tronquée.")


def _sqlite_path(url: str) -> str:
    return url[len("sqlite:///"):]


def _is_pg(url: str) -> bool:
    return url.startswith("postgresql")


def _pg_args(url: str) -> tuple[str, dict]:
    """Chaîne de connexion libpq (mots-clés et valeurs) et environnement. Le mot de passe passe par PGPASSWORD, jamais
    en argument : la ligne de commande d'un processus se lit depuis la machine. Les paramètres sont ceux que le moteur
    de l'application tire de la même URL : une URL à plusieurs hôtes (`hôte1,hôte2:port`, ou `?host=hôte1:port1&host=
    hôte2:port2`) et ses paramètres (`target_session_attrs`, `connect_timeout`) servent donc aussi à pg_dump et à
    pg_restore (ADR-0048, lot 1)."""
    from sqlalchemy.engine import make_url
    u = make_url(url)
    _, parametres = u.get_dialect()().create_connect_args(u)
    parametres.pop("context", None)
    env = dict(os.environ)
    mot_de_passe = parametres.pop("password", None)
    if mot_de_passe:
        env["PGPASSWORD"] = str(mot_de_passe)

    def cite(valeur) -> str:
        return "'" + str(valeur).replace("\\", "\\\\").replace("'", "\\'") + "'"
    return " ".join(f"{nom}={cite(valeur)}" for nom, valeur in parametres.items()), env


def _pg_tool(name: str, env_var: str) -> str:
    path = os.environ.get(env_var) or shutil.which(name)
    if not path:
        raise BackupError(f"Outil PostgreSQL introuvable : {name} (installer le client PostgreSQL ou définir {env_var}).")
    return path


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def create(database_url: str, attachments_dir: str, secret_key_b64: str, out_path: str) -> dict:
    if not database_url.startswith("sqlite:///") and not _is_pg(database_url):
        raise BackupError("Base non prise en charge : SQLite ou PostgreSQL.")
    with tempfile.TemporaryDirectory() as tmp:
        if _is_pg(database_url):
            snap, name = os.path.join(tmp, "keryx.pgdump"), "keryx.pgdump"
            dsn, env = _pg_args(database_url)
            # Row-Level Security (ADR-0045) : l'export annonce la portée système et demande à pg_dump de lire à
            # travers les politiques ; il contient donc toutes les lignes, que le rôle soit le rôle applicatif, le
            # propriétaire ou un superutilisateur. Sans cela, pg_dump s'arrête à la première table protégée.
            # --no-privileges : les droits du rôle applicatif ne sont pas exportés (le rôle peut ne pas exister là où
            # la base sera restaurée) ; ils se reposent avec `keryx roles-base`.
            env["PGOPTIONS"] = (env.get("PGOPTIONS", "") + " -c keryx.portee=systeme").strip()
            r = subprocess.run([_pg_tool("pg_dump", "KERYX_PG_DUMP"), "--format=custom", "--no-owner", "--no-privileges",
                                "--enable-row-security", "--file", snap, "--dbname", dsn],
                               env=env, capture_output=True, text=True)
            if r.returncode != 0:
                raise BackupError("pg_dump a échoué : " + r.stderr.strip()[:300])
        else:
            snap, name = os.path.join(tmp, "keryx.db"), "keryx.db"
            src, dst = sqlite3.connect(_sqlite_path(database_url)), sqlite3.connect(snap)
            try:
                src.backup(dst)  # copie cohérente même pendant que Keryx tourne
            finally:
                dst.close(); src.close()
        files = {name: snap}
        if attachments_dir and os.path.isdir(attachments_dir):
            for root, _dirs, names in os.walk(attachments_dir):
                for n in names:
                    if n.startswith(".keryx-depot"):        # témoin du répertoire (keryx/instances.py) : une copie n'est pas ce répertoire
                        continue
                    full = os.path.join(root, n)
                    files["attachments/" + os.path.relpath(full, attachments_dir).replace(os.sep, "/")] = full
        manifest = {"format": 1, "created_at": datetime.now(timezone.utc).isoformat(),
                    "files": {name: _sha(p) for name, p in files.items()}}
        tar_path = os.path.join(tmp, "a.tar")
        with tarfile.open(tar_path, "w") as tar:
            data = json.dumps(manifest, sort_keys=True).encode()
            info = tarfile.TarInfo("manifest.json"); info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            for name, p in files.items():
                tar.add(p, arcname=name, recursive=False)
        # Nom définitif seulement une fois l'archive complète : un arrêt brutal ne laisse pas un fichier tronqué qui
        # compterait parmi les archives gardées.
        partiel = out_path + ".partiel"
        try:
            with open(tar_path, "rb") as s, open(partiel, "wb") as d:
                os.fchmod(d.fileno(), 0o600)
                encrypt_stream(s, d, secret_key_b64)
            os.replace(partiel, out_path)
        except BaseException:
            if os.path.exists(partiel):
                os.unlink(partiel)
            raise
    return {"files": len(files), "created_at": manifest["created_at"]}


def restore(in_path: str, secret_key_b64: str, dest_dir: str, pg_restore_url: str | None = None) -> dict:
    """Déchiffre, vérifie les empreintes du manifeste, puis extrait dans un dossier vide. Pour une sauvegarde
    PostgreSQL, restaure aussi la base dans `pg_restore_url` (base vide) si elle est fournie."""
    if os.path.exists(dest_dir) and os.listdir(dest_dir):
        raise BackupError("Le dossier de restauration doit être vide.")
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tar_path = os.path.join(tmp, "a.tar")
        with open(in_path, "rb") as s, open(tar_path, "wb") as d:
            decrypt_stream(s, d, secret_key_b64)
        with tarfile.open(tar_path, "r") as tar:
            tar.extractall(dest_dir, filter="data")  # refuse chemins absolus, « .. » et liens dangereux
    with open(os.path.join(dest_dir, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    for name, expected in manifest["files"].items():
        p = os.path.join(dest_dir, name)
        if not os.path.isfile(p) or _sha(p) != expected:
            raise BackupError(f"Empreinte différente après restauration : {name}")
    has_pg = "keryx.pgdump" in manifest["files"]
    if has_pg and pg_restore_url:
        dsn, env = _pg_args(pg_restore_url)
        # Portée système pour le chargement des lignes : sans effet tant que les politiques ne sont pas posées (elles
        # le sont après les données), utile si la base cible les porte déjà.
        env["PGOPTIONS"] = (env.get("PGOPTIONS", "") + " -c keryx.portee=systeme").strip()
        r = subprocess.run([_pg_tool("pg_restore", "KERYX_PG_RESTORE"), "--no-owner", "--no-privileges",
                            "--exit-on-error", "--dbname", dsn,
                            os.path.join(dest_dir, "keryx.pgdump")], env=env, capture_output=True, text=True)
        if r.returncode != 0:
            hint = ""
            if "unrecognized configuration parameter" in r.stderr:
                hint = (" (pg_restore est plus récent que le serveur : utiliser le client PostgreSQL de la même version"
                        " majeure que le serveur, par exemple avec KERYX_PG_RESTORE)")
            raise BackupError("pg_restore a échoué : " + r.stderr.strip()[:300] + hint)
    return {"files": len(manifest["files"]), "created_at": manifest["created_at"], "postgres": has_pg}
