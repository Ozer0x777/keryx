# Keryx : un conteneur (API + interface web construite). Base : SQLite en test, PostgreSQL en production.
# Étape 1 : construction de l'interface web (aucun fichier n'est chargé depuis un CDN à l'exécution).
FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
RUN npm run build -- --outDir dist --emptyOutDir

# Étape 2 : application
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
# /sauvegardes : point de montage du volume de « keryx backup » (deploy/docker, profil sauvegarde). Le créer ici, au
# bon propriétaire, évite tout « chown » à l'exécution : le volume nommé monté dessus en hérite.
RUN useradd --create-home --uid 10001 keryx \
 && mkdir -p /data/attachments /sauvegardes \
 && chown -R 10001:10001 /data /sauvegardes && chmod 700 /data /sauvegardes
# Client PostgreSQL : nécessaire à « keryx backup » / « keryx restore » quand la base est PostgreSQL. Il doit avoir la
# version majeure du serveur du kit Docker (postgres:16) : un pg_dump plus récent écrit des réglages que le serveur 16
# refuse à la restauration (« transaction_timeout » avec le client 17). Celui de Debian est trop récent, on prend
# donc le client 16 dans le dépôt officiel de PostgreSQL (apt.postgresql.org, paquets signés).
# ca-certificates : autorités du système, contre lesquelles le certificat de VirusTotal est vérifié (ADR-0022).
# fonts-dejavu-core : police des PDF produits par le serveur, pour écrire tous les caractères d'une alerte (ADR-0036).
# apt-get upgrade : correctifs de sécurité Debian publiés après l'image de base python:3.12-slim ; sans lui, l'image
# embarque des failles déjà corrigées (zlib, glibc relevées par Grype le 25/11/2026, docs/programme-securite-open-source.md).
ARG PG_MAJOR=16
RUN apt-get update && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends postgresql-common openssl ca-certificates fonts-dejavu-core \
 && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y \
 && apt-get install -y --no-install-recommends postgresql-client-${PG_MAJOR} \
 && rm -rf /var/lib/apt/lists/*
ENV KERYX_PG_DUMP=/usr/lib/postgresql/${PG_MAJOR}/bin/pg_dump \
    KERYX_PG_RESTORE=/usr/lib/postgresql/${PG_MAJOR}/bin/pg_restore
WORKDIR /app
COPY requirements.lock .
# pip ne sert qu'à l'installation : retiré ensuite, il n'apporte à l'image que ses propres failles.
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
 && pip uninstall -y pip
COPY keryx ./keryx
COPY LICENSE alembic.ini ./
COPY migrations ./migrations
COPY --from=web /web/dist ./keryx/web_dist
USER keryx
ENV KERYX_DATABASE_URL=sqlite:////data/keryx.db \
    KERYX_ATTACHMENTS_DIR=/data/attachments \
    FORWARDED_ALLOW_IPS=127.0.0.1
# FORWARDED_ALLOW_IPS : remplacer par l'adresse du reverse proxy (jamais « * »), sinon toutes les
# requêtes semblent venir du proxy et la limitation de débit devient commune à tous.
VOLUME ["/data"]
EXPOSE 8000 8443
# Rôles PostgreSQL séparés (ADR-0045, kit Docker) : les migrations sont alors faites avant, par le service
# « migrations », avec le rôle propriétaire ; « alembic upgrade head », lancé ici avec le rôle applicatif, ne trouve
# rien à faire, et échoue si la base n'est pas à jour.
# Plusieurs conteneurs peuvent démarrer ensemble sur la même base PostgreSQL : la migration se fait sous un verrou
# consultatif (keryx/db.py, verrou_migrations ; ADR-0048), le second attend le premier puis ne trouve rien à faire.
# Migrations puis démarrage. TLS terminé par le reverse proxy (TLS 1.2 minimum, 1.3 préféré — RFC 9325).
# Portail séparé (KERYX_MODE=portail, ADR-0037) : l'interface du client sur 8000 et l'interface de synchronisation
# sur 8443, en TLS 1.3 mutuel, dans le même processus.
CMD ["sh", "-c", "alembic upgrade head && if [ \"$KERYX_MODE\" = portail ]; then exec python -m keryx.cli portail-serve; else exec uvicorn keryx.api:create_app --factory --host 0.0.0.0 --port 8000 --proxy-headers; fi"]
