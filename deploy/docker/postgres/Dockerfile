# PostgreSQL du kit avec pgBackRest (ADR-0048, lot 3) : employé seulement avec docker-compose.archivage.yml.
# pgBackRest vient du dépôt PGDG, déjà déclaré et signé dans l'image officielle.
ARG POSTGRES_IMAGE=postgres:16.16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa
FROM ${POSTGRES_IMAGE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends pgbackrest \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 999 -g 999 -m 0700 /prise /depot
COPY pgbackrest.conf /etc/pgbackrest/pgbackrest.conf
COPY archiver-pgbackrest.sh archivage.sh /usr/local/bin/
RUN chmod 0755 /usr/local/bin/archiver-pgbackrest.sh /usr/local/bin/archivage.sh && chmod 0644 /etc/pgbackrest/pgbackrest.conf
USER 999:999
