#!/bin/sh
# Restaure la base depuis le dépôt d'archivage continu (ADR-0048, lot 3). ARRÊTE le service.
#   ./restaurer-archive.sh                              jusqu'à la dernière écriture archivée
#   ./restaurer-archive.sh "2026-12-28 10:15:00+00"     jusqu'à cet instant (UTC)
# La base présente est d'abord copiée dans un volume à part : rien n'est perdu si la restauration échoue.
set -eu
cd "$(dirname "$0")"
for v in $(env | sed -n 's/^\(\(KERYX\|POSTGRES\|KEYCLOAK\|GARAGE\|COMPOSE\)_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done      # .env seul fait foi
IMAGE=keryx-postgres:16.16-pgbackrest
dire() { printf '%s\n' "$*"; }
erreur() { printf 'ERREUR : %s\n' "$*" >&2; exit 1; }
env_lire() { sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/^'\(.*\)'\$/\1/"; }
[ -f .env ] || erreur ".env absent."
DEPOT=$(env_lire KERYX_ARCHIVE_DEPOT)
PGBACKREST_REPO1_CIPHER_PASS=$(env_lire KERYX_ARCHIVE_CLE); export PGBACKREST_REPO1_CIPHER_PASS
{ [ -n "$DEPOT" ] && [ -n "$PGBACKREST_REPO1_CIPHER_PASS" ]; } || erreur "archivage non réglé (KERYX_ARCHIVE_DEPOT, KERYX_ARCHIVE_CLE dans .env)."
PROJET=$(env_lire COMPOSE_PROJECT_NAME); PROJET=${PROJET:-keryx}

INSTANT=${1:-}
case "$INSTANT" in *[!0-9:.+\ -]*) erreur "instant attendu sous la forme « 2026-12-28 10:15:00+00 »." ;; esac
VOLUME="${PROJET}_postgres_data"; AVANT="${PROJET}_postgres_avant_$(date -u +%Y%m%dT%H%M%SZ)"
dire "Le service va être arrêté et la base du projet « $PROJET » remplacée par l'archive ${INSTANT:+arrêtée au $INSTANT}."
dire "La base actuelle sera gardée dans le volume $AVANT."
printf 'Taper le nom du projet pour confirmer : '
read -r REPONSE || REPONSE=""
[ "$REPONSE" = "$PROJET" ] || erreur "annulé, rien n'a été modifié."

docker run --rm --network none --user 999:999 -e PGBACKREST_REPO1_CIPHER_PASS -v "$DEPOT:/depot:ro" --entrypoint pgbackrest "$IMAGE" --stanza=keryx info --output=json \
    | grep -q '"backup":\[{' || erreur "dépôt illisible ou sans sauvegarde : rien n'a été modifié, le service tourne toujours."
docker compose stop
docker compose create postgres >/dev/null          # machine neuve : crée le volume
docker volume create --label "keryx.base-avant=$PROJET" "$AVANT" >/dev/null       # retrouvé par uninstall.sh --purger
jeter() { docker run --rm --network none --user 999:999 -e PGBACKREST_REPO1_CIPHER_PASS -v "$VOLUME:/var/lib/postgresql/data" "$@"; }
jeter -v "$AVANT:/avant" --user 0 --entrypoint sh "$IMAGE" -c 'cp -a /var/lib/postgresql/data/. /avant/' || { docker volume rm "$AVANT" >/dev/null 2>&1 || true; erreur "copie de la base actuelle impossible : la base n'a pas été modifiée. Le service est arrêté : docker compose up -d le relance."; }
jeter --entrypoint sh "$IMAGE" -c 'find /var/lib/postgresql/data -mindepth 1 -delete'
if [ -n "$INSTANT" ]; then
    jeter -v "$DEPOT:/depot:ro" --entrypoint pgbackrest "$IMAGE" --stanza=keryx --type=time "--target=$INSTANT" --target-action=promote restore
else
    jeter -v "$DEPOT:/depot:ro" --entrypoint pgbackrest "$IMAGE" --stanza=keryx restore
fi || erreur "restauration impossible. Le service est arrêté, la base d'avant est dans le volume $AVANT."
docker compose up -d postgres
_n=0
until [ "$(docker compose exec -T postgres psql -h /prise -U keryx -d keryx -Atqc 'SELECT NOT pg_is_in_recovery()' 2>/dev/null)" = t ]; do
    _n=$((_n + 1)); [ "$_n" -le 7200 ] || erreur "la base restaurée ne répond pas (docker compose logs postgres)."
    sleep 2
done
dire "Base restaurée. Contrôle du journal et numérotation des tickets, avant de rouvrir :"
docker compose run --rm keryx python -m keryx.cli verify-audit || erreur "journal d'audit à examiner : ne pas rouvrir le service."
docker compose run --rm keryx python -m keryx.cli apres-restauration || erreur "numérotation non avancée : ne pas rouvrir le service."
docker compose up -d
dire "Service rouvert. Base d'avant gardée dans le volume $AVANT : la supprimer après contrôle.
Suite : docs/reprise-autre-site.md, section 3."
