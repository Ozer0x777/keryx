#!/bin/sh
# Exercice de restauration de l'archivage continu (ADR-0048, lot 3 ; PDIS IV.3.6.b, au moins une fois par an).
# Restaure le dépôt dans un volume jetable, sans réseau et sans toucher au service, et mesure :
#   - le délai entre une écriture et son arrivée au dépôt (perte de données si la machine tombait) ;
#   - la durée de la restauration jusqu'à une base qui répond.
set -eu
cd "$(dirname "$0")"
IMAGE=keryx-postgres:16.16-pgbackrest
dire() { printf '%s\n' "$*"; }
erreur() { printf 'ERREUR : %s\n' "$*" >&2; exit 1; }
env_lire() { sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/^'\(.*\)'\$/\1/"; }
[ -f .env ] || erreur ".env absent."
DEPOT=$(env_lire KERYX_ARCHIVE_DEPOT)
PGBACKREST_REPO1_CIPHER_PASS=$(env_lire KERYX_ARCHIVE_CLE); export PGBACKREST_REPO1_CIPHER_PASS
{ [ -n "$DEPOT" ] && [ -n "$PGBACKREST_REPO1_CIPHER_PASS" ]; } || erreur "archivage non réglé (KERYX_ARCHIVE_DEPOT, KERYX_ARCHIVE_CLE dans .env)."
PROJET=$(env_lire COMPOSE_PROJECT_NAME); PROJET=${PROJET:-keryx}

VOLUME="${PROJET}_exercice_$$"; CONTENEUR="${PROJET}-exercice-$$"
menage() { docker rm -f "$CONTENEUR" >/dev/null 2>&1 || true; docker volume rm "$VOLUME" >/dev/null 2>&1 || true; }
trap menage EXIT; trap 'exit 130' INT TERM
sql() { docker compose exec -T postgres psql -h /prise -U keryx -d keryx -Atqc "$1"; }
sql_exercice() { docker exec "$CONTENEUR" psql -h /var/run/postgresql -U keryx -d keryx -Atqc "$1"; }
JOURNAL="SELECT CASE WHEN to_regclass('audit_log') IS NULL THEN '0' ELSE (xpath('/row/n/text()', query_to_xml('SELECT coalesce(max(seq),0) AS n FROM audit_log', false, true, '')))[1]::text END"

dire "1. Repère écrit dans la base, attente de son arrivée au dépôt"
SEQ=$(sql "$JOURNAL")
SEGMENT=$(sql "SELECT pg_walfile_name(pg_logical_emit_message(true, 'keryx-exercice', 'repere'))")
T0=$(date +%s); PERTE=""
while [ "$(($(date +%s) - T0))" -le 300 ]; do
    if [ "$(sql "SELECT coalesce(last_archived_wal, '') >= '$SEGMENT' FROM pg_stat_archiver")" = t ]; then PERTE=$(($(date +%s) - T0)); break; fi
    sleep 2
done
[ -n "$PERTE" ] || erreur "le repère n'est pas arrivé au dépôt en 300 s : l'archivage ne fonctionne pas (docker compose logs archivage postgres)."

dire "2. Restauration dans le volume jetable $VOLUME"
T1=$(date +%s)
docker run --rm --network none --user 999:999 -e PGBACKREST_REPO1_CIPHER_PASS -v "$VOLUME:/var/lib/postgresql/data" -v "$DEPOT:/depot:ro" \
    --entrypoint pgbackrest "$IMAGE" --stanza=keryx restore || erreur "restauration impossible."
docker run -d --name "$CONTENEUR" --network none --user 999:999 -e PGBACKREST_REPO1_CIPHER_PASS -v "$VOLUME:/var/lib/postgresql/data" \
    -v "$DEPOT:/depot:ro" "$IMAGE" postgres -c archive_mode=off >/dev/null
until [ "$(sql_exercice "SELECT NOT pg_is_in_recovery()" 2>/dev/null)" = t ]; do
    [ "$(($(date +%s) - T1))" -le 14400 ] || erreur "la base restaurée ne répond pas après 4 h."
    [ "$(docker inspect --format '{{.State.Running}}' "$CONTENEUR")" = true ] || { docker logs --tail 20 "$CONTENEUR"; erreur "la base restaurée s'est arrêtée."; }
    sleep 1
done
REPRISE=$(($(date +%s) - T1))
RESTAURE=$(sql_exercice "$JOURNAL")
[ "$RESTAURE" -ge "$SEQ" ] || erreur "journal d'audit restauré jusqu'à l'entrée $RESTAURE, attendu au moins $SEQ."

dire "
Exercice réussi le $(date -u +%Y-%m-%dT%H:%M:%SZ)
   Écriture arrivée au dépôt en       : $PERTE s
   Base restaurée et disponible en    : $REPRISE s
   Journal d'audit                    : entrée $RESTAURE présente (repère : $SEQ)
À consigner. La durée de reprise réelle ajoute la décision, la machine de secours et les contrôles."
