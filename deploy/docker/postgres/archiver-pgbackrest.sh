#!/bin/sh
# archive_command de PostgreSQL ; pgBackRest exige que son nom y figure, d'où celui de ce script.
# Témoin absent : partage non monté. pgBackRest est quand même appelé, sur un dépôt qui n'existe pas : il échoue sans rien
# écrire sur cette machine et PostgreSQL réessaie, mais lui seul applique archive-push-queue-max, qui empêche les
# journaux en attente de remplir le disque de la base. Un journal abandonné est signalé au service « archivage ».
# Tout est borné dans le temps : un partage réseau figé ne doit pas bloquer l'archivage sans fin.
set -u
TROU="${KERYX_ARCHIVE_TROU:-/prise/.journaux-abandonnes}"
JOURNAL=$1
set -- --stanza=keryx
MONTE=1
if ! timeout -k 2 10 test -f "${KERYX_ARCHIVE_TEMOIN:-/depot/.keryx-depot}"; then
    echo "archivage : /depot/.keryx-depot absent (partage non monté ?)" >&2
    MONTE=0; set -- "$@" --repo1-path=/depot-non-monte
fi
SORTIE=$(timeout -k 10 300 pgbackrest "$@" archive-push "$JOURNAL" 2>&1); CODE=$?
[ -z "$SORTIE" ] || printf '%s\n' "$SORTIE" >&2
case "$SORTIE" in
    *"dropped WAL file"*) touch "$TROU"; exit 0 ;;
esac
[ "$CODE" = 0 ] && [ "$MONTE" = 1 ] || exit 1
