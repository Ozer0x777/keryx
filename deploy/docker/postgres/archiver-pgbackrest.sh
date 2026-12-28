#!/bin/sh
# archive_command de PostgreSQL ; pgBackRest exige que son nom y figure, d'où celui de ce script. Témoin absent : partage non monté, l'archivage échoue et PostgreSQL réessaie, au lieu
# d'écrire sur le disque de cette machine.
[ -f /depot/.keryx-depot ] || { echo "archivage : /depot/.keryx-depot absent (partage non monté ?)" >&2; exit 1; }
exec pgbackrest --stanza=keryx archive-push "$1"
