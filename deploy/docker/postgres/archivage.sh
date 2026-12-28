#!/bin/sh
# Service « archivage » : prépare le dépôt, contrôle chaque heure que les journaux y arrivent, sauvegarde la base chaque
# jour (complète le dimanche, différentielle sinon).   archivage.sh --etat : sonde du conteneur.
set -u
JOUR=86400
CONTROLE="${KERYX_ARCHIVE_CONTROLE_S:-3600}"
TEMOIN=/tmp/dernier-controle-reussi
SAUVEGARDE=/depot/.derniere-sauvegarde      # sur le dépôt : survit au redémarrage du conteneur
age() { if [ -f "$1" ]; then echo "$(($(date +%s) - $(stat -c %Y "$1")))"; else echo 999999999; fi; }
if [ "${1:-}" = --etat ]; then
    [ "$(age "$TEMOIN")" -le "$((2 * CONTROLE + 300))" ] || { echo "aucun contrôle d'archivage réussi récemment"; exit 1; }
    [ "$(age "$SAUVEGARDE")" -le "$((2 * JOUR))" ] || { echo "aucune sauvegarde réussie depuis deux jours"; exit 1; }
    exit 0
fi
br() { pgbackrest --stanza=keryx "$@"; }
while :; do
    ATTENTE=60                               # après un échec, nouvel essai dans la minute
    if [ ! -f /depot/.keryx-depot ]; then
        echo "ÉCHEC : /depot/.keryx-depot absent (partage non monté ?)" >&2
    elif br stanza-create && br check; then
        touch "$TEMOIN"; ATTENTE=$CONTROLE
        if [ "$(age "$SAUVEGARDE")" -ge "$((JOUR - 600))" ]; then
            type=diff; [ "$(date -u +%u)" != 7 ] || type=full
            if br --type="$type" backup; then
                touch "$SAUVEGARDE"; echo "Sauvegarde $type réussie $(date -u +%Y-%m-%dT%H:%M:%SZ)"
            else
                ATTENTE=600; echo "ÉCHEC de la sauvegarde $type $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
            fi
        fi
    else
        echo "ÉCHEC du contrôle d'archivage $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
    fi
    sleep "$ATTENTE" & wait $!
done
