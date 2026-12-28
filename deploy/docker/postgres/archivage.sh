#!/bin/sh
# Service « archivage » : prépare le dépôt, contrôle chaque heure que les journaux y arrivent, sauvegarde la base chaque
# jour (complète le dimanche, différentielle sinon), et tout de suite quand des journaux ont été abandonnés : sans
# nouvelle sauvegarde, aucune restauration ne dépasserait ce trou.   archivage.sh --etat : sonde du conteneur.
set -u
JOUR=86400
CONTROLE="${KERYX_ARCHIVE_CONTROLE_S:-3600}"
DEPOT="${ARCHIVAGE_DEPOT:-/depot}"
TEMOIN="${ARCHIVAGE_ETAT:-/tmp}/dernier-controle-reussi"
SAUVEGARDE="$DEPOT/.derniere-sauvegarde"      # sur le dépôt : survit au redémarrage du conteneur
TROU="${KERYX_ARCHIVE_TROU:-/prise/.journaux-abandonnes}"      # posé par archiver-pgbackrest.sh
age() { if [ -f "$1" ]; then echo "$(($(date +%s) - $(stat -c %Y "$1")))"; else echo 999999999; fi; }
trou() { [ -f "$TROU" ] || [ -f "$TROU.encours" ]; }
if [ "${1:-}" = --etat ]; then
    [ -f "$DEPOT/.keryx-depot" ] || { echo "dépôt absent (partage non monté ?)"; exit 1; }
    ! trou || { echo "journaux abandonnés : restauration impossible au-delà, nouvelle sauvegarde attendue"; exit 1; }
    [ "$(age "$TEMOIN")" -le "$((2 * CONTROLE + 300))" ] || { echo "aucun contrôle d'archivage réussi récemment"; exit 1; }
    [ "$(age "$SAUVEGARDE")" -le "$((2 * JOUR))" ] || { echo "aucune sauvegarde réussie depuis deux jours"; exit 1; }
    exit 0
fi
br() { pgbackrest --stanza=keryx "$@"; }
while :; do
    ATTENTE=60                               # après un échec, nouvel essai dans la minute
    if [ ! -f "$DEPOT/.keryx-depot" ]; then
        rm -f "$TEMOIN"
        echo "ÉCHEC : $DEPOT/.keryx-depot absent (partage non monté ?)" >&2
    elif br stanza-create && br check; then
        touch "$TEMOIN"; ATTENTE=$CONTROLE
        if trou || [ "$(age "$SAUVEGARDE")" -ge "$((JOUR - 600))" ]; then
            # Mis de côté avant la sauvegarde : un journal abandonné pendant qu'elle tourne repose le signal.
            [ ! -f "$TROU" ] || mv "$TROU" "$TROU.encours"
            type=diff; [ "$(date -u +%u)" != 7 ] || type=full
            if br --type="$type" backup; then
                rm -f "$TROU.encours"
                touch "$SAUVEGARDE"; echo "Sauvegarde $type réussie $(date -u +%Y-%m-%dT%H:%M:%SZ)"
            else
                ATTENTE=600; echo "ÉCHEC de la sauvegarde $type $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
            fi
        fi
    else
        rm -f "$TEMOIN"
        echo "ÉCHEC du contrôle d'archivage $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
    fi
    while [ "$ATTENTE" -gt 0 ]; do           # par tranches d'une minute : un trou est traité sans attendre l'heure
        sleep 60 & wait $!
        ATTENTE=$((ATTENTE - 60))
        [ ! -f "$TROU" ] || break
    done
done
