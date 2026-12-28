#!/bin/sh
# Profil « sauvegarde » : lance « keryx backup » à intervalle fixe et garde les N dernières archives.
# Exécuté dans le conteneur « sauvegarde » (image de Keryx). L'archive est chiffrée par Keryx (ADR-0015) :
# sans KERYX_SECRET_KEY elle est illisible. Le volume est sur la même machine que Keryx : KERYX_BACKUP_COPIE désigne
# un répertoire d'une autre machine (partage monté sur l'hôte) où chaque archive est aussi copiée
# (docs/deploiement-docker.md, PDIS IV.3.6).
#   sauvegarde.sh --etat   sonde du conteneur : la dernière sauvegarde réussie (et sa copie) est-elle assez récente ?
set -u
umask 077
DEST="${SAUVEGARDE_DEST:-/sauvegardes}"
COPIE="${SAUVEGARDE_COPIE:-/copie}"
ETAT="${SAUVEGARDE_ETAT:-/tmp}"
INTERVALLE="${KERYX_BACKUP_INTERVAL_S:-3600}"
GARDER="${KERYX_BACKUP_KEEP:-48}"
TEMOIN="$ETAT/derniere-sauvegarde-reussie"
TEMOIN_COPIE="$ETAT/derniere-copie-reussie"
# Déposé par install.sh à la racine de la destination : absent, le partage n'est pas monté, et copier écrirait sur le
# disque de cette machine en laissant croire à une copie ailleurs.
MARQUE="$COPIE/.keryx-copie"
# Réglages contrôlés avant tout : un entier supérieur ou égal à 1, sans zéro en tête. Avec 0 archive gardée, la purge
# supprimerait aussi la sauvegarde qui vient de réussir ; une valeur non numérique ferait tourner la boucle à vide.
entier_positif() {
    case "$2" in
        ''|*[!0-9]*|0*)
            echo "$1=« $2 » : entier supérieur ou égal à 1 attendu. Sauvegarde non démarrée." >&2
            exit 64 ;;
    esac
}
entier_positif KERYX_BACKUP_INTERVAL_S "$INTERVALLE"
entier_positif KERYX_BACKUP_KEEP "$GARDER"

copie_demandee() { [ -d "$COPIE" ]; }      # sans KERYX_BACKUP_COPIE, /dev/null est monté à cet endroit

recent() {      # recent TÉMOIN : fait il y a moins de deux intervalles
    [ -f "$1" ] && [ "$(($(date +%s) - $(stat -c %Y "$1")))" -le "$((2 * INTERVALLE))" ]
}
if [ "${1:-}" = --etat ]; then
    recent "$TEMOIN" || { echo "aucune sauvegarde réussie depuis deux intervalles"; exit 1; }
    ! copie_demandee || recent "$TEMOIN_COPIE" || { echo "aucune copie hors machine réussie depuis deux intervalles"; exit 1; }
    exit 0
fi

purger() {      # purger RÉPERTOIRE : ne garder que les $GARDER archives les plus récentes (les noms se trient par date)
    # shellcheck disable=SC2012  # noms produits ici même : lettres, chiffres et tirets seulement
    ls -1 "$1"/keryx-*.kxb 2>/dev/null | sort -r | tail -n +"$((GARDER + 1))" | while read -r ancien; do
        rm -f "$ancien" && echo "Ancienne sauvegarde supprimée : $ancien"
    done
}

copier() {      # copier ARCHIVE : copie, relecture, puis nom définitif ; la destination se purge d'elle-même
    if [ ! -f "$MARQUE" ]; then
        echo "ÉCHEC de la copie hors machine : $MARQUE absent (partage non monté ?). Rien n'est copié." >&2
        return 1
    fi
    _nom=$(basename "$1")
    if cp "$1" "$COPIE/.$_nom.partiel" && cmp -s "$1" "$COPIE/.$_nom.partiel" && mv "$COPIE/.$_nom.partiel" "$COPIE/$_nom"; then
        touch "$TEMOIN_COPIE"
        echo "Copie hors machine : $_nom"
        purger "$COPIE"
        return 0
    fi
    rm -f "$COPIE/.$_nom.partiel"
    echo "ÉCHEC de la copie hors machine de $_nom $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
    return 1
}

mkdir -p "$DEST/.tmp"
while :; do
    rm -rf "$DEST/.tmp"/* 2>/dev/null
    fichier="$DEST/keryx-$(date -u +%Y%m%dT%H%M%SZ).kxb"
    if python -m keryx.cli backup "$fichier"; then
        touch "$TEMOIN"
        purger "$DEST"
        ! copie_demandee || copier "$fichier" || true
    else
        rm -f "$fichier" "$TEMOIN"
        echo "ÉCHEC de la sauvegarde $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
    fi
    sleep "$INTERVALLE" &
    wait $!
done
