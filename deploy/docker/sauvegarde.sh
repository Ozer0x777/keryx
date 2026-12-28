#!/bin/sh
# Profil « sauvegarde » : lance « keryx backup » à intervalle fixe et garde les N dernières archives.
# Exécuté dans le conteneur « sauvegarde » (image de Keryx). L'archive est chiffrée par Keryx (ADR-0015) :
# sans KERYX_SECRET_KEY elle est illisible. Le volume est sur la même machine que Keryx : KERYX_BACKUP_COPIE désigne
# un répertoire d'une autre machine (partage monté sur l'hôte) où chaque archive est aussi copiée
# (docs/deploiement-docker.md, PDIS IV.3.6), dans un sous-répertoire au nom de cette installation : plusieurs
# installations peuvent partager la même destination sans purger les archives des autres.
#   sauvegarde.sh --etat   sonde du conteneur : la dernière sauvegarde réussie (et sa copie) est-elle assez récente ?
set -u
umask 077
DEST="${SAUVEGARDE_DEST:-/sauvegardes}"
COPIE="${SAUVEGARDE_COPIE:-/copie}"
ETAT="${SAUVEGARDE_ETAT:-/tmp}"
INTERVALLE="${KERYX_BACKUP_INTERVAL_S:-3600}"
GARDER="${KERYX_BACKUP_KEEP:-48}"
# En plus des dernières archives, la dernière de chaque jour. Un nombre d'archives choisi dans .env reste un maximum.
if [ -n "${KERYX_BACKUP_KEEP:-}" ]; then JOURS="${KERYX_BACKUP_JOURS:-0}"; else JOURS="${KERYX_BACKUP_JOURS:-14}"; fi
MINIMUM=3                                 # archives jamais supprimées pour faire de la place
TEMOIN="$ETAT/derniere-sauvegarde-reussie"
TEMOIN_COPIE="$ETAT/derniere-copie-reussie"
# Déposé par install.sh à la racine de la destination : absent, le partage n'est pas monté, et copier écrirait sur le
# disque de cette machine en laissant croire à une copie ailleurs.
MARQUE="$COPIE/.keryx-copie"
COPIE_ICI="$COPIE/${SAUVEGARDE_INSTANCE:-keryx}"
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
[ "$JOURS" = 0 ] || entier_positif KERYX_BACKUP_JOURS "$JOURS"

copie_demandee() { [ -d "$COPIE" ]; }      # sans KERYX_BACKUP_COPIE, /dev/null est monté à cet endroit

recent() {      # recent TÉMOIN : fait il y a moins de deux intervalles
    [ -f "$1" ] && [ "$(($(date +%s) - $(stat -c %Y "$1")))" -le "$((2 * INTERVALLE))" ]
}
if [ "${1:-}" = --etat ]; then
    recent "$TEMOIN" || { echo "aucune sauvegarde réussie depuis deux intervalles"; exit 1; }
    ! copie_demandee || [ -f "$MARQUE" ] || { echo "partage de la copie hors machine non monté"; exit 1; }
    ! copie_demandee || recent "$TEMOIN_COPIE" || { echo "aucune copie hors machine réussie depuis deux intervalles"; exit 1; }
    exit 0
fi

archives() { ( cd "$1" 2>/dev/null && ls -1 keryx-*.kxb 2>/dev/null ) | sort -r; }      # les noms se trient par date

purger() {      # purger RÉPERTOIRE NOM : garder les $GARDER plus récentes, la dernière de chacun des $JOURS derniers jours,
                # et toujours NOM, celle qui vient d'être faite (une horloge corrigée en arrière la classerait dernière)
    archives "$1" | awk -v g="$GARDER" -v j="$JOURS" -v n="$2" '
        { d = substr($0, 7, 8); jour = 0; if (!(d in vu)) { vu[d] = 1; jour = (++nb <= j) } }
        NR > g && !jour && $0 != n' | while read -r ancien; do
        rm -f "$1/$ancien" && echo "Ancienne sauvegarde supprimée : $1/$ancien"
    done
}

faire_place() { # Avant une sauvegarde : place pour l'export, l'archive en clair puis chiffrée (trois fois la dernière archive).
                # Disque plein, plus rien ne se libérerait : la purge n'a lieu qu'après une sauvegarde réussie.
    _derniere=$(archives "$DEST" | head -n 1)
    [ -n "$_derniere" ] || return 0
    _besoin=$(($(stat -c %s "$DEST/$_derniere") / 1024 * 3))
    while [ "$(df -Pk "$DEST" | awk 'NR == 2 { print $4 }')" -lt "$_besoin" ]; do
        if [ "$(archives "$DEST" | wc -l)" -le "$MINIMUM" ]; then
            echo "PLACE INSUFFISANTE pour la sauvegarde : $_besoin Kio attendus dans $DEST." >&2
            return 0
        fi
        _vieille=$(archives "$DEST" | tail -n 1)
        rm -f "$DEST/$_vieille" || return 0
        echo "Place insuffisante : ancienne sauvegarde supprimée, $_vieille" >&2
    done
}

copier() {      # copier ARCHIVE : copie, relecture, puis nom définitif ; la destination se purge d'elle-même
    if [ ! -f "$MARQUE" ]; then
        rm -f "$TEMOIN_COPIE"
        echo "ÉCHEC de la copie hors machine : $MARQUE absent (partage non monté ?). Rien n'est copié." >&2
        return 1
    fi
    _nom=$(basename "$1")
    mkdir -p "$COPIE_ICI"
    rm -f "$COPIE_ICI"/.keryx-*.partiel          # reste d'une copie interrompue
    if cp "$1" "$COPIE_ICI/.$_nom.partiel" && cmp -s "$1" "$COPIE_ICI/.$_nom.partiel" && mv "$COPIE_ICI/.$_nom.partiel" "$COPIE_ICI/$_nom"; then
        touch "$TEMOIN_COPIE"
        echo "Copie hors machine : $_nom"
        purger "$COPIE_ICI" "$_nom"
        return 0
    fi
    rm -f "$COPIE_ICI/.$_nom.partiel" "$TEMOIN_COPIE"
    echo "ÉCHEC de la copie hors machine de $_nom $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
    return 1
}

mkdir -p "$DEST/.tmp"
while :; do
    rm -rf "$DEST/.tmp"/* "$DEST"/*.partiel 2>/dev/null
    faire_place
    fichier="$DEST/keryx-$(date -u +%Y%m%dT%H%M%SZ).kxb"
    if python -m keryx.cli backup "$fichier"; then
        touch "$TEMOIN"
        purger "$DEST" "$(basename "$fichier")"
        ! copie_demandee || copier "$fichier" || true
    else
        rm -f "$fichier" "$TEMOIN"
        echo "ÉCHEC de la sauvegarde $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
    fi
    sleep "$INTERVALLE" &
    wait $!
done
