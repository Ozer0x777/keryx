#!/bin/sh
# Installe et démarre Keryx avec Docker. Relançable : ne remplace jamais un fichier .env existant, ne recrée
# ni le compte Admin ni la clé du stockage objet. Mode d'emploi : README.md ; référence : docs/deploiement-docker.md.
#
#   ./install.sh                      pose les questions
#   KERYX_DOMAIN=… ./install.sh       les réponses fournies en variables ne sont pas demandées
#   KERYX_NON_INTERACTIF=1 …          ne demande rien (valeurs en variables, sinon valeurs par défaut)
#
# Variables lues (première installation) :
#   KERYX_HTTPS_MODE   acme | fourni | local                       (défaut : local)
#   KERYX_DOMAIN       nom de domaine ou adresse IPv4 (IP : modes local et fourni, pas acme) (défaut : localhost en mode local)
#   KERYX_PROFILES     antivirus,sso,objets,sauvegarde,worker      (défaut : aucun ; worker toujours ajouté pour une console)
#   KERYX_SSO_DOMAIN   nom de domaine de Keycloak, profil sso      (défaut : sso.localhost en mode local)
#   KERYX_ACME_CA      adresse de l'annuaire ACME, mode acme       (obligatoire, pas de valeur par défaut)
#   KERYX_ACME_EMAIL, KERYX_ACME_EAB_KID, KERYX_ACME_EAB_HMAC      (selon l'autorité)
#   KERYX_HTTP_PORT, KERYX_HTTPS_PORT, KERYX_LISTEN_ADDR           (défaut : 80, 443, toutes les adresses)
#   KERYX_SORTIES      oui | non : sorties de Keryx (SMTP, horodatage, indexeur Wazuh, syslog, VirusTotal) (défaut : non)
#   KERYX_BACKUP_COPIE répertoire d'un partage monté d'une autre machine, profil sauvegarde (défaut : pas de copie)
#   KERYX_ARCHIVE_DEPOT archivage continu de la base : répertoire d'un partage monté (docs/archivage-continu.md) (défaut : non)
#   KERYX_PARTAGE_LOCAL oui : accepter pour ces deux partages un système de fichiers qui n'est pas un partage réseau
#   KERYX_PROJECT      nom du projet compose                       (défaut : keryx)
#   KERYX_ADMIN_USER   identifiant du premier compte Admin         (défaut : admin)
#   KERYX_IMAGE        image publiée à récupérer au lieu de construire (ex. ghcr.io/ozer0x777/keryx)
set -eu

ICI=$(cd "$(dirname "$0")" && pwd)
cd "$ICI"
ENVF="$ICI/.env"
PROFILS_CONNUS="antivirus sso objets sauvegarde worker"

dire()   { printf '%s\n' "$*"; }
titre()  { printf '\n== %s\n' "$*"; }
erreur() { printf 'ERREUR : %s\n' "$*" >&2; exit 1; }

avertir_secrets() {
    cat <<EOF

  !! SAUVEGARDER MAINTENANT, hors de cette machine : $ENVF
  !! Il contient KERYX_SECRET_KEY, la clé maîtresse. Si elle est perdue, sont perdus sans recours : les secrets
  !! TOTP de tous les comptes, les clés VirusTotal des analystes, les comptes de lecture des indexeurs Wazuh,
  !! les pièces du stockage objet et toutes les sauvegardes « keryx backup ».
  !! Sauvegarder aussi les volumes Docker (base, pièces) : voir README.md, « Sauvegarder ».
EOF
}

avertir_sauvegarde() {
    if ! a_profil sauvegarde; then
        cat <<EOF

  !! AUCUNE SAUVEGARDE PLANIFIÉE : si ce disque est perdu, tous les tickets et toutes les pièces le sont aussi.
  !! Ajouter « sauvegarde » à COMPOSE_PROFILES dans $ENVF, puis relancer ce script.
EOF
    elif [ -z "$(env_lire KERYX_BACKUP_COPIE)" ]; then
        cat <<EOF

  !! SAUVEGARDES SUR CETTE MACHINE SEULEMENT : si elle est perdue, elles le sont avec elle (PDIS IV.3.6.c).
  !! Monter un partage d'une autre machine, écrire KERYX_BACKUP_COPIE=<répertoire> dans $ENVF, relancer ce script.
EOF
    else
        dire "
   Sauvegardes copiées dans $(env_lire KERYX_BACKUP_COPIE) : vérifier que ce partage est bien sur une autre machine."
    fi
}

# ------------------------------------------------------------------------------------------------ outils
env_lire() {       # env_lire NOM : valeur de NOM dans .env (dernière définition, guillemets simples retirés)
    [ -f "$ENVF" ] || return 0
    sed -n "s/^$1=//p" "$ENVF" | tail -n 1 | sed "s/^'\\(.*\\)'\$/\\1/"
}
env_a() { [ -f "$ENVF" ] && grep -q "^$1=" "$ENVF"; }
env_ajouter() {    # env_ajouter NOM VALEUR [commentaire] : ajoute seulement si NOM est absent (rien n'est modifié)
    if env_a "$1"; then return 0; fi
    # .env modifié à la main et sans retour à la ligne final : la valeur ajoutée se collerait à la dernière.
    if [ -s "$ENVF" ] && [ -n "$(tail -c 1 "$ENVF")" ]; then printf '\n' >> "$ENVF"; fi
    [ -n "${3:-}" ] && printf '# %s\n' "$3" >> "$ENVF"
    printf '%s=%s\n' "$1" "$2" >> "$ENVF"
}
alea() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }     # $1 octets aléatoires, en hexadécimal

demander() {       # demander VARIABLE "question" "défaut" : garde la valeur déjà fournie, sinon demande, sinon défaut
    eval "_v=\${$1:-}"
    if [ -z "$_v" ] && [ "$INTERACTIF" = 1 ]; then
        printf '%s [%s] : ' "$2" "$3"
        read -r _v || _v=""
    fi
    [ -n "$_v" ] || _v="$3"
    eval "$1=\$_v"
}
PARTAGES_ACCEPTES=""
controler_copie() {   # controler_copie CHEMIN [VARIABLE] : chemin absolu, monté, partage réseau ou accepté explicitement
    _var=${2:-KERYX_BACKUP_COPIE}
    case "$1" in
        /*) ;;
        *) erreur "$_var doit être un chemin absolu : « $1 »." ;;
    esac
    case "$1" in *[!A-Za-z0-9._/-]*) erreur "$_var : lettres, chiffres, « . », « _ », « - » et « / » seulement : « $1 »." ;; esac
    [ -d "$1" ] || erreur "$_var : $1 n'est pas un répertoire (partage non monté ?)."
    [ "$(stat -c %d "$1")" != "$(stat -c %d /)" ] || erreur "$_var : $1 est sur le disque système de cette machine. Monter d'abord le partage de l'autre machine à cet endroit."
    # Une autre partition de cette machine passe le contrôle précédent : seul un partage réseau est accepté sans question.
    _type=$(stat -f -c %T "$1")
    case "$_type" in nfs*|smb*|cifs|ceph|lustre|gfs2|afs|v9fs) return 0 ;; esac
    case " $PARTAGES_ACCEPTES " in *" $1 "*) return 0 ;; esac
    dire "   $1 n'est pas un partage réseau (système de fichiers : $_type). S'il s'agit d'un disque de cette machine, ou si le"
    dire "   partage est démonté, les sauvegardes seraient perdues avec elle."
    _ok=$D_PARTAGE
    demander _ok "Ce répertoire est-il bien hors de cette machine ? oui/non" non
    [ "$_ok" = oui ] || erreur "$_var : $1 refusé. Monter le partage, ou relancer avec KERYX_PARTAGE_LOCAL=oui si le support est bien ailleurs."
    PARTAGES_ACCEPTES="$PARTAGES_ACCEPTES $1"
}
# Un partage monté APRÈS le démarrage d'un conteneur lui reste invisible : il voit le répertoire vide d'en dessous.
revoir_partage() {   # revoir_partage SERVICE TÉMOIN : redémarre le service s'il ne voit pas le témoin
    [ -n "$(dc ps -q "$1" 2>/dev/null)" ] || return 0
    if ! dc exec -T "$1" test -f "$2" 2>/dev/null; then
        dire "   $1 ne voit pas le partage : il est redémarré"
        dc restart "$1"
    fi
}
a_profil() { case ",$PROFILS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
dc() { docker compose "$@"; }

attendre() {       # attendre "libellé" SECONDES commande… : relance la commande jusqu'à ce qu'elle réussisse
    _quoi=$1; _max=$2; shift 2; _n=0
    printf '   attente : %s ' "$_quoi"
    until "$@" >/dev/null 2>&1; do
        _n=$((_n + 3))
        if [ "$_n" -ge "$_max" ]; then
            printf ' délai dépassé (%s s)\n' "$_max"
            return 1
        fi
        printf '.'
        sleep 3
    done
    printf ' prêt\n'
}
sain() { [ "$(docker inspect --format '{{.State.Health.Status}}' "$(dc ps -q "$1" 2>/dev/null | head -n 1)" 2>/dev/null)" = healthy ]; }

# Requête HTTPS à travers le reverse proxy, depuis le conteneur keryx (aucun outil requis sur l'hôte). /readyz : le
# reverse proxy relaie, Keryx répond, la base est joignable et son schéma est à jour (ADR-0048). Le certificat
# n'est pas contrôlé ici : c'est un contrôle de bon fonctionnement (en mode acme il peut ne pas être encore délivré).
par_le_proxy() {
    dc exec -T keryx python -c '
import socket, ssl, sys
ip, port, host = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection((ip, port), timeout=5), server_hostname=host)
s.sendall(("GET /readyz HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host).encode())
sys.exit(0 if s.recv(4096).split(b"\r\n")[0].endswith(b" 200 OK") else 1)
' "$PROXY_IP" "$PORT_HTTPS" "$DOMAINE"
}

# ------------------------------------------------------------------------------------------------ prérequis
titre "Prérequis"
command -v docker >/dev/null 2>&1 || erreur "docker est introuvable. Installer Docker Engine (docs.docker.com/engine/install)."
docker compose version >/dev/null 2>&1 || erreur "« docker compose » (version 2) est introuvable. Installer le greffon docker-compose-plugin."
docker info >/dev/null 2>&1 || erreur "le démon Docker ne répond pas (est-il démarré ? cet utilisateur y a-t-il accès ?)."
V=$(docker compose version --short 2>/dev/null | sed 's/^v//')
case "$V" in
    1.*|2.[0-9].*|2.1[0-9].*|2.2[0-3].*) erreur "docker compose $V est trop ancien : version 2.24 ou plus récente requise." ;;
esac
dire "   docker $(docker version --format '{{.Server.Version}}'), compose $V"

INTERACTIF=1
if [ -n "${KERYX_NON_INTERACTIF:-}" ] || [ ! -t 0 ]; then INTERACTIF=0; fi

# Les réponses données en variables sont recopiées ici, puis TOUTES les variables que docker-compose.yml lit sont
# retirées de l'environnement de ce script : pour « docker compose », une variable de l'environnement l'emporte sur
# .env, et un simple KERYX_DOMAIN=… resté dans le terminal reconfigurerait un déploiement existant.
D_MODE=${KERYX_HTTPS_MODE:-}; D_DOMAINE=${KERYX_DOMAIN:-}; D_SSO=${KERYX_SSO_DOMAIN:-}
D_PROFILS=${KERYX_PROFILES:-}; D_PROFILS_DONNES=${KERYX_PROFILES+oui}
D_ACME_CA=${KERYX_ACME_CA:-}; D_ACME_EMAIL=${KERYX_ACME_EMAIL:-}
D_EAB_KID=${KERYX_ACME_EAB_KID:-}; D_EAB_HMAC=${KERYX_ACME_EAB_HMAC:-}
D_HTTP=${KERYX_HTTP_PORT:-}; D_HTTPS=${KERYX_HTTPS_PORT:-}; D_ECOUTE=${KERYX_LISTEN_ADDR:-}
D_SORTIES=${KERYX_SORTIES:-}; D_PROJET=${KERYX_PROJECT:-keryx}; D_ADMIN=${KERYX_ADMIN_USER:-admin}
D_CAPACITE=${KERYX_GARAGE_CAPACITY:-10G}; D_IMAGE=${KERYX_IMAGE:-}
D_DEPLOIEMENT=${KERYX_DEPLOIEMENT:-}; D_PORTAIL=${KERYX_PORTAIL_CLIENT:-}
D_SIGNATURE=${KERYX_VERIFIER_SIGNATURE:-oui}
D_COPIE=${KERYX_BACKUP_COPIE:-}; D_ARCHIVE=${KERYX_ARCHIVE_DEPOT:-}; D_PARTAGE=${KERYX_PARTAGE_LOCAL:-}
for v in $(env | sed -n -e 's/^\(KERYX_[A-Za-z0-9_]*\)=.*/\1/p' -e 's/^\(POSTGRES_[A-Za-z0-9_]*\)=.*/\1/p' \
                       -e 's/^\(KEYCLOAK_[A-Za-z0-9_]*\)=.*/\1/p' -e 's/^\(GARAGE_[A-Za-z0-9_]*\)=.*/\1/p' \
                       -e 's/^\(COMPOSE_[A-Za-z0-9_]*\)=.*/\1/p'); do
    unset "$v"
done

# ------------------------------------------------------------------------------------------------ réglages
NOUVEAU=1
if [ -f "$ENVF" ]; then
    NOUVEAU=0
    titre "Fichier .env existant : il est conservé tel quel, les réponses données en variables ne le modifient pas"
    # Mise à jour depuis une version antérieure à la 0.19.0 : mot de passe du rôle applicatif de la base (ADR-0045).
    # Ajouté avant toute commande « docker compose », qui l'exige ; le rôle est créé au démarrage (service migrations).
    if ! env_a POSTGRES_APP_PASSWORD; then
        env_ajouter POSTGRES_APP_PASSWORD "$(alea 24)" "Rôle applicatif de la base (keryx_app), sans droit sur le schéma : l'API, le worker et la sauvegarde (ADR-0045)"
        dire "   POSTGRES_APP_PASSWORD ajouté à .env : l'API, le worker et la sauvegarde passent au rôle keryx_app."
    fi
    for paire in "KERYX_DOMAIN=$D_DOMAINE" "KERYX_HTTPS_MODE=$D_MODE" "KERYX_SSO_DOMAIN=$D_SSO" "KERYX_HTTP_PORT=$D_HTTP" \
                 "KERYX_HTTPS_PORT=$D_HTTPS" "KERYX_ACME_CA=$D_ACME_CA" "KERYX_BACKUP_COPIE=$D_COPIE" "KERYX_ARCHIVE_DEPOT=$D_ARCHIVE"; do
        v=${paire%%=*}; _donne=${paire#*=}; _garde=$(env_lire "$v")
        if [ -n "$_donne" ] && [ "$_donne" != "$_garde" ]; then
            dire "   $v=$_donne est ignoré : .env contient déjà « $_garde » (modifier .env pour le changer)."
        fi
    done
    # Archivage continu ajouté à un déploiement existant : sa clé manque encore, et docker compose l'exige.
    case "$(env_lire COMPOSE_FILE)" in *archivage*)
        [ -n "$(env_lire KERYX_ARCHIVE_DEPOT)" ] || erreur "archivage continu : écrire KERYX_ARCHIVE_DEPOT=<répertoire du partage> dans .env (docs/archivage-continu.md)."
        env_ajouter KERYX_ARCHIVE_CLE "$(alea 32)" "Clé du dépôt d'archivage continu : sans elle, il est illisible" ;;
    esac
    MODE=$(env_lire KERYX_HTTPS_MODE); DOMAINE=$(env_lire KERYX_DOMAIN)
    PROFILS=$(env_lire COMPOSE_PROFILES)
    if [ -n "$D_PROFILS" ] && [ "$D_PROFILS" != "$PROFILS" ]; then
        dire "   KERYX_PROFILES=$D_PROFILS est ignoré : .env contient « $PROFILS ». Pour ajouter un profil, modifier COMPOSE_PROFILES dans .env puis relancer ce script."
    fi
    SSO_DOMAINE=$(env_lire KERYX_SSO_DOMAIN)
    ACME_CA=$(env_lire KERYX_ACME_CA)
    PORT_HTTP=$(env_lire KERYX_HTTP_PORT); PORT_HTTPS=$(env_lire KERYX_HTTPS_PORT)
    case "$(env_lire COMPOSE_FILE)" in *portail*) DEPLOIEMENT=portail ;; *console*) DEPLOIEMENT=console ;; *) DEPLOIEMENT=tout-en-un ;; esac
    PORTAIL=$(env_lire KERYX_PORTAIL_CLIENT)
    if [ -n "$D_DEPLOIEMENT" ] && [ "$D_DEPLOIEMENT" != "$DEPLOIEMENT" ]; then
        dire "   KERYX_DEPLOIEMENT=$D_DEPLOIEMENT est ignoré : ce déploiement est « $DEPLOIEMENT » (COMPOSE_FILE dans .env)."
    fi
else
    titre "Réglages"
    # Déploiement (ADR-0027, ADR-0037) : tout-en-un (défaut), console d'un déploiement à portails séparés, ou portail
    # d'un client (docs/deploiement-portail.md).
    DEPLOIEMENT=${D_DEPLOIEMENT:-tout-en-un}
    PORTAIL=$(printf '%s' "$D_PORTAIL" | tr '[:lower:]' '[:upper:]')
    MODE=$D_MODE
    demander MODE "Mode HTTPS : acme (certificat automatique), fourni (votre certificat), local (essai sur cette machine)" local
    case "$MODE" in acme|fourni|local) ;; *) erreur "mode HTTPS inconnu : $MODE (acme, fourni ou local)." ;; esac
    DOMAINE=$D_DOMAINE
    if [ "$MODE" = local ]; then
        demander DOMAINE "Nom de domaine ou adresse IP de Keryx" localhost
    else
        demander DOMAINE "Nom de domaine de Keryx (ex. keryx.exemple.eu)" ""
        [ -n "$DOMAINE" ] || erreur "un nom de domaine est requis en mode $MODE (KERYX_DOMAIN)."
    fi
    PROFILS=$D_PROFILS
    if [ -z "$D_PROFILS_DONNES" ] && [ "$INTERACTIF" = 1 ]; then
        dire "Profils facultatifs, séparés par des virgules (vide = aucun) :"
        dire "   antivirus   ClamAV. Ses signatures sont téléchargées depuis database.clamav.net (Cisco, États-Unis)."
        dire "   sso         Keycloak : realms « soc » et « clients », second facteur OTP exigé."
        dire "   objets      Garage : stockage objet des pièces (un seul nœud : essai)."
        dire "   sauvegarde  « keryx backup » chaque heure, 48 archives, avec copie sur une autre machine au choix."
        dire "   worker      tâches de fond dans un conteneur à part de l'API (toujours le cas pour une console)."
        printf 'Profils [] : '
        read -r PROFILS || PROFILS=""
    fi
    PROFILS=$(printf '%s' "$PROFILS" | tr -d ' ')
    SSO_DOMAINE=$D_SSO
    ACME_CA=$D_ACME_CA
    PORT_HTTP=$D_HTTP; PORT_HTTPS=$D_HTTPS
    [ "$PORT_HTTP" = 80 ] && PORT_HTTP=""
    [ "$PORT_HTTPS" = 443 ] && PORT_HTTPS=""        # 443 ne s'écrit pas : l'adresse publique ne doit pas porter « :443 »
fi

case "$DOMAINE" in ""|*[!A-Za-z0-9.-]*) erreur "nom de domaine invalide : « $DOMAINE »." ;; esac
# Adresse IPv4 : accès sans nom de domaine. Pas de certificat ACME automatique pour une adresse IP ici ; en mode
# fourni, le certificat doit porter cette adresse dans ses noms alternatifs (subjectAltName).
case "$DOMAINE" in
    *[!0-9.]*) ;;
    *) [ "$MODE" != acme ] || erreur "le mode acme demande un nom de domaine, pas une adresse IP ($DOMAINE). Utiliser le mode local ou fourni."
       dire "   Accès par adresse IP ($DOMAINE) : le certificat est vérifié contre cette adresse, pas contre un nom." ;;
esac
for p in $(printf '%s' "$PROFILS" | tr ',' ' '); do
    case " $PROFILS_CONNUS " in *" $p "*) ;; *) erreur "profil inconnu : $p (connus : $PROFILS_CONNUS)." ;; esac
done
case "$DEPLOIEMENT" in
    tout-en-un) ;;
    console)
        # Console (ADR-0041 décision 5, ADR-0043) : les tâches de fond tournent dans le service worker, seul à joindre
        # le relais de messagerie, les portails et le modèle. Le profil est imposé à l'installation ; sur un
        # déploiement existant, .env n'est jamais modifié par ce script : l'exploitant l'ajoute lui-même.
        if ! a_profil worker; then
            if [ "$NOUVEAU" = 1 ]; then
                PROFILS=${PROFILS:+$PROFILS,}worker
                dire "   console : profil worker ajouté (tâches de fond hors de l'API, PDIS IV.3.8.d)."
            else
                erreur "console : depuis la version 0.18.0, les tâches de fond (notifications, synchronisation des portails, analyse) tournent dans le service worker. Ajouter « worker » à COMPOSE_PROFILES dans .env, puis relancer ce script (docs/deploiement-portail.md)."
            fi
        fi ;;
    portail)
        case "$PORTAIL" in ""|*[!A-Z0-9]*) erreur "un portail sert un client : KERYX_PORTAIL_CLIENT=<clé du client> (lettres et chiffres)." ;; esac
        [ "${#PORTAIL}" -le 16 ] || erreur "clé de client trop longue : $PORTAIL (16 caractères au plus)."
        # Sur un portail : ClamAV toujours (PDIS IV.3.13.a) ; ni Keycloak (comptes dans l'annuaire du portail, ADR-0027
        # décision 2), ni stockage objet. Base PostgreSQL comme la console, sauvegarde planifiée possible (ADR-0038).
        for p in sso objets; do
            if a_profil "$p"; then erreur "le profil $p ne sert pas sur un portail."; fi
        done
        if a_profil worker; then erreur "le profil worker ne sert pas sur un portail (il n'envoie rien : la console vient à lui)."; fi
        if [ "$NOUVEAU" = 1 ] && ! a_profil antivirus; then
            PROFILS=${PROFILS:+$PROFILS,}antivirus
            dire "   portail : profil antivirus ajouté (analyse des dépôts du client, PDIS IV.3.13.a)."
        fi ;;
    *) erreur "déploiement inconnu : $DEPLOIEMENT (tout-en-un, console ou portail)." ;;
esac

if a_profil sso && [ -z "$SSO_DOMAINE" ]; then
    if [ "$MODE" = local ]; then
        demander SSO_DOMAINE "Nom de domaine de Keycloak" "sso.$DOMAINE"
    else
        demander SSO_DOMAINE "Nom de domaine de Keycloak (ex. sso.exemple.eu, distinct de celui de Keryx)" ""
    fi
    [ -n "$SSO_DOMAINE" ] || erreur "le profil sso demande un nom de domaine pour Keycloak (KERYX_SSO_DOMAIN)."
fi
case "$SSO_DOMAINE" in *[!A-Za-z0-9.-]*) erreur "nom de domaine invalide : « $SSO_DOMAINE »." ;; esac
[ -z "$SSO_DOMAINE" ] || [ "$SSO_DOMAINE" != "$DOMAINE" ] || erreur "Keycloak doit avoir un autre nom de domaine que Keryx."

if [ "$MODE" = acme ] && [ -z "$ACME_CA" ]; then
    dire "Mode acme : quelle autorité de certification ? Donner l'adresse de son annuaire ACME."
    dire "   Il n'y a pas de valeur par défaut : le projet n'admet aucun service hors de l'Union européenne sans décision"
    dire "   écrite. Let's Encrypt (https://acme-v02.api.letsencrypt.org/directory) est exploité aux États-Unis : le"
    dire "   choisir est une dérogation à consigner. Une autorité de l'UE fournit sa propre adresse, souvent avec une"
    dire "   liaison de compte (KERYX_ACME_EAB_KID, KERYX_ACME_EAB_HMAC). Voir docs/deploiement-docker.md."
    demander ACME_CA "Adresse de l'annuaire ACME" ""
    [ -n "$ACME_CA" ] || erreur "le mode acme demande KERYX_ACME_CA (adresse de l'annuaire ACME de l'autorité choisie)."
fi
case "$ACME_CA" in ""|https://*) ;; *) erreur "KERYX_ACME_CA doit commencer par https://." ;; esac

if [ "$MODE" = fourni ]; then
    for f in keryx.crt keryx.key; do
        [ -s "certs/$f" ] || erreur "mode fourni : déposer le certificat (chaîne complète) et sa clé dans $ICI/certs/keryx.crt et keryx.key."
    done
    if a_profil sso; then
        for f in sso.crt sso.key; do
            [ -s "certs/$f" ] || erreur "mode fourni avec le profil sso : déposer aussi $ICI/certs/sso.crt et sso.key (ou y copier keryx.* si le certificat couvre les deux noms)."
        done
    fi
fi

SUFFIXE=""; [ -z "$PORT_HTTPS" ] || SUFFIXE=":$PORT_HTTPS"
URL="https://$DOMAINE$SUFFIXE"

# ------------------------------------------------------------------------------------------------ image
titre "Image de Keryx"
# Image publiée (KERYX_IMAGE) : récupérée, et sa signature TOUJOURS vérifiée (cosign 3 ou plus récent s'il est installé,
# sinon son image officielle épinglée par empreinte) ; sinon construite ici. Depuis la 0.9.0, les images sont signées
# par cosign 3 (nouveau format de preuve) : cosign 2 ne les trouve pas, il n'est donc pas utilisé. Seule exception, explicite : KERYX_VERIFIER_SIGNATURE=non,
# pour une image copiée dans un registre interne après avoir été vérifiée (docs/publication.md, registre relais).
# Les deux variables exigées par docker-compose.yml n'existent pas encore à la première installation.
COSIGN_IMAGE="gcr.io/projectsigstore/cosign:v3.1.4@sha256:0f06154836d2de34f887a5c273506d52ca43edaa1d9e53e6510fa78a48f69c2d"
EPINGLEE=""
cosign_local() {
    command -v cosign >/dev/null 2>&1 || return 1
    cosign version 2>/dev/null | grep -Eq '^GitVersion:[[:space:]]+v?([3-9]|[1-9][0-9]+)\.'
}
cosign_verify() {
    if cosign_local; then cosign verify "$@"; else docker run --rm "$COSIGN_IMAGE" verify "$@"; fi
}
if [ "$NOUVEAU" = 1 ]; then PUBLIEE=$D_IMAGE; else PUBLIEE=$(env_lire KERYX_IMAGE); fi
dc_init() { if [ "$NOUVEAU" = 1 ]; then env KERYX_SECRET_KEY=construction POSTGRES_PASSWORD=construction POSTGRES_APP_PASSWORD=construction KERYX_IMAGE="$PUBLIEE" docker compose "$@"; else dc "$@"; fi; }
if [ -n "$PUBLIEE" ]; then
    case "$PUBLIEE" in *[!A-Za-z0-9./_-]*) erreur "KERYX_IMAGE invalide : « $PUBLIEE »." ;; esac
    dc_init pull keryx
    IMAGE=$(dc_init config --images | grep -E '(^|/)keryx:' | head -n 1)
    case "$D_SIGNATURE" in
        non)
            dire "   ATTENTION : signature de $IMAGE NON vérifiée (KERYX_VERIFIER_SIGNATURE=non). À réserver à une image"
            dire "   copiée dans un registre interne après vérification de sa signature (docs/publication.md)." ;;
        oui)
            DEPOT=$(printf '%s' "$PUBLIEE" | sed -n 's#^ghcr\.io/\([^/]*\)/\([^/]*\)$#\1/\2#p')
            [ -n "$DEPOT" ] || erreur "la signature se vérifie sur une image ghcr.io/<compte>/<dépôt> : « $PUBLIEE ». Image d'un registre interne, déjà vérifiée avant copie : relancer avec KERYX_VERIFIER_SIGNATURE=non."
            # On vérifie l'empreinte exacte de l'image récupérée (et non son étiquette, qui pourrait changer entre la
            # récupération et la vérification), signée par le workflow de publication de ce dépôt sur une étiquette de
            # version vX.Y.Z poussée.
            REF=$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE" 2>/dev/null || true)
            case "$REF" in "$PUBLIEE"@sha256:*) ;; *) erreur "empreinte de $IMAGE introuvable après sa récupération." ;; esac
            DEPOT_RE=$(printf '%s' "$DEPOT" | sed 's/\./\\./g')
            cosign_verify "$REF" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
                --certificate-github-workflow-trigger push \
                --certificate-identity-regexp "(?i)^https://github\.com/$DEPOT_RE/\.github/workflows/publication\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+\$" >/dev/null \
                || erreur "signature de $IMAGE invalide ou absente : image refusée."
            ETIQ="${IMAGE%%@*}"; EPINGLEE="${ETIQ##*:}@${REF#*@}"
            dire "   signature de $REF vérifiée (publiée par le dépôt $DEPOT)." ;;
        *) erreur "KERYX_VERIFIER_SIGNATURE vaut « oui » (par défaut) ou « non »." ;;
    esac
else
    dc_init build keryx
    IMAGE=$(dc_init config --images | grep -E '(^|/)keryx:' | head -n 1)
fi
[ -n "$IMAGE" ] || erreur "nom de l'image de Keryx introuvable (docker compose config --images)."

# ------------------------------------------------------------------------------------------------ .env
if [ "$NOUVEAU" = 1 ]; then
    titre "Écriture de .env (secrets)"
    # Clé maîtresse : produite par la commande du projet, dans un conteneur sans réseau.
    CLE=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
              --user 10001:10001 "$IMAGE" python -m keryx.cli gen-key) || erreur "« keryx gen-key » a échoué."
    [ "${#CLE}" -ge 40 ] || erreur "clé maîtresse inattendue (« keryx gen-key »)."
    SORTIES=$D_SORTIES
    demander SORTIES "Ouvrir les sorties réseau de Keryx (SMTP, horodatage, indexeur Wazuh, syslog, VirusTotal) ? oui/non" non
    case "$SORTIES" in oui|o|O|yes|y) FERMEE=false ;; *) FERMEE=true ;; esac
    COPIE=$D_COPIE
    if a_profil sauvegarde; then
        demander COPIE "Copie des sauvegardes hors de cette machine : répertoire d'un partage déjà monté (vide = aucune copie)" ""
        [ -z "$COPIE" ] || controler_copie "$COPIE"
    fi
    ARCHIVE=$D_ARCHIVE
    demander ARCHIVE "Archivage continu de la base (perte de 15 min au plus) : répertoire d'un partage déjà monté (vide = non)" ""
    [ -z "$ARCHIVE" ] || controler_copie "$ARCHIVE" KERYX_ARCHIVE_DEPOT
    # Le conteneur caddy tourne sous l'utilisateur qui installe (il lit ainsi ./certs sans droit particulier),
    # jamais sous root.
    CUID=$(id -u); CGID=$(id -g)
    if [ "$CUID" = 0 ]; then
        CUID=10003; CGID=10003
        [ "$MODE" != fourni ] || chown -R 10003:10003 certs
    fi
    umask 077
    TMP="$ENVF.partiel.$$"
    cat > "$TMP" <<EOF
# Keryx : réglages et SECRETS de ce déploiement. Écrit par install.sh le $(date -u +%Y-%m-%dT%H:%M:%SZ).
# NE PAS COMMITER. À SAUVEGARDER hors de cette machine : sans KERYX_SECRET_KEY, les secrets chiffrés
# (TOTP, clés VirusTotal, comptes d'indexeur Wazuh), les pièces du stockage objet et les sauvegardes sont perdus.
# Ne jamais laisser une variable vide : la commenter. Toutes les variables : .env.example.

COMPOSE_PROJECT_NAME=$D_PROJET
COMPOSE_PROFILES=$PROFILS

KERYX_DOMAIN=$DOMAINE
KERYX_HTTPS_MODE=$MODE
KERYX_CADDY_UID=$CUID
KERYX_CADDY_GID=$CGID

KERYX_SECRET_KEY=$CLE
# Base de données, deux rôles (ADR-0045) : keryx possède le schéma et n'est employé que par les migrations ;
# keryx_app, sans droit sur le schéma, sert l'API, le worker et la sauvegarde.
POSTGRES_PASSWORD=$(alea 24)
POSTGRES_APP_PASSWORD=$(alea 24)

# Sorties réseau de Keryx (SMTP, horodatage, indexeur Wazuh, syslog, VirusTotal) : fermées si true.
KERYX_SORTIE_FERMEE=$FERMEE
# Recherche VirusTotal (service hors UE, dérogation ADR-0022). false dans un déploiement visant la qualification PDIS.
KERYX_VIRUSTOTAL_ENABLED=$([ "$FERMEE" = true ] && echo false || echo true)
EOF
    [ -z "$PORT_HTTP" ] || printf 'KERYX_HTTP_PORT=%s\n' "$PORT_HTTP" >> "$TMP"
    [ -z "$PORT_HTTPS" ] || printf 'KERYX_HTTPS_PORT=%s\n' "$PORT_HTTPS" >> "$TMP"
    [ -z "$D_ECOUTE" ] || printf 'KERYX_LISTEN_ADDR=%s\n' "$D_ECOUTE" >> "$TMP"
    [ -z "$COPIE" ] || printf 'KERYX_BACKUP_COPIE=%s\n' "$COPIE" >> "$TMP"
    if [ "$MODE" = acme ]; then
        printf 'KERYX_ACME_CA=%s\n' "$ACME_CA" >> "$TMP"
        [ -z "$D_ACME_EMAIL" ] || printf 'KERYX_ACME_EMAIL=%s\n' "$D_ACME_EMAIL" >> "$TMP"
        [ -z "$D_EAB_KID" ] || printf 'KERYX_ACME_EAB_KID=%s\nKERYX_ACME_EAB_HMAC=%s\n' "$D_EAB_KID" "$D_EAB_HMAC" >> "$TMP"
    fi
    if [ "$DEPLOIEMENT" != tout-en-un ]; then
        printf '\n# Déploiement à portails séparés (docs/deploiement-portail.md) : ce fichier compose complète le kit.\nCOMPOSE_FILE=docker-compose.yml:docker-compose.%s.yml%s\n' "$DEPLOIEMENT" "${ARCHIVE:+:docker-compose.archivage.yml}" >> "$TMP"
        [ "$DEPLOIEMENT" != portail ] || printf 'KERYX_PORTAIL_CLIENT=%s\n' "$PORTAIL" >> "$TMP"
    fi
    if [ -n "$ARCHIVE" ]; then
        [ "$DEPLOIEMENT" != tout-en-un ] || printf '\nCOMPOSE_FILE=docker-compose.yml:docker-compose.archivage.yml\n' >> "$TMP"
        printf '# Archivage continu de la base (docs/archivage-continu.md). Sans la clé, le dépôt est illisible.\nKERYX_ARCHIVE_DEPOT=%s\nKERYX_ARCHIVE_CLE=%s\n' "$ARCHIVE" "$(alea 32)" >> "$TMP"
    fi
    [ -z "$PUBLIEE" ] || printf '# Image publiée de Keryx (récupérée, non construite ici)\nKERYX_IMAGE=%s\n' "$PUBLIEE" >> "$TMP"
    # Image figée sur l'empreinte vérifiée : un « docker compose up » ultérieur reprend exactement cette image.
    [ -z "${EPINGLEE:-}" ] || printf '# Version et empreinte vérifiées à l\047installation\nKERYX_VERSION=%s\n' "$EPINGLEE" >> "$TMP"
    # Jamais d'écrasement : si un .env est apparu entre-temps, on s'arrête.
    if ! ln "$TMP" "$ENVF" 2>/dev/null; then
        rm -f "$TMP"
        erreur ".env existe déjà : il n'a pas été modifié. Relancer le script."
    fi
    rm -f "$TMP"
    avertir_secrets
fi
chmod 600 "$ENVF"

# Réglages des profils : ajoutés s'ils manquent (première installation, ou profil ajouté ensuite dans .env).
# Profil worker : l'API et le worker lisent le même KERYX_TACHES. Une console l'a par défaut (mode console) ; en
# tout-en-un il s'écrit ici. Sans le profil, KERYX_TACHES=worker laisserait les tâches sans processus pour les faire.
if a_profil worker; then
    [ "$DEPLOIEMENT" = console ] || env_ajouter KERYX_TACHES worker "Profil worker : tâches de fond dans le service worker, plus dans l'API (ADR-0043)"
    case "$(env_lire KERYX_TACHES)" in ""|worker) ;; *) erreur "profil worker actif mais KERYX_TACHES=$(env_lire KERYX_TACHES) dans .env : mettre KERYX_TACHES=worker, ou retirer le profil worker de COMPOSE_PROFILES." ;; esac
elif [ "$(env_lire KERYX_TACHES)" = worker ]; then
    erreur "KERYX_TACHES=worker dans .env sans le profil worker : aucune tâche de fond ne tournerait. Ajouter « worker » à COMPOSE_PROFILES, ou retirer KERYX_TACHES."
fi
if a_profil antivirus; then
    env_ajouter KERYX_CLAMAV_HOST clamav "Profil antivirus"
fi
if a_profil sso; then
    env_ajouter KERYX_SSO_DOMAIN "$SSO_DOMAINE" "Profil sso (Keycloak)"
    env_ajouter KEYCLOAK_ADMIN_USER admin-keycloak
    env_ajouter KEYCLOAK_ADMIN_PASSWORD "$(alea 18)"
    env_ajouter KEYCLOAK_DB_PASSWORD "$(alea 24)"
    env_ajouter KERYX_OIDC_SECRET_SOC "$(alea 32)"
    env_ajouter KERYX_OIDC_SECRET_CLIENTS "$(alea 32)"
    EMETTEUR="https://$(env_lire KERYX_SSO_DOMAIN)$SUFFIXE/realms"
    # « roles » borne ce que chaque realm peut authentifier (ADR-0017) : jamais un Admin, jamais l'autre population.
    env_ajouter KERYX_OIDC_PROVIDERS "'[{\"name\":\"soc\",\"label\":\"Compte SOC\",\"issuer\":\"$EMETTEUR/soc\",\"client_id\":\"keryx\",\"client_secret\":\"$(env_lire KERYX_OIDC_SECRET_SOC)\",\"roles\":[\"manager\",\"analyst\"]},{\"name\":\"clients\",\"label\":\"Compte client\",\"issuer\":\"$EMETTEUR/clients\",\"client_id\":\"keryx\",\"client_secret\":\"$(env_lire KERYX_OIDC_SECRET_CLIENTS)\",\"roles\":[\"client\"]}]'"
fi
if a_profil objets; then
    env_ajouter GARAGE_RPC_SECRET "$(alea 32)" "Profil objets (Garage)"
fi

PREFIXE=$(env_lire KERYX_NET_PREFIX); PROXY_IP="${PREFIXE:-172.31.240}.2"
PORT_HTTPS=${PORT_HTTPS:-443}

# ------------------------------------------------------------------------------------------------ synchronisation
# Console et portail : certificats de l'autorité interne (keryx pki), déposés dans ./synchro. Ils ne sont lisibles que
# par le compte du conteneur de Keryx (10001).
NOM=""
if [ "$DEPLOIEMENT" != tout-en-un ]; then
    titre "Certificats de synchronisation ($DEPLOIEMENT)"
    if [ "$DEPLOIEMENT" = console ]; then NOM=console; else NOM=portail; fi
    for f in autorite.pem "$NOM.pem" "$NOM.key"; do
        [ -s "synchro/$f" ] || erreur "synchro/$f absent : voir docs/deploiement-portail.md, section 2 (keryx pki)."
    done
fi

# ------------------------------------------------------------------------------------------------ démarrage
titre "Construction des autres images et démarrage"
if [ -n "$PUBLIEE" ]; then
    # keryx et sauvegarde viennent de l'image publiée : seules les images propres au kit (caddy avec son pare-feu
    # applicatif, keycloak, garage) sont construites.
    for svc in $(dc config --services); do
        case "$svc" in caddy|keycloak|garage|archivage) dc build "$svc" ;; esac
    done
else
    dc build
fi
if [ -n "$NOM" ]; then
    # Certificats et clé de synchronisation : propriété du compte du conteneur de Keryx, lisibles par lui seul.
    IMG_KERYX=$(dc config --images | grep -E '(^|/)keryx:' | head -n 1)
    docker run --rm --user 0 --network none -v "$ICI/synchro:/s" --entrypoint sh "$IMG_KERYX" -c \
        "chown 10001:10001 /s/autorite.pem /s/$NOM.pem /s/$NOM.key && chmod 0400 /s/autorite.pem /s/$NOM.pem /s/$NOM.key" \
        || erreur "droits des fichiers de synchro/ impossibles à régler."
fi
# Copie des sauvegardes hors machine : le témoin prouve à chaque copie que le partage est monté. Il n'est déposé
# qu'après contrôle de la destination, par le compte du conteneur, ce qui vérifie aussi ses droits d'écriture.
COPIE=$(env_lire KERYX_BACKUP_COPIE)
if a_profil sauvegarde && [ -n "$COPIE" ] && [ ! -d "$COPIE" ]; then erreur "KERYX_BACKUP_COPIE : $COPIE n'est pas un répertoire (partage non monté ?)."; fi
if a_profil sauvegarde && [ -n "$COPIE" ] && ! docker run --rm --user 10001:10001 --network none -v "$COPIE:/copie:ro" --entrypoint test "$IMAGE" -f /copie/.keryx-copie; then
    controler_copie "$COPIE"
    docker run --rm --user 10001:10001 --network none -v "$COPIE:/copie" --entrypoint touch "$IMAGE" /copie/.keryx-copie \
        || erreur "$COPIE : le compte 10001 du conteneur de sauvegarde ne peut pas y écrire (donner ce répertoire à l'utilisateur 10001 sur le partage)."
    dire "   copie des sauvegardes : témoin déposé dans $COPIE"
fi
ARCHIVE=$(env_lire KERYX_ARCHIVE_DEPOT)
case "$(env_lire COMPOSE_FILE)" in *archivage*)
    IMG_PG=keryx-postgres:16.16-pgbackrest
    [ -d "$ARCHIVE" ] || erreur "KERYX_ARCHIVE_DEPOT : $ARCHIVE n'est pas un répertoire (partage non monté ?)."
    if ! docker run --rm --user 999:999 --network none -v "$ARCHIVE:/depot:ro" --entrypoint test "$IMG_PG" -f /depot/.keryx-depot; then
        controler_copie "$ARCHIVE" KERYX_ARCHIVE_DEPOT
        docker run --rm --user 999:999 --network none -v "$ARCHIVE:/depot" --entrypoint touch "$IMG_PG" /depot/.keryx-depot \
            || erreur "$ARCHIVE : le compte 999 de PostgreSQL ne peut pas y écrire (donner ce répertoire à l'utilisateur 999 sur le partage)."
        dire "   archivage continu : témoin déposé dans $ARCHIVE"
    fi ;;
esac
# Base externe (docker-compose.base-externe.yml) : nommer postgres ici le redémarrerait malgré son profil.
BASE=postgres
case "$(env_lire COMPOSE_FILE)" in *base-externe*) BASE="" ;; esac
[ -z "$BASE" ] || dc up -d "$BASE"
case "$(env_lire COMPOSE_FILE)" in *archivage*) revoir_partage postgres /depot/.keryx-depot ;; esac
dc up -d $BASE keryx caddy
attendre "Keryx (migrations, /healthz)" 180 sain keryx || { dc logs --tail 40 migrations keryx; erreur "Keryx ne démarre pas (journal ci-dessus)."; }

# Autorité privée : Keryx doit reconnaître le certificat du reverse proxy pour joindre Keycloak par son adresse
# publique (mode local : autorité interne de Caddy ; mode fourni : déposer l'autorité dans certs/ca.crt).
if a_profil sso && ! env_a KERYX_CA_BUNDLE; then
    AC=""
    if [ "$MODE" = local ]; then
        attendre "autorité locale de Caddy" 60 dc exec -T caddy test -s /data/caddy/pki/authorities/local/root.crt \
            || erreur "l'autorité locale de Caddy n'a pas été créée."
        AC=$(dc exec -T caddy cat /data/caddy/pki/authorities/local/root.crt)
    elif [ "$MODE" = fourni ] && [ -s certs/ca.crt ]; then
        AC=$(cat certs/ca.crt)
    fi
    if [ -n "$AC" ]; then
        ( umask 022
          { dc exec -T keryx cat /etc/ssl/certs/ca-certificates.crt; printf '%s\n' "$AC"; } > confiance/ca-bundle.pem )
        env_ajouter KERYX_CA_BUNDLE /etc/keryx/confiance/ca-bundle.pem "Autorités reconnues par Keryx : celles du système et l'autorité privée du reverse proxy"
        dire "   autorité privée ajoutée à confiance/ca-bundle.pem"
    fi
fi

dc up -d
if a_profil sauvegarde && [ -n "$COPIE" ]; then revoir_partage sauvegarde /copie/.keryx-copie; fi
case "$(env_lire COMPOSE_FILE)" in *archivage*)
    revoir_partage archivage /depot/.keryx-depot
    attendre "archivage continu (premier contrôle du dépôt)" 300 dc exec -T archivage test -f /tmp/dernier-controle-reussi \
        || { dc logs --tail 20 archivage; erreur "l'archivage continu ne fonctionne pas (journal ci-dessus)."; } ;;
esac
a_profil worker && { attendre "worker (tâches de fond)" 180 sain worker || { dc logs --tail 40 worker; erreur "Le worker ne démarre pas (journal ci-dessus)."; }; }
a_profil sso && { attendre "Keycloak (import des realms)" 300 sain keycloak || { dc logs --tail 40 keycloak; erreur "Keycloak ne démarre pas."; }; }

# Stockage objet : disposition, bucket et clé créés une fois par le script du dépôt, puis Keryx bascule dessus.
if a_profil objets && ! env_a KERYX_S3_ACCESS_KEY; then
    titre "Initialisation de Garage (deploy/garage/init.sh)"
    attendre "Garage" 90 dc exec -T garage /garage status || erreur "Garage ne répond pas."
    # Le script du dépôt appelle « garage » : ici, celui du conteneur (RUST_LOG=warn : sans ses lignes d'information).
    SORTIE=$(GARAGE_BIN="docker compose exec -T -e RUST_LOG=warn garage /garage" GARAGE_CONF=/etc/garage.toml CAPACITY="$D_CAPACITE" \
                 sh "$ICI/../garage/init.sh" keryx-pieces) || { printf '%s\n' "$SORTIE"; erreur "l'initialisation de Garage a échoué (voir docs/deploiement-docker.md, « Reprendre l'initialisation de Garage »)."; }
    AK=$(printf '%s\n' "$SORTIE" | sed -n 's/^KERYX_S3_ACCESS_KEY=//p'); SK=$(printf '%s\n' "$SORTIE" | sed -n 's/^KERYX_S3_SECRET_KEY=//p')
    { [ -n "$AK" ] && [ -n "$SK" ]; } || erreur "clé d'accès de Garage introuvable dans la sortie de init.sh."
    env_ajouter KERYX_STORAGE s3 "Profil objets : pièces dans Garage, chiffrées par Keryx avant envoi"
    env_ajouter KERYX_S3_ENDPOINT http://garage:3900
    env_ajouter KERYX_S3_ALLOW_HTTP true
    env_ajouter KERYX_S3_BUCKET keryx-pieces
    env_ajouter KERYX_S3_REGION garage
    env_ajouter KERYX_S3_ACCESS_KEY "$AK"
    env_ajouter KERYX_S3_SECRET_KEY "$SK"
    dc up -d
fi

# Après un changement de sous-réseau (KERYX_NET_PREFIX), Docker rebranche un conteneur existant sans son adresse
# fixe : le reverse proxy doit alors être recréé, sinon Keryx ne croirait plus ses en-têtes X-Forwarded-*.
adresse_proxy() { docker inspect --format '{{range $n, $c := .NetworkSettings.Networks}}{{$c.IPAddress}} {{end}}' "$(dc ps -q caddy | head -n 1)" 2>/dev/null; }
case " $(adresse_proxy) " in
    "  "|*" $PROXY_IP "*) ;;
    *) dire "   le reverse proxy n'a pas l'adresse $PROXY_IP : il est recréé"; dc up -d --force-recreate caddy ;;
esac

# Caddy ne lit sa configuration (Caddyfile, pare-feu applicatif de caddy/waf) qu'au démarrage : pas d'API
# d'administration. Un fichier de caddy/ plus récent que le démarrage du conteneur (mise à jour du kit) impose donc un
# redémarrage, sinon l'ancienne configuration resterait en service.
CADDY_ID=$(dc ps -q caddy | head -n 1)
if [ -n "$CADDY_ID" ]; then
    DEBUT=$(date -d "$(docker inspect --format '{{.State.StartedAt}}' "$CADDY_ID")" +%s 2>/dev/null || echo 0)
    if [ "$DEBUT" -gt 0 ] && [ -n "$(find "$ICI/caddy" -type f -newermt "@$DEBUT" 2>/dev/null | head -n 1)" ]; then
        dire "   configuration du reverse proxy modifiée : il est redémarré"
        dc restart caddy
    fi
fi

attendre "Keryx" 180 sain keryx || { dc logs --tail 40 keryx; erreur "Keryx ne démarre pas (journal ci-dessus)."; }
attendre "$URL/readyz à travers le reverse proxy" 120 par_le_proxy \
    || { dc logs --tail 6 caddy; dc logs --tail 6 keryx; erreur "$URL/readyz ne répond pas 200 : reverse proxy, Keryx ou base (journaux de caddy et de keryx ci-dessus)."; }

# ------------------------------------------------------------------------------------------------ premier Admin
ADMIN=$D_ADMIN
if [ "$DEPLOIEMENT" = portail ]; then
    # Aucun compte d'administration sur un portail (guide ANSSI-PA-022 R56) : les comptes du client viennent de la
    # console. Dernière étape : déclarer ce portail dans la console, avec la clé de scellement de son journal.
    titre "Portail de $PORTAIL : à déclarer dans la console"
    CLE_AUDIT=$(dc exec -T keryx python -m keryx.cli portail cle-audit) || erreur "clé de scellement illisible."
    cat <<EOF

  Dans la console : Administration > Portails > Déclarer un portail
     Client                          : $PORTAIL
     Interface de synchronisation    : https://<adresse de cette machine vue de la console>:8443
     Adresse du portail (client)     : $URL
     Clé de scellement du journal    : $CLE_AUDIT

  Le port 8443 ne doit être ouvert qu'à la console (filtrage de la zone d'échange).
EOF
    NB=portail
else
    NB=$(dc exec -T keryx python -c '
from sqlalchemy import func, select
from keryx.config import Settings
from keryx.db import make_engine, make_session_factory
from keryx.models import User
db = make_session_factory(make_engine(Settings().database_url))()
print(db.scalar(select(func.count()).select_from(User).where(User.role == "admin")))
') || erreur "lecture des comptes impossible."
if [ "$NB" = 0 ]; then
    titre "Premier compte Admin"
    MDP=$(alea 12)
    # Le mot de passe passe par l'entrée standard : il n'apparaît ni dans la liste des processus ni dans .env.
    # shellcheck disable=SC2016  # « $1 » est développé par le sh du conteneur, pas ici
    CREATION=$(printf '%s\n' "$MDP" | dc exec -T keryx sh -c \
        'read -r KERYX_NEW_PASSWORD && export KERYX_NEW_PASSWORD && exec python -m keryx.cli add-user "$1" "Administrateur" admin --activation' sh "$ADMIN") \
        || erreur "création du compte Admin impossible."
    CODE=$(printf '%s\n' "$CREATION" | tail -n 1 | tr -d ' ')
    cat <<EOF

  Ces trois valeurs ne seront PLUS JAMAIS affichées. Les noter maintenant.

     Adresse                  : $URL
     Identifiant              : $ADMIN
     Mot de passe temporaire  : $MDP
     Code d'activation        : $CODE     (usage unique, valable 72 h)

  À la première connexion : mot de passe temporaire, code d'activation, enrôlement de l'application TOTP,
  choix du mot de passe définitif, codes de secours à conserver.
  Code expiré ou perdu avant l'activation : créer un autre compte Admin (le mot de passe temporaire est demandé) :
     docker compose exec keryx python -m keryx.cli add-user admin2 "Administrateur" admin --activation
EOF
else
    titre "Compte Admin : déjà présent ($NB), rien n'est créé"
fi
fi

# ------------------------------------------------------------------------------------------------ suite
titre "Keryx est démarré : $URL"
dc ps --format 'table {{.Service}}\t{{.Status}}'
[ "$MODE" != local ] || dire "
   Mode local : le navigateur signalera un certificat inconnu (autorité interne de Caddy). Pour l'accepter proprement :
      docker compose exec caddy cat /data/caddy/pki/authorities/local/root.crt > caddy-racine.crt   # puis l'importer"
if a_profil sso; then
    dire "
   Keycloak : https://$(env_lire KERYX_SSO_DOMAIN)$SUFFIXE/admin/   (compte $(env_lire KEYCLOAK_ADMIN_USER), mot de passe : KEYCLOAK_ADMIN_PASSWORD dans .env)
      C'est un compte d'amorçage : créer un administrateur nominatif avec second facteur, puis le supprimer.
      Créer les utilisateurs dans les realms « soc » et « clients », avec la MÊME adresse courriel (vérifiée) que leur compte Keryx."
fi
cat <<EOF

== Brancher Wazuh (détail : integrations/wazuh/README.md)

 1. Dans Keryx, connecté en Admin : Administration > Clients (créer le client), puis Administration > Clés d'API
    (une clé par manager Wazuh et par client ; elle n'est affichée qu'une fois). Ou en ligne de commande :
       docker compose exec keryx python -m keryx.cli add-client ACME "ACME Industrie"
       docker compose exec keryx python -m keryx.cli add-api-key ACME wazuh-manager-01
 2. Sur le manager Wazuh, copier les deux fichiers du dépôt
       $(cd "$ICI/../.." && pwd)/integrations/wazuh/custom-keryx
       $(cd "$ICI/../.." && pwd)/integrations/wazuh/custom-keryx.py
    dans /var/ossec/integrations/ (chmod 750, chown root:wazuh).
 3. Ajouter dans /var/ossec/etc/ossec.conf, puis « systemctl restart wazuh-manager » :

<integration>
  <name>custom-keryx</name>
  <hook_url>$URL/api/v1/ingest/wazuh</hook_url>
  <api_key>kx_REMPLACER_PAR_LA_CLE</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>

    Le manager doit résoudre « $DOMAINE » et joindre le port $PORT_HTTPS de cette machine. Le certificat est vérifié :
    avec une autorité privée (modes local et fourni), donner son certificat au script par KERYX_CA_BUNDLE.
EOF
avertir_secrets
avertir_sauvegarde
dire "
   Arrêt : ./uninstall.sh (les volumes et .env sont conservés).  État : docker compose ps.  Journaux : docker compose logs -f keryx"
