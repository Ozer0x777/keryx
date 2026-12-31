"""Sortie HTTP commune : toute requête HTTP émise par Keryx passe par ce module (ADR-0042).

Règles tenues ici, quelle que soit la destination (serveur du modèle de langage, autorité d'horodatage, fournisseur
d'identité OIDC, stockage objet S3, indexeur et API Wazuh, astreinte, VirusTotal, portails) :

- schémas http et https seulement : ni ftp, ni file, ni data ;
- aucune redirection suivie : un statut 3xx est une erreur (RedirectionRefusee). Les en-têtes d'authentification ne
  partent donc que vers l'adresse réglée, jamais vers un autre hôte [RFC 9110, section 15.4] ;
- aucun mandataire lu dans l'environnement (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY, fichier .netrc) ; un
  mandataire ne sert que s'il est réglé explicitement pour une destination (client_httpx(mandataire=...)) ;
- TLS 1.2 au minimum, certificat et nom d'hôte vérifiés (contexte_tls) ;
- durée totale bornée et taille de réponse bornée : un serveur lent ou bavard ne retient ni un fil ni la mémoire.

Ce module ne décide pas QUELLE adresse est admise (boucle locale, réseau privé, adresse publique) : cette règle dépend
de la destination et reste dans chaque connecteur (wazuh_context.address_refusal, analyse_llm.controler_url,
timestamping.controler_reglage). Il n'importe rien du reste de Keryx.

Trois niveaux, du plus simple au plus bas :

1. requete() et ClientSortie : une requête, une réponse bornée. La connexion est coupée à l'échéance, même si le
   serveur répond au goutte à goutte (en-têtes compris). Modèle de langage, horodatage, OIDC, S3. Avec adresses=,
   la connexion ne part que vers des adresses déjà résolues et contrôlées par l'appelant (modèle de langage).
2. connecter(), echanger() et lire_borne() : la connexion reste entre les mains de l'appelant, qui a résolu et
   contrôlé lui-même chaque adresse (pas de seconde résolution de nom). Indexeur et API Wazuh, astreinte.
3. client_httpx() et lire_borne_httpx() : pour les connecteurs qui gardent httpx (mandataire explicite de VirusTotal,
   TLS mutuel des portails). C'est le seul endroit du code qui construit un client httpx.

[OWASP ASVS 5.0.0 : 1.3.6, 12.3.1, 12.3.2, 13.1.3, 13.2.4, 13.2.5, texte consulté le 23/12/2026 ; RFC 9110, section
15.4 ; PDIS IV.3.8.d d'après docs/deploiement-docker.md]
"""
from __future__ import annotations

import dataclasses
import http.client
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from urllib.parse import SplitResult, urlsplit

import httpx

SCHEMAS = ("http", "https")
DELAI_CONNEXION_S = 5          # connexion TCP puis TLS ; le délai total de l'appelant borne ensuite l'échange entier
_OPTIONS_HTTPX_FIXEES = ("trust_env", "follow_redirects", "verify", "proxy", "proxies", "mounts", "transport", "timeout")


# ------------------------------------------------------------------------------------------------------ erreurs
class ErreurSortie(Exception):
    """Échec d'une requête sortante. Le message ne contient jamais l'adresse ni un en-tête (ils peuvent porter un
    secret) : chaque connecteur le traduit pour son utilisateur."""


class DestinationRefusee(ErreurSortie, ValueError):
    """Adresse qui n'est pas une adresse http(s) simple : autre schéma, identifiants, caractère de contrôle."""


class RedirectionRefusee(ErreurSortie):
    """Le serveur a répondu par une redirection (3xx) : elle n'est jamais suivie."""

    def __init__(self, statut: int):
        super().__init__(f"redirection non suivie ({statut})")
        self.statut = statut


class DelaiDepasse(ErreurSortie):
    """L'échange entier n'a pas tenu dans le délai total."""

    def __init__(self):
        super().__init__("délai total dépassé")


class ReponseTropGrande(ErreurSortie):
    def __init__(self):
        super().__init__("réponse plus grande que la taille admise")


class Injoignable(ErreurSortie):
    """Connexion impossible ou interrompue. cause : nom de l'erreur d'origine ; tls : échec de la négociation TLS ;
    certificat : certificat refusé (autorité inconnue, nom différent, expiré)."""

    def __init__(self, origine: BaseException | str):
        self.cause = origine if isinstance(origine, str) else type(origine).__name__
        self.tls = isinstance(origine, ssl.SSLError)
        self.certificat = isinstance(origine, ssl.SSLCertVerificationError)
        super().__init__(f"destination injoignable ({self.cause})")


@dataclasses.dataclass(frozen=True)
class Reponse:
    statut: int
    en_tetes: Mapping[str, str] = dataclasses.field(repr=False)      # noms en minuscules
    corps: bytes = dataclasses.field(repr=False)

    def json(self):
        """Corps décodé. Lève ValueError s'il n'est pas du JSON (y compris trop imbriqué)."""
        try:
            return json.loads(self.corps.decode("utf-8"))
        except RecursionError:
            raise ValueError("JSON trop imbriqué") from None


# ------------------------------------------------------------------------------------------------------ règles
def controler_adresse(url: str) -> SplitResult:
    """Forme d'une adresse sortante : http ou https, un hôte, pas d'identifiants dans l'adresse (ils se règlent à
    part et partent en en-tête), aucun espace ni caractère de contrôle. Lève DestinationRefusee."""
    if not isinstance(url, str) or not url or any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise DestinationRefusee("adresse invalide")
    try:
        u = urlsplit(url)
        u.port  # noqa: B018 - lève ValueError sur un port illisible
    except ValueError:
        raise DestinationRefusee("adresse invalide") from None
    if u.scheme not in SCHEMAS:
        raise DestinationRefusee("schéma refusé : http ou https seulement")
    if not u.hostname:
        raise DestinationRefusee("adresse sans nom d'hôte")
    if "@" in u.netloc:
        raise DestinationRefusee("adresse avec identifiants")
    return u


def contexte_tls(*, fichier_autorites: str | None = None, autorites_pem: str | None = None,
                 certificat_client: str | None = None, cle_client: str | None = None) -> ssl.SSLContext:
    """Contexte TLS explicite : autorités du système d'exploitation, ou le fichier désigné par SSL_CERT_FILE (dans le kit
    Docker : KERYX_CA_BUNDLE), ou celles passées ici ; nom d'hôte vérifié ; TLS 1.2 au minimum. Il remplace la lecture de
    l'environnement par les bibliothèques HTTP, coupée pour ne plus lire HTTP(S)_PROXY. Lève OSError ou ssl.SSLError si
    un fichier est illisible."""
    ctx = ssl.create_default_context(cafile=fichier_autorites, cadata=autorites_pem)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if certificat_client:
        ctx.load_cert_chain(certificat_client, cle_client or None)
    return ctx


def _valeur_sure(texte: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in texte):
        raise DestinationRefusee("caractère de contrôle dans la requête")
    return texte


# ------------------------------------------------------------------------- niveau 1 : une requête, une réponse
class _ConnexionBornee:
    """Connexion (TCP, puis TLS) bornée à delai_connexion ; ensuite, délai par lecture égal au délai total. L'échéance
    totale est tenue par requete(), qui reçoit la connexion ouverte dans « sockets » et la coupe à l'échéance."""
    sockets: list
    delai_connexion: float = DELAI_CONNEXION_S
    adresses: tuple[str, ...] | None = None      # adresses déjà résolues et contrôlées par l'appelant, ou None

    def _vers_adresses(self, cible, delai=None, source=None):
        """Remplace la connexion par nom de http.client : première adresse imposée qui répond, sans résoudre le nom.
        Le nom reste celui de l'en-tête Host et de la vérification du certificat."""
        dernier: OSError | None = None
        for adresse in self.adresses or ():
            try:
                return socket.create_connection((adresse.split("%", 1)[0], cible[1]), delai, source)
            except OSError as exc:
                dernier = exc
        raise dernier if dernier is not None else OSError("aucune adresse à joindre")

    def connect(self):
        if self.adresses is not None:
            self._create_connection = self._vers_adresses
        total = self.timeout
        self.timeout = min(self.delai_connexion, total) if total else self.delai_connexion
        try:
            super().connect()
        finally:
            self.timeout = total
        self.sock.settimeout(total)
        self.sockets.append(self.sock)


class _ConnexionHttp(_ConnexionBornee, http.client.HTTPConnection):
    pass


class _ConnexionHttps(_ConnexionBornee, http.client.HTTPSConnection):
    pass


class _GestionnaireHttp(urllib.request.HTTPHandler):
    def __init__(self, sockets: list, delai_connexion: float = DELAI_CONNEXION_S, adresses: tuple[str, ...] | None = None):
        super().__init__()
        self._sockets, self._delai_connexion, self._adresses = sockets, delai_connexion, adresses

    def _connexion(self, hote, **kw):
        c = _ConnexionHttp(hote, **kw)
        c.sockets, c.delai_connexion, c.adresses = self._sockets, self._delai_connexion, self._adresses
        return c

    def http_open(self, req):
        return self.do_open(self._connexion, req)


class _GestionnaireHttps(urllib.request.HTTPSHandler):
    def __init__(self, sockets: list, contexte: ssl.SSLContext, delai_connexion: float = DELAI_CONNEXION_S,
                 adresses: tuple[str, ...] | None = None):
        super().__init__(context=contexte)
        self._sockets, self._tls, self._delai_connexion, self._adresses = sockets, contexte, delai_connexion, adresses

    def _connexion(self, hote, **kw):
        c = _ConnexionHttps(hote, **kw)
        c.sockets, c.delai_connexion, c.adresses = self._sockets, self._delai_connexion, self._adresses
        return c

    def https_open(self, req):
        return self.do_open(self._connexion, req, context=self._tls)


def ouvreur(sockets: list, contexte: ssl.SSLContext | None = None, delai_connexion_s: float = DELAI_CONNEXION_S,
            adresses: Iterable[str] | None = None) -> urllib.request.OpenerDirector:
    """Ouvreur construit à la main, sans aucun gestionnaire par défaut : http et https seulement. Ni redirection (un
    statut 3xx devient une erreur HTTP), ni mandataire (HTTP(S)_PROXY jamais lues), ni ftp, ni file. Sans
    UnknownHandler, un schéma inconnu renverrait None sans erreur. adresses : si elles sont données, la connexion ne
    part que vers elles (adresses déjà résolues et contrôlées par l'appelant), le nom de l'adresse n'est pas résolu.
    [RFC 9110, section 15.4 : une redirection suivie ne doit pas emporter Authorization ; Keryx n'en suit aucune]"""
    contexte = contexte or contexte_tls()
    imposees = None if adresses is None else tuple(adresses)
    o = urllib.request.OpenerDirector()
    for g in (_GestionnaireHttp(sockets, delai_connexion_s, imposees),
              _GestionnaireHttps(sockets, contexte, delai_connexion_s, imposees),
              urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor(),
              urllib.request.UnknownHandler()):
        o.add_handler(g)
    return o


def requete(methode: str, url: str, *, delai_s: float, max_octets: int, en_tetes: Mapping[str, str] | None = None,
            corps: bytes | None = None, contexte: ssl.SSLContext | None = None,
            delai_connexion_s: float = DELAI_CONNEXION_S, adresses: Iterable[str] | None = None,
            fabrique_ouvreur: Callable[[list], urllib.request.OpenerDirector] | None = None) -> Reponse:
    """Une requête vers l'adresse donnée, et vers elle seule. Renvoie la réponse (tout statut hors 3xx), corps borné à
    max_octets. delai_s borne l'échange ENTIER : à l'échéance la connexion est coupée, une lecture en attente rend la
    main. adresses : adresses IP que l'appelant a déjà résolues et contrôlées ; la connexion ne part alors que vers
    elles, sans seconde résolution du nom (une fabrique d'ouvreur fournie par l'appelant les reçoit de lui).
    Lève DestinationRefusee, RedirectionRefusee, DelaiDepasse, ReponseTropGrande ou Injoignable."""
    controler_adresse(url)
    methode = methode.upper()
    req = urllib.request.Request(url, data=corps, method=methode)
    if corps is not None and not any(n.lower() == "content-type" for n in (en_tetes or {})):
        # sans cela, urllib annonce un formulaire, que certains serveurs décodent à la place du corps
        req.add_unredirected_header("Content-Type", "application/octet-stream")
    for nom, valeur in (en_tetes or {}).items():
        # jamais repris hors de cette requête, même si une redirection était un jour suivie par erreur
        req.add_unredirected_header(_valeur_sure(nom), _valeur_sure(valeur))
    delai = max(0.1, float(delai_s))
    echeance = time.monotonic() + delai
    sockets: list = []
    echu = threading.Event()

    def couper() -> None:
        echu.set()
        for s in list(sockets):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    garde = threading.Timer(delai, couper)
    garde.daemon = True
    garde.start()
    try:
        o = fabrique_ouvreur(sockets) if fabrique_ouvreur else ouvreur(sockets, contexte, delai_connexion_s, adresses)
        try:
            r = o.open(req, timeout=delai)
        except urllib.error.HTTPError as exc:       # statut d'erreur : une réponse comme une autre, mêmes bornes
            r = exc
        try:
            statut = int(getattr(r, "status", None) or r.code)
            if 300 <= statut < 400:
                raise RedirectionRefusee(statut)
            en_tetes_recus = {str(k).lower(): str(v) for k, v in dict(r.headers or {}).items()}
            annonce = en_tetes_recus.get("content-length", "")
            attendu = int(annonce) if annonce.isascii() and annonce.isdigit() else None
            if attendu is not None and attendu > max_octets:
                raise ReponseTropGrande
            brut = bytearray()
            while True:
                if echu.is_set() or time.monotonic() >= echeance:
                    raise DelaiDepasse
                try:
                    morceau = r.read1(min(65536, max_octets + 1 - len(brut)))
                except (OSError, http.client.HTTPException):
                    # Un serveur qui refuse (401, 413…) ferme souvent sans lire la requête ni finir sa réponse : le
                    # statut d'erreur, déjà reçu, suffit. Une réponse de succès interrompue reste une panne.
                    if statut < 400 or echu.is_set():
                        raise
                    attendu = None
                    break
                if not morceau:
                    break
                brut += morceau
                if len(brut) > max_octets:
                    raise ReponseTropGrande
        finally:
            r.close()
        if echu.is_set():        # la coupure à l'échéance ressemble à une fin de réponse
            raise DelaiDepasse
        if attendu is not None and len(brut) < attendu and methode != "HEAD" and statut not in (204, 304):
            raise Injoignable("réponse interrompue")
        return Reponse(statut, en_tetes_recus, bytes(brut))
    except ErreurSortie:
        if echu.is_set():
            raise DelaiDepasse from None
        raise
    except urllib.error.URLError as exc:
        origine = exc.reason if isinstance(exc.reason, BaseException) else exc
        if echu.is_set() or isinstance(origine, TimeoutError):
            raise DelaiDepasse from None
        raise Injoignable(origine) from None
    except (OSError, http.client.HTTPException) as exc:
        if echu.is_set() or isinstance(exc, TimeoutError):
            raise DelaiDepasse from None
        raise Injoignable(exc) from None
    finally:
        garde.cancel()


class ClientSortie:
    """Réglages d'une destination (en-têtes d'authentification, confiance TLS, bornes), posés une fois. Aucune connexion
    n'est gardée entre deux requêtes : rien ne reste ouvert après close(). Les en-têtes ne sont jamais affichés."""

    def __init__(self, *, delai_s: float, max_octets: int, en_tetes: Mapping[str, str] | None = None,
                 contexte: ssl.SSLContext | None = None, delai_connexion_s: float = DELAI_CONNEXION_S):
        self._delai_s, self._max_octets, self._delai_connexion_s = delai_s, max_octets, delai_connexion_s
        self._en_tetes, self._contexte = dict(en_tetes or {}), contexte or contexte_tls()
        self.is_closed = False

    def requete(self, methode: str, url: str, *, en_tetes: Mapping[str, str] | None = None, corps: bytes | None = None,
                max_octets: int | None = None, delai_s: float | None = None) -> Reponse:
        if self.is_closed:
            raise ErreurSortie("client fermé")
        return requete(methode, url, en_tetes={**self._en_tetes, **(en_tetes or {})}, corps=corps,
                       delai_s=self._delai_s if delai_s is None else delai_s,
                       max_octets=self._max_octets if max_octets is None else max_octets, contexte=self._contexte,
                       delai_connexion_s=self._delai_connexion_s)

    def close(self) -> None:
        self.is_closed = True
        self._en_tetes = {}

    def __enter__(self) -> "ClientSortie":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# ----------------------------------------------------------------- niveau 2 : connexion tenue par l'appelant
def connecter(hote: str, port: int, adresses: Iterable[str], echeance: float, contexte: ssl.SSLContext | None = None,
              delai_connexion_s: float | None = None) -> socket.socket:
    """Ouvre la connexion (TLS si un contexte est donné, nom vérifié = hote) vers la première adresse qui répond, parmi
    des adresses DÉJÀ résolues et contrôlées par l'appelant : aucune bibliothèque HTTP ne résout de nom, ne se reconnecte
    ni ne suit de redirection à sa place. Un échec TLS (ssl.SSLError, dont SSLCertVerificationError) est levé tel quel,
    sans essayer l'adresse suivante. Sinon lève la dernière OSError (TimeoutError : délai), ou OSError si l'échéance
    était déjà passée."""
    dernier: OSError | None = None
    for adresse in adresses:
        restant = echeance - time.monotonic()
        if restant <= 0:
            break
        sock = None
        try:
            sock = socket.create_connection((adresse.split("%", 1)[0], port),
                                            timeout=min(delai_connexion_s, restant) if delai_connexion_s else restant)
            return sock if contexte is None else contexte.wrap_socket(sock, server_hostname=hote)
        except ssl.SSLError:
            sock.close()
            raise
        except OSError as exc:      # refus de connexion, délai dépassé, réseau injoignable : adresse suivante
            if sock is not None:
                sock.close()
            dernier = exc
    raise dernier if dernier is not None else OSError("aucune adresse jointe avant l'échéance")


def lire_borne(sock: socket.socket, reponse: http.client.HTTPResponse, echeance: float, max_octets: int) -> bytes:
    """Lit le corps sans dépasser max_octets ni l'échéance. Lève ReponseTropGrande ou TimeoutError."""
    annonce = reponse.getheader("Content-Length")
    if annonce and annonce.isascii() and annonce.isdigit() and int(annonce) > max_octets:
        raise ReponseTropGrande
    recu = bytearray()
    while True:
        restant = echeance - time.monotonic()
        if restant <= 0:
            raise TimeoutError
        sock.settimeout(restant)
        morceau = reponse.read1(65536)
        if not morceau:
            return bytes(recu)
        recu += morceau
        if len(recu) > max_octets:
            raise ReponseTropGrande


def echanger(sock: socket.socket, methode: str, cible: str, hote: str, port: int, en_tetes: Mapping[str, str],
             corps: bytes | None, echeance: float, max_octets: int, *, port_implicite: int = 443,
             statuts_sans_lecture: tuple[int, ...] = (), lire_corps: bool = True) -> tuple[int, bytes, bool]:
    """Une requête HTTP/1.1 écrite ici sur une connexion ouverte par connecter(), réponse lue par l'analyseur de
    http.client sans son connecteur : pas de reconnexion, pas de redirection, pas de mandataire. Renvoie (statut,
    corps, connexion réutilisable). Un statut 3xx lève RedirectionRefusee. Le corps n'est pas lu pour les statuts de
    statuts_sans_lecture, ni si lire_corps est faux (la connexion n'est alors pas réutilisable). Lève aussi
    ReponseTropGrande, TimeoutError, OSError, http.client.HTTPException."""
    nom = f"[{hote}]" if ":" in hote else hote
    if port != port_implicite:
        nom += f":{port}"
    charge = corps or b""
    if " " in methode or " " in cible or not cible.startswith("/") or not cible.isascii() or not methode.isascii():
        raise DestinationRefusee("ligne de requête invalide")
    lignes = [f"{_valeur_sure(methode)} {_valeur_sure(cible)} HTTP/1.1", f"Host: {nom}", "Accept-Encoding: identity",
              f"Content-Length: {len(charge)}"]
    lignes += [f"{_valeur_sure(k)}: {_valeur_sure(str(v))}" for k, v in en_tetes.items()]
    try:
        entete = ("\r\n".join(lignes) + "\r\n\r\n").encode("iso-8859-1")
    except UnicodeEncodeError:
        raise DestinationRefusee("caractère hors latin-1 dans un en-tête") from None
    sock.settimeout(max(0.1, echeance - time.monotonic()))
    sock.sendall(entete + charge)
    reponse = http.client.HTTPResponse(sock, method=methode)
    try:
        reponse.begin()
        if 300 <= reponse.status < 400:
            raise RedirectionRefusee(reponse.status)
        if not lire_corps or reponse.status in statuts_sans_lecture:
            return reponse.status, b"", False
        donnees = lire_borne(sock, reponse, echeance, max_octets)
        return reponse.status, donnees, not reponse.will_close
    finally:
        reponse.close()


# ------------------------------------------------------------------------------- niveau 3 : connecteurs httpx
def client_httpx(*, delai_s: float, contexte: ssl.SSLContext, delai_connexion_s: float | None = None,
                 mandataire: str | None = None, **options) -> httpx.Client:
    """Seul constructeur de client httpx de Keryx : ni mandataire d'environnement ni fichier .netrc (trust_env coupé),
    aucune redirection suivie, délais posés. contexte : contexte TLS obligatoire, sans valeur par défaut (contexte_tls()
    ou un contexte qui en dérive), pour qu'aucun appel ne puisse partir sans vérification du certificat. mandataire :
    adresse réglée explicitement pour cette destination, ou None. Les options qui déferaient ces règles sont refusées."""
    refus = [o for o in _OPTIONS_HTTPX_FIXEES if o in options]
    if refus:
        raise TypeError("options fixées par la sortie commune : " + ", ".join(refus))
    delais = httpx.Timeout(delai_s, connect=delai_connexion_s) if delai_connexion_s else httpx.Timeout(delai_s)
    return httpx.Client(trust_env=False, follow_redirects=False, proxy=mandataire, verify=contexte,
                        timeout=delais, **options)


def lire_borne_httpx(reponse: httpx.Response, max_octets: int, echeance: float) -> bytes:
    """Lit une réponse ouverte en flux (client.stream) sans dépasser max_octets ni l'échéance. Lève ReponseTropGrande
    ou DelaiDepasse. L'échéance est contrôlée à chaque morceau reçu ; chaque lecture reste bornée par le délai du
    client."""
    annonce = reponse.headers.get("content-length")
    if annonce and annonce.isascii() and annonce.isdigit() and int(annonce) > max_octets:
        raise ReponseTropGrande
    recu = bytearray()
    for morceau in reponse.iter_raw():      # sans taille de morceau : chaque lecture du réseau est rendue aussitôt
        recu += morceau
        if len(recu) > max_octets:
            raise ReponseTropGrande
        if time.monotonic() > echeance:
            raise DelaiDepasse
    return bytes(recu)
