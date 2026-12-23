"""Sortie HTTP commune (keryx/sortie_http.py, ADR-0042) : schémas http et https seulement, aucune redirection suivie,
aucun mandataire d'environnement, durée totale et taille de réponse bornées, en-têtes d'authentification jamais envoyés
ailleurs qu'à l'adresse réglée, TLS vérifié. Contre des faux serveurs hostiles sur la boucle locale (tests/fake_llm.py),
et pour chaque connecteur passé à la sortie commune dans la 0.17.0 (OIDC, stockage S3). Un test de surface vérifie
qu'aucun autre module de Keryx ne construit de client HTTP."""
import json
import pathlib
import re
import time
from http.server import BaseHTTPRequestHandler

import httpx
import pytest

from keryx import sortie_http
from keryx.oidc import Discovery, OidcError, Provider
from keryx.s3store import S3Store, StorageError

from . import tsa
from .conftest import SECRET_KEY
from .fake_llm import CLE, REDIRECTIONS, FakeLlm, FauxFtp, Temoin, _Serveur

PROXYS = ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
AUTH = {"Authorization": "Bearer " + CLE, "Content-Type": "application/json"}


class Mini(_Serveur):
    """Serveur HTTP réglable : reponses[chemin] = (statut, en-têtes, corps) ; garde chaque requête reçue."""

    def __init__(self):
        self.requests: list[dict] = []
        self.reponses: dict[str, tuple] = {}
        self.defaut = (200, {}, b"{}")
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _tout(self):
                n = int(self.headers.get("Content-Length") or 0)
                corps = self.rfile.read(n) if n else b""
                outer.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                                       "authorization": self.headers.get("Authorization"), "corps": corps})
                statut, en_tetes, reponse = outer.reponses.get(self.path, outer.defaut)
                self.send_response(statut)
                self.send_header("Content-Length", str(len(reponse)))
                for k, v in en_tetes.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    try:
                        self.wfile.write(reponse)
                    except OSError:
                        pass

            do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _tout

        super().__init__(Handler)


@pytest.fixture
def temoin():
    srv = Temoin().start()
    yield srv
    srv.stop()


@pytest.fixture
def serveur(temoin):
    srv = FakeLlm(cible=temoin.url_autre_origine + "/vol").start()
    yield srv
    srv.stop()


@pytest.fixture
def mini():
    srv = Mini().start()
    yield srv
    srv.stop()


@pytest.fixture
def mandataire_d_environnement(temoin, monkeypatch):
    """HTTP_PROXY et consorts désignent le témoin : s'il reçoit quoi que ce soit, l'environnement a été lu."""
    for nom in PROXYS:
        monkeypatch.setenv(nom, temoin.url)
    for nom in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(nom, raising=False)
    return temoin


def poster(serveur, **kw):
    return sortie_http.requete("POST", serveur.url + "/v1/chat/completions", en_tetes=AUTH, corps=b"{}",
                               **{"delai_s": 5, "max_octets": 4_500_000, **kw})


# ------------------------------------------------------------------------------------------------ requete()
def test_requete_nominale(serveur, temoin):
    r = poster(serveur)
    assert r.statut == 200 and r.json()["choices"] and r.en_tetes["content-type"] == "application/json"
    recu = serveur.requests[0]
    assert recu["path"] == "/v1/chat/completions" and recu["authorization"] == "Bearer " + CLE and recu["octets"] == 2
    assert recu["headers"]["Accept-Encoding"] == "identity"
    assert temoin.requests == []
    assert CLE not in repr(r)


@pytest.mark.parametrize("code", REDIRECTIONS)
def test_aucune_redirection_suivie_en_tete_d_authentification_jamais_renvoye(serveur, temoin, code):
    """Le serveur renvoie vers une autre origine : l'appel s'arrête là, le second hôte ne reçoit ni requête ni
    en-tête Authorization. [RFC 9110, section 15.4]"""
    serveur.mode = f"redirect_{code}"
    with pytest.raises(sortie_http.RedirectionRefusee) as exc:
        poster(serveur)
    assert exc.value.statut == code and len(serveur.requests) == 1 and temoin.requests == []
    assert CLE not in str(exc.value) and serveur.url not in str(exc.value)


def test_redirection_vers_ftp_non_suivie(serveur):
    ftp = FauxFtp()
    try:
        serveur.mode, serveur.cible = "redirect_ftp", ftp.url
        with pytest.raises(sortie_http.RedirectionRefusee):
            poster(serveur)
        time.sleep(0.4)
        assert ftp.connexions == 0
    finally:
        ftp.stop()


@pytest.mark.parametrize("adresse", ["ftp://127.0.0.1:1/x", "file:///etc/hostname", "data:text/plain,x", "gopher://127.0.0.1/",
                                     "127.0.0.1:80/x", "", "http://", "http://utilisateur:motdepasse@127.0.0.1/",
                                     "http://127.0.0.1/a b", "http://127.0.0.1/\r\nX: 1", "http://127.0.0.1:port/"])
def test_schemas_et_formes_refuses_avant_toute_connexion(adresse):
    with pytest.raises(sortie_http.DestinationRefusee) as exc:
        sortie_http.requete("GET", adresse, delai_s=2, max_octets=100)
    assert "motdepasse" not in str(exc.value)
    with pytest.raises(ValueError):                     # DestinationRefusee est aussi une ValueError
        sortie_http.controler_adresse(adresse)


def test_ftp_refuse_sans_aucune_connexion():
    ftp = FauxFtp()
    try:
        with pytest.raises(sortie_http.DestinationRefusee):
            sortie_http.requete("GET", ftp.url, delai_s=2, max_octets=100)
        time.sleep(0.3)
        assert ftp.connexions == 0
    finally:
        ftp.stop()


def test_en_tete_avec_saut_de_ligne_refuse(serveur):
    with pytest.raises(sortie_http.DestinationRefusee):
        sortie_http.requete("GET", serveur.url + "/x", en_tetes={"X-Test": "a\r\nAuthorization: Bearer vol"},
                            delai_s=2, max_octets=100)
    assert serveur.requests == []


def test_mandataire_d_environnement_jamais_lu(serveur, mandataire_d_environnement):
    r = poster(serveur)
    assert "TEMOIN" not in r.corps.decode() and len(serveur.requests) == 1
    assert mandataire_d_environnement.requests == []


@pytest.mark.parametrize("mode", ["lent", "lent_entetes"])
def test_delai_total_face_au_goutte_a_goutte(serveur, mode):
    """Un octet (ou une ligne d'en-tête) toutes les 0,2 s : chaque lecture aboutit, l'échange entier est coupé."""
    serveur.mode = mode
    debut = time.monotonic()
    with pytest.raises(sortie_http.DelaiDepasse):
        poster(serveur, delai_s=1)
    assert time.monotonic() - debut < 3.5


def test_taille_de_reponse_bornee(serveur):
    serveur.mode = "geant"
    with pytest.raises(sortie_http.ReponseTropGrande):
        poster(serveur)
    serveur.mode = "ok"
    with pytest.raises(sortie_http.ReponseTropGrande):       # borne propre à chaque destination
        poster(serveur, max_octets=10)


def test_statut_d_erreur_rendu_et_serveur_arrete(serveur):
    serveur.mode = "503"
    r = poster(serveur)
    assert r.statut == 503 and b"Loading model" in r.corps
    serveur.stop()
    with pytest.raises(sortie_http.Injoignable) as exc:
        poster(serveur)
    assert exc.value.cause == "ConnectionRefusedError" and not exc.value.tls


def test_reponse_json_illisible_ou_trop_imbriquee():
    assert sortie_http.Reponse(200, {}, b'{"a": 1}').json() == {"a": 1}
    for corps in (b"pas du JSON", b"\xff\xfe", b"[" * 200_000):
        with pytest.raises(ValueError):
            sortie_http.Reponse(200, {}, corps).json()


@pytest.mark.skipif(not tsa.have_openssl(), reason="openssl requis")
def test_tls_verifie_autorite_inconnue_refusee(tmp_path, monkeypatch):
    """Sans l'autorité privée, le certificat est refusé ; avec elle (fichier passé, ou SSL_CERT_FILE), l'échange a lieu.
    Le contexte n'accepte pas moins que TLS 1.2 et vérifie le nom d'hôte."""
    import ssl
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    d = tmp_path / "tsa"
    d.mkdir()
    tsa.make_pki(d)
    srv = tsa.Tsa(d, tls=True)
    srv.mode = "junk"
    try:
        with pytest.raises(sortie_http.Injoignable) as exc:
            sortie_http.requete("POST", srv.url, corps=b"x", delai_s=5, max_octets=1000)
        assert exc.value.certificat and exc.value.tls and srv.calls == 0
        ctx = sortie_http.contexte_tls(fichier_autorites=srv.ca_tls)
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2 and ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED
        assert sortie_http.requete("POST", srv.url, corps=b"x", delai_s=5, max_octets=1000, contexte=ctx).corps == b"pas du DER"
        monkeypatch.setenv("SSL_CERT_FILE", srv.ca_tls)
        assert sortie_http.requete("POST", srv.url, corps=b"x", delai_s=5, max_octets=1000).statut == 200
    finally:
        srv.stop()


def test_client_de_destination(serveur, temoin):
    with sortie_http.ClientSortie(delai_s=5, max_octets=1_000_000, en_tetes={"Authorization": "Bearer " + CLE}) as c:
        assert c.requete("POST", serveur.url + "/x", corps=b"{}").statut == 200
        assert serveur.requests[-1]["authorization"] == "Bearer " + CLE
        assert CLE not in repr(c) and not c.is_closed
        serveur.mode = "redirect_307"
        with pytest.raises(sortie_http.RedirectionRefusee):
            c.requete("POST", serveur.url + "/x", corps=b"{}")
        with pytest.raises(sortie_http.ReponseTropGrande):
            serveur.mode = "ok"
            c.requete("POST", serveur.url + "/x", corps=b"{}", max_octets=5)
    assert c.is_closed and temoin.requests == []
    with pytest.raises(sortie_http.ErreurSortie, match="fermé"):
        c.requete("POST", serveur.url + "/x")


# ------------------------------------------------------------------------- connexion tenue par l'appelant
def ouvrir(serveur, delai=5.0):
    echeance = time.monotonic() + delai
    return sortie_http.connecter("127.0.0.1", serveur.port, ["127.0.0.1"], echeance), echeance


def test_echange_sur_connexion_controlee(serveur, temoin, mandataire_d_environnement):
    sock, echeance = ouvrir(serveur)
    try:
        statut, corps, reutilisable = sortie_http.echanger(
            sock, "POST", "/v1/chat/completions", "127.0.0.1", serveur.port, AUTH, b"{}", echeance, 1_000_000)
        assert statut == 200 and json.loads(corps)["choices"] and reutilisable
        recu = serveur.requests[0]
        assert recu["headers"]["Host"] == f"127.0.0.1:{serveur.port}" and recu["authorization"] == "Bearer " + CLE
        assert recu["headers"]["Accept-Encoding"] == "identity" and recu["octets"] == 2
    finally:
        sock.close()
    assert temoin.requests == []


@pytest.mark.parametrize("mode,erreur", [("redirect_302", sortie_http.RedirectionRefusee), ("redirect_308", sortie_http.RedirectionRefusee),
                                         ("geant", sortie_http.ReponseTropGrande), ("lent", TimeoutError)])
def test_echange_redirection_taille_et_delai(serveur, temoin, mode, erreur):
    serveur.mode = mode
    sock, echeance = ouvrir(serveur, 1.0)
    debut = time.monotonic()
    try:
        with pytest.raises(erreur):
            sortie_http.echanger(sock, "POST", "/x", "127.0.0.1", serveur.port, AUTH, b"{}", echeance, 4_500_000)
    finally:
        sock.close()
    assert time.monotonic() - debut < 3 and temoin.requests == []


def test_echange_ligne_de_requete_et_en_tetes_controles(serveur):
    sock, echeance = ouvrir(serveur)
    try:
        for cible, en_tetes in (("/x HTTP/1.1\r\nX: 1", {}), ("/a b", {}), ("x", {}), ("/x", {"X": "a\r\nY: b"}), ("/x", {"X\n": "a"})):
            with pytest.raises(sortie_http.DestinationRefusee):
                sortie_http.echanger(sock, "POST", cible, "127.0.0.1", serveur.port, en_tetes, b"", echeance, 1000)
    finally:
        sock.close()
    assert serveur.requests == []


def test_connecter_adresse_suivante_puis_echec(serveur):
    """Une adresse qui refuse la connexion : la suivante est essayée ; aucune ne répond : la dernière erreur remonte."""
    ferme = FauxFtp()
    port_ferme = ferme.port
    ferme.stop()
    echeance = time.monotonic() + 5
    with pytest.raises(OSError):
        sortie_http.connecter("127.0.0.1", port_ferme, ["127.0.0.1"], echeance)
    with pytest.raises(OSError):
        sortie_http.connecter("127.0.0.1", serveur.port, ["127.0.0.1"], time.monotonic() - 1)     # échéance déjà passée
    sortie_http.connecter("localhost", serveur.port, ["::1", "127.0.0.1"], echeance).close()   # ::1 refuse, 127.0.0.1 répond


# ------------------------------------------------------------------------------------------------ httpx
def test_client_httpx_sans_environnement_ni_redirection(serveur, temoin, mandataire_d_environnement):
    with sortie_http.client_httpx(delai_s=5, contexte=sortie_http.contexte_tls()) as c:
        assert c.trust_env is False and c.follow_redirects is False
        assert c.post(serveur.url + "/x", content=b"{}").status_code == 200
        serveur.mode = "redirect_302"
        assert c.post(serveur.url + "/x", content=b"{}", headers=AUTH).status_code == 302        # rendue, jamais suivie
    assert len(serveur.requests) == 2 and temoin.requests == []


def test_client_httpx_mandataire_seulement_explicite(serveur, temoin):
    """Le mandataire réglé pour la destination sert ; c'est le seul cas où un mandataire est utilisé."""
    with sortie_http.client_httpx(delai_s=5, contexte=sortie_http.contexte_tls(), mandataire=temoin.url) as c:
        assert "TEMOIN" in c.post(serveur.url + "/x", content=b"{}").text
    assert serveur.requests == [] and len(temoin.requests) == 1


@pytest.mark.parametrize("option", ["trust_env", "follow_redirects", "verify", "proxy", "transport", "timeout", "mounts"])
def test_client_httpx_refuse_les_options_qui_defont_les_regles(option):
    with pytest.raises(TypeError, match=option):
        sortie_http.client_httpx(delai_s=5, contexte=sortie_http.contexte_tls(), **{option: True})


def test_lecture_bornee_httpx(serveur):
    serveur.mode = "geant"
    with sortie_http.client_httpx(delai_s=5, contexte=sortie_http.contexte_tls()) as c, c.stream("POST", serveur.url + "/x", content=b"{}") as r:
        with pytest.raises(sortie_http.ReponseTropGrande):
            sortie_http.lire_borne_httpx(r, 1_000_000, time.monotonic() + 5)
    serveur.mode = "lent"
    serveur.goutte_s = 0.05
    with sortie_http.client_httpx(delai_s=5, contexte=sortie_http.contexte_tls()) as c, c.stream("POST", serveur.url + "/x", content=b"{}") as r:
        with pytest.raises(sortie_http.DelaiDepasse):
            sortie_http.lire_borne_httpx(r, 4_500_000, time.monotonic() + 0.5)


# ------------------------------------------------------------------------------------------------ OIDC
def idp(mini, **meta):
    emetteur = mini.url + "/realms/soc"
    doc = {"issuer": emetteur, "jwks_uri": emetteur + "/jwks", "token_endpoint": emetteur + "/token",
           "authorization_endpoint": emetteur + "/auth", **meta}
    mini.reponses["/realms/soc/.well-known/openid-configuration"] = (200, {}, json.dumps(doc).encode())
    mini.reponses["/realms/soc/jwks"] = (200, {}, b'{"keys": [{"kty": "RSA", "kid": "k1"}]}')
    mini.reponses["/realms/soc/token"] = (200, {}, b'{"id_token": "jeton.d.identite"}')
    return Discovery(Provider(name="soc", label="SOC", issuer=emetteur, client_id="keryx", client_secret="secret-oidc"))


def test_oidc_par_la_sortie_commune(mini, mandataire_d_environnement):
    d = idp(mini)
    assert d.keys() == [{"kty": "RSA", "kid": "k1"}]
    assert d.exchange("code-1", "https://keryx.local/cb", "verificateur") == "jeton.d.identite"
    jeton = mini.requests[-1]
    assert jeton["method"] == "POST" and jeton["authorization"].startswith("Basic ")
    assert jeton["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert b"grant_type=authorization_code" in jeton["corps"] and b"code=code-1" in jeton["corps"]
    assert mandataire_d_environnement.requests == []                    # HTTP(S)_PROXY jamais lues


def test_oidc_redirection_reponse_geante_et_statut(mini, temoin):
    d = idp(mini)
    mini.reponses["/realms/soc/token"] = (302, {"Location": temoin.url_autre_origine + "/vol"}, b"")
    with pytest.raises(OidcError, match="Échange"):
        d.exchange("c", "https://keryx.local/cb", "v")
    assert temoin.requests == []                                        # le secret du client n'a pas suivi
    mini.reponses["/realms/soc/jwks"] = (200, {}, b'{"keys": [], "pad": "' + b"x" * (2 * 1024 * 1024) + b'"}')
    with pytest.raises(OidcError, match="Clés"):
        d.keys(force=True)
    autre = idp(mini)
    mini.reponses["/realms/soc/.well-known/openid-configuration"] = (500, {}, b"{}")
    with pytest.raises(OidcError, match="injoignable"):
        autre.meta()
    mini.reponses["/realms/soc/.well-known/openid-configuration"] = (200, {}, b"[1, 2]")
    with pytest.raises(OidcError, match="injoignable"):
        autre.meta()


def test_oidc_adresses_des_metadonnees_en_https():
    """Un émetteur en https ne peut pas désigner un point de jetons ou des clés en http : le secret du client et les
    clés de signature ne passent pas en clair sur la foi d'un document. Émetteur admis en http (essai local) : inchangé."""
    d = Discovery(Provider(name="soc", label="SOC", issuer="https://idp.example/realms/soc", client_id="keryx"))
    assert d._adresse({"token_endpoint": "https://idp.example/token"}, "token_endpoint") == "https://idp.example/token"
    for valeur in ("http://idp.example/token", "ftp://idp.example/token", 12, None):
        with pytest.raises(ValueError):
            d._adresse({"token_endpoint": valeur}, "token_endpoint")
    local = Discovery(Provider(name="soc", label="SOC", issuer="http://127.0.0.1:1/realms/soc", client_id="keryx"))
    assert local._adresse({"jwks_uri": "http://127.0.0.1:1/jwks"}, "jwks_uri")


# ------------------------------------------------------------------------------------------------ stockage S3
def magasin(mini) -> S3Store:
    return S3Store(mini.url, "seau", "AKIAIOSFODNN7EXAMPLE", "secret-s3", "us-east-1", SECRET_KEY, allow_http=True)


def test_s3_par_la_sortie_commune(mini, mandataire_d_environnement):
    s = magasin(mini)
    assert s.exists("fichiers/ab/abcdef") and s.ping()
    s.put("fichiers/ab/abcdef", b"contenu")
    envoi = mini.requests[-1]
    assert envoi["method"] == "PUT" and envoi["authorization"].startswith("AWS4-HMAC-SHA256 ")
    assert b"contenu" not in envoi["corps"] and len(envoi["corps"]) == 7 + 12 + 16      # chiffré avant envoi
    assert mandataire_d_environnement.requests == []


def test_s3_redirection_non_suivie_et_reponse_bornee(mini, temoin, monkeypatch):
    s = magasin(mini)
    mini.reponses["/seau/fichiers/ab/abcdef"] = (307, {"Location": temoin.url_autre_origine + "/vol"}, b"")
    with pytest.raises(StorageError, match="307"):
        s.get("fichiers/ab/abcdef")
    with pytest.raises(StorageError, match="307"):
        s.put("fichiers/ab/abcdef", b"x")
    assert temoin.requests == []                                        # la signature n'a pas suivi
    monkeypatch.setattr("keryx.s3store.REPONSE_MAX_OCTETS", 1000)
    petit = magasin(mini)
    mini.reponses["/seau/fichiers/ab/abcdef"] = (200, {}, b"x" * 5000)
    with pytest.raises(StorageError, match="injoignable"):
        petit.get("fichiers/ab/abcdef")


# ------------------------------------------------------------------------------------------------ surface
INTERDITS = re.compile(
    r"httpx\.(Client|AsyncClient|get|post|put|delete|head|request|stream)\(|urlopen\(|build_opener\(|OpenerDirector\(|"
    r"HTTPS?Connection\(|http\.client\.HTTPResponse\(|\bimport requests\b|\bimport aiohttp\b|\bimport urllib3\b|"
    r"socket\.create_connection\(|\.wrap_socket\(")
# Sorties qui ne sont pas du HTTP : protocole ClamAV (INSTREAM, PING) sur le réseau interne du kit ; export syslog du
# journal d'audit en TCP (RFC 6587) et en TLS (RFC 5425, certificat et nom d'hôte vérifiés, ADR-0007).
HORS_HTTP = {("attachments.py", "socket.create_connection("), ("routes_admin.py", "socket.create_connection("),
             ("export_audit.py", "socket.create_connection("), ("export_audit.py", ".wrap_socket(")}


def test_aucun_client_http_hors_de_la_sortie_commune():
    """Tout module qui ouvre une connexion HTTP le fait par keryx/sortie_http.py. Une exception s'ajoute à HORS_HTTP,
    avec sa raison, ou la sortie passe par le module commun."""
    racine = pathlib.Path(sortie_http.__file__).parent
    trouves = set()
    for f in sorted(racine.rglob("*.py")):
        if f.name == "sortie_http.py":
            continue
        for m in INTERDITS.finditer(f.read_text(encoding="utf-8")):
            trouves.add((f.name, m.group(0)))
    assert trouves == HORS_HTTP
    assert isinstance(sortie_http.client_httpx(delai_s=1, contexte=sortie_http.contexte_tls()), httpx.Client)
