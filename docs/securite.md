# Sécurité de Keryx : ce qui est protégé, contre quoi, et pourquoi c'est suffisant

*In English: what Keryx protects, the threats it is designed against, the secure design principles applied, and the
assurance case. Report vulnerabilities as described in `SECURITY.md`.*

Ce document est l'argumentaire de sécurité du projet. Il s'appuie sur `docs/architecture.md` (composants et
frontières de confiance), les ADR (`docs/adr/`) et le dossier d'homologation (`docs/homologation/`). Il ne remplace
ni un test d'intrusion ni une analyse de risques propre à l'organisation qui déploie Keryx.

## 1. Ce que l'utilisateur peut attendre, et ce qu'il ne peut pas attendre

Keryx garantit, s'il est déployé selon `docs/deploiement-docker.md` :

- **Cloisonnement par client** : un utilisateur d'un client n'accède à aucune donnée d'un autre client ; un ticket
  d'un autre client répond « introuvable ».
- **Séparation des rôles** : l'Admin gère comptes et réglages sans lire le contenu des tickets ; le client ne voit
  que ce qui lui est destiné.
- **Authentification forte** : mot de passe haché en Argon2id et second facteur obligatoire (TOTP, ou clé WebAuthn),
  ou authentification unique OIDC.
- **Traçabilité infalsifiable sans détection** : toute action qui modifie un ticket, un compte ou un réglage est
  écrite dans un journal chaîné et scellé ; une modification casse la chaîne et se voit à la vérification.
- **Intégrité des preuves** : empreinte SHA-256, chaîne de possession, horodatage RFC 3161 en option.
- **Secrets chiffrés au repos** : secrets TOTP, mots de passe des connecteurs, clés VirusTotal en AES-256-GCM.

Keryx ne garantit pas, et ces points restent à la charge de l'exploitant :

- la sécurité du serveur, du réseau, du proxy TLS et des sauvegardes hors de Keryx ;
- la conservation de `KERYX_SECRET_KEY` à part : sans elle, secrets et sauvegardes sont perdus ; avec elle, un
  attaquant qui a aussi la base lit les secrets chiffrés ;
- le chiffrement des pièces stockées sur disque (le stockage objet l'est, le disque non : chiffrer le volume) ;
- la disponibilité : pas de haute disponibilité. Les tâches de fond tiennent un bail en base et peuvent tourner dans
  un processus à part de l'API (ADR-0043), mais la redondance de la base, du reverse proxy et de l'hôte n'est pas
  fournie ;
- la qualification PDIS : le mode tout-en-un ne réalise pas l'architecture en zones (voir `ROADMAP.md`).

Les risques résiduels connus sont listés dans `docs/homologation/dossier-homologation.md`, section 5.

## 2. Modèle de menaces

| Acteur | Ce qu'il cherche | Point d'entrée |
|---|---|---|
| Attaquant externe | Accès aux incidents (données sensibles de plusieurs clients) | Page de connexion, API publique, route d'ingestion |
| Client malveillant ou compromis | Données d'un autre client, élévation de privilèges | Son compte légitime |
| Analyste ou Admin malveillant | Effacer ou modifier une trace, lire au-delà de son rôle | Son compte légitime, la ligne de commande |
| Alerte ou pièce piégée | Exécution de script (XSS), code dans un fichier, dépassement de ressources ; orienter l'analyse faite par le modèle de langage (injection de prompt, analyse facultative) | Contenu des alertes Wazuh, pièces jointes, HTML des commentaires, logs collés dans un ticket |
| Service externe compromis ou usurpé | Injection de données, vol de secrets | Réponses de Wazuh, VirusTotal, Keycloak, SMTP, S3, de l'autorité d'horodatage et du serveur du modèle de langage (analyse facultative, ADR-0039) |
| Dépendance compromise | Code malveillant dans la chaîne d'approvisionnement | Paquets Python et npm, images Docker |

## 3. Principes de conception sécurisée appliqués

| Principe | Application dans Keryx |
|---|---|
| Moindre privilège | Rôles distincts ; Admin sans accès au contenu des tickets ; comptes de lecture seule pour Wazuh ; conteneurs sans root, sans capability, en lecture seule |
| Refus par défaut | Toute route exige une session, sauf une liste justifiée vérifiée par test (`tests/test_security_surface.py`) ; connecteurs externes désactivés par défaut |
| Médiation complète | Cloisonnement appliqué par le serveur dans chaque route, par des fonctions d'accès communes (`load_ticket`, `load_attachment`, `visible_tenant_ids` et leurs équivalentes par famille), jamais par l'interface ; toute route est déclarée avec sa portée et rejouée entre deux clients (`tests/test_cloisonnement_matrice.py`) ; seconde barrière sous les routes : chaque session de base annonce sa portée et l'ORM borne toute requête aux clients du compte (`keryx/portee.py`, ADR-0044) ; rôle contrôlé avant la lecture du corps |
| Défense en profondeur | Cloisonnement tenu deux fois, par la route puis par le filtre de l'ORM, qui lève une erreur si une session n'a pas annoncé sa portée (ADR-0044) ; HTML assaini côté serveur et CSP stricte ; antivirus et quarantaine chiffrée ; journal scellé et point de contrôle archivé hors de Keryx ; export syslog en complément (toutes les entrées, rattrapage après panne, TLS recommandé, détails masqués par défaut ; sans accusé de réception, ADR-0007) |
| Économie de mécanisme | Une seule application ; bibliothèques reconnues pour la cryptographie ; aucun algorithme maison |
| Conception ouverte | Code public sous licence MIT ; sécurité qui ne repose sur aucun secret de conception |
| Valeurs sûres par défaut | TLS vérifié par défaut ; second facteur obligatoire ; redirections jamais suivies, mandataires d'environnement jamais lus, délais et tailles bornés pour toute requête HTTP sortante (`keryx/sortie_http.py`, ADR-0042) |
| Séparation des privilèges | Élévation de session (rotation) ; actions sensibles confirmées ; clés d'API par client et par manager |
| Traçabilité | Journal chaîné et scellé, points de contrôle horodatables, registre des actions par ticket |
| Données non fiables | Entrées validées par schéma (Pydantic) ; tailles bornées avant l'application ; archives jamais extraites sur disque (lues en mémoire, budget de décompression borné) ; images ré-encodées ; techniques MITRE d'une alerte (`rule.mitre`) dédoublonnées et bornées à 20 techniques, 20 tactiques et 200 caractères par nom ; une archive est reconnue à son répertoire central, et non à ses premiers octets, pour la pièce comme pour chacune de ses entrées ; le titre d'un ticket est rendu inerte (mentions, liens Markdown) avant d'être écrit dans un canal Mattermost, Slack ou Teams |

## 4. Argumentaire : pourquoi ces mesures suffisent

Pour chaque menace de la section 2, la mesure, et la preuve qu'elle fonctionne :

| Menace | Mesures | Preuve |
|---|---|---|
| Accès externe aux incidents | Argon2id, second facteur obligatoire, verrouillage et limites de débit, sessions HttpOnly et SameSite, CSRF en double soumission, expiration absolue et par inactivité | `tests/test_security_surface.py` (toutes les routes), scan OWASP ZAP authentifié (`docs/homologation/dast-zap.md`) |
| Fuite entre clients | Contrôle du client dans chaque route ; déclaration obligatoire de la portée de toute route (`CONTRIBUTING.md`, règle 3) : une route non déclarée fait échouer la suite ; filtre de l'ORM sous les routes (ADR-0044) : toute lecture, tout comptage, tout chargement de relation et toute modification en masse sur une table à client sont bornés aux clients du compte, une écriture pour un autre client est refusée, une session sans portée déclarée lève une erreur. Le SQL brut et les tables filles sans client (commentaires, événements), que ce filtre ne voit pas, sont couverts sous PostgreSQL par la Row-Level Security, activée et forcée, avec un rôle applicatif sans droit sur le schéma ni sur les politiques (ADR-0045) ; la portée y est annoncée par l'application, ce qui n'arrête pas l'exécution de SQL arbitraire [PDIS IV.3.8.g] | `tests/test_cloisonnement_matrice.py` : chaque route qui nomme un objet d'un client est rejouée par un Admin, un manager, un analyste et un compte client rattachés à un autre client (403 ou 404, réponse identique à celle d'un objet inexistant, aucune donnée de l'autre client, données de l'autre client inchangées) ; `tests/test_portee_orm.py` et `tests/test_portee_mutation.py` : la fonction d'accès des routes privée de son filtre, la matrice passe encore grâce au filtre de l'ORM ; `tests/test_rls.py` : filtre des routes et filtre de l'ORM retirés ensemble, la matrice passe encore grâce à la Row-Level Security (PostgreSQL) ; tests par fonction dans `tests/` |
| Objet commun à tous les clients écrit par un manager limité à certains clients (texte d'un ticket recopié dans un modèle commun, correspondance MITRE qui change l'enrichissement de tous) | Modèle de réponse commun, table de correspondance MITRE et import du référentiel ATT&CK réservés au manager affecté à tous les clients, et à l'Admin pour MITRE ; un manager limité garde les modèles propres à ses clients et lit la table (ADR-0041, décision 2) [PDIS IV.3.8.g, PRIS IV.3.d] | `tests/test_objets_communs.py` |
| Droits retirés à un compte (client retiré, compte déplacé ou changé de rôle) | Tickets ouverts désaffectés avec trace au registre et au journal, cloche vidée des tickets devenus illisibles, une seule fonction décide qui est prévenu pour un ticket (`keryx/inbox.py`) [PDIS IV.3.8.g, PRIS IV.3.d, ISO/IEC 27002:2022 5.18] | `tests/test_retrait_client.py` |
| Abus d'un compte interne | Séparation des rôles ; journal chaîné (HMAC-SHA256) et points de contrôle ; détails masqués à l'Admin | Tests du journal (`tests/test_workflow_audit.py` : chaîne et infalsifiabilité) |
| Contenu piégé | Assainissement HTML par liste blanche côté serveur, CSP sans source externe, images ré-encodées, ClamAV, quarantaine chiffrée | Tests d'assainissement et des pièces (EICAR), contrôles CSP dans les parcours navigateur |
| Service externe usurpé | Toute requête HTTP sortante passe par un seul module (`keryx/sortie_http.py`, ADR-0042) : `http` et `https` seulement, TLS 1.2 minimum et certificat vérifié par défaut, aucune redirection suivie (les en-têtes d'authentification ne partent que vers l'adresse réglée), aucun mandataire lu dans l'environnement, durée totale et taille de réponse bornées, réponses validées. Données de ticket envoyées hors de Keryx : une empreinte à VirusTotal (désactivable) ; et, si l'analyse par modèle de langage est activée (coupée par défaut), le texte du ticket, de ses alertes et des logs ajoutés, secrets masqués, vers le serveur de modèle désigné par l'exploitant (`KERYX_LLM_URL`). Cette adresse est contrôlée au démarrage et à chaque appel, et la connexion part vers les adresses jugées sans seconde résolution du nom : boucle locale ou adresse privée ; une adresse publique est refusée sauf dérogation explicite (`KERYX_LLM_AUTORISER_PUBLIC`, HTTPS obligatoire, avertissement au journal). Limites connues : vers la boucle locale ou une adresse privée, HTTP en clair reste admis (à l'exploitant de choisir HTTPS hors de la machine) ; l'autorité d'horodatage peut être jointe en HTTP sur dérogation (`KERYX_TSA_ALLOW_HTTP`), jamais avec un identifiant | Faux serveurs hostiles des tests (`tests/fake_*.py`, dont `tests/fake_llm.py`), `tests/test_sortie_http.py` (dont le test de surface : aucun client HTTP hors du module), `tests/test_llm_sortie.py`, `tests/test_timestamp.py` |
| Injection de prompt par une alerte ou un journal (analyse par modèle de langage, coupée par défaut) | Le modèle n'a aucun outil et n'écrit qu'un commentaire interne étiqueté : il ne change ni statut, ni gravité, ni qualification (ADR-0039). Données en blocs encadrés par un jeton aléatoire tiré pour chaque requête ; marqueurs de dialogue des modèles rendus inertes ; tournures d'ordre signalées à l'analyste, confiance plafonnée à « faible », signal au journal d'audit ; un texte repris des données n'est jamais présenté comme établi (« valeur retrouvée dans l'alerte », pas « fait vérifié ») ; réponse du modèle lue par schéma fermé, valeurs bornées, HTML assaini, rien d'exécuté (ADR-0042) [OWASP LLM01:2025]. Limite : ces mesures réduisent la portée d'une injection, elles ne garantissent pas que le modèle l'ignore ; le texte du modèle reste un brouillon à relire avec l'alerte brute | `tests/test_llm_injection.py`, `tests/data/injections_llm.json` (alertes piégées et réponse hostile du modèle) ; campagne sur modèle réel hors CI, à faire (`docs/analyse-llm.md`) |
| Chaîne d'approvisionnement | Dépendances figées avec empreintes, pip-audit et npm audit bloquants, Dependabot, CodeQL, image signée (cosign) avec provenance et SBOM | CI (`.github/workflows/`), `docs/publication.md` |

## 5. Cryptographie

| Usage | Algorithme | Bibliothèque |
|---|---|---|
| Mots de passe | Argon2id (RFC 9106), sel aléatoire | `argon2-cffi` |
| Secrets au repos, sauvegardes | AES-256-GCM, clé de 256 bits, nonce aléatoire, contexte lié | `cryptography` |
| Journal d'audit | HMAC-SHA256 chaîné | bibliothèque standard Python |
| Preuves | SHA-256 | bibliothèque standard Python |
| Second facteur | TOTP (RFC 6238, HMAC-SHA1 imposé par le standard et les applications d'authentification ; HMAC-SHA1 n'a pas de faiblesse connue, contrairement à SHA-1 seul) ou WebAuthn | `pyotp`, `webauthn` |
| Transport | TLS 1.2 minimum, 1.3 préféré, échange de clés à confidentialité persistante ; terminé par Caddy | Caddy, `ssl` |
| Aléa | Générateur cryptographique du système | `secrets`, `os.urandom` |

SHA-1 n'est utilisé comme empreinte que pour interroger VirusTotal sur un fichier déjà identifié par Wazuh, jamais
comme garantie d'intégrité ; MD5 est refusé (ADR-0022). Les secrets (clé maîtresse, mots de passe des connecteurs)
viennent de l'environnement ou de la base chiffrée, jamais du code : ils se changent sans modifier Keryx.

## 6. Durcissement

En-têtes de sécurité et CSP stricte sans source externe, cookies `HttpOnly`, `Secure`, `SameSite`, taille des corps
bornée avant l'application, conteneurs sans root ni capability en système de fichiers en lecture seule, image de base
minimale, dépendances figées avec empreintes.
