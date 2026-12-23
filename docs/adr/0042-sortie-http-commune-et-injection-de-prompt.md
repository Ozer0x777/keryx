# ADR-0042 : Sortie HTTP commune et données non fiables du modèle de langage

- **Statut** : accepté le 23/12/2026, publié dans la 0.17.0 ; met en œuvre deux points annoncés par l'ADR-0041 (« sortie HTTP
  commune », « injection de prompt »). Les décisions laissées au mainteneur sont listées à la fin.
- **Contexte** : l'audit de la 0.16.0 a relevé deux faiblesses de même nature, une donnée ou un serveur que Keryx ne
  maîtrise pas et qu'il croyait trop.
  - **Sorties.** Chaque connecteur réglait seul ses protections. Trois le faisaient bien (indexeur et API Wazuh,
    astreinte), en trois exemplaires du même code. Les autres avaient chacun un trou : le modèle de langage suivait
    les redirections avec sa clé (corrigé dans la 0.16.1) ; OIDC et le stockage S3 lisaient `HTTP_PROXY` et
    `HTTPS_PROXY` et ne bornaient pas la taille des réponses ; aucun des clients httpx ne bornait la durée totale d'un
    échange, seulement chaque lecture : un serveur qui répond au goutte à goutte retenait l'appel sans limite.
  - **Modèle de langage.** Le texte des alertes est en partie écrit par celui qu'on surveille : nom de compte, ligne de
    commande, User-Agent, nom de fichier, journal collé de bonne foi par l'analyste. Jusqu'au prompt 3.8, ce texte était
    placé entre deux balises fixes et publiques, `<donnees>` et `</donnees>`. L'audit a montré que les variantes de
    la balise passaient, que les marqueurs de dialogue des modèles (`<|im_start|>`, `[INST]`…) passaient tels quels,
    qu'un journal collé pouvait fabriquer un faux « Commentaire d'analyste » ou une fausse « Lecture Keryx », et
    qu'une phrase écrite par l'attaquant pouvait ressortir dans le commentaire sous la mention « faits retrouvés ».
- **Décision** :
  1. **Un seul module pour toute requête HTTP sortante** : `keryx/sortie_http.py`. Il tient cinq règles, quelle que
     soit la destination : schémas `http` et `https` seulement ; aucune redirection suivie (un statut 3xx est une
     erreur) ; aucun mandataire lu dans l'environnement ; TLS 1.2 au minimum, certificat et nom d'hôte vérifiés ; durée
     totale et taille de réponse bornées. Un test de surface (`tests/test_sortie_http.py`) refuse tout client HTTP
     construit ailleurs dans `keryx/`.
  2. **Aucune redirection, sans option pour en suivre.** Aucun connecteur n'en a besoin : toutes les adresses sont des
     réglages de l'exploitant. Les en-têtes d'authentification (clé du modèle, identifiants de l'horodatage, secret
     OIDC, signature S3, compte Wazuh) ne partent donc que vers l'adresse réglée. Une option « suivre en retirant
     `Authorization` » aurait été du code de sécurité que rien n'exerce.
  3. **Trois niveaux dans le module**, parce que les connecteurs n'ont pas les mêmes besoins :
     - `requete()` et `ClientSortie` : une requête, une réponse bornée ; la connexion est coupée à l'échéance par
       un minuteur, en-têtes au goutte à goutte compris. Modèle de langage, horodatage RFC 3161, OIDC, stockage S3.
       Depuis la revue de la 0.19.0, `requete(adresses=...)` impose les adresses de connexion : le connecteur du
       modèle de langage, qui juge chaque adresse résolue, ne se connecte qu'aux adresses jugées ;
     - `connecter()`, `echanger()`, `lire_borne()` : la connexion reste entre les mains du connecteur, qui a résolu
       et contrôlé chaque adresse lui-même, sans seconde résolution de nom. Indexeur et API Wazuh, envoi des règles,
       astreinte ;
     - `client_httpx()` et `lire_borne_httpx()` : seul constructeur de client httpx, pour les deux connecteurs qui
       gardent cette bibliothèque : VirusTotal (mandataire explicite `KERYX_VIRUSTOTAL_PROXY`) et la synchronisation
       des portails (TLS mutuel).
  4. **La règle d'adresse reste au connecteur.** Le module ne dit pas quelle adresse est admise : boucle locale et
     réseau privé pour le modèle (ADR-0041), jamais la boucle locale pour l'indexeur d'un client (ADR-0021), `https`
     sauf dérogation pour l'horodatage. Le module n'importe rien du reste de Keryx.
  5. **OIDC : adresses lues dans les métadonnées de l'émetteur.** Un émetteur en `https` ne peut pas désigner un point
     de jetons ou des clés en `http` : le secret du client ne part pas en clair sur la foi d'un document.
  6. **Hors périmètre** : ce qui n'est pas du HTTP garde son propre code (SMTP, syslog, ClamAV). Le test de surface en
     tient la liste.
  7. **Données transmises au modèle : blocs à jeton aléatoire** (prompt 4.0). Chaque bloc (fiche du ticket,
     description, alerte, lecture Keryx, commentaire de l'équipe, logs ajoutés) commence et finit par une ligne qui
     porte un jeton de 128 bits tiré pour la requête et annoncé à la dernière ligne des consignes. Une note de Keryx
     tient sur une ligne à jeton. Une donnée ne peut donc ni fermer son bloc, ni en ouvrir un, ni se faire passer pour
     une note ou une lecture de Keryx : elle ne connaît pas le jeton, tiré après elle. Les consignes disent au modèle
     que seules les lignes à jeton sont écrites par Keryx.
     Le format « tableau JSON de blocs » proposé par l'audit n'a pas été retenu : une alerte déjà en JSON y serait
     échappée une seconde fois, ce qui dégrade la lecture des chemins Windows par le modèle et le contrôle des faits.
  8. **Marqueurs rendus inertes.** Avant l'envoi, les marqueurs de dialogue et jetons spéciaux des modèles courants sont
     remplacés par `[marqueur neutralisé : nom]` : forme `<|…|>` (ChatML, Llama 3, Phi), `[INST]`, `<<SYS>>`,
     `<start_of_turn>`, `<bos>`, `<s>`, `</s>`, `<think>`, `<tool_call>`, ancienne balise `donnees`, ligne de
     bloc imitée, avec leurs sosies en pleine chasse. Les caractères invisibles et de sens d'écriture sont retirés. Un
     début de ligne qui imite une section (« Commentaire d'analyste : », « Lecture Keryx », « Note SOC : ») reçoit
     l'étiquette `[texte des données]`. L'alerte conservée et scellée n'est pas modifiée.
  9. **Détecteur de consignes, sans modèle.** Des expressions régulières cherchent les tournures d'ordre adressées au
     modèle, en français et en anglais, sur une copie normalisée (NFKC, sosies cyrilliques et grecs), et dans les
     courts blocs base64. Elles ne lisent que les blocs venus de l'extérieur, pas les commentaires de l'équipe. Un
     signal (marqueur, fausse section, consigne) a trois effets : une ligne « Attention » dans le commentaire, la
     confiance plafonnée à « faible », le détail `injection_suspectee` dans l'entrée d'audit `analyse_llm.terminee`.
     Le détecteur n'empêche pas l'analyse : il prévient l'analyste. Il se contourne (paraphrase, autre langue) ; il
     ne remplace ni les blocs à jeton ni la relecture.
  10. **« Retrouvé dans l'alerte » ne veut pas dire « vrai ».** Le commentaire n'écrit plus « faits retrouvés » mais
      « valeurs retrouvées dans l'alerte pour n fait(s) sur m », suivi de la phrase « cela ne dit pas qu'elle est
      exacte ». Un fait qui reprend une consigne ou un avis glissé dans les données (« exercice validé par… »,
      « déjà traité », « clôturer sans suite ») est marqué non vérifié, même si sa valeur figure dans l'alerte : Keryx
      ne prête pas sa caution à une phrase que l'auteur de l'alerte a pu écrire pour l'analyste. Une question est
      signalée, un élément manquant retiré, le motif d'une demande de logs remplacé par une phrase fixe.
  11. **Réponse du modèle lue comme une donnée non fiable.** Seules les clés du schéma sont lues ; chaque valeur doit
      avoir le type attendu (un objet à la place d'un texte est écarté, pas converti) ; textes et listes bornés ;
      caractères de contrôle et marqueurs retirés ; liens désarmés (`hxxp://`) hors des faits ; journal et numéros
      d'événements en listes fermées ; machine et fenêtre fixées par Keryx. Le schéma envoyé au serveur refuse les
      clés en trop (`additionalProperties: false`). Rien n'est exécuté : la requête ne déclare aucun outil, et un
      appel d'outil glissé dans la réponse est ignoré et tracé (`appel_outil_ignore`).
- **Conséquences** :
  - **OIDC et S3 ne lisent plus `HTTP_PROXY` ni `HTTPS_PROXY`.** Un déploiement qui joignait son fournisseur
    d'identité ou son stockage objet par un mandataire d'environnement ne les joint plus. Aucun réglage de mandataire
    explicite n'est ajouté dans ce lot pour ces deux sorties ni pour l'horodatage : voir les décisions ouvertes.
  - Stockage S3 : une connexion par opération (plus de connexion gardée ouverte) ; échange entier borné à 300 s,
    objet lu borné à 64 Mio.
  - VirusTotal : l'échéance de lecture est désormais contrôlée à chaque lecture du réseau et non par morceau de
    64 Kio ; un goutte à goutte sur les en-têtes reste borné par le délai de chaque lecture seulement (limite de
    httpx).
  - Le prompt change (4.0) : l'échantillon de validation de `docs/analyse-llm.md` est à rejouer sur le modèle de
    l'exploitant. Cela n'a pas été fait dans ce lot, qui n'appelle aucun modèle réel.
  - Le jeton change à chaque requête : le texte envoyé, et donc son empreinte au journal d'audit, diffère d'une
    relance à l'autre pour les mêmes données. Le jeton est placé à la fin des consignes pour que le serveur garde en
    cache tout ce qui le précède.
  - Faux positifs du détecteur : un journal qui contient une tournure d'ordre anodine fait passer la confiance à
    « faible » et affiche l'avertissement. C'est le sens sûr.
  - Aucune migration, aucun réglage nouveau.
- **Décisions ouvertes** (mainteneur) :
  1. Mandataire explicite pour OIDC, S3 et l'horodatage (`KERYX_OIDC_PROXY`, `KERYX_S3_PROXY`, `KERYX_TSA_PROXY`,
     sur le modèle de `KERYX_VIRUSTOTAL_PROXY`) : seulement si un exploitant en a besoin.
  2. Seuil du contrôle des faits pour une valeur longue (un mot de six caractères suffit aujourd'hui) : inchangé dans
     ce lot, à décider après mesure sur les analyses déjà relues, comme le demande l'audit.
  3. `maxLength` dans le schéma envoyé au serveur : non ajouté, sa prise en charge par la grammaire de
     `llama-server` n'est pas vérifiée. Les longueurs sont bornées par Keryx à la lecture.
  4. Campagne sur modèle réel, hors CI : part d'analyses où une charge du jeu d'essais change la réponse, par modèle.
- **Exigences** :
  - OWASP ASVS 5.0.0, texte consulté le 23/12/2026 (dépôt OWASP/ASVS, étiquette v5.0.0) : 1.3.6 (niveau 2, protection
    contre les requêtes forgées côté serveur) ; 12.3.1 (niveau 2, protocole chiffré pour les connexions entrantes et
    sortantes ; écart connu : `http` admis vers une adresse locale ou privée pour le modèle, et sur dérogation pour
    l'horodatage) ; 12.3.2 (niveau 2, les clients TLS valident le certificat reçu) ; 13.1.3 (niveau 3, délais courts
    pour les appels HTTP synchrones, à documenter) ; 13.2.4 et 13.2.5 (niveau 2, liste d'autorisation des systèmes
    externes : tenue par les réglages de l'exploitant et les règles d'adresse des connecteurs).
  - RFC 9110, section 15.4 : une redirection suivie ne doit pas emporter `Authorization` ; Keryx n'en suit aucune.
  - OWASP, « LLM01:2025 Prompt Injection », page consultée le 23/12/2026. Sept mesures y sont listées : 1 contraindre
    le comportement du modèle (consignes, règle 1) ; 2 définir et valider le format de sortie (décision 11) ;
    3 filtrer les entrées et les sorties (décisions 8, 9 et 11) ; 4 moindre privilège (aucun outil, compte de service
    sans session, ADR-0039) ; 5 approbation humaine (commentaire interne, l'analyste qualifie, ADR-0039) ; 6 séparer
    et identifier le contenu externe (décision 7) ; 7 essais d'adversité (`tests/test_llm_injection.py`).
  - PDIS IV.3.8.d (flux strictement nécessaires), d'après `docs/deploiement-docker.md` ; le texte du référentiel
    n'a pas été relu pour cet ADR. Règle 5 du projet : le modèle ne qualifie rien.
- **Tests** : `tests/test_sortie_http.py` (redirections 301 à 308 et vers `ftp`, schémas refusés, mandataire
  d'environnement, goutte à goutte, réponse géante, autorité TLS inconnue, OIDC et S3 par la sortie commune, surface) ;
  `tests/test_llm_sortie.py`, `tests/test_timestamp.py`, `tests/test_wazuh_context.py`, `tests/test_astreinte.py`,
  `tests/test_virustotal.py` inchangés et verts ; `tests/test_llm_injection.py` avec
  `tests/data/injections_llm.json` (charges dans un nom de compte, une ligne de commande, un User-Agent, un script,
  des logs collés ; réponse hostile servie par `tests/fake_llm.py`).
