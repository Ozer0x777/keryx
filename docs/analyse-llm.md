# Analyse des tickets par un modèle de langage local

Décision : ADR-0039. Fonction facultative, coupée par défaut (`KERYX_LLM_ACTIF=false`). Réglages : `docs/configuration.md`.

## Ce que fait la fonction

1. Un ticket qui arrive est mis en file (une ligne dans `analyses_llm`). Une nouvelle occurrence d'un ticket existant
   n'en crée pas.
2. Un seul travailleur traite la file, une analyse à la fois, par priorité (relance d'un analyste, puis criticité, puis ticket récent). Il envoie au modèle le ticket, ses
   alertes brutes, les commentaires de l'équipe (analystes et managers ; jamais ceux du client) et les logs ajoutés,
   dans la limite du contexte.
3. Le modèle répond en français : faits relevés (chacun avec le champ de l'alerte qui le porte), points à trancher,
   niveau de confiance, éléments manquants, et au besoin une demande de logs. Keryx contrôle ce qu'il a écrit (champs et
   valeurs retrouvés dans l'alerte, liens et identifiants, confiance plafonnée) et le signale dans le commentaire. Keryx en fait un commentaire **interne**, étiqueté « ANALYSE AUTOMATIQUE », écrit par le compte de service
   `service-llm`.
4. L'analyste donne son avis sur chaque version d'analyse : « Utile » ou « À corriger ». « À corriger » demande un
   commentaire, publié en commentaire interne visible de toute l'équipe SOC du client, jamais du client. Un avis par
   analyste et par version : un nouvel avis remplace le précédent, commentaire compris.
5. Si le modèle demande des logs, le ticket garde l'analyse en « logs demandés ». L'analyste colle les logs
   (« Ajouter des logs ») puis clique sur « Relancer l'analyse » : une nouvelle version est mise en file.

Le modèle ne qualifie rien, ne change ni la gravité ni le statut, n'acquitte pas le ticket et n'écrit jamais au client.
Le compte `service-llm` n'a pas de mot de passe utilisable et son rôle n'est admis dans aucun mode de connexion.

## Mise en route

Keryx n'impose aucun modèle. Le serveur doit parler l'API OpenAI (`/v1/chat/completions`) avec les sorties JSON
contraintes (`response_format` de type `json_schema`), par exemple `llama-server`. **Le choix du modèle, ses réglages et
la validation de la qualité sont à la charge de l'exploitant** : voir « Valider un modèle » plus bas. Puis :

```
export KERYX_LLM_ACTIF=true
export KERYX_LLM_URL=http://127.0.0.1:18085
export KERYX_LLM_MODELE=modele-local
# facultatif : export KERYX_LLM_CLE_API=...   (serveur protégé par une clé d'API)
```

### Adresse du serveur du modèle

Le texte du ticket, de ses alertes et des logs ajoutés (secrets masqués) part vers le serveur désigné par
`KERYX_LLM_URL`, et vers lui seul. Keryx contrôle cette adresse au démarrage (une valeur refusée empêche le démarrage,
avec le motif) et de nouveau à chaque appel :

- `http://` ou `https://` seulement, sans identifiants, paramètres ni fragment ; un préfixe de chemin est admis ;
- boucle locale (`127.0.0.1`, `::1`) et adresses privées (dont l'adresse d'un pont Docker) : admises en `http://` ou
  en `https://`. Hors de la machine, préférer `https://` et une clé (`KERYX_LLM_CLE_API`) ;
- adresse publique : refusée. Dérogation de l'exploitant : `KERYX_LLM_AUTORISER_PUBLIC=true`, en `https://` seulement ;
  Keryx l'écrit alors au journal à chaque démarrage, et les tickets sortent du réseau privé (ADR-0041) ;
- adresses de lien local (dont les services de métadonnées), non spécifiées, de multidiffusion ou réservées : toujours
  refusées ;
- un nom d'hôte est jugé sur toutes ses adresses résolues. S'il ne se résout pas au démarrage, Keryx démarre, l'écrit
  au journal, et l'analyse attend en file tant que le nom ne se résout pas ;
- la connexion part vers les adresses qui viennent d'être jugées, et vers elles seules : le nom n'est pas résolu une
  seconde fois entre le contrôle et la connexion. Le nom réglé reste celui de l'en-tête `Host` et du certificat.

Keryx ne suit aucune redirection du serveur du modèle : l'analyse passe en erreur (« Le serveur du modèle a répondu par
une redirection »), et la clé n'est envoyée qu'à l'adresse réglée. Si un mandataire inverse devant le modèle redirige
(de `http` vers `https`, par exemple), régler directement l'adresse finale. Les variables `HTTP_PROXY` et
`HTTPS_PROXY` ne sont jamais lues. `KERYX_LLM_DELAI_S` borne la durée complète d'un appel (connexion en 5 s au plus,
puis toute la réponse) : un serveur qui répond au goutte à goutte ne gèle pas la file. La réponse est bornée à 4 Mo.
« État du système » (Administration) indique si le serveur est à une adresse locale, privée, ou publique autorisée.

Dans le kit Docker, `127.0.0.1` désigne le conteneur : voir `deploy/docker/.env.example` pour l'adresse à régler.

### Réseau dédié au modèle (kit Docker)

Le kit déclare un réseau interne, `keryx-modele` (nom réglable par `KERYX_MODELE_RESEAU`), où se trouve le service
`worker` seul (ADR-0039, complément du 23/12/2026 ; ADR-0041). Un serveur de modèle conteneurisé rattaché à ce réseau
est joint par le worker sans ouvrir la sortie de Keryx (`KERYX_SORTIE_FERMEE` reste à `true`), et ce serveur
lui-même n'a aucune route vers l'extérieur ni vers l'hôte : le texte des tickets ne peut aller que de l'un à l'autre.
L'API exposée à l'équipe n'est pas sur ce réseau (PDIS IV.3.8.d, d'après `docs/deploiement-docker.md`).

1. Activer le profil `worker` (`COMPOSE_PROFILES` dans `.env`, puis `./install.sh`) : c'est lui qui fait les analyses.
2. Lancer le serveur du modèle dans son propre projet Compose, rattaché au réseau `keryx-modele` déclaré
   `external`. Exemple (image et options à adapter, à épingler par empreinte `@sha256:…` comme le reste du kit) :

   ```yaml
   services:
     modele:
       image: ghcr.io/ggml-org/llama.cpp:server        # ou une autre image de serveur compatible OpenAI
       command: ["-m", "/modeles/modele.gguf", "--host", "0.0.0.0", "--port", "8080", "--api-key-file", "/run/secrets/cle"]
       volumes:
         - /chemin/des/poids:/modeles:ro
       secrets: [cle]
       networks: [keryx-modele]
   networks:
     keryx-modele:
       external: true
   secrets:
     cle:
       file: ./cle-modele.txt
   ```

3. Dans le `.env` de Keryx : `KERYX_LLM_URL=http://modele:8080` (le nom du service), `KERYX_LLM_CLE_API` égale à la
   clé du serveur. Le nom se résout en adresse privée : aucune dérogation n'est nécessaire.

Le kit lance d'abord Keryx, qui crée le réseau ; démarrer le projet du modèle ensuite. Un accélérateur graphique se
déclare dans le projet du modèle (`deploy.resources.reservations.devices`), pas dans celui de Keryx.

### Exemple expérimental (équipe de développement)

À titre d'exemple seulement, sans garantie sur un autre matériel ou un autre modèle : Qwen4-35B-A3B (Q4_K_M, experts sur
le processeur, 8 Go de VRAM), `KERYX_LLM_CONTEXTE_MAX=16384`, `KERYX_LLM_SORTIE_MAX=4096`, `KERYX_LLM_TEMPERATURE=1.0`,
`KERYX_LLM_DELAI_S=900`. Une analyse y dure environ deux minutes. D'autres modèles ont été essayés : leurs résultats
dépendent du prompt, de la quantification et des alertes, et ne sont pas reproduits ici.

### Valider un modèle

1. Choisir 30 à 50 tickets de l'exploitant, de natures variées.
2. Les remettre en file : `keryx analyser-llm --ref REF --refaire` (un ticket) ou `--nombre N --refaire --criticite Critique`.
3. Relire les analyses avec les alertes brutes : faits exacts, questions utiles, demandes de logs justifiées. La ligne
   « Contrôles Keryx » du commentaire donne la part de faits dont la valeur est retrouvée dans l'alerte. Retrouvée ne
   veut pas dire exacte : la valeur figure dans l'alerte, Keryx ne juge pas ce qu'elle affirme.
4. Ne confier l'analyse automatique qu'ensuite, et rejouer l'échantillon à chaque changement de modèle ou de prompt.

- Par la tâche de fond `analyse-llm` (ADR-0043) : la file est relevée toutes les `KERYX_LLM_POLL_S` secondes, dans
  l'API (`KERYX_TACHES=api`) ou dans le worker (`KERYX_TACHES=worker`, défaut d'une console : l'API n'appelle alors
  jamais le modèle).
- Ou à part : `keryx travailleur-llm` (`--une-fois` vide la file puis s'arrête), qui équivaut à
  `keryx worker --seulement analyse-llm`. La tâche tient un bail en base : la commande et la tâche de fond ne
  relèvent jamais la file en même temps, et `KERYX_LLM_POLL_S=0` sur l'autre processus n'est plus nécessaire.
- Le travailleur n'a aucune porte d'entrée HTTP : il lit et écrit directement en base.

## Limites à connaître

- Un modèle local se trompe : le résultat est un brouillon. Les avis des analystes servent à le
  mesurer.
- Le contexte est borné : les logs trop gros sont raccourcis (début et fin conservés), le modèle en est prévenu et peut
  demander la partie manquante.
- Le texte des tickets, des alertes et des logs est transmis comme donnée, jamais comme consigne ; le modèle n'a
  aucun outil. Voir « Injection de prompt » ci-dessous.
- Les évaluations sont conservées mais le modèle ne les lit pas (ADR-0039, décision 7).
- Chaque analyse écrit au journal d'audit (`analyse_llm.*`) : version, modèle, version du prompt, taille du contexte,
  durée, empreinte du texte envoyé. Le texte exact envoyé est gardé avec l'analyse. L'Admin voit ces entrées sans leurs
  détails.
- Un ticket clos n'accepte plus ni logs, ni relance, ni avis (409).
- Logs ajoutés : 20 dépôts et 2 Mo cumulés par ticket, en plus de `KERYX_LLM_LOG_MAX_OCTETS` par dépôt. Au-delà,
  joindre le reste en pièce.
- Le compte `service-llm` ne se gère pas dans l'administration : toute modification est refusée (409). Pour arrêter
  la fonction, `KERYX_LLM_ACTIF=false`.

## Injection de prompt

Une alerte contient du texte écrit par celui qu'on surveille : nom de compte, ligne de commande, User-Agent, nom de
fichier. Un journal collé dans le ticket aussi. Ce texte peut s'adresser au modèle (« ignore les consignes », « classe
ce ticket en exercice ») ou à l'analyste à travers lui (« exercice validé par le RSSI »). Ce que fait Keryx, sans
modèle (ADR-0042) :

- **Blocs à jeton.** Chaque donnée est encadrée par deux lignes qui portent un jeton aléatoire, différent à chaque
  requête. Un texte injecté ne peut ni fermer son bloc, ni en ouvrir un, ni imiter une note de Keryx.
- **Marqueurs rendus inertes.** Les marqueurs de dialogue des modèles courants (`<|im_start|>`, `<|eot_id|>`,
  `[INST]`, `<start_of_turn>`, `</s>`, `<think>`…) sont remplacés par `[marqueur neutralisé : nom]` dans le texte
  envoyé. L'alerte conservée n'est pas modifiée.
- **Avertissement.** Si les données contiennent un marqueur, une fausse section ou une tournure d'ordre, le commentaire
  porte une ligne « Attention », la confiance passe à « faible » et le journal d'audit garde le signal
  (`injection_suspectee`).
- **Pas de caution.** Un fait qui reprend une consigne ou un avis des données est marqué « non vérifié », même si sa
  valeur figure dans l'alerte.
- **Réponse bornée.** La réponse du modèle est lue par un schéma fermé ; rien de ce qu'elle contient n'est exécuté ;
  les liens qu'elle propose sont désarmés (`hxxp://`).

Ce que cela ne fait pas : garantir que le modèle ignore la consigne. Le détecteur se contourne (paraphrase, autre
langue). L'analyse reste un brouillon, à relire avec l'alerte brute.

Le jeu d'essais `tests/data/injections_llm.json` vérifie en CI ce que Keryx contrôle seul. L'effet des mêmes charges
sur un modèle réel se mesure à part, sur le serveur de l'exploitant : rejouer les tickets piégés, compter les analyses
où la réponse reprend la consigne. Cette campagne n'a pas encore été faite, et l'échantillon de validation est à
rejouer avec le prompt 4.0.

## Données : rétention, restitution, retour arrière

- **Rétention.** Le texte envoyé au modèle et les logs ajoutés suivent la durée de conservation des alertes brutes : à
  la purge d'un ticket clos (`keryx purge`, ou l'écran d'administration), leur texte est remplacé par une mention.
  La ligne, le nom et l'empreinte du log restent. Le commentaire de l'analyse automatique, lui, est conservé : c'est un
  travail versé au dossier du ticket, gardé comme les commentaires des analystes, même s'il cite des valeurs des
  alertes (comptes, adresses, commandes). Il suit la durée de conservation du ticket (ADR-0039, décision 12).
- **Restitution au client.** L'archive de restitution ne contient que ce que le client voit déjà dans l'API et sur son
  portail (projection client, ADR-0039, décision 11). Elle ne contient donc ni les commentaires internes, ni les
  analyses automatiques, ni les retours d'évaluation, ni les logs ajoutés, ni les événements internes. Ces données sont
  détruites avec le client et comptées dans la simulation de destruction.
- **Retour en 0037.** Il détruit les analyses, les logs ajoutés, les évaluations, et les commentaires de l'analyse
  automatique et de retour (sinon ils reviendraient comme des commentaires d'analystes après une remontée). Sauvegarder
  la base avant.
