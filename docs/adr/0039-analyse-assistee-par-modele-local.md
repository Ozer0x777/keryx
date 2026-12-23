# ADR-0039 : Analyse assistée par un modèle de langage local

- **Statut** : accepté, publié dans la 0.16.0 (22/12/2026 ; implémenté le 18/12/2026). Fonction facultative,
  désactivée par défaut.
- **Contexte** : les analystes lisent chaque ticket et son journal avant de qualifier. Une première lecture par un
  modèle de langage installé sur la machine de l'équipe peut faire gagner du temps, à condition qu'elle reste une
  aide : l'analyste décide, le modèle propose. Keryx n'impose aucun modèle : il parle à un serveur compatible OpenAI
  (`llama-server`, Ollama, vLLM…) choisi par l'exploitant, qui règle le modèle, le contexte et la température et valide
  la qualité sur ses propres tickets. La configuration de l'équipe de développement (Qwen4-35B-A3B en Q4 sur un GPU de 8 Go,
  contexte 16 384, température 1,0) n'est donnée qu'à titre d'exemple expérimental (`docs/analyse-llm.md`). Aucune
  donnée ne quitte la machine.
- **Décision** :
  1. **Une analyse à la fois.** Une table `analyses_llm` sert de file : `en_attente`, `en_cours`, `terminee`,
     `attente_logs`, `erreur`. Un seul travailleur la consomme (commande `keryx travailleur-llm`, ou tâche de fond du processus Keryx si
     `KERYX_LLM_POLL_S` est non nul), avec un verrou en base, par priorité (relance d'un analyste, arrivée automatique, reprise en masse, puis criticité, puis ticket récent).
     Un ticket qui arrive crée une analyse `en_attente`. Une analyse bloquée (`en_cours` au-delà d'un délai
     configurable) repasse en `erreur` sans bloquer la file.
  2. **Travailleur interne, sans accès HTTP.** Le travail est fait par une commande de Keryx (`keryx travailleur-llm`)
     qui lit et écrit directement en base : aucune route, aucun jeton d'API et aucun port nouveau pour le modèle (la clé
     d'API existante ne sert qu'à l'ingestion Wazuh). Les commentaires du modèle ont pour auteur un compte de service
     de rôle `service_llm`, qui ne peut pas ouvrir de session (mot de passe inutilisable, refusé à la connexion et par
     toute route). Le travailleur ne sait faire que : lire un ticket, son journal et ses logs, écrire un commentaire
     interne, déposer une demande de logs. Il ne modifie ni la gravité, ni le statut, ni la qualification, et n'écrit
     jamais un commentaire visible du client. Le cloisonnement par client s'applique : une analyse ne lit que les
     données du client du ticket.
  3. **Résultat.** Le modèle répond en français, dans une structure fixe : résumé, hypothèse, niveau de confiance,
     éléments manquants. La réponse est enregistrée comme un commentaire **interne** (`visible_client = false`),
     marqué comme généré par le modèle (colonne `source` du commentaire : `humain` ou `llm`), avec le nom du modèle
     et la version du prompt. Chaque relance crée une **nouvelle version** d'analyse ; les précédentes restent visibles.
  4. **Demande de logs.** Si les éléments manquent, la réponse comporte une demande structurée (équipement, plage de
     temps, type de log). L'analyse passe en `attente_logs` et la demande s'affiche à l'analyste.
  5. **Ajout de logs et relance.** L'analyste colle ou téléverse du texte de logs dans le ticket (table
     `logs_analyse` : texte brut borné, empreinte SHA-256, auteur ; distincte des pièces jointes, qui sont des preuves
     analysées en binaire). Le bouton « Relancer l'analyse » remet une analyse en file ; les logs ajoutés sont lus à
     cette occasion.
  6. **Évaluation.** Chaque version d'analyse reçoit un pouce haut ou bas d'un analyste (table
     `evaluations_llm` : analyse, analyste, note, commentaire éventuel). Un pouce bas exige un commentaire,
     **visible de tout le SOC** (commentaire interne ordinaire, lié à l'analyse).
  7. **Évaluations réservées aux humains pour l'instant.** Le modèle ne lit pas les évaluations ni leurs commentaires :
     le commentaire de retour porte la source `retour`, le module d'analyse ne transmet au modèle que les commentaires
     de source `humain` écrits par l'équipe (analyste ou manager ; ni sa propre analyse précédente, ni les retours, ni
     les commentaires du client, qui passeraient pour l'avis d'un collègue), et aucun code ne lit `evaluations_llm`.
     Une seule évaluation par analyste et par version, avec au plus un commentaire de retour : un nouvel avis remplace
     le précédent. Un ticket clos n'accepte plus d'évaluation (409), comme pour un commentaire ordinaire.
     Les évaluations sont seulement conservées. Leur usage futur (exemples dans le prompt, jeu d'entraînement) fera
     l'objet d'un nouvel ADR (séparation par client, export, anonymisation).
  8. **Budget de contexte.** Réglable (`llm_contexte_max`, 32 768 par défaut) : prompt système environ 1 000 jetons,
     ticket et alertes environ 8 000, logs environ 4 000 (10 000 au plus), raisonnement et réponse 3 072 au plus,
     marge le reste. Estimation à 2,3 caractères par jeton (mesuré : 2,57 en moyenne, 1,95 au pire sur du JSON
     Windows) et la taille réelle du prompt, renvoyée par le serveur, est conservée. Les alertes envoyées sont la
     plus ancienne et les trois plus récentes, sans les souches « non conservé » ; la copie redondante d'un
     événement Windows (`full_log`, `system.message`) est retirée. Ce qui a été coupé est indiqué au modèle, qui peut
     demander la tranche manquante. Température 0,1 : mêmes données, même réponse. Le budget de raisonnement du
     serveur n'est pas touché : la pertinence passe avant la vitesse.
  8 bis. **Secrets masqués avant l'envoi** : mots de passe de `net user` et `ConvertTo-SecureString`, options
     `-p`/`--password`, jetons, adresses avec identifiants, empreintes NTLM, blocs base64 de plus de 120 caractères
     (remplacés par leur taille et le début de leur empreinte). Les noms de comptes restent. L'alerte conservée n'est
     pas modifiée. **Réponse structurée** : faits (chacun avec le champ qui le porte), hypothèses (avec leur
     vérification), confiance, éléments manquants, demande de logs en liste fermée de journaux ; machine et fenêtre
     de la demande sont fixées par Keryx, pas par le modèle. Termes de qualification interdits (gravité, faux
     positif, légitime…) : s'il en emploie un, le commentaire le signale à l'analyste. **File** : relance d'un analyste,
     puis arrivée automatique, puis reprise en masse ; puis criticité ; puis ticket récent. Serveur injoignable :
     l'analyse reste en file et le travailleur réessaie après une minute. `keryx file-llm` suspend, reprend ou annule
     les analyses en attente.
  8 ter. **Contrôles faits par Keryx, pas par le modèle** (prompt 3.8) : chaque fait doit citer un champ de l'alerte, dont
     la valeur est retrouvée (mot entier) ; un lien, GUID ou empreinte cité doit figurer dans l'alerte désignée ; un « élément
     manquant » présent dans l'alerte est retiré ; une question qui prend le PID du journal pour l'auteur est signalée ; la
     confiance est plafonnée par Keryx selon ces contrôles ; une demande de logs sans objet (Defender, connexion réseau 4624,
     alerte Suricata) est remplacée par un élément manquant ; les caractères d'écritures étrangères glissés par le modèle sont
     retirés, sauf s'ils figurent dans les données transmises. Un bloc « Lecture Keryx » donne au modèle ce que Keryx déduit
     seul (rôle d'une adresse, SID connus, écarts de date, sens d'une connexion Suricata). Les machines d'un client ne servent
     qu'à ce client. Aucune adresse, nom de machine ou information de client n'est écrit dans le code. Une analyse dont la
     préparation ou les contrôles échouent passe en `erreur` : elle ne bloque jamais la file ; un délai dépassé est une erreur
     définitive, un serveur occupé (429, 503…) fait attendre.
  9. **Contenu non fiable.** Le texte du ticket et des logs vient de l'extérieur : il est transmis au modèle comme
     donnée délimitée, jamais comme consigne, et le modèle n'a accès à aucun outil. La sortie est assainie comme tout
     commentaire (`sanitize.py`) avant stockage.
  10. **Traçabilité.** Chaque analyse écrit au journal d'audit : ticket, version, modèle, version du prompt, taille du
      contexte, durée, état, empreinte du texte envoyé. Le texte envoyé au modèle est conservé avec l'analyse, jusqu'à
      l'échéance de la rétention (décision 12). Dans la visionneuse du journal, les détails des entrées
      `analyse_llm.*` et `antivirus.analyse` (nom et empreinte d'une pièce) sont masqués à l'Admin, qui ne voit
      jamais le contenu des tickets.
  11. **Restitution et destruction (PDIS IV.5.2.b et f).** L'archive de restitution est remise au client : elle ne
      contient que ce qu'il voit déjà dans l'API et sur son portail. Ses fichiers sont construits à partir de la
      projection client (`projection.py`, ADR-0027) : mêmes lignes (`visible`), mêmes colonnes (`COLONNES`). S'y
      trouvent la fiche du client (réglages Wazuh réduits à des valeurs témoins), ses tickets, les commentaires, les
      événements et les pièces qui lui sont visibles, les horodatages de ces pièces, les mesures d'endiguement, les
      actions demandées, les éléments relevés, son parc d'agents, les notifications qui lui ont été adressées et les
      personnes nommées dans ces lignes. Deux fichiers s'y ajoutent hors projection : les alertes brutes, qui
      viennent du système du client, et les entrées du journal d'audit qui le concernent, filtrées.
      N'y figurent pas : les colonnes du ticket réservées à l'équipe (bloc PRIS, synthèse et retour d'expérience,
      classification ISI, acquittement, astreinte, escalade), les commentaires internes et ceux de source `llm` et
      `retour`, les événements internes du registre, les pièces non visibles du client et leur contenu, la chaîne de
      possession, les recherches d'empreintes sur VirusTotal, les notifications d'astreinte et d'escalade, les liens
      entre tickets, le registre de crise, les modèles, ni les tables `analyses_llm`, `logs_analyse` et
      `evaluations_llm`. Le contenu d'une pièce visible n'est joint que si le client peut le télécharger (ni
      quarantaine, ni preuve externe, ni pièce restituée ou détruite). Du journal d'audit sont retirées les entrées
      qui recopient un événement interne (`ticket.<action>`), celles de l'analyse automatique (`analyse_llm.*`), des
      recherches VirusTotal (`ticket.virustotal_*`) et de l'astreinte (`astreinte.*`), et celles qui portent sur une
      pièce non visible (téléchargement, lecture de la chaîne de possession, analyse antivirus).
      Ces données sont des écrits de travail de l'équipe, pas des données remises ; elles sont détruites avec le
      client, et toutes sont comptées dans la simulation et au journal d'audit de la destruction, qui ne sont pas
      réduits.
  12. **Rétention.** Le texte envoyé au modèle et les logs collés recopient le contenu des alertes brutes : ils
      suivent la même règle de rétention (PDIS IV.2.2.w). Quand la purge passe sur un ticket clos, `analyses_llm.prompt`
      et `logs_analyse.contenu` sont remplacés par une mention ; la ligne, le nom et l'empreinte restent. Un client
      dont le contexte se conserve toute la prestation n'est pas purgé.
      Le commentaire de l'analyse automatique (source `llm`) n'est pas purgé, alors qu'il cite des valeurs des
      alertes (comptes, adresses, commandes, chemins). C'est un choix : ce commentaire est un travail versé au
      dossier du ticket, comme les commentaires des analystes, qui citent ces mêmes valeurs et ne sont pas purgés
      non plus. Il suit donc la durée de conservation du ticket, pas celle des alertes brutes. Le purger laisserait
      un dossier dont les conclusions des analystes renvoient à une analyse disparue.
  13. **Compte de service non administrable.** Aucune route d'administration ne modifie le compte `service-llm`
      (rôle, clients, nom, activation, mot de passe, second facteur) : refus 409, tracé. L'identifiant est réservé.
      Sans cela, un Admin pourrait en faire un compte d'analyste et publier, sous le nom de l'analyse automatique, un
      commentaire visible du client.
  14. **Volume borné.** Logs ajoutés : 20 dépôts et 2 Mo cumulés par ticket (en plus de la limite par dépôt,
      `KERYX_LLM_LOG_MAX_OCTETS`).
- **Conséquences** :
  - Qualité : un modèle local se trompe (faits mal recopiés, contresens) ; c'est pourquoi le résultat est un commentaire interne
    étiqueté et jamais une action. La mesure se fait par les évaluations des analystes.
  - Exploitation : un serveur de modèle à fournir (URL et nom du modèle en configuration). S'il est occupé ou arrêté,
    l'analyse attend ou passe en `erreur` et peut être relancée. La fonction étant désactivée par défaut, Keryx
    fonctionne sans.
  - Schéma : migration 0038 (`analyses_llm`, `evaluations_llm`, `logs_analyse`, colonne `source` des commentaires).
  - **Retour en 0037 destructeur** : il supprime les trois tables, et aussi les commentaires de source `llm` et
    `retour`. Sans cette suppression, la colonne `source` disparaissant, une remontée en 0038 les marquerait
    `humain` : l'analyse du modèle passerait pour un commentaire d'analyste et repartirait vers le modèle, contre la
    décision 7. Les nombres de lignes supprimées sont écrits au journal de la migration. Sauvegarder avant.
- **Complément du 22/12/2026 (0.16.1) : appel du serveur du modèle.** Un audit de la 0.16.0 a montré que l'appel
  suivait les redirections 301, 302 et 303 en renvoyant la clé d'API à la nouvelle adresse, qu'il pouvait suivre une
  redirection vers `ftp://`, que `KERYX_LLM_URL` n'était contrôlée nulle part et que `KERYX_LLM_DELAI_S` ne bornait
  que chaque lecture. Décisions :
  - l'appel passe par un ouvreur réduit à `http` et `https` : aucune redirection suivie (tout statut 3xx est une
    erreur définitive de l'analyse), ni `ftp`, ni `file`, ni mandataire ; la clé n'est jointe qu'à la requête vers
    l'adresse réglée ;
  - `KERYX_LLM_URL` est contrôlée au démarrage (refus : Keryx ne démarre pas) et à chaque appel : `http` ou `https`,
    sans identifiants, paramètres ni fragment ; boucle locale et adresses privées admises ; adresse publique refusée,
    sauf la dérogation `KERYX_LLM_AUTORISER_PUBLIC`, en `https` seulement, avec avertissement au journal (ADR-0041).
    Un nom d'hôte est jugé sur toutes ses adresses résolues ;
  - `KERYX_LLM_DELAI_S` borne la durée complète de l'appel ; la connexion est bornée à 5 s, la réponse à 4 Mo.

  La phrase du contexte « aucune donnée ne quitte la machine » se lit donc ainsi : le texte du ticket part vers le
  serveur de modèle désigné par l'exploitant, et vers lui seul ; il ne reste sur la machine que si ce serveur y est.
  Limites connues : entre le contrôle de l'adresse et la connexion, le nom d'hôte est résolu une seconde fois (un
  serveur de noms hostile pourrait répondre différemment) ; `http` en clair reste admis vers une adresse privée.
  La première limite est levée par la revue de la 0.19.0 (constat F6, 23/12/2026) : `controler_url` rend les adresses
  qu'il a jugées, et la sortie commune (`sortie_http.requete(adresses=...)`) ne se connecte qu'à elles, sans seconde
  résolution ; le nom réglé reste celui de l'en-tête `Host` et de la vérification du certificat. Tests :
  `tests/test_revue6_entrees.py`.
  Exigences rattachées, lues par extraits et à relire avant inscription dans la matrice : RFC 9110, section 15.4
  (une redirection suivie ne doit pas emporter `Authorization`) ; OWASP ASVS 5.0.0, 1.3.6 (requêtes forgées côté
  serveur) et 12.3.1 (protocole chiffré pour les connexions sortantes) ; PDIS IV.3.8.e, d'après
  `docs/deploiement-docker.md`. Tests : `tests/test_llm_sortie.py` contre `tests/fake_llm.py`.
- **Complément du 23/12/2026 (0.17.0) : injection de prompt.** La décision 9 (« donnée délimitée, jamais consigne »)
  est précisée par l'ADR-0042, décisions 7 à 11 : blocs encadrés par un jeton aléatoire tiré pour chaque requête,
  marqueurs de dialogue rendus inertes, détecteur de consignes, texte injecté jamais compté parmi les faits
  retrouvés, réponse du modèle lue comme une donnée non fiable. Le prompt passe en version 4.0 ; la décision 8 ter se
  lit avec le nouveau libellé du commentaire (« valeurs retrouvées dans l'alerte »). L'appel du serveur du modèle passe
  par la sortie HTTP commune (`keryx/sortie_http.py`), sans changement de comportement.
- **Complément du 23/12/2026 (0.18.0) : réseau Docker dédié au modèle.** Le kit déclare le réseau interne
  `keryx-modele`, où se trouve le service `worker` seul (ADR-0043). L'exploitant y rattache son serveur de modèle
  conteneurisé depuis son propre projet Compose (réseau `external`, nom fixe réglable par `KERYX_MODELE_RESEAU`) et
  règle `KERYX_LLM_URL` sur le nom du service. Le worker joint alors le modèle sans que la sortie de Keryx soit
  ouverte, le serveur du modèle n'a aucune route vers l'extérieur, et l'API exposée à l'équipe ne le joint pas (ADR-0041,
  décisions 3 et 5). Le kit ne fournit pas d'image de serveur de modèle : le choix du serveur et du modèle reste à
  l'exploitant, comme le reste de cette fonction. Les autres façons de joindre le modèle (passerelle du réseau de
  sortie, autre machine du réseau privé) restent possibles. Test : `tests/test_taches.py` (fichiers du kit).
- **Exigences** : à vérifier. Aucune exigence précise de PDIS, PRIS ou ISO/IEC 27035 n'est citée avant lecture du
  texte (règle 1 du projet) ; elles seront ajoutées ici et dans `docs/matrice-tracabilite.md` avant fusion. Respect de
  la règle 5 : le modèle ne déduit ni technique MITRE ATT&CK, ni gravité, ni verdict qui s'appliquerait sans validation
  de l'analyste.
- **Tests** (prévus) : `tests/test_analyse_llm.py` contre un faux serveur de modèle (file à une analyse à la fois,
  reprise après erreur, demande de logs, relance avec logs ajoutés, versions, commentaire interne seul, assainissement) ;
  cloisonnement par client et refus de toute écriture hors commentaire interne pour le compte de service ; pouce bas
  sans commentaire refusé ; ni les retours ni l'analyse précédente dans le prompt d'une relance ; essais réels sur
  le modèle local, hors CI.
