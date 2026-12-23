# ADR-0037 : Synchronisation de la console vers les portails des clients

- **Statut** : accepté (30/11/2026). Met en œuvre les étapes 6, 7 et 8 du découpage de
  `docs/conception/portail-par-client.md` (ADR-0027, décisions 1 à 3, 5, 6 et 8).
- **Contexte** : en mode `console` et `portail` (ADR-0027, étape 5), le portail d'un client est une autre instance
  de Keryx, dans la zone d'échange, avec sa propre base. Il ne doit détenir que la projection de son client
  (`keryx/projection.py`). Tous les flux partent de la zone d'analyse (PDIS IV.3.8.d), entre machines authentifiées
  mutuellement (IV.3.8.c, IV.3.13.c).

## Décision

1. **Transport.** Une interface HTTP distincte sur chaque portail (`/sync/v1/…`), servie sur son propre port
   (`KERYX_SYNC_PORT`, 8443), en TLS 1.3 mutuel seulement (`keryx portail-serve`). Une autorité interne dédiée
   (`keryx pki init`) signe :
   - le certificat de la console, avec l'usage étendu « authentification client » seulement ;
   - un certificat par portail, avec l'usage étendu « authentification serveur » seulement, nommé
     `<clé>.portail.keryx`.

   OpenSSL contrôle l'usage étendu à chaque connexion. Le certificat d'un portail ne peut donc pas se présenter comme
   la console auprès d'un autre portail. La console vérifie que le nom du certificat porte la clé du client attendu :
   si elle se trompait d'adresse, le portail ACME ne répondrait jamais à la place de DELTA. Le portail refuse aussi,
   dans l'application, tout objet d'un autre client.
2. **Cycle.** La console prend toujours l'initiative. Elle enchaîne, dans cet ordre :
   1. elle vient chercher les saisies du client ;
   2. elle les rejoue chez elle ;
   3. elle pousse ce qui a changé, avec l'accusé de traitement des saisies ;
   4. elle rapatrie le journal d'audit du portail.

   Un changement de la projection d'un client déclenche un cycle aussitôt. La file d'envoi est tenue dans la
   transaction du changement : rien n'est perdu si la console s'arrête. Sans changement, un cycle a lieu au plus tard
   toutes les `KERYX_SYNC_INTERVAL_S` secondes (15 par défaut, de 5 à 300), et une comparaison complète toutes les
   heures.
3. **Versions par objet.** Chaque objet envoyé porte un numéro de version, propre au portail et à l'objet. Le portail
   ignore une version égale ou inférieure à celle qu'il a déjà : un message rejoué ou en retard ne fait jamais revenir
   un ticket en arrière. La console n'envoie un objet que si son empreinte a changé. Elle retire du portail ce qui
   sort de la projection : un commentaire rendu interne, une pièce masquée ou détruite.
4. **Saisies du client.** Le client voit sa saisie tout de suite dans la base du portail. Elle est aussi inscrite
   dans une file, avec la liste des objets provisoires qu'elle a créés. La console la rejoue par la route de l'API
   qui l'aurait traitée en tout-en-un, au nom du compte du client. Elle applique donc les mêmes contrôles, le même
   assainissement, le même antivirus, et produit les mêmes entrées au registre et à l'audit. Elle prévient aussi
   l'équipe comme en tout-en-un.

   À l'accusé, le portail remplace ses objets provisoires par ceux de la console. Tant qu'une saisie attend, le
   portail ne remplace pas les objets du ticket qu'elle touche. Une saisie refusée (par exemple sur un ticket clos
   entre-temps) disparaît du portail, et le registre du ticket indique le motif au client.
5. **Fichiers** (IV.3.13.a ; guide ANSSI-PA-022 v3.0, R57 et R58). Une pièce est analysée par l'antivirus aux deux
   bouts, et contrôlée par son empreinte SHA-256 à l'arrivée. Une pièce isolée (quarantaine, non analysable) voyage
   dans son archive chiffrée.

   Un fichier déposé par le client est supprimé du portail dès que la console l'a inscrit au registre. Le portail
   garde la ligne du registre, sans le contenu. Une image insérée dans un commentaire revient sur le portail avec le
   commentaire, et son adresse est corrigée.
6. **Comptes des clients** (décision 2 de l'ADR-0027). La console crée, désactive et réactive les comptes, sans
   aucun secret. Chaque activation délivrée par l'Admin augmente la génération d'activation du compte. Le portail
   efface alors les secrets qu'il détient. Le code d'activation, remis hors bande, sert de mot de passe temporaire ;
   le client choisit son mot de passe et son second facteur sur le portail seulement.
7. **Notifications** (décision 1 de l'ADR-0027). Une notification au client attend l'accusé de réception du portail
   pour le ticket. Si cet accusé n'arrive pas dans les 2 minutes, elle part quand même, avec la mention « portail en
   retard ». Le lien renvoie vers l'adresse du portail du client. Seule la console envoie (IV.3.12).
8. **Journal d'audit et indicateurs** (IV.3.9.c, IV.5.1.e, g). Le journal du portail est copié dans la console. La
   console vérifie son chaînage et son sceau avec la clé de scellement du portail (`keryx portail cle-audit`), qui
   reste dans la zone d'analyse. Une rupture arrête la copie et reste signalée à l'Admin jusqu'à examen.

   La console tire de cette copie les connexions réussies et échouées par mois. La disponibilité du portail est la
   part des cycles réussis, heure par heure. Les comptes créés et désactivés par mois viennent de la console.

## Options écartées

- Une réplication de base de données : elle copierait des colonnes internes et ouvrirait un flux de la base vers la
  zone exposée.
- Un portail qui interroge la console : c'est un flux entrant dans la zone d'analyse (IV.3.8.d).
- Un secret partagé ou un jeton à la place du TLS mutuel : ce n'est pas l'authentification mutuelle des machines
  qu'exige IV.3.13.c.
- Rejouer les saisies objet par objet : il faudrait recopier les contrôles et les effets des routes, que le rejeu
  par la route réutilise.

## Conséquences

- Chaque portail a une base, un certificat et une clé de scellement à exploiter. L'autorité de synchronisation reste
  hors ligne après l'émission des certificats.
- Un délai de quelques secondes sépare une réponse du SOC de son affichage sur le portail. Le client ne télécharge
  plus, depuis son portail, un fichier qu'il a lui-même déposé une fois celui-ci transmis.
- La destruction d'un client (IV.5.2.f) retire aussi le suivi de son portail dans la console. La machine du portail
  se détruit à part.
- Le mode tout-en-un ne change pas. Le kit de déploiement par machine virtuelle relève de l'étape 9 (ADR-0027).

## Complément du 01/12/2026 : reprise d'un portail réinstallé

La console note, objet par objet, la version qu'elle a envoyée. Un portail réinstallé sur une base neuve restait donc
vide : la comparaison complète ne renvoie que ce qui a changé, et une seconde déclaration du même client est
refusée. Décision :

- « Réinitialiser » (Administration > Portails, `POST /api/v1/admin/portails/{clé}/reinitialiser`, ou
  `keryx reinitialiser-portail`), réservé à l'Admin, la clé du client répétée pour confirmer : la console oublie les
  empreintes de ce qu'elle a envoyé à ce client et lance un cycle complet, qui renvoie toute la projection, contenu
  des pièces compris. Les numéros de version sont gardés : chaque objet repart avec un numéro supérieur, qu'un portail
  encore en place accepte aussi (correctif du 03/12/2026 : effacés, ils faisaient ignorer tout envoi à un portail en
  place, désactivation d'un compte comprise). L'action est inscrite au journal d'audit de la console.
- Un numéro d'installation (`portails.generation`, migration 0037) sépare les journaux copiés : celui de l'ancienne
  installation reste dans la console (preuve, IV.3.9.c), celui de la nouvelle repart de la première entrée et se
  vérifie avec la clé de scellement donnée lors de la réinitialisation.
- Les comptes du client sont rendus à l'Admin pour réactivation : leurs secrets n'existaient que sur l'ancien portail
  (IV.3.13.c). Leurs codes d'activation en cours sont effacés dans la console (correctif du 03/12/2026) : un code
  déjà utilisé n'était effacé que sur l'ancien portail et serait redevenu valable sur le nouveau.

## Complément du 23/12/2026 : rejeu idempotent des saisies (ADR-0041, version 0.17.0)

L'audit de la 0.16.0 a montré qu'une saisie du client pouvait être rejouée deux fois : le portail la présente tant
qu'il n'a pas reçu son accusé, et la console ne gardait aucune trace de l'identifiant d'une saisie déjà rejouée. Un
accusé perdu (délai dépassé, coupure, console arrêtée entre le rejeu et la poussée) ou deux cycles croisés donnaient
un commentaire ou une pièce en double, ou un refus affiché au client pour un changement d'état déjà appliqué.

- La console inscrit chaque saisie rejouée dans la table `saisies_rejouees` (migration 0040) : clé primaire formée
  du client et de l'identifiant de la saisie, réponse rendue (appliquée, ou refusée avec son motif), pièce créée.
- La ligne est écrite dans la transaction du rejeu, avant l'appel de la route rejouée : la saisie et sa marque sont
  validées ensemble ou pas du tout.
- Une saisie déjà inscrite n'est pas rejouée : la console rend l'accusé d'origine. Si deux cycles se croisent, la clé
  unique refuse la seconde inscription, le second rejeu est annulé et la réponse du premier est rendue.
- La pièce créée par le rejeu d'un dépôt est gardée avec la marque : un commentaire rejoué plus tard garde le lien
  vers l'image, même si le dépôt a été rejoué dans un cycle précédent.
- Les notifications retenues pour le portail sont libérées par une mise à jour conditionnelle : deux cycles croisés
  ne les libèrent pas deux fois.

Exigences : PDIS IV.2.3.l, IV.3.8.d ; OWASP ASVS 5.0.0 2.3.3, 15.4.2. Tests : `tests/test_portail_rejeu.py`.

## Complément du 23/12/2026 : suites de la revue de la 0.19.0

La revue de la 0.19.0 a relevé sept défauts de la synchronisation. Décisions :

- **Objet ignoré par le portail.** Le portail ignore une version égale ou inférieure à la sienne. La console tenait
  un objet ignoré pour appliqué et notait son empreinte : après une réponse perdue, le changement suivant du même
  objet (désactivation d'un compte, par exemple) n'arrivait jamais, même à la comparaison complète. Un objet ignoré
  n'est plus noté comme envoyé : la console retient seulement que le numéro est pris et renvoie l'objet dans le même
  cycle avec un numéro supérieur, deux fois au plus. Le portail rend, pour chaque objet ignoré, le numéro qu'il
  détient (champ `versions` de la réponse de `/sync/v1/objets`) : la console repart de ce numéro. Sans ce champ
  (portail d'une version antérieure), elle avance d'un numéro par reprise. Si l'objet reste ignoré, le cycle suivant
  est une comparaison complète. Le champ est un ajout : une console antérieure l'ignore.
- **Un portail ne peut pas arrêter les autres.** Toute erreur de l'échange avec un portail, y compris une réponse
  JSON de forme inattendue ou une valeur que la base refuse, est notée sur ce portail. Le cycle traite ensuite les
  autres portails, libère les notifications retenues depuis plus de deux minutes et nettoie la file. La forme des
  saisies rendues par le portail est contrôlée avant tout rejeu.
- **File d'envoi sous PostgreSQL.** Les numéros de la file sont attribués à l'écriture, les transactions se valident
  dans un autre ordre : une ligne pouvait apparaître sous le curseur d'un portail et attendre la comparaison horaire.
  Chaque cycle relit aussi les lignes de moins de cinq minutes, quel que soit leur numéro (l'empreinte évite tout
  renvoi), et le ménage de la file garde ces lignes. Un verrou pris à chaque écriture a été écarté : il aurait
  sérialisé toutes les écritures de la console et pouvait s'interbloquer avec le verrou du journal d'audit.
- **Panne de la console pendant le rejeu.** Une réponse 5xx ou 429 de la route rejouée n'est plus un refus : la
  saisie reste en attente, sans marque dans `saisies_rejouees`, et les saisies suivantes du portail attendent leur
  tour. Passé 24 heures de pannes, le refus est définitif. Le premier échec est gardé en mémoire du processus : un
  redémarrage prolonge les essais, il ne les écourte pas. Aucune migration.
- **Bornes de ce que le portail fait lire.** Le contenu d'une pièce est lu en flux, borné à la taille maximale d'une
  pièce plus un mégaoctet ; l'archive chiffrée d'un dépôt isolé n'est décompressée que si la taille qu'elle annonce
  tient dans cette limite, et la lecture est bornée. Au-delà, la saisie est refusée. Une archive que la console ne
  sait pas ouvrir (mot de passe de quarantaine différent) n'est pas un refus : l'erreur est notée sur le portail.
- **Charge d'une saisie.** Appelée comme une fonction, la route de dépôt ne contrôlait pas les bornes de ses champs
  de formulaire. Le rejeu les applique, à partir de la déclaration de la route ; une charge mal formée est un refus
  (422), elle ne bloque plus la file du portail.
- **Sortie réseau du conteneur d'un portail.** Le réseau Docker qui publiait le port 8443 n'était pas interne et
  laissait une route de sortie au conteneur de Keryx, machine la plus exposée du dispositif. Le conteneur `keryx`
  d'un portail n'est plus que sur des réseaux internes. Le port est publié par un relais TCP, `relais-synchro`,
  seul sur le réseau non interne : même image, module `keryx/relais.py` (asyncio, bibliothèque standard, aucune
  dépendance de l'application chargée), qui ne joint que `keryx:8443` et seulement au premier octet reçu. Il ne
  termine pas le TLS : l'authentification mutuelle reste de bout en bout, et le relais ne détient ni clé ni donnée.
  Écartés : une règle de pare-feu sur l'hôte (hors du kit, à rejouer quand le réseau est recréé), une image de
  relais tierce (une dépendance de plus à suivre), le relais par Caddy (pas de module TCP dans l'image du kit).
  Conséquence acceptée : Keryx voit l'adresse du relais, plus celle de la console ; il n'en fait aucun usage, la
  console étant authentifiée par son certificat.

Exigences : PDIS IV.2.3.a, l ; IV.3.8.d, g ; IV.3.10 ; IV.3.13.b, c ; OWASP ASVS 5.0.0 5.2, 15.4, 16.5.
Tests : `tests/test_revue6_synchro.py`. Essai du kit du portail avec Docker : `docs/deploiement-portail.md`, section 4.

## Exigences

PDIS v2.0, lu en entier : IV.3.8.c, d, g ; IV.3.9.c, d ; IV.3.12 ; IV.3.13.a, b, c, e ; IV.2.3.g, l ; IV.5.1.e, g ;
IV.5.2.f. Guide ANSSI-PA-022 v3.0, chapitre 11 : R54 à R58. RFC 8446 et RFC 9325 (TLS 1.3).
