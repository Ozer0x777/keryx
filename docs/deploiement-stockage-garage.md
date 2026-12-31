# Stockage des pièces : déploiement de Garage (auto-hébergé, UE)

*Choix retenu pour la production. Garage est un stockage objet libre compatible S3, développé par l'association française Deuxfleurs. Testé avec Garage 1.0.1 (signatures AWS v4 vérifiées par le serveur) ; perte d'un nœud essayée le 31/12/2026 avec trois nœuds Garage 1.3.1 en conteneurs, sur une seule machine.*

## Principe
Keryx chiffre chaque pièce (AES-256-GCM, clé dérivée de `KERYX_SECRET_KEY`) **avant** de l'envoyer : Garage ne voit jamais le contenu. Le chemin de l'objet est lié aux données authentifiées, donc un objet déplacé ou altéré ne se déchiffre pas. **Sans `KERYX_SECRET_KEY`, les pièces sont définitivement illisibles.**

## Installation (un nœud d'essai, puis production)
1. Installer le binaire Garage (voir garagehq.deuxfleurs.fr), créer l'utilisateur système, les dossiers `meta` et `data` sur des volumes sauvegardés.
2. Copier `deploy/garage/garage.toml.example` vers `/etc/garage.toml`, remplacer les deux secrets (`openssl rand -hex 32` et `openssl rand -base64 32`), lancer le service (`garage -c /etc/garage.toml server`, sous systemd).
3. Initialiser : `GARAGE_CONF=/etc/garage.toml ZONE=site1 CAPACITY=500G deploy/garage/init.sh keryx-pieces`. Le script règle la disposition du cluster, crée le bucket et une clé d'accès **dédiée à Keryx**, puis affiche les variables à placer dans l'environnement de Keryx.
4. Exposer l'API S3 (port 3900) **en HTTPS** derrière votre proxy TLS ; Keryx refuse une adresse en HTTP (sauf essai local avec `KERYX_S3_ALLOW_HTTP`).
5. Vérifier : Administration > État du système affiche « stockage objet : joignable » ; déposer une pièce, la télécharger.

## Production
- **Au moins 3 nœuds sur 3 sites**, `replication_factor = 3` : perdre un nœud ne perd aucune pièce. Un seul nœud n'est qu'un essai.
- Ne jamais exposer le port d'administration (3903) ni le port RPC (3901) hors du réseau interne.
- Sauvegardes : `keryx backup` ne contient plus les pièces dans ce mode ; sauvegarder les volumes de Garage (ou répliquer vers un second cluster). Une restauration doit être répétée régulièrement.
- Rotation de la clé d'accès : `garage key create` puis `garage bucket allow` pour la nouvelle, changer `KERYX_S3_ACCESS_KEY` / `_SECRET_KEY`, redémarrer Keryx, supprimer l'ancienne.

## Trois nœuds : suivre ceux qui vivent
Donner à Keryx l'adresse de **chaque** nœud, séparées par des virgules. La première qui répond sert ; aucun répartiteur à ajouter :

```
KERYX_S3_ENDPOINT=https://g1.exemple.fr,https://g2.exemple.fr,https://g3.exemple.fr
```

Chaque adresse est en HTTPS, avec son certificat. Une seule grappe : même bucket, même clé d'accès.

Raccorder les nœuds, avec le même `rpc_secret` et `replication_factor = 3` partout (le port RPC 3901 doit être ouvert entre eux, et
fermé à tous les autres) :
1. sur les nœuds 2 et 3 : `garage node id -q` ; sur le nœud 1 : `garage node connect <identifiant>` pour chacun ;
2. `garage layout assign -z <site> -c <capacité> <nœud>` pour les trois, un site chacun, puis `garage layout apply --version 1` ;
3. bucket et clé : `garage bucket create`, `garage key create`, `garage bucket allow`, une seule fois. `init.sh` ne sert que pour un
   nœud seul.

| Essai | Résultat |
|---|---|
| Un nœud tué, première lecture | Réussie en 20 s : un nœud encore vivant attendait le nœud mort, Keryx est passé au suivant |
| Lectures et écritures suivantes | Immédiates |
| Deux nœuds perdus sur trois | Refus : Garage demande deux nœuds sur trois. Rien n'est perdu, tout revient avec le deuxième nœud |

## Migrer des pièces déjà déposées sur disque
1. Configurer `KERYX_STORAGE=s3` et `KERYX_S3_*` dans l'environnement.
2. `keryx migrate-attachments --dry-run` (simulation), puis `keryx migrate-attachments` : chaque pièce est copiée, relue et comparée au fichier d'origine. La commande est rejouable et **ne supprime rien** : garder le dossier d'origine jusqu'à validation (téléchargement de quelques pièces, restauration d'essai).
3. Les pièces mises en quarantaine sont migrées telles quelles (archive chiffrée). Les pièces restituées, dont le contenu est encore conservé, sont migrées aussi (leur destruction devra le retrouver dans le stockage objet).
4. Lire le bilan : « copiée(s) », « déjà migrée(s) » (absente du disque, **présente** dans le stockage objet), « manquante(s) » (ni sur le disque, ni dans le stockage objet : contenu perdu, listé sur la sortie d'erreur) et « en échec ». Le code de sortie est différent de 0 dès qu'une pièce est manquante ou en échec. Chaque exécution est inscrite au journal d'audit (`attachments.migrate`).
