# Plusieurs instances de Keryx

Deux machines servent la même console en même temps : si l'une tombe, l'autre continue. À réserver à une équipe qui a déjà une base
redondante. Décision : ADR-0048, section 27.

**Pour une petite équipe, ce n'est pas utile** : une machine virtuelle redémarrée par l'hyperviseur revient en quelques minutes.

## 1. Ce qu'il faut avant

- PostgreSQL à part, avec un réplica (`docs/base-externe.md`). Sans lui, la base reste le point de panne.
- Un stockage objet que les deux machines voient (`docs/deploiement-stockage-garage.md`). `keryx migrate-attachments` y copie les
  pièces du disque.
- La même heure partout (NTP).

## 2. Le montage

Chaque machine reçoit le kit complet : Caddy, l'API et un worker. Une adresse virtuelle désigne celle qui répond aux utilisateurs.

```
 navigateurs, managers Wazuh
            │
     adresse virtuelle (VRRP)
       │             │
   ┌───▼───┐     ┌───▼───┐
   │ an-1  │     │ an-2  │     Caddy + API + worker
   └───┬───┘     └───┬───┘
       └──────┬──────┘
   PostgreSQL (primaire, réplica) et stockage objet
```

Il n'y a pas de Caddy unique devant les deux : il serait un nouveau point de panne, et l'API voyagerait sur le réseau. L'adresse
virtuelle garde aussi la vraie adresse des utilisateurs, dont dépendent les limites de connexion.

Les deux API peuvent servir en même temps, et les deux workers se partagent les tâches : chaque tâche tient un bail.

## 3. Installer

1. Décrire les machines dans `deploiement.toml` avec `niveau = 3` (`docs/deploiement-fichier.md`), puis produire le fichier de chacune.
2. Installer la première machine avec `install.sh`.
3. Copier sur la seconde, par un canal sûr, le fichier `.env` et les dossiers `certs/`, `confiance/` et, pour une console,
   `synchro/`. **`KERYX_SECRET_KEY` doit être la même** : une instance qui a une autre clé refuse de démarrer.
   Si la base ne répond pas à ce moment, le contrôle est fait à son retour, et l'instance s'arrête alors.
4. Certificat HTTPS : mode `fourni` sur les deux. Avec ACME, seule la machine qui tient l'adresse virtuelle pourrait renouveler le sien.
5. `KERYX_AUDIT_CONTROLE_DIR`, s'il est réglé : le même partage monté sur les deux, sinon chaque machine n'a qu'une partie des
   points de contrôle.
6. Ouvrir les flux depuis **les deux** machines chez les tiers : managers et indexeurs Wazuh, portails, messagerie, récepteur syslog.

Adresse virtuelle avec keepalived, exemple à adapter (**non essayé avec Keryx**) :

```
vrrp_script keryx {
    script "/usr/bin/curl -fsS --max-time 4 --resolve keryx.exemple.fr:443:127.0.0.1 https://keryx.exemple.fr/readyz"
    interval 5
    fall 3
    rise 2
}
vrrp_instance keryx {
    state BACKUP
    nopreempt
    interface ens18
    virtual_router_id 51
    priority 100          # 90 sur l'autre machine
    virtual_ipaddress { 10.10.20.10/24 }
    track_script { keryx }
}
```

`/readyz` répond 503 quand la base ne répond pas : l'adresse quitte alors une machine qui ne peut plus servir.

## 4. Vérifier

Administration, État du système : la ligne **Instances** compte les processus en marche. Elle passe au rouge si la clé maîtresse, le
stockage des pièces, la version, le fichier de déploiement ou les certificats diffèrent d'une instance à l'autre.

## 5. Ce qui se passe en cas de panne

| Panne | Effet |
|---|---|
| Une API s'arrête | L'adresse virtuelle passe à l'autre machine, en 15 secondes environ avec l'exemple. Les sessions restent ouvertes : elles sont en base |
| Un worker s'arrête | L'autre reprend ses tâches à l'échéance du bail : 2 minutes au plus (`KERYX_TACHES_BAIL_S`) |
| La base tombe | `docs/base-externe.md` |

## 6. Mettre à jour

Arrêter les deux machines, mettre à jour la première, attendre `/readyz`, puis la seconde. Deux versions sur une même base ne sont pas
prises en charge.

## 7. Ce qui a été essayé

Deux API et deux workers sur une même machine, avec PostgreSQL : pendant l'envoi de 300 alertes, une API et le worker qui tenait
l'export du journal sont tués. Aucune alerte perdue ni comptée deux fois, chaîne d'audit intègre, aucun trou dans l'export syslog.
Cet essai est rejoué par l'intégration continue (`tests/test_instances.py`).

**Non essayé** : deux machines réelles, l'adresse virtuelle, une coupure réseau entre elles, un portail synchronisé par deux workers,
la tenue en charge.
