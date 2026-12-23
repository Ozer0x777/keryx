# Régler les règles d'un client en Wazuh 5

Ce guide complète l'ADR-0040 (lot 9, 23/12/2026). Il dit ce que Keryx fait pour un client dont le manager est en
Wazuh 5, ce qu'il faut préparer dans l'indexeur du client, et ce qui ne marche pas encore. Tout ce qui est décrit ici a
été essayé sur un indexeur `wazuh/wazuh-indexer:5.0.0` ; ce qui ne l'a pas été est signalé.

## Ce qui change par rapport à Wazuh 4.x

| | Wazuh 4.x | Wazuh 5 |
|---|---|---|
| Règle | XML, dans un fichier du manager | Document Sigma, dans l'indexeur |
| Réglage généré par Keryx | Règle fille numérotée (110000 à 119999) | La règle elle-même, modifiée |
| Fichier du client | `keryx_<CLE>.xml` | `keryx_<CLE>_wazuh5.json` (une requête par règle) |
| Dépôt | Copie dans `etc/rules`, ou API du manager | API Content Manager de l'indexeur |
| Essai avant mise en service | `logtest` du manager | `logtest/detection`, espaces Custom puis Test |
| Mise en service | Rechargement des règles | Promotion de l'espace Test vers l'espace Custom |
| Règles fournies par Wazuh | Réglables par une règle fille | Non modifiables, non désactivables une à une |
| Manager ou indexeur partagé | Exception limitée aux agents connus | Exception limitée au groupe d'agents du client |

Le circuit ne change pas : réglage ouvert, proposé, validé par un autre manager, déployé, vérifié ; registre et
bulletin d'état des règles [PDIS IV.2.1.i, j, n].

## Quelles règles se règlent dans Wazuh 5

Seulement les règles personnalisées, celles de l'espace Custom. Pour une règle fournie par Wazuh (espace Standard),
Wazuh 5.0.0 ne permet ni exception ni désactivation : Keryx le dit sur la fiche du réglage. Il reste l'exception
appliquée par Keryx à l'ingestion (« Par Keryx, à l'ingestion »), qui écarte l'alerte sans ouvrir de ticket.

Keryx ne génère pas non plus : un changement de niveau ou une désactivation limités à certains agents (une règle n'a
qu'un niveau), un changement de niveau ou une désactivation sur un indexeur partagé, une nouvelle règle.

## Écrire une exception

- Agents : leurs noms, comme en 4.x.
- Adresses IP source : adresses ou réseaux, IPv4 ou IPv6.
- Champs : le nom du champ dans le Wazuh Common Schema (`user.name`, `process.name`, `destination.ip`) et la valeur
  exacte. Les noms 4.x (`data.srcuser`) sont refusés. La comparaison tient compte des majuscules.

L'identifiant de la règle est celui que montre Wazuh : l'identifiant de la règle dans le tableau de bord, ou celui que
portent ses alertes (`wazuh.rule.id`). Keryx reconnaît les deux.

## Préparer l'indexeur du client

Le client est tenu pour « en Wazuh 5 » quand le manager d'équipe l'a choisi dans la Politique, sinon quand le relevé
du parc a lu une version 5 sur l'API de son manager, sinon quand sa dernière alerte reçue est un finding (ADR-0047).

**Compte de lecture** (celui du contexte Wazuh, ADR-0021). Son rôle doit aussi lire les règles :

```json
{"index_permissions": [{"index_patterns": ["wazuh-threatintel-rules*", ".opensearch-sap-custom-rules-config"],
                        "allowed_actions": ["read"]}]}
```

Avec ce seul droit, Keryx affiche la règle générée et produit le fichier. Il n'écrit rien.

**Compte d'écriture des règles** (facultatif, pour l'envoi par Keryx). C'est le compte saisi par l'Admin sous « Envoi
des règles par Keryx », avec la référence de l'accord écrit du client. En Wazuh 5 il est présenté à l'indexeur. Rôle
essayé :

```json
{"cluster_permissions": ["plugin:content_manager/rule/update", "plugin:content_manager/promote/*",
                         "plugin:content_manager/logtest/detection"],
 "index_permissions": [
   {"index_patterns": ["wazuh-threatintel-*"], "allowed_actions": ["read", "write"]},
   {"index_patterns": [".opensearch-sap-detectors-config", ".opensearch-sap-log-types-config"], "allowed_actions": ["read"]},
   {"index_patterns": [".opensearch-sap-custom-rules-config"], "allowed_actions": ["read", "write", "indices:admin/refresh*"]},
   {"index_patterns": ["wazuh-events-v5-*"], "allowed_actions": ["read"]}]}
```

Ce rôle ne crée ni ne supprime de règle, mais il peut modifier toutes les règles des espaces Draft, Test et Custom :
Wazuh 5.0.0 n'a pas de droit par règle. C'est pourquoi Keryx n'écrit que dans un indexeur déclaré dédié au client dans
la Politique, et jamais quand un autre client de Keryx lit le même indexeur. Rien ne prouve que ce rôle est le plus
petit possible.

## Déposer à la main

Onglet « Fichier Wazuh » du client, bouton « Télécharger ». Le fichier `keryx_<CLE>_wazuh5.json` contient, pour chaque
règle, la requête à envoyer. Avec un compte qui en a le droit :

1. `PUT /_plugins/_content_manager/rules/{id}` avec le corps `requete.corps` : la règle est modifiée dans l'espace
   Draft.
2. `POST /_plugins/_content_manager/promote` avec `"space": "draft"` et, dans `changes`, les six listes (`policy`,
   `integrations`, `kvdbs`, `decoders`, `filters` vides, `rules` avec `{"operation": "update", "id": "…"}` pour chaque
   règle) : espace Test.
3. Essayer : `POST /_plugins/_content_manager/logtest/detection` avec `"space": "test"`, l'identifiant de
   l'intégration et un événement normalisé.
4. La même promotion avec `"space": "test"` : les règles entrent en service.
5. Dans Keryx, déclarer chaque réglage déployé avec la version affichée (nom et empreinte du fichier).

## Envoyer par Keryx

Conditions, toutes requises, les mêmes qu'en 4.x : Wazuh déclaré dédié au client et non tenu pour partagé, adresse de
l'indexeur, compte d'écriture des règles, accord écrit du client. L'envoi et la mise en service sont réservés au
manager d'équipe.

1. « Envoyer et tester » : Keryx écrit les règles en Draft, les promeut en Test, les relit et les essaie. Rien ne
   change en service. Si une règle a déjà une modification en préparation dans Wazuh, Keryx refuse plutôt que de
   l'emporter.
2. « Mettre en service » : promotion vers l'espace Custom ; les réglages validés passent à « déployé ».
3. « Revenir aux règles précédentes » : la règle d'avant l'envoi est remise.

Wazuh refuse une désactivation qui laisserait un détecteur sans règle active : Keryx affiche alors son message, et
l'envoi est à annuler.

## Limites

- Depuis l'ADR-0047 (23/12/2026), Keryx lit les alertes de Wazuh 5 dans l'indexeur du client. Les findings conservés
  d'une règle servent à l'essai avant mise en service ; tant qu'aucun n'a été reçu pour la règle, l'essai se réduit
  à la relecture des règles écrites et le réglage est signalé « sans alerte à rejouer ». Le rejeu de findings lus
  par cette voie n'a pas été essayé sur un vrai indexeur.
- Le relevé du parc réussit sur un manager 5 (essayé le 23/12/2026 : le champ `node_name` n'est plus demandé).
- Une règle Wazuh 5 entre au catalogue de Keryx à sa première alerte reçue, sous l'identifiant que porte l'alerte
  (`wazuh.rule.id`), avec ses indicateurs et ses tickets en preuve. Pour une règle qui n'a encore produit aucune
  alerte, un réglage s'ouvre depuis l'onglet « Fichier Wazuh » du client (« Régler une règle Wazuh 5 »), avec
  l'identifiant de la règle, que Keryx vérifie dans l'indexeur du client.
- L'import du fichier par le tableau de bord de Wazuh n'a pas été étudié.
