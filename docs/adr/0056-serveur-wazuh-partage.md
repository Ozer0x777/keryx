# ADR-0056 : Un serveur Wazuh partagé entre plusieurs clients

- **Statut** : accepté le 31/12/2026 (proposition validée par le mainteneur).
- **Contexte** : une clé d'ingestion désigne un client. Un même manager Wazuh sert pourtant plusieurs clients, séparés par groupe
  d'agents. L'ADR-0030 règle déjà ce cas pour le parc : même adresse d'API, compte et groupe propres à chaque client, jamais
  « default ». L'ingestion, elle, aurait mis toutes les alertes du manager chez un seul client. Les alertes de Wazuh 4.x ne portent
  pas les groupes de l'agent ; celles de Wazuh 5 les portent (`wazuh.agent.groups`, ADR-0047).
- **Décision** :
  1. **Une clé de serveur partagé** (`serveurs_partages`, migration 0054), créée par l'Admin pour une adresse d'API Wazuh commune à
     deux clients au moins. Les clients du serveur se lisent dans leurs réglages, et la clé **retient tous ceux qu'elle a connus** :
     un client retiré des réglages a peut-être encore des agents sur le manager. Il reste concerné tant que la clé sert ; pour
     l'oublier, créer une clé neuve et révoquer l'ancienne. La rotation garde la liste. Les clés de client ne changent pas.
  2. **Le client se déduit de l'agent** (`keryx/serveurs.py`). Wazuh 4.x : numéro et nom de l'agent, cherchés dans le parc relevé
     de chaque client du serveur depuis moins de 24 heures. Wazuh 5 : groupes portés par l'alerte. Il faut un seul client possible,
     et aucun groupe d'un second client. Un agent passé d'un client à un autre ne donne au nouveau que les alertes plus récentes que
     ce passage : une alerte restée dans la file du manager date peut-être d'avant.
  3. **Keryx ne devine jamais.** Agent inconnu, sans groupe, dans les groupes de deux clients, nom différent, relevé trop ancien, agent
     déplacé, client retiré, ou
     alerte du serveur lui-même (agent 000) : l'alerte est gardée entière dans `alertes_a_attribuer`, sans ticket. Une alerte de
     Wazuh 4.x est retentée après chaque relevé du parc, sauf celle du serveur lui-même ou d'un agent déplacé. Une alerte renvoyée par
     le manager n'entre pas deux fois, même si l'agent a changé de client entre les deux envois.
  4. **Qui la voit** : elle peut être à n'importe quel client du serveur. Seul un manager affecté à **tous** ses clients la voit,
     l'attribue ou l'écarte avec un motif ; pour les autres comptes elle n'existe pas. La table est fermée à toute portée sauf celle
     du système, dans le filtre de l'ORM (`portee.FERMEES`) et par la Row-Level Security : une route qui oublierait ce contrôle
     serait refusée au lieu de fuir.
  5. **L'équipe est prévenue** : bandeau pour ces managers, et message d'on-call pour les alertes High ou Critical, au plus un par
     quart d'heure et par serveur, sans client, machine, serveur ni nombre : il est lisible au registre de l'un des clients.
  6. **Débit** : une alerte reconnue compte dans le débit de son client ; les autres, dans celui du serveur, avec la même part
     réservée aux alertes graves (ADR-0048, section 20). Les refus d'un client ne ferment pas la clé aux autres.
  7. **Conservation** : une alerte à attribuer n'est jamais purgée. Une alerte écartée l'est au bout de la durée la plus longue des
     clients concernés. La destruction d'un client efface les
     alertes écartées des clés qui l'ont connu : elles peuvent être à lui. Un client ne peut pas être détruit tant qu'une alerte à attribuer peut être à lui, ni tant que la clé partagée est active.
- **Écarté** : une clé par client sur le même manager, avec un bloc `<integration>` par groupe : le filtre `<group>` de ce bloc porte
  sur les groupes de règles, pas d'agents (à vérifier dans la documentation de votre version). Un client « par défaut » pour les
  alertes sans client : il recevrait les données des autres.
- **Exigences** : PDIS IV.3.8.g (cloisonnement) ; PRIS IV.3.d (besoin d'en connaître) ; PDIS IV.2.1.aa (alerte conservée), déjà citées
  par la matrice.
- **Conséquences** : un agent nouveau attend le relevé suivant (5 minutes par défaut) avant que ses alertes aient un ticket. Un agent
  qui change de groupe garde son ancien client jusqu'au relevé suivant. Un manager affecté à tous les clients du serveur est
  nécessaire ; l'Admin est averti s'il n'y en a pas. La lecture directe des findings de Wazuh 5 reste réglée client par client.
- **Complément du 02/01/2027, un manager saisi sous deux adresses** : le groupe par client n'était exigé qu'entre clients à l'adresse
  d'API identique, caractère pour caractère. Un manager saisi par son nom chez l'un et par son IP chez l'autre y échappait, et un
  client sans groupe recevait les endpoints de l'autre. Keryx le reconnaît maintenant au relevé, à ses agents : même numéro, même nom
  et même instant d'enregistrement chez deux clients, c'est le même enregistrement. Les relevés s'arrêtent, l'état courant des
  parcs est effacé (l'historique reste), l'équipe est prévenue sans que l'autre client soit nommé, et l'Admin voit lequel
  (`tenants.wazuh_api_conflit`, migration 0058). Des empreintes des agents sont gardées (`tenants.wazuh_api_preuves`) : un troisième
  client du même manager est reconnu aussi. Le blocage tient jusqu'à ce que l'Admin donne la **même adresse** aux deux ; un
  groupe changé ne suffit pas, l'autre client lirait encore tout. Si l'autre client est parti (détruit, adresse retirée ou changée),
  ses agents sont peut-être toujours sur le manager : celui qui reste doit avoir un groupe, ou son manager être déclaré dédié dans la
  Politique (le constat retire cette déclaration, il faut la refaire). Les empreintes sont vidées au premier relevé réussi non vide. L'écriture des parcs se fait un client à la fois (verrou consultatif), pour que deux premiers relevés
  simultanés se voient. **Écarté** : comparer les adresses après résolution DNS (un même serveur s'écrit de bien des façons, et deux managers peuvent
  partager l'adresse d'un proxy) ; comparer le nom d'hôte rendu par l'API (les images Docker de Wazuh ont toutes le même).
- **Limites** : un manager saisi sous deux adresses n'est reconnu qu'au premier relevé où un même agent est lu chez les deux clients :
  avec un groupe distinct chacun et aucun agent commun, rien n'est mêlé et rien n'est signalé. Un manager cloné avec ses agents est
  pris pour le même : réenregistrer les agents de la copie. Un manager hostile qui annoncerait un agent d'un autre client (numéro, nom et
  seconde d'enregistrement exacts) arrêterait le relevé des deux : Keryx préfère une page vide à un mélange. Le conflit n'arrête que le
  relevé du parc : avec une clé d'ingestion par client, les alertes du manager vont toujours au client de la clé. Entre le passage d'un agent à un autre client et le relevé suivant, ses alertes vont encore à l'ancien client. Essayé avec une API Wazuh simulée, pas avec un vrai manager partagé.
