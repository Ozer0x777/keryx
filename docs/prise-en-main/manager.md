# Fiche manager d'équipe

Le manager fait tout ce que fait l'analyste (voir [`analyste.md`](analyste.md)), et en plus :

## Piloter l'équipe

- **Pilotage** : tickets par statut et par gravité, charge par analyste, respect des échéances sur la période.
- **Parc d'agents** : le pilotage et le rapport périodique donnent l'état du parc et la disponibilité moyenne sur la
  période ; l'export CSV de la page « Parc Wazuh » sert aux revues avec le client.
- **Importance des équipements** : sur la fiche d'un agent de « Parc Wazuh », régler standard, sensible ou vital
  avec le client. Elle sert à la gravité des prochains tickets de cet équipement et prime sur le label de l'agent
  Wazuh 4.x ; en Wazuh 5, c'est le seul moyen.
- **Version de Wazuh d'un client** : « Politique des clients » la détecte seule (manager, puis format des alertes) ;
  la forcer à « Wazuh 4 » ou « Wazuh 5 » seulement si la détection se trompe pendant une bascule.
- **Rapports** : rapport périodique d'un client (imprimable en PDF par le navigateur) et export du registre en CSV.
- Affecter un ou plusieurs tickets d'un coup : cocher les lignes de la file, puis « Affecter à ».
- Les cartes « Critiques non assignés » et « Dossiers incomplets » sont faites pour la revue quotidienne.

## Actions réservées au manager

- **Détruire une pièce** du registre des preuves (le contenu est effacé, la ligne, l'empreinte et la chaîne de
  possession restent).
- **Clore le mode crise** d'un ticket.
- Créer ou supprimer un **modèle de commentaire ou de synthèse commun** à tous les clients, si vous êtes affecté à
  tous les clients. Affecté à certains clients seulement, vous gardez les modèles propres à ces clients.
- **Table MITRE** : correspondances entre règles Wazuh et techniques ATT&CK, utilisées quand la règle n'en fournit
  pas ; Keryx propose d'y ajouter les techniques saisies à la main sur plusieurs tickets d'une même règle. Tout
  manager la consulte ; la modifier et importer le référentiel ATT&CK demande d'être affecté à tous les clients
  (ou d'être Admin).

Un modèle commun et la table MITRE servent à l'équipe de tous les clients : c'est pourquoi seul un manager qui les
couvre tous les écrit (ADR-0041). « Tous les clients » se lit au moment de l'action : quand l'Admin crée un client,
il vous y affecte pour que vous gardiez ce droit.
- **Journal d'audit** : consulter et exporter le journal scellé des actions.

## Points d'attention

- La gravité proposée par Keryx n'est qu'une proposition : vérifiez en revue que les analystes la confirment en
  connaissance de cause.
- Le motif d'un faux positif est interne : relisez-les régulièrement, ils montrent les règles Wazuh à affiner.
