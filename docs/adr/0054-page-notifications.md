# ADR-0054 : Page Notifications

- **Statut** : accepté le 30/12/2026 (version C de la maquette, choisie par le mainteneur). Complète l'ADR-0012.
- **Contexte** : les notifications s'ouvraient dans un petit panneau du menu, sans suppression ni tri. Sur l'instance de
  préproduction, 213 des 216 notifications étaient des échéances dépassées : elles cachaient les réponses des clients et les
  mentions.
- **Décision** :
  1. **Une page**, `/notifications`, ouverte par l'entrée du menu qui garde le nombre de non lues. Deux listes : « À faire »
     (ticket affecté, mention, réponse du client, décision attendue, tant que le ticket est ouvert) et « Pour info » (le reste).
  2. **Actions** sur une ligne ou sur les lignes cochées : marquer lu ou non lu, supprimer ; « Supprimer les lues » en une fois.
     La suppression s'annule. Elle est une date (`inbox.supprimee_at`, migration 0051), propre au compte : ni le ticket, ni le
     registre des notifications envoyées, ni les notifications des autres comptes ne changent.
  3. **Échéances dépassées** : comptées au moment de la lecture et montrées sur un seul bandeau, avec un lien vers la file
     filtrée. Elles ne sont plus déposées une par une ; celles des versions antérieures restent en base sans être affichées.
     La préférence « Échéance dépassée » du profil masque le bandeau.
  4. **Titre du ticket** : lu sur le ticket à l'affichage, seulement si le compte peut encore l'ouvrir (le client voit son titre).
     Il n'est pas enregistré avec la notification, et les messages envoyés hors de Keryx gardent la référence seule (ADR-0009).
- **Exigences** : PDIS IV.3.8.g pour le cloisonnement, déjà cité par l'ADR-0012. Le reste est une aide à l'exploitation, sans
  exigence source.
- **Conséquences** : lire les notifications n'écrit plus en base. Une notification supprimée reste en base jusqu'à la suppression du
  compte ou des données du client.
