// Export syslog du journal d'audit, tel que le rapporte « État du système » (GET /admin/system).
// Les valeurs d'état viennent du serveur, en français : elles sont comparées telles quelles.
// L'export est en UDP, sans garantie de livraison : « à jour » dit seulement que le dernier envoi n'a pas échoué.

export const EXPORT_EN_ECHEC = 'en échec'

// Ton de la pastille : vert seulement après un envoi accepté, neutre tant que rien n'a été envoyé, rouge sinon.
export function exportTone(etat) {
  if (etat === 'à jour') return 'ok'
  if (etat === 'non configuré' || etat === 'configuré, aucun envoi depuis le démarrage') return ''
  return 'danger'
}

// Détail à afficher, ou null si l'export n'est pas configuré (ou si le serveur est plus ancien que l'interface).
export function exportDetail(ex) {
  if (!ex || !ex.destination) return null
  return {
    protocole: String(ex.protocole || 'udp').toUpperCase(),
    destination: ex.destination,
    dernierSucces: ex.dernier_succes || null,
    echecs: Number(ex.echecs) || 0,
    tronquees: Number(ex.tronquees) || 0,
    maxOctets: ex.max_octets ?? null,
    erreur: ex.derniere_erreur ? { texte: ex.derniere_erreur, date: ex.derniere_erreur_at || null } : null,
  }
}
