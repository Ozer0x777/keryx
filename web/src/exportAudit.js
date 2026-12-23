// Export syslog du journal d'audit, tel que le rapporte « État du système » (GET /admin/system).
// Les valeurs d'état viennent du serveur, en français : elles sont comparées telles quelles.
// L'exportateur relit le journal après un curseur gardé en base : une panne retarde l'export, elle ne perd rien.
// Aucun transport syslog n'accuse réception : « à jour » dit que tout a été remis au récepteur, pas qu'il l'a gardé.

export const EXPORT_EN_ECHEC = 'en échec'
export const EXPORT_EN_RETARD = 'en retard'

// Ton de la pastille : vert seulement « à jour », neutre si l'export n'est pas configuré, rouge sinon (échec, retard).
export function exportTone(etat) {
  if (etat === 'à jour') return 'ok'
  if (etat === 'non configuré') return ''
  return 'danger'
}

// Détail à afficher, ou null si l'export n'est pas configuré (ou si le serveur est plus ancien que l'interface).
export function exportDetail(ex) {
  if (!ex || !ex.destination) return null
  const protocole = String(ex.protocole || 'udp').toLowerCase()
  return {
    protocole: protocole.toUpperCase(),
    chiffre: protocole === 'tls',
    fiable: protocole !== 'udp',
    destination: ex.destination,
    retard: Number(ex.retard) || 0,
    retardPortails: Number(ex.retard_portails) || 0,
    retardDepuis: ex.retard_depuis || null,
    details: ex.details || null,
    tache: ex.tache !== false,
    dernierSucces: ex.dernier_succes || null,
    echecs: Number(ex.echecs) || 0,
    tronquees: Number(ex.tronquees) || 0,
    maxOctets: ex.max_octets ?? null,
    erreur: ex.derniere_erreur ? { texte: ex.derniere_erreur, date: ex.derniere_erreur_at || null } : null,
  }
}
