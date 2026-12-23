// Contrôle automatique du journal d'audit, tel que le rapporte « État du système » (GET /admin/system, clé
// audit_controle) : dernière vérification, rupture éventuelle, dernier point de contrôle, journaux de portails rompus.
// Les valeurs d'état viennent du serveur, en français : elles sont comparées telles quelles.

export const CONTROLE_ROMPU = 'rompu'
export const CONTROLE_EN_RETARD = 'en retard'

// Ton de la pastille : vert seulement « intègre », neutre tant qu'aucun passage n'a eu lieu ou si la tâche est
// coupée, rouge sinon (rompu, en retard, valeur inconnue).
export function controleTone(etat) {
  if (etat === 'intègre') return 'ok'
  if (etat === 'en attente' || etat === 'coupé') return ''
  return 'danger'
}

// Détail à afficher, ou null si le serveur est plus ancien que l'interface.
export function controleDetail(c) {
  if (!c || !c.etat) return null
  const point = c.point && c.point.valeur ? {
    seq: Number(c.point.seq) || 0, valeur: c.point.valeur, date: c.point.date || null,
    fichier: c.point.fichier === true, horodatage: c.point.horodatage || null,
  } : null
  return {
    etat: c.etat,
    rompu: c.etat === CONTROLE_ROMPU,
    seqDefaut: c.seq_defaut ?? null,
    motif: c.motif || null,
    rompuDepuis: c.rompu_depuis || null,
    tache: c.tache === true,
    heures: c.intervalle_s > 0 ? Math.round(c.intervalle_s / 360) / 10 : 0,
    verifieAt: c.verifie_at || null,
    portee: c.portee || null,
    verifieJusqua: c.verifie_jusqua ?? null,
    completeAt: c.complete_at || null,
    reprise: c.reprise && c.reprise.date ? { seq: c.reprise.seq ?? null, date: c.reprise.date } : null,
    point,
    fichier: c.fichier || null,
    erreurFichier: c.erreur_fichier || null,
    horodatage: c.horodatage === true,
    erreurHorodatage: c.erreur_horodatage || null,
    portailsRompus: Array.isArray(c.portails_rompus) ? c.portails_rompus.map((p) => ({ client: p.client, seq: p.seq })) : [],
  }
}
