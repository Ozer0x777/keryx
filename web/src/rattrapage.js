// Rattrapage des alertes de Wazuh 4.x (ADR-0049) : Keryx relit wazuh-alerts-* dans l'indexeur du client et ingère les
// alertes que l'envoi par le manager n'a pas apportées. L'état vient du serveur (champ « rattrapage » d'un client,
// champ « rattrapage_w4 » d'« État du système »). Les libellés sont en français, traduits à l'affichage.

// État du rattrapage d'un client, du plus grave au plus banal. « sans objet » : client en Wazuh 5 (ses alertes sont
// lues par la lecture des findings) ou indexeur non réglé.
export function rattrapageEtat(r) {
  if (!r) return null
  if (!r.concerne) return r.wazuh5 ? 'sans objet : client en Wazuh 5' : "sans objet : l'indexeur n'est pas réglé"
  if (!r.active) return 'coupé'
  if (r.erreur) return 'en échec'
  return r.lu_le ? 'actif' : 'en attente du premier passage'
}

export function rattrapageTone(etat) {
  if (etat === 'actif') return 'ok'
  if (etat === 'en échec') return 'danger'
  if (etat === 'coupé') return 'warn'
  return ''
}

// Vue d'« État du système », ou null si le serveur est plus ancien que l'interface. Des alertes rattrapées ne sont pas
// une panne de Keryx : elles disent que la chaîne d'envoi du manager en a perdu ou retardé.
export function rattrapageVue(bloc) {
  if (!bloc || !Array.isArray(bloc.clients)) return null
  const clients = bloc.clients.map((c) => ({ client: c.client, etat: rattrapageEtat(c), rattrapees: c.rattrapees_24h || 0 }))
  return {
    coupeInstance: bloc.intervalle_s === 0,
    delaiMin: Math.round((bloc.delai_s || 0) / 60),
    total: clients.reduce((n, c) => n + c.rattrapees, 0),
    avecRattrapage: clients.filter((c) => c.rattrapees > 0),
    coupes: clients.filter((c) => c.etat === 'coupé').map((c) => c.client),
    enEchec: clients.filter((c) => c.etat === 'en échec').map((c) => c.client),
    suivis: clients.filter((c) => c.etat !== 'coupé').length,
  }
}
