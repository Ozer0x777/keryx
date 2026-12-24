// Tâches de fond, telles que les rapporte « État du système » (GET /admin/system, champ « taches », ADR-0043).
// L'état de chaque tâche est lu dans la base par le serveur : il vaut quel que soit le processus qui l'exécute
// (l'API, ou la commande « keryx worker »). Les libellés sont en français, traduits à l'affichage.

export const TACHE_LIBELLES = {
  'notifications-envoi': "Envoi des notifications (boîte d'envoi)",
  'notifications-relance': 'Relance et reprise des notifications',
  'astreinte': 'Astreinte : escalade et relance',
  'reglages-seuils': 'Seuils de faux positifs des règles',
  'parc-wazuh': "Relevé du parc d'agents Wazuh",
  'findings-wazuh5': 'Lecture des alertes de Wazuh 5',
  'rattrapage-wazuh4': 'Rattrapage des alertes de Wazuh 4',
  'analyse-llm': 'Analyse par le modèle de langage',
  'synchro-portails': 'Synchronisation des portails',
  'export-audit': "Export syslog du journal d'audit",
  'demandes-api': "Actions confiées au worker par l'API",
}

export const MODE_LIBELLES = {
  api: "dans le processus de l'API",
  worker: 'dans le processus worker (keryx worker)',
  aucune: 'aucune (KERYX_TACHES=aucune)',
}

// État d'une tâche, du plus grave au plus banal. « en retard » : aucun passage depuis trois intervalles (worker
// arrêté, fil bloqué). « en échec » : le dernier passage a échoué. « en attente » : pas encore de premier passage.
export function tacheEtat(t) {
  if (!t.active) return 'coupée'
  if (t.en_retard) return 'en retard'
  if (t.en_echec) return 'en échec'
  if (t.en_cours) return 'en cours'
  return t.dernier_debut_at ? 'à jour' : 'en attente'
}

export function tacheTone(etat) {
  if (etat === 'à jour' || etat === 'en cours') return 'ok'
  if (etat === 'en retard' || etat === 'en échec') return 'danger'
  return ''
}

// Durée lisible d'un passage : millisecondes sous la seconde, secondes sinon.
export function dureeLisible(ms) {
  if (ms == null) return ''
  if (ms < 1000) return `${ms} ms`
  return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`
}

// Vue à afficher, ou null si le serveur est plus ancien que l'interface. Seules les tâches actives sont listées.
export function tachesVue(taches) {
  if (!taches || !Array.isArray(taches.liste)) return null
  const actives = taches.liste.filter((t) => t.active).map((t) => ({
    nom: t.nom,
    libelle: TACHE_LIBELLES[t.nom] || t.nom,
    etat: tacheEtat(t),
    intervalle: t.intervalle_s,
    dernier: t.dernier_debut_at || null,
    duree: dureeLisible(t.duree_ms),
    // Passage en cours : le processus qui tient le bail ; sinon celui du dernier passage.
    processus: t.detenteur || t.dernier_detenteur || '',
    erreur: t.en_echec && t.derniere_erreur ? { texte: t.derniere_erreur, date: t.derniere_erreur_at } : null,
  }))
  return {
    mode: taches.mode,
    lieu: MODE_LIBELLES[taches.mode] || taches.mode,
    actives,
    coupees: taches.liste.length - actives.length,
    retards: actives.filter((t) => t.etat === 'en retard').length,
    echecs: actives.filter((t) => t.etat === 'en échec').length,
  }
}
