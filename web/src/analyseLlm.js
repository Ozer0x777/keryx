// Analyse assistée par le modèle local (ADR-0039) : règles d'affichage sans état, testées à part.
import { t as tr } from './i18n.js'
import { formatUtc } from './labels.js'

export const ACTIVES = ['en_attente', 'en_cours']
// Une analyse suspendue bloque aussi la relance (le serveur la refuse) mais n'avance pas : pas de rafraîchissement.
const BLOQUANTES = [...ACTIVES, 'suspendue']
const EVALUABLES = ['terminee', 'attente_logs']
const CLOS = ['faux_positif', 'cloture', 'retour_experience']

export const enCours = (analyses) => (analyses || []).some((a) => ACTIVES.includes(a.statut))
export const peutEvaluer = (a) => EVALUABLES.includes(a?.statut)
// Un avis déjà donné ne se renvoie pas : recliquer « À corriger » publierait un nouveau commentaire interne.
export const peutNoter = (a, note) => peutEvaluer(a) && a.ma_note !== note
// Relancer : fonction active, ticket ouvert, aucune analyse déjà en attente ou en cours.
export const peutRelancer = (data, statutTicket) => !!data?.actif && !CLOS.includes(statutTicket) && !(data.analyses || []).some((a) => BLOQUANTES.includes(a.statut))

// Pourquoi « Relancer l'analyse » est grisé (chaîne vide : la relance est possible).
export function motifRelance(data, statutTicket) {
  if (peutRelancer(data, statutTicket)) return ''
  if (!data?.actif) return tr("Analyse automatique désactivée sur cette instance : l'historique reste consultable.")
  if (CLOS.includes(statutTicket)) return tr("Ticket clos : une nouvelle analyse n'est plus possible.")
  if ((data.analyses || []).some((a) => a.statut === 'suspendue')) return tr("Analyses suspendues par l'administrateur.")
  return tr("Une analyse est déjà en file ou en cours pour ce ticket.")
}

export function libelleStatut(statut) {
  switch (statut) {
    case 'en_attente': return tr("En attente de traitement")
    case 'en_cours': return tr("Analyse en cours")
    case 'terminee': return tr("Terminée")
    case 'attente_logs': return tr("Terminée, des logs sont demandés")
    case 'erreur': return tr("Échec")
    case 'suspendue': return tr("Suspendue par l'administrateur")
    case 'annulee': return tr("Annulée")
    default: return statut
  }
}

// Date de la demande de logs, au format des autres dates de la fiche ; une valeur qui n'est pas une date reste telle quelle.
export function dateDemande(valeur) {
  if (!valeur) return '?'
  const d = new Date(valeur)
  return Number.isNaN(d.getTime()) ? String(valeur) : formatUtc(d.toISOString())
}

// Type de journal demandé : construit ici à partir du journal et des numéros d'événements (texte traduisible).
export function typeDemande(d) {
  if (!d?.journal) return d?.type || '?'
  const ids = Array.isArray(d.event_ids) ? d.event_ids : []
  return ids.length ? tr('{j} (événements {ids})', { j: d.journal, ids: ids.join(', ') }) : String(d.journal)
}

// Demande de logs du modèle, rendue comme du texte (jamais comme du HTML).
export function phraseDemande(d) {
  if (!d) return ''
  return tr("Logs demandés : équipement {e}, de {a} à {b}, type {k}. Motif : {m}", {
    e: d.equipement || '?', a: dateDemande(d.debut), b: dateDemande(d.fin), k: typeDemande(d), m: d.motif || '?',
  })
}

export const dureeS = (ms) => (ms == null ? '' : `${Math.max(1, Math.round(ms / 1000))} s`)
