// Colonnes de la file de l'équipe (ADR-0050) : largeur et visibilité, mémorisées par navigateur. Fonctions pures, testées.
// « incident » n'a pas de largeur : il prend la place restante.
export const COLONNES = [
  { id: 'ref', label: 'Réf.', tri: 'ref', largeur: 100, fixe: true },
  { id: 'vu', label: 'Dern. occ.', tri: 'last_seen', largeur: 104 },
  { id: 'incident', label: 'Incident', fixe: true },
  { id: 'machine', label: 'Machine', largeur: 118 },
  { id: 'regle', label: 'Rule', largeur: 74 },
  { id: 'client', label: 'Client', largeur: 78 },
  { id: 'criticite', label: 'Criticality', tri: 'criticite', largeur: 92 },
  { id: 'statut', label: 'Statut', tri: 'status', largeur: 124 },
  { id: 'echeance', label: 'Échéance', tri: 'echeance', largeur: 118 },
  { id: 'assigne', label: 'Assigné', largeur: 46 },
]
export const LARGEUR_MIN = 46
export const LARGEUR_MAX = 600
export const INCIDENT_MIN = 168
const CLE = 'keryx_colonnes'
const borne = (n) => Math.min(LARGEUR_MAX, Math.max(LARGEUR_MIN, Math.round(n)))

// Préférences lues telles qu'enregistrées : tout ce qui est inconnu ou abîmé est ignoré.
export function normaliser(brut) {
  let p
  try { p = JSON.parse(brut) } catch { p = null }
  const connues = new Map(COLONNES.map((c) => [c.id, c]))
  const masquees = Array.isArray(p?.masquees) ? p.masquees.filter((id) => connues.has(id) && !connues.get(id).fixe) : []
  const largeurs = {}
  for (const [id, n] of Object.entries(p?.largeurs || {})) if (connues.get(id)?.largeur && Number.isFinite(n)) largeurs[id] = borne(n)
  return { masquees: [...new Set(masquees)], largeurs }
}
export function lireColonnes() { try { return normaliser(localStorage.getItem(CLE)) } catch { return normaliser(null) } }
export function garderColonnes(p) { try { localStorage.setItem(CLE, JSON.stringify(p)) } catch { /* stockage indisponible */ } }

export const visibles = (p) => COLONNES.filter((c) => !p.masquees.includes(c.id))
export const largeurDe = (p, c) => p.largeurs[c.id] ?? c.largeur
export const basculerColonne = (p, id) => ({ ...p, masquees: p.masquees.includes(id) ? p.masquees.filter((x) => x !== id) : [...p.masquees, id] })
export const fixerLargeur = (p, id, n) => ({ ...p, largeurs: { ...p.largeurs, [id]: borne(n) } })
export const largeurMinimale = (p) => visibles(p).reduce((n, c) => n + (c.largeur ? largeurDe(p, c) : INCIDENT_MIN), 34)

// Poignée au bord droit d'une colonne : elle règle cette colonne. Celle d'« Incident », qui prend le reste, règle la
// colonne suivante en sens inverse : le bord suit le pointeur dans les deux cas. Aucune poignée sur la dernière colonne.
export function poignee(p, id) {
  const l = visibles(p)
  const i = l.findIndex((c) => c.id === id)
  if (i < 0 || i === l.length - 1) return null
  return l[i].largeur ? { cible: l[i], sens: 1 } : { cible: l[i + 1], sens: -1 }
}
