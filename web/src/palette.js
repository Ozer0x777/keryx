// Palette Ctrl+K (ADR-0052) : fonctions pures, testées par npm test.
import { t as tr } from './i18n.js'

// Vues proposées à tous, en plus des filtres enregistrés : [nom, paramètres de la file].
export const VUES = [['Critiques non assignés', { critical_unassigned: '1' }], ['En retard', { overdue: '1' }], ['Mes tickets', { assignee: 'me' }]]

export const estReference = (v) => /^[a-z0-9]{1,16}-[0-9]{1,9}$/i.test(v)

// Ce qui a fait trouver le ticket, en une ligne : le champ de l'alerte et sa valeur d'abord (« data.srcip = … »). Le titre
// et la référence sont déjà à l'écran : rien à ajouter.
export function preuve(trouve) {
  const h = trouve.find((x) => x.valeur) || trouve.find((x) => !['titre', 'ref'].includes(x.ou) && x.extrait)
  if (!h) return ''
  if (h.valeur) return h.champ ? `${h.champ} = ${h.valeur}` : h.valeur
  const noms = { alerte: tr('alerte brute'), description: tr('description'), 'règle': tr('règle'), regle: tr('règle'), agent: tr('agent'), commentaire: tr('commentaire') }
  return `${noms[h.ou] || h.ou} : ${h.extrait}`
}

const simple = (s) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()

// Commandes dont le nom contient tous les mots saisis ; si aucune ne correspond (on cherche une IP), toutes restent.
export function commandesPour(commandes, q) {
  const mots = simple(q).split(/\s+/).filter(Boolean)
  const l = commandes.filter((c) => mots.every((m) => simple(c.texte).includes(m)))
  return mots.length && l.length ? l : commandes
}
