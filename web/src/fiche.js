// Règles d'affichage de la fiche ticket, sans état d'interface : testées à part (tests/fiche.test.mjs).
import { t as tr } from './i18n.js'

// Statuts ouverts : hors de ceux-ci le serveur refuse commentaire, dépôt et modification (409, ticket clos).
export const OUVERTS = ['nouveau', 'en_evaluation', 'en_reponse']
export const estOuvert = (statut) => OUVERTS.includes(statut)

// Refus du serveur qui disent que la fiche affichée n'est plus à jour (statut changé par un collègue, ticket clos,
// droit retiré) : la fiche est relue pour ne garder ni l'ancien statut ni les anciens boutons.
export const doitRelire = (erreur) => [403, 404, 409].includes(erreur?.status)

// Lectures de la fiche lancées de près : seule la réponse de la plus récente est appliquée.
export function ordre() {
  let dernier = 0
  return { depart: () => { dernier += 1; return dernier }, aJour: (n) => n === dernier }
}

// Texte tiré d'un HTML, calculé une fois par entrée tant que son contenu ne change pas (fil d'activité).
export function memoTexte(extraire, max = 500) {
  const cache = new Map()
  return (id, html) => {
    const vu = cache.get(id)
    if (vu && vu.html === html) return vu.texte
    const texte = extraire(html)
    if (cache.size >= max) cache.delete(cache.keys().next().value)
    cache.set(id, { html, texte })
    return texte
  }
}

// À qui part le commentaire en cours de rédaction : dit avant l'envoi, sous l'éditeur.
export function destinationCommentaire({ isClient, visible, client }) {
  if (isClient) return { cls: 'soc', texte: tr("Votre message sera lu par l'équipe du SOC.") }
  if (visible) {
    return { cls: 'client', texte: tr("Ce commentaire sera publié au client {client} : une confirmation sera demandée, puis il ne pourra plus être modifié ni retiré.", { client }) }
  }
  return { cls: 'interne', texte: tr("Ce commentaire restera interne : le client {client} ne le verra pas. Pour lui répondre, cocher « Visible par le client ».", { client }) }
}

// Ticket clos : pourquoi la zone de réponse est fermée, et quoi faire.
export function noticeClos(isClient) {
  return isClient
    ? tr("Ce ticket est clos : les échanges sont terminés. Pour reprendre l'échange, utilisez « Demander la réouverture » dans « Votre suivi ».")
    : tr("Ticket clos : il n'est plus possible de publier un commentaire. Pour reprendre l'échange, utilisez « Rouvrir le ticket… » en haut de la fiche.")
}

// Notifications qui annoncent une réponse : références des tickets à relire. Seules les `nouvelles` dernières non lues
// comptent (la liste arrive de la plus récente à la plus ancienne) : une réponse déjà annoncée ne fait pas relire deux fois.
export function refsAvecReponse(items, nouvelles = Infinity) {
  const recentes = (items || []).filter((n) => !n.read).slice(0, Math.max(0, nouvelles))
  return [...new Set(recentes.filter((n) => ['reponse_client', 'reponse_soc'].includes(n.kind)).map((n) => n.ref))]
}
