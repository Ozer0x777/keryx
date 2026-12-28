// Alerte Wazuh en JSON : mise à plat pour l'affichage, recherche dans les champs, lien vers les tickets qui portent une
// valeur. Fonctions pures, testées par npm test. Les valeurs sont des données non fiables : rendues comme du texte.
export const LIGNES_MAX = 2000

// Lignes d'un document : { chemin, cle, niveau, valeur } pour une valeur, { …, bloc: true } pour un objet ou une liste
// d'objets. Une liste de valeurs simples tient sur une ligne.
export function aplatir(doc) {
  const out = []
  const simple = (v) => v === null || typeof v !== 'object'
  const parcourir = (v, cle, chemin, niveau) => {
    if (out.length >= LIGNES_MAX) return
    if (simple(v) || (Array.isArray(v) && v.every(simple)) || Object.keys(v).length === 0) { out.push({ chemin, cle, niveau, valeur: v }); return }
    out.push({ chemin, cle, niveau, bloc: true })
    for (const [k, x] of Object.entries(v)) parcourir(x, k, `${chemin}.${k}`, niveau + 1)
  }
  for (const [k, x] of Object.entries(doc || {})) parcourir(x, k, k, 0)
  return out
}

// Un entier trop grand pour un nombre JavaScript serait arrondi : ses chiffres sont gardés, sous forme de texte. Un
// navigateur qui ne donne pas la source (3e argument) affiche la valeur arrondie ; « Copier le JSON » reste exact.
export const lireJson = (brut) => JSON.parse(brut, (_, v, ctx) => (typeof v === 'number' && Number.isInteger(v) && !Number.isSafeInteger(v) && /^-?\d+$/.test(ctx?.source || '') ? ctx.source : v))

export const texteValeur = (v) => JSON.stringify(v)
export const valeurACopier = (v) => (typeof v === 'string' ? v : JSON.stringify(v))

// Recherche dans le chemin ou la valeur ; les blocs qui contiennent une ligne trouvée restent affichés.
export function chercherLignes(lignes, q) {
  const s = (q || '').trim().toLowerCase()
  if (!s) return lignes
  const vues = lignes.filter((l) => !l.bloc && (l.chemin.toLowerCase().includes(s) || texteValeur(l.valeur).toLowerCase().includes(s)))
  return lignes.filter((l) => (l.bloc ? vues.some((v) => v.chemin.startsWith(`${l.chemin}.`)) : vues.includes(l)))
}

// Lien vers la file, filtrée sur la valeur chez ce client. null : valeur trop courte, composée, ou qui porte un caractère
// que l'alerte enregistrée écrit autrement (barre oblique inverse, guillemet, retour à la ligne) : rien ne serait trouvé.
export function lienTickets(chemin, valeur, client) {
  if (typeof valeur !== 'string' && typeof valeur !== 'number') return null
  const v = String(valeur)
  if (v.length > 200 || /["\\\p{Cc}]/u.test(v)) return null
  const p = new URLSearchParams()
  if (['rule.id', 'wazuh.rule.id'].includes(chemin)) p.set('regle', v)
  else if (['agent.name', 'wazuh.agent.name'].includes(chemin)) p.set('agent', v)
  else if (v.trim().length < 3) return null
  else p.set('q', /^\d{1,3}(\.\d{1,3}){3}$/.test(v) ? `ip:${v}` : v)
  if (client) p.set('client', client)
  return `/tickets?${p}`
}

// Commentaire saisi en texte simple : échappé, un paragraphe, les retours à la ligne gardés.
export const texteEnHtml = (texte) => `<p>${texte.trim().replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\r?\n/g, '<br>')}</p>`
