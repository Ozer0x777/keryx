// File de triage : l'état de la liste (filtres, tri, vue) vit dans l'URL (?status=…&sort=…), pour qu'il soit restauré
// au retour d'un ticket, partageable et conservé au rechargement. Fonctions pures, testées par npm test.
export const DEFAULTS = { status: '', severity: '', criticite: '', regle: '', agent: '', periode: '', du: '', au: '', client: '', rex_en_attente: false, critical_unassigned: false, awaiting_client: false, incomplete: false, approfondir: '', a_decider: false, q: '', assignee: '', overdue: false, sort: 'created', order: 'desc', groupe: '', page: '1', per_page: '50' }
const BOOLEANS = ['rex_en_attente', 'overdue', 'critical_unassigned', 'awaiting_client', 'incomplete', 'a_decider']
export const SORTS = ['created', 'updated', 'last_seen', 'detected', 'ref', 'status', 'occurrences', 'criticite', 'gravite', 'echeance']
export const SEVERITIES = ['Critique', 'Élevée', 'Moyenne', 'Faible']   // ordre de tri métier, du plus grave au moins grave
export const PERIODES = { '1h': 3600, '24h': 86400, '7j': 7 * 86400, '30j': 30 * 86400 }   // fenêtres glissantes, en secondes
export const TRI_EQUIPE = { sort: 'last_seen', order: 'desc' }            // file de l'équipe : dernière occurrence d'abord (ADR-0050)
export const GROUPES = { regle: 'Rule', machine: 'Machine', client: 'Client' }   // « Regrouper par » (ADR-0052)
export const PER_PAGE = ['25', '50', '100']                              // tickets par page (l'API en accepte 500 au plus)
export const OPEN_STATUSES = 'nouveau,en_evaluation,en_reponse'
export const TO_QUALIFY = 'nouveau,en_evaluation'
export const RESOLVED_STATUSES = 'cloture,retour_experience,faux_positif'

// Lit les filtres depuis les paramètres d'URL ; toute valeur inconnue retombe sur la valeur par défaut (jamais d'erreur 422).
export function filtersFromSearch(search) {
  const sp = search instanceof URLSearchParams ? search : new URLSearchParams(search || '')
  const f = { ...DEFAULTS }
  for (const key of Object.keys(DEFAULTS)) {
    const v = sp.get(key)
    if (v === null) continue
    f[key] = BOOLEANS.includes(key) ? (v === '1' || v === 'true') : v.slice(0, 200)
  }
  if (!SORTS.includes(f.sort)) f.sort = DEFAULTS.sort
  if (f.order !== 'asc' && f.order !== 'desc') f.order = DEFAULTS.order
  if (f.severity && !SEVERITIES.includes(f.severity)) f.severity = ''
  f.criticite = f.criticite.split(',').filter((s) => SEVERITIES.includes(s)).join(',')
  if (f.periode !== 'perso' && !(f.periode in PERIODES)) f.periode = ''
  for (const k of ['du', 'au']) if (f.periode !== 'perso' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(f[k]) || Number.isNaN(Date.parse(`${f[k]}Z`))) f[k] = ''
  if (!(f.groupe in GROUPES)) f.groupe = ''
  if (!['', 'oui', 'non'].includes(f.approfondir)) f.approfondir = ''
  if (!PER_PAGE.includes(f.per_page)) f.per_page = DEFAULTS.per_page
  if (!/^[1-9][0-9]{0,5}$/.test(f.page)) f.page = DEFAULTS.page
  return f
}

// Bornes de la dernière occurrence demandées à l'API : fenêtre glissante calculée au moment du relevé, ou dates saisies (UTC).
export function bornesPeriode(f, now = Date.now()) {
  if (f.periode in PERIODES) return { vu_depuis: new Date(now - PERIODES[f.periode] * 1000).toISOString() }
  if (f.periode !== 'perso') return {}
  return { vu_depuis: f.du ? `${f.du}:00Z` : undefined, vu_avant: f.au ? `${f.au}:00Z` : undefined }
}

// Valeur d'un filtre à choix multiples (« ACME,BETA ») : ajoute ou retire une entrée.
export function basculer(liste, valeur) {
  const l = (liste || '').split(',').filter(Boolean)
  return (l.includes(valeur) ? l.filter((x) => x !== valeur) : [...l, valeur]).join(',')
}

// « Critique,Élevée » se lit « ≥ Élevée » ; toute autre combinaison est énumérée. Rend { min } ou { valeurs }.
export function resumeCriticite(liste) {
  const l = SEVERITIES.filter((s) => (liste || '').split(',').includes(s))
  const suite = l.length > 1 && l.every((s, i) => s === SEVERITIES[i])
  return suite ? { min: l[l.length - 1] } : { valeurs: l }
}

// Un filtre est-il posé ? Le tri et la page n'en sont pas.
const HORS_FILTRE = ['sort', 'order', 'groupe', 'page', 'per_page']
export const filtreActif = (f) => Object.keys(DEFAULTS).some((k) => !HORS_FILTRE.includes(k) && f[k] !== DEFAULTS[k])

// Titre affiché sans la machine, qui a sa colonne : l'ingestion écrit « description - machine ». Les tickets d'avant la
// 0.23 gardent leur titre avec un tiret cadratin (\u{2014}).
export function titreSansMachine(t) {
  const agent = t.agent_name || 'agent inconnu'
  const fin = [` - ${agent}`, ` \u{2014} ${agent}`].find((x) => t.title.endsWith(x))
  return fin && t.title.length > fin.length ? t.title.slice(0, -fin.length) : t.title
}

// Tickets de la page rassemblés par règle, machine ou client, dans l'ordre de la file : [{ cle, nom, items }]. Une machine
// est propre à son client : deux clients peuvent avoir chacun leur « dc-01 ».
export function grouper(items, par) {
  if (!par) return [{ cle: '', nom: '', items }]
  const nature = {
    regle: (t) => [t.rule_id || '', [t.rule_id, titreSansMachine(t)].filter(Boolean).join(' · ')],
    machine: (t) => [`${t.client_key}|${t.agent_name || ''}`, [t.agent_name, t.client].filter(Boolean).join(' · ')],
    client: (t) => [t.client_key, t.client],
  }[par]
  const m = new Map()
  for (const t of items) {
    const [cle, nom] = nature(t)
    if (!m.has(cle)) m.set(cle, { cle, nom: nom || '-', items: [] })
    m.get(cle).items.push(t)
  }
  return [...m.values()]
}

// Pagination de la liste : page demandée ramenée dans les bornes, première et dernière ligne affichées (comptées à
// partir de 1) et décalage à demander à l'API. Sans ticket : une seule page, vide.
export function pageInfo(total, page, perPage) {
  const size = Math.max(1, Number(perPage) || Number(DEFAULTS.per_page))
  const pages = Math.max(1, Math.ceil((Number(total) || 0) / size))
  const current = Math.min(Math.max(1, Number(page) || 1), pages)
  const offset = (current - 1) * size
  return { page: current, pages, size, offset, from: total ? offset + 1 : 0, to: Math.min(offset + size, Number(total) || 0) }
}

// Écrit les filtres dans l'URL : seules les valeurs qui diffèrent du défaut y figurent (URL courte et stable).
export function filtersToSearch(filters) {
  const out = {}
  for (const key of Object.keys(DEFAULTS)) {
    const v = filters[key]
    if (v === undefined || v === null || v === DEFAULTS[key]) continue
    out[key] = v === true ? '1' : String(v)
  }
  return out
}

// File de l'équipe : son tri par défaut n'est pas écrit dans l'URL ; le tri par création, défaut de l'API, l'est toujours,
// sans quoi l'URL serait relue avec le tri de l'équipe.
export function filtersToSearchEquipe(f) {
  const out = filtersToSearch(f)
  if (f.sort === TRI_EQUIPE.sort && f.order === TRI_EQUIPE.order) { delete out.sort; delete out.order }
  else if (f.sort === DEFAULTS.sort) out.sort = f.sort
  return out
}

// Cartes de chiffres = filtres rapides. Chacune fixe les huit critères d'état ; les autres (recherche, client,
// assigné, tri) sont conservés. Aucune carte ne touche à l'assigné : les vues de priorisation (ADR-0025) ont chacune
// leur propre critère, pour ne jamais laisser un filtre d'assigné caché derrière une carte.
// Une carte est « enfoncée » quand ces critères valent exactement les siens.
const CARD_RESET = { status: '', severity: '', overdue: false, rex_en_attente: false, critical_unassigned: false, awaiting_client: false, incomplete: false, approfondir: '' }
export const cardPatch = (patch) => ({ ...CARD_RESET, ...patch })
export const cardActive = (filters, patch) => Object.entries(cardPatch(patch)).every(([k, v]) => filters[k] === v)

// Dernière file consultée (dans cet onglet) : le fil d'Ariane d'une fiche y ramène, filtres compris.
const KEY = 'keryx_file'
export function rememberQueue(search) {
  try { sessionStorage.setItem(KEY, String(search || '')) } catch { /* stockage indisponible */ }
}
// La dernière file appartient au compte qui l'a consultée : déconnexion, ou connexion d'un autre compte dans le même
// onglet (session expirée entre-temps), et elle est oubliée. Le même compte la retrouve après une expiration.
const OWNER = 'keryx_file_compte'
export function forgetQueue() {
  try { sessionStorage.removeItem(KEY); sessionStorage.removeItem(OWNER) } catch { /* stockage indisponible */ }
}
export function claimQueue(username) {
  try {
    if (sessionStorage.getItem(OWNER) !== String(username)) sessionStorage.removeItem(KEY)
    sessionStorage.setItem(OWNER, String(username))
  } catch { /* stockage indisponible */ }
}
export function queuePath() {
  let qs = ''
  try { qs = sessionStorage.getItem(KEY) || '' } catch { /* stockage indisponible */ }
  qs = qs.replace(/^\?/, '')
  return qs ? `/tickets?${qs}` : '/tickets'
}

// Liste chargée en entier mais affichée par pages (comptes, table MITRE…) : filtre par texte (sans tenir compte de la
// casse) puis découpe. `texte` donne le texte cherchable d'une ligne.
export function localPage(items, texte, q, page, perPage = 50) {
  const needle = (q || '').trim().toLowerCase()
  const filtered = (items || []).filter((x) => !needle || texte(x).toLowerCase().includes(needle))
  const info = pageInfo(filtered.length, page, perPage)
  return { info, total: filtered.length, rows: filtered.slice(info.offset, info.offset + info.size) }
}
