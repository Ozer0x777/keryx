// File de triage : l'état des filtres fait l'aller-retour par l'URL sans perte, et une URL abîmée ne casse pas la liste.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  basculer, bornesPeriode, cardActive, cardPatch, DEFAULTS, filtersFromSearch, filtersToSearch, filtersToSearchEquipe, filtreActif, localPage, OPEN_STATUSES, pageInfo,
  resumeCriticite, titreSansMachine,
} from '../src/queue.js'

test('sans paramètre : filtres par défaut, URL vide', () => {
  assert.deepEqual(filtersFromSearch(''), DEFAULTS)
  assert.deepEqual(filtersToSearch(DEFAULTS), {})
})

test("aller-retour : filtres, tri et vue sont restaurés depuis l'URL", () => {
  const f = { ...DEFAULTS, status: OPEN_STATUSES, severity: 'Critique', q: 'ssh échec', assignee: 'me', overdue: true, sort: 'gravite', order: 'asc' }
  const qs = new URLSearchParams(filtersToSearch(f)).toString()
  assert.deepEqual(filtersFromSearch(`?${qs}`), f)
  assert.ok(!qs.includes('rex_en_attente') && !qs.includes('client'))   // les valeurs par défaut ne figurent pas dans l'URL
})

test('valeurs inconnues : retour aux défauts (pas de tri ni de gravité que le serveur refuserait)', () => {
  const f = filtersFromSearch('?sort=nimporte&order=haut&severity=Grave&overdue=oui&inconnu=1')
  assert.equal(f.sort, 'created'); assert.equal(f.order, 'desc'); assert.equal(f.severity, ''); assert.equal(f.overdue, false)
  assert.ok(!('inconnu' in f))
})

test('cartes-filtres : une carte est enfoncée quand ses critères d’état sont exactement appliqués', () => {
  const critiques = { status: OPEN_STATUSES, severity: 'Critique' }
  const f = { ...DEFAULTS, q: 'srv', assignee: 'me', ...cardPatch(critiques) }
  assert.ok(cardActive(f, critiques))
  assert.equal(f.q, 'srv'); assert.equal(f.assignee, 'me')              // recherche et vue conservées
  assert.ok(!cardActive({ ...f, overdue: true }, critiques))              // un critère d'état en plus : ce n'est plus cette carte
  assert.ok(!cardActive(f, { overdue: true }))
  assert.deepEqual(cardPatch({ overdue: true }), { status: '', severity: '', overdue: true, rex_en_attente: false, critical_unassigned: false, awaiting_client: false, incomplete: false, approfondir: '' })
})

test('à approfondir : filtre de l\'URL, valeur inconnue ignorée, tuile « À qualifier » sans ces tickets', () => {
  assert.equal(filtersFromSearch('?approfondir=oui').approfondir, 'oui')
  assert.equal(filtersFromSearch('?approfondir=x').approfondir, '')
  const f = { ...DEFAULTS, ...cardPatch({ approfondir: 'oui' }) }
  assert.ok(cardActive(f, { approfondir: 'oui' }) && !cardActive(f, { status: 'nouveau,en_evaluation', approfondir: 'non' }))
  assert.deepEqual(filtersToSearch(f), { approfondir: 'oui' })
})

test('vues de priorisation : un critère propre à chacune, jamais d\'assigné caché, second clic sans reste', () => {
  const critiquesLibres = { critical_unassigned: true }
  const critiquesOuverts = { status: OPEN_STATUSES, severity: 'Critique' }
  const attenteClient = { awaiting_client: true }
  const f = { ...DEFAULTS, q: 'srv', assignee: 'me', ...cardPatch(critiquesLibres) }
  assert.ok(cardActive(f, critiquesLibres) && !cardActive(f, critiquesOuverts))   // une seule carte enfoncée
  assert.equal(f.assignee, 'me')                                                   // la vue choisie reste
  const off = { ...f, ...cardPatch({}) }                                           // second clic : la carte se retire
  assert.deepEqual({ ...off, q: DEFAULTS.q, assignee: DEFAULTS.assignee }, DEFAULTS) // sans rien laisser derrière
  const g = { ...DEFAULTS, ...cardPatch(critiquesLibres) }
  const h = { ...g, ...cardPatch({ overdue: true }) }                              // une autre carte la remplace
  assert.ok(!h.critical_unassigned && h.overdue && h.assignee === '')
  const k = { ...h, ...cardPatch(attenteClient) }
  assert.ok(cardActive(k, attenteClient) && !k.overdue)
  const qs = new URLSearchParams(filtersToSearch(k)).toString()
  assert.deepEqual(filtersFromSearch(`?${qs}`), k)                                 // l'URL restitue la vue
})

test("pagination : la page et la taille de page font l'aller-retour par l'URL, valeurs abîmées corrigées", () => {
  const f = filtersFromSearch('?page=3&per_page=25&status=nouveau')
  assert.equal(f.page, '3'); assert.equal(f.per_page, '25')
  assert.deepEqual(filtersToSearch(f), { status: 'nouveau', page: '3', per_page: '25' })
  const bad = filtersFromSearch('?page=-2&per_page=1000')
  assert.equal(bad.page, '1'); assert.equal(bad.per_page, '50')
  assert.deepEqual(filtersToSearch(filtersFromSearch('')), {})                // page 1 et 50 par page : URL vide
})

test('pagination : bornes, premières et dernières lignes, décalage', () => {
  assert.deepEqual(pageInfo(0, 1, 50), { page: 1, pages: 1, size: 50, offset: 0, from: 0, to: 0 })
  assert.deepEqual(pageInfo(120, 2, 50), { page: 2, pages: 3, size: 50, offset: 50, from: 51, to: 100 })
  assert.deepEqual(pageInfo(120, 3, 50), { page: 3, pages: 3, size: 50, offset: 100, from: 101, to: 120 })
  assert.equal(pageInfo(120, 9, 50).page, 3)                                 // au-delà de la fin : dernière page
  assert.equal(pageInfo(120, 0, 50).page, 1)
})

test('liste locale : recherche sans casse, page bornée, découpe par 50', () => {
  const items = Array.from({ length: 120 }, (_, i) => ({ nom: i % 2 ? `Analyste ${i}` : `client ${i}` }))
  const texte = (x) => x.nom
  const tout = localPage(items, texte, '', 3)
  assert.equal(tout.total, 120); assert.equal(tout.rows.length, 20); assert.equal(tout.info.page, 3)
  const cherche = localPage(items, texte, 'ANALYSTE', 9)
  assert.equal(cherche.total, 60); assert.equal(cherche.info.page, 2); assert.equal(cherche.rows.length, 10)
  assert.equal(localPage(null, texte, '', 1).total, 0)
})

test('dernière file : oubliée à la déconnexion et quand un autre compte arrive dans le même onglet', async () => {
  const { claimQueue, forgetQueue, queuePath, rememberQueue } = await import('../src/queue.js')
  const store = new Map()
  globalThis.sessionStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => { store.set(k, String(v)) },
    removeItem: (k) => { store.delete(k) },
  }
  try {
    claimQueue('analyste_a')
    rememberQueue('?q=serveur-paie&client=ACME')
    assert.equal(queuePath(), '/tickets?q=serveur-paie&client=ACME')
    claimQueue('analyste_a')                                   // même compte après une session expirée : file gardée
    assert.equal(queuePath(), '/tickets?q=serveur-paie&client=ACME')
    claimQueue('analyste_b')                                   // autre compte, sans déconnexion entre les deux
    assert.equal(queuePath(), '/tickets')
    rememberQueue('?q=autre')
    forgetQueue()                                              // déconnexion explicite
    assert.equal(queuePath(), '/tickets')
    assert.equal(store.size, 0)
    claimQueue('analyste_b')
    assert.equal(queuePath(), '/tickets')
  } finally {
    delete globalThis.sessionStorage
  }
})

test('console : période, criticité, règle et machine font l\'aller-retour par l\'URL ; valeurs abîmées ignorées', () => {
  const f = { ...DEFAULTS, periode: 'perso', du: '2026-12-01T00:00', au: '2026-12-02T12:30', criticite: 'Critique,Élevée', regle: '5712', agent: 'srv-web-01', client: 'ACME,BETA' }
  assert.deepEqual(filtersFromSearch(new URLSearchParams(filtersToSearch(f)).toString()), f)
  const bad = filtersFromSearch('?periode=siecle&criticite=Grave,Moyenne&du=2026-12-01T00:00')
  assert.equal(bad.periode, ''); assert.equal(bad.criticite, 'Moyenne'); assert.equal(bad.du, '')
  assert.equal(filtersFromSearch('?periode=perso&du=2026-99-99T00:00').du, '')
})

test('période : fenêtre glissante ou bornes saisies en UTC', () => {
  const now = Date.parse('2026-12-24T12:00:00Z')
  assert.deepEqual(bornesPeriode({ periode: '24h' }, now), { vu_depuis: '2026-12-23T12:00:00.000Z' })
  assert.deepEqual(bornesPeriode({ periode: '' }, now), {})
  assert.deepEqual(bornesPeriode({ periode: 'perso', du: '2026-12-01T08:00', au: '' }, now), { vu_depuis: '2026-12-01T08:00:00Z', vu_avant: undefined })
})

test('filtres à choix multiples, résumé de la criticité, présence d\'un filtre', () => {
  assert.equal(basculer('', 'ACME'), 'ACME'); assert.equal(basculer('ACME,BETA', 'ACME'), 'BETA')
  assert.deepEqual(resumeCriticite('Élevée,Critique'), { min: 'Élevée' })
  assert.deepEqual(resumeCriticite('Critique'), { valeurs: ['Critique'] })
  assert.deepEqual(resumeCriticite('Faible,Critique'), { valeurs: ['Critique', 'Faible'] })
  assert.ok(!filtreActif({ ...DEFAULTS, sort: 'ref', page: '3' }) && filtreActif({ ...DEFAULTS, regle: '5712' }))
})

test('titre sans la machine : seul le suffixe exact est retiré', () => {
  assert.equal(titreSansMachine({ title: 'sshd: échec - srv-web-01', agent_name: 'srv-web-01' }), 'sshd: échec')
  assert.equal(titreSansMachine({ title: 'x - agent inconnu', agent_name: '' }), 'x')
  assert.equal(titreSansMachine({ title: 'Titre corrigé à la main', agent_name: 'srv-web-01' }), 'Titre corrigé à la main')
})

test('file de l\'équipe : le tri par création est écrit, dans les deux sens', () => {
  assert.deepEqual(filtersToSearchEquipe({ ...DEFAULTS, sort: 'last_seen' }), {})
  assert.deepEqual(filtersToSearchEquipe(DEFAULTS), { sort: 'created' })
  assert.deepEqual(filtersToSearchEquipe({ ...DEFAULTS, order: 'asc' }), { sort: 'created', order: 'asc' })
})
