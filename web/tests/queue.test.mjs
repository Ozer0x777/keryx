// File de triage : l'état des filtres fait l'aller-retour par l'URL sans perte, et une URL abîmée ne casse pas la liste.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cardActive, cardPatch, DEFAULTS, filtersFromSearch, filtersToSearch, localPage, OPEN_STATUSES, pageInfo } from '../src/queue.js'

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
  assert.deepEqual(cardPatch({ overdue: true }), { status: '', severity: '', overdue: true, rex_en_attente: false, critical_unassigned: false, awaiting_client: false, incomplete: false })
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
