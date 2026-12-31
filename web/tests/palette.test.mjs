import assert from 'node:assert/strict'
import { test } from 'node:test'
import { commandesPour, estReference, preuve } from '../src/palette.js'
import { DEFAULTS, filtersFromSearch, filtreActif, grouper } from '../src/queue.js'

test('référence de ticket reconnue, adresse IP non', () => {
  assert.ok(estReference('acme-12') && estReference('ACME-1042'))
  assert.ok(!estReference('185.220') && !estReference('acme-') && !estReference('srv-web-01'))
})

test('preuve : le champ et sa valeur complète avant le reste ; rien de plus quand seul le titre correspond', () => {
  assert.equal(preuve([{ ou: 'titre', extrait: 'x' }, { ou: 'alerte', champ: 'data.srcip', extrait: '185', valeur: '185.220.101.47' }]), 'data.srcip = 185.220.101.47')
  assert.equal(preuve([{ ou: 'agent', champ: null, extrait: 'srv-web-01' }]), 'agent : srv-web-01')
  assert.equal(preuve([{ ou: 'titre', champ: null, extrait: 'x' }]), '')
})

test('commandes : filtrées par mots, sans accents ; toutes gardées quand aucune ne correspond', () => {
  const c = [{ texte: "M'assigner le ticket sélectionné" }, { texte: 'Qualifier en false positive' }]
  assert.deepEqual(commandesPour(c, 'selectionne'), [c[0]])
  assert.equal(commandesPour(c, '185.220').length, 2)
  assert.equal(commandesPour(c, '').length, 2)
})

test('regroupement : ordre de la file gardé, une même machine de deux clients reste séparée', () => {
  const t = [{ ref: 'A-2', title: 'x', client_key: 'A', client: 'Acme', agent_name: 'dc', rule_id: '1' }, { ref: 'B-1', title: 'x', client_key: 'B', client: 'Beta', agent_name: 'dc', rule_id: '1' }, { ref: 'A-1', title: 'x', client_key: 'A', client: 'Acme', agent_name: 'dc', rule_id: '2' }]
  assert.deepEqual(grouper(t, 'machine').map((g) => g.items.map((x) => x.ref)), [['A-2', 'A-1'], ['B-1']])
  assert.deepEqual(grouper(t, 'regle').map((g) => g.items.length), [2, 1])
  assert.equal(grouper(t, '').length, 1)
  assert.equal(filtersFromSearch('?groupe=nimporte').groupe, '')
  assert.ok(!filtreActif({ ...DEFAULTS, groupe: 'regle' }))
})
