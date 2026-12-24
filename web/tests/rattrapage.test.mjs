// Rattrapage des alertes de Wazuh 4.x : état d'un client et vue d'« État du système » (ADR-0049).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { rattrapageEtat, rattrapageTone, rattrapageVue } from '../src/rattrapage.js'

const client = (plus) => ({ client: 'ACME', active: true, concerne: true, wazuh5: false, lu_le: '2026-12-24T08:00:00Z',
  erreur: null, en_reprise: false, rattrapees_24h: 0, rattrapees_total: 0, ...plus })

test('état du rattrapage d\'un client : le plus grave l\'emporte', () => {
  assert.equal(rattrapageEtat(null), null)
  assert.equal(rattrapageEtat(client({ concerne: false, wazuh5: true, active: false })), 'sans objet : client en Wazuh 5')
  assert.equal(rattrapageEtat(client({ concerne: false })), "sans objet : l'indexeur n'est pas réglé")
  assert.equal(rattrapageEtat(client({ active: false, erreur: 'x' })), 'coupé')
  assert.equal(rattrapageEtat(client({ erreur: 'indexeur injoignable' })), 'en échec')
  assert.equal(rattrapageEtat(client({ lu_le: null })), 'en attente du premier passage')
  assert.equal(rattrapageEtat(client({})), 'actif')
})

test('ton : vert quand il passe, rouge en échec, orange quand un Admin l\'a coupé', () => {
  assert.equal(rattrapageTone('actif'), 'ok')
  assert.equal(rattrapageTone('en échec'), 'danger')
  assert.equal(rattrapageTone('coupé'), 'warn')
  assert.equal(rattrapageTone('en attente du premier passage'), '')
})

test('vue d\'État du système', () => {
  assert.equal(rattrapageVue(undefined), null)
  assert.equal(rattrapageVue({ clients: 'x' }), null)
  const v = rattrapageVue({ intervalle_s: 60, delai_s: 300, clients: [
    client({ rattrapees_24h: 4 }), client({ client: 'BETA', active: false, rattrapees_24h: 1 }),
    client({ client: 'DELTA', erreur: 'refus' }), client({ client: 'ZETA' })] })
  assert.equal(v.total, 5)
  assert.equal(v.delaiMin, 5)
  assert.equal(v.coupeInstance, false)
  assert.deepEqual(v.avecRattrapage.map((c) => [c.client, c.rattrapees]), [['ACME', 4], ['BETA', 1]])
  assert.deepEqual(v.coupes, ['BETA'])
  assert.deepEqual(v.enEchec, ['DELTA'])
  assert.equal(v.suivis, 3)
  assert.equal(rattrapageVue({ intervalle_s: 0, delai_s: 300, clients: [] }).coupeInstance, true)
})
