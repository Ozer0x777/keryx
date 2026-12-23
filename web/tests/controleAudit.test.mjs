// Contrôle automatique du journal d'audit dans « État du système » : pastille verte seulement « intègre », rouge
// si la chaîne est rompue ou si la tâche a pris du retard ; détail du dernier point de contrôle et des ruptures.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { CONTROLE_EN_RETARD, CONTROLE_ROMPU, controleDetail, controleTone } from '../src/controleAudit.js'

test('pastille : verte seulement « intègre », neutre avant le premier passage ou tâche coupée, rouge sinon', () => {
  assert.equal(controleTone('intègre'), 'ok')
  assert.equal(controleTone('en attente'), '')
  assert.equal(controleTone('coupé'), '')
  assert.equal(controleTone(CONTROLE_ROMPU), 'danger')
  assert.equal(controleTone(CONTROLE_EN_RETARD), 'danger')
  for (const v of ['', undefined, null, 'autre']) assert.equal(controleTone(v), 'danger')
})

test('détail : absent pour un serveur plus ancien, rupture avec le numéro de la première entrée en défaut', () => {
  assert.equal(controleDetail(undefined), null)
  assert.equal(controleDetail({}), null)
  const d = controleDetail({ etat: 'rompu', tache: true, intervalle_s: 86400, seq_defaut: 1204, motif: 'sceau faux',
    rompu_depuis: '2026-12-23T10:00:00.000Z', verifie_at: '2026-12-23T10:00:00.000Z', portee: 'incrémentale',
    point: { seq: 1100, sceau: 'ab', valeur: '1100:ab', date: '2026-12-22T10:00:00.000Z', fichier: true, horodatage: null },
    points: 12, fichier: '/var/lib/keryx-controle/keryx-points-de-controle.jsonl', erreur_fichier: null, horodatage: false,
    portails_rompus: [{ client: 'ACME', seq: 42 }] })
  assert.equal(d.rompu, true)
  assert.equal(d.seqDefaut, 1204)
  assert.equal(d.motif, 'sceau faux')
  assert.equal(d.heures, 24)
  assert.deepEqual(d.point, { seq: 1100, valeur: '1100:ab', date: '2026-12-22T10:00:00.000Z', fichier: true, horodatage: null })
  assert.deepEqual(d.portailsRompus, [{ client: 'ACME', seq: 42 }])
})

test('détail : état intègre sans point (journal vide), tâche coupée dans ce processus', () => {
  const d = controleDetail({ etat: 'intègre', tache: false, intervalle_s: 0, seq_defaut: null, point: null, portails_rompus: [] })
  assert.equal(d.rompu, false)
  assert.equal(d.seqDefaut, null)
  assert.equal(d.point, null)
  assert.equal(d.tache, false)
  assert.equal(d.heures, 0)
  assert.deepEqual(d.portailsRompus, [])
})
