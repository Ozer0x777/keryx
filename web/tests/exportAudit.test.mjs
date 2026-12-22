// Export syslog du journal d'audit dans « État du système » : jamais de pastille verte sans envoi accepté,
// pastille rouge en échec, détail seulement si l'export est configuré.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { EXPORT_EN_ECHEC, exportDetail, exportTone } from '../src/exportAudit.js'

test('pastille : verte seulement « à jour », rouge en échec ou pour un état inconnu', () => {
  assert.equal(exportTone('à jour'), 'ok')
  assert.equal(exportTone('non configuré'), '')
  assert.equal(exportTone('configuré, aucun envoi depuis le démarrage'), '')
  assert.equal(exportTone(EXPORT_EN_ECHEC), 'danger')
  assert.equal(exportTone('en retard'), 'danger')
  // L'ancienne valeur « configuré » ne disait rien de l'envoi : elle n'est plus verte.
  for (const v of ['configuré', '', undefined, null]) assert.equal(exportTone(v), 'danger')
})

test('détail : absent sans destination, complet sinon', () => {
  assert.equal(exportDetail(undefined), null)
  assert.equal(exportDetail({ etat: 'non configuré', destination: null }), null)
  assert.deepEqual(exportDetail({ etat: 'à jour', protocole: 'udp', destination: '[::1]:514', max_octets: 1024, envois: 12,
    tronquees: 1, echecs: 0, dernier_succes: '2026-12-22T10:00:00.000Z', derniere_erreur: null, derniere_erreur_at: null }),
  { protocole: 'UDP', destination: '[::1]:514', dernierSucces: '2026-12-22T10:00:00.000Z', echecs: 0, tronquees: 1, maxOctets: 1024, erreur: null })
  const d = exportDetail({ etat: 'en échec', protocole: 'udp', destination: 'wazuh:514', echecs: 3, dernier_succes: null,
    derniere_erreur: 'gaierror : [Errno -2] Name or service not known', derniere_erreur_at: '2026-12-22T10:05:00.000Z' })
  assert.equal(d.dernierSucces, null)
  assert.equal(d.echecs, 3)
  assert.deepEqual(d.erreur, { texte: 'gaierror : [Errno -2] Name or service not known', date: '2026-12-22T10:05:00.000Z' })
})
