// Export syslog du journal d'audit dans « État du système » : pastille verte seulement « à jour », rouge en échec
// ou en retard, détail (retard, dernier succès, dernière erreur) seulement si l'export est configuré.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { EXPORT_EN_ECHEC, EXPORT_EN_RETARD, exportDetail, exportTone } from '../src/exportAudit.js'

test('pastille : verte seulement « à jour », rouge en échec, en retard ou pour un état inconnu', () => {
  assert.equal(exportTone('à jour'), 'ok')
  assert.equal(exportTone('non configuré'), '')
  assert.equal(exportTone(EXPORT_EN_ECHEC), 'danger')
  assert.equal(exportTone(EXPORT_EN_RETARD), 'danger')
  // Valeurs d'un serveur plus ancien, ou inconnues : jamais vertes.
  for (const v of ['configuré', 'configuré, aucun envoi depuis le démarrage', '', undefined, null]) assert.equal(exportTone(v), 'danger')
})

test('détail : absent sans destination, complet sinon', () => {
  assert.equal(exportDetail(undefined), null)
  assert.equal(exportDetail({ etat: 'non configuré', destination: null }), null)
  assert.deepEqual(exportDetail({ etat: 'à jour', protocole: 'tls', destination: '[::1]:6514', max_octets: 1024, envois: 12,
    tronquees: 1, echecs: 0, retard: 0, retard_portails: 0, retard_depuis: null, details: 'masques', tache: true,
    dernier_succes: '2026-12-23T10:00:00.000Z', derniere_erreur: null, derniere_erreur_at: null }),
  { protocole: 'TLS', chiffre: true, fiable: true, destination: '[::1]:6514', retard: 0, retardPortails: 0, retardDepuis: null,
    details: 'masques', tache: true, dernierSucces: '2026-12-23T10:00:00.000Z', echecs: 0, tronquees: 1, maxOctets: 1024, erreur: null })
  const d = exportDetail({ etat: 'en échec', protocole: 'udp', destination: 'wazuh:514', echecs: 3, retard: 42, retard_portails: 2,
    retard_depuis: '2026-12-23T09:00:00.000Z', tache: false, dernier_succes: null,
    derniere_erreur: 'ConnectionRefusedError : [Errno 111] Connection refused', derniere_erreur_at: '2026-12-23T10:05:00.000Z' })
  assert.equal(d.dernierSucces, null)
  assert.equal(d.echecs, 3)
  assert.equal(d.retard, 42)
  assert.equal(d.retardPortails, 2)
  assert.equal(d.retardDepuis, '2026-12-23T09:00:00.000Z')
  assert.equal(d.fiable, false)
  assert.equal(d.chiffre, false)
  assert.equal(d.tache, false)
  assert.deepEqual(d.erreur, { texte: 'ConnectionRefusedError : [Errno 111] Connection refused', date: '2026-12-23T10:05:00.000Z' })
})

test('détail : réponse d\'un serveur plus ancien (sans retard ni détails)', () => {
  const d = exportDetail({ etat: 'à jour', protocole: 'udp', destination: 'wazuh:514', echecs: 0 })
  assert.equal(d.retard, 0)
  assert.equal(d.details, null)
  assert.equal(d.tache, true)
})
