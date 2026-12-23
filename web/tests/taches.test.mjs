// Tâches de fond dans « État du système » : état de chaque tâche, vue à afficher (ADR-0043).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dureeLisible, tacheEtat, tacheTone, tachesVue } from '../src/taches.js'

const tache = (plus) => ({ nom: 'astreinte', active: true, intervalle_s: 60, en_cours: false, en_retard: false, en_echec: false,
  dernier_debut_at: '2026-12-23T10:00:00Z', duree_ms: 42, detenteur: null, dernier_detenteur: 'keryx:7:worker',
  derniere_erreur: null, derniere_erreur_at: null, ...plus })

test('état d\'une tâche : le plus grave l\'emporte', () => {
  assert.equal(tacheEtat(tache({ active: false, en_retard: true })), 'coupée')
  assert.equal(tacheEtat(tache({ en_retard: true, en_echec: true, en_cours: true })), 'en retard')
  assert.equal(tacheEtat(tache({ en_echec: true, en_cours: true })), 'en échec')
  assert.equal(tacheEtat(tache({ en_cours: true })), 'en cours')
  assert.equal(tacheEtat(tache({})), 'à jour')
  assert.equal(tacheEtat(tache({ dernier_debut_at: null })), 'en attente')
})

test('ton de la pastille : rouge en retard ou en échec, vert seulement quand la tâche passe', () => {
  assert.equal(tacheTone('à jour'), 'ok')
  assert.equal(tacheTone('en cours'), 'ok')
  assert.equal(tacheTone('en retard'), 'danger')
  assert.equal(tacheTone('en échec'), 'danger')
  assert.equal(tacheTone('en attente'), '')
  assert.equal(tacheTone('coupée'), '')
})

test('durée lisible', () => {
  assert.equal(dureeLisible(null), '')
  assert.equal(dureeLisible(42), '42 ms')
  assert.equal(dureeLisible(1500), '1.5 s')
  assert.equal(dureeLisible(185000), '185 s')
})

test('vue : tâches actives seulement, processus du bail ou du dernier passage, erreur du dernier passage', () => {
  assert.equal(tachesVue(undefined), null)
  assert.equal(tachesVue({ mode: 'api' }), null)
  const vue = tachesVue({ mode: 'worker', liste: [
    tache({}),
    tache({ nom: 'analyse-llm', en_cours: true, detenteur: 'keryx:9:worker', dernier_detenteur: 'ancien:1:api' }),
    tache({ nom: 'export-audit', en_echec: true, derniere_erreur: 'EnvoiSyslogRefuse', derniere_erreur_at: '2026-12-23T10:01:00Z' }),
    tache({ nom: 'synchro-portails', en_retard: true, derniere_erreur: 'ancienne' }),
    tache({ nom: 'parc-wazuh', active: false }),
    tache({ nom: 'future-tache' }),
  ] })
  assert.equal(vue.lieu, 'dans le processus worker (keryx worker)')
  assert.deepEqual(vue.actives.map((t) => [t.nom, t.etat]), [['astreinte', 'à jour'], ['analyse-llm', 'en cours'],
    ['export-audit', 'en échec'], ['synchro-portails', 'en retard'], ['future-tache', 'à jour']])
  assert.equal(vue.coupees, 1)
  assert.equal(vue.retards, 1)
  assert.equal(vue.echecs, 1)
  assert.equal(vue.actives[0].libelle, 'Astreinte : escalade et relance')
  assert.equal(vue.actives[0].processus, 'keryx:7:worker')
  assert.equal(vue.actives[1].processus, 'keryx:9:worker')
  assert.deepEqual(vue.actives[2].erreur, { texte: 'EnvoiSyslogRefuse', date: '2026-12-23T10:01:00Z' })
  assert.equal(vue.actives[3].erreur, null)            // une erreur plus ancienne que le dernier succès n'est pas montrée
  assert.equal(vue.actives[4].libelle, 'future-tache')  // tâche inconnue de l'interface : son nom
})
