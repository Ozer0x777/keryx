// Analyse par le modèle local : quand relancer, quand évaluer, rendu de la demande de logs.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dateDemande, dureeS, enCours, libelleStatut, motifRelance, peutEvaluer, peutNoter, peutRelancer, phraseDemande, typeDemande } from '../src/analyseLlm.js'

test('relancer : jamais pendant une analyse, jamais sur un ticket clos, jamais fonction coupée', () => {
  const data = (actif, ...statuts) => ({ actif, analyses: statuts.map((statut) => ({ statut })) })
  assert.equal(peutRelancer(data(true), 'nouveau'), true)
  assert.equal(peutRelancer(data(true, 'terminee'), 'en_reponse'), true)
  assert.equal(peutRelancer(data(true, 'erreur'), 'en_evaluation'), true)
  assert.equal(peutRelancer(data(true, 'attente_logs'), 'en_evaluation'), true)
  for (const s of ['en_attente', 'en_cours', 'suspendue']) assert.equal(peutRelancer(data(true, 'terminee', s), 'nouveau'), false)
  for (const s of ['cloture', 'faux_positif', 'retour_experience']) assert.equal(peutRelancer(data(true), s), false)
  assert.equal(peutRelancer(data(false), 'nouveau'), false)
  assert.equal(peutRelancer(null, 'nouveau'), false)
  assert.equal(enCours(undefined), false)
})

test('évaluer : seulement une analyse qui a produit un résultat', () => {
  for (const s of ['terminee', 'attente_logs']) assert.equal(peutEvaluer({ statut: s }), true)
  for (const s of ['en_attente', 'en_cours', 'erreur']) assert.equal(peutEvaluer({ statut: s }), false)
  assert.equal(peutEvaluer(undefined), false)
})

test('libellés : un statut inconnu reste lisible, la demande de logs ne contient que du texte', () => {
  assert.equal(libelleStatut('inconnu'), 'inconnu')
  assert.match(libelleStatut('attente_logs'), /logs/)
  const p = phraseDemande({ equipement: 'srv-web-01', debut: '14:00', fin: '15:00', type: 'auth', motif: '<b>x</b>' })
  assert.match(p, /srv-web-01/)
  assert.equal(phraseDemande(null), '')
  assert.equal(dureeS(18700), '19 s')
  assert.equal(dureeS(null), '')
})

test('relance grisée : le motif est dit, et il est vide quand la relance est possible', () => {
  const data = (actif, ...statuts) => ({ actif, analyses: statuts.map((statut) => ({ statut })) })
  assert.equal(motifRelance(data(true, 'terminee'), 'nouveau'), '')
  assert.match(motifRelance(data(false, 'terminee'), 'nouveau'), /désactivée/)
  assert.match(motifRelance(data(true), 'cloture'), /Ticket clos/)
  assert.match(motifRelance(data(true, 'suspendue'), 'nouveau'), /suspendues/)
  assert.match(motifRelance(data(true, 'en_cours'), 'nouveau'), /déjà en file/)
  assert.match(motifRelance(null, 'nouveau'), /désactivée/)
})

test('avis : un avis déjà donné ne se renvoie pas, l\'avis contraire reste possible', () => {
  const a = { statut: 'terminee', ma_note: -1 }
  assert.equal(peutNoter(a, -1), false)
  assert.equal(peutNoter(a, 1), true)
  assert.equal(peutNoter({ statut: 'terminee', ma_note: null }, -1), true)
  assert.equal(peutNoter({ statut: 'erreur', ma_note: null }, 1), false)
})

test('demande de logs : dates au format de la fiche, type construit depuis le journal et les événements', () => {
  assert.equal(dateDemande('2026-03-04T07:45:00+00:00'), '2026-03-04 07:45 UTC')
  assert.equal(dateDemande('2026-03-04T09:45:00+02:00'), '2026-03-04 07:45 UTC')
  assert.equal(dateDemande('14:00'), '14:00')
  assert.equal(dateDemande(null), '?')
  assert.equal(typeDemande({ journal: 'Security', event_ids: [4624, 4625], type: 'Security (événements 4624, 4625)' }), 'Security (événements 4624, 4625)')
  assert.equal(typeDemande({ journal: 'Security', event_ids: [] }), 'Security')
  assert.equal(typeDemande({ type: 'auth' }), 'auth')
  const p = phraseDemande({ equipement: 'poste-01', debut: '2026-03-04T07:45:00+00:00', fin: '2026-03-04T08:15:00+00:00', journal: 'Security', event_ids: [4624], motif: 'x' })
  assert.match(p, /de 2026-03-04 07:45 UTC à 2026-03-04 08:15 UTC/)
  assert.doesNotMatch(p, /T07:45:00/)
})
