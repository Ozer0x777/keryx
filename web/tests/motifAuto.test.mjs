import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import EN from '../src/i18n.en.js'
import { motifAuto } from '../src/motifAuto.js'

const TEXTE = 'Threshold franchi : 62.5 % de false positives (5 sur 8 tickets qualifiés) sur 30 jours, pour un threshold de 50 % sur au moins 3 tickets qualifiés. Tuning ouvert par Keryx : décrire les conditions et compléter le motif avant de le proposer.'

test('motif écrit par Keryx : reconnu, chiffres gardés, traduit', () => {
  assert.equal(motifAuto(TEXTE), TEXTE)
  const cle = Object.keys(EN).find((k) => k.startsWith('Threshold franchi : {taux}'))
  assert.ok(cle && !/[éèà]/.test(EN[cle]))
  for (const v of ['taux', 'fp', 'n', 'jours', 'seuil', 'min']) assert.ok(EN[cle].includes('{' + v + '}'))
})

test('motif repris par une personne : montré tel quel', () => {
  assert.equal(motifAuto(TEXTE + ' Scanner interne.'), null)
  assert.equal(motifAuto(''), null)
  assert.equal(motifAuto(null), null)
})

test('avertissements des tunings : le texte du serveur est bien la clé de traduction', () => {
  const lire = (f) => readFileSync(new URL('../../keryx/' + f, import.meta.url), 'utf8').replace(/"\s*\n\s*"/g, '')
  for (const [f, debut] of [['wazuh_xml.py', 'Les événements écartés ne comptent plus'], ['wazuh_sigma.py', "La rule lue dans l'indexer"]]) {
    const cle = Object.keys(EN).find((k) => k.startsWith(debut))
    assert.ok(cle && lire(f).includes(cle), f)
  }
})

test('le texte du serveur a toujours la forme attendue', () => {
  const py = readFileSync(new URL('../../keryx/reglages.py', import.meta.url), 'utf8')
  for (const bout of ['Threshold franchi : {x[', 'tickets qualifiés) sur {s[', 'tickets qualifiés. Tuning ouvert par Keryx : décrire les conditions et ', 'compléter le motif avant de le proposer.']) assert.ok(py.includes(bout), bout)
})
