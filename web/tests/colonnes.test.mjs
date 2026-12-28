// Colonnes de la file : préférences abîmées ignorées, largeurs bornées, poignée d'« Incident » reportée sur sa voisine.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { basculerColonne, COLONNES, fixerLargeur, LARGEUR_MAX, LARGEUR_MIN, normaliser, poignee, visibles } from '../src/colonnes.js'

const neuf = normaliser(null)

test('préférences : défaut, valeurs abîmées, colonnes fixes jamais masquées', () => {
  assert.deepEqual(neuf, { masquees: [], largeurs: {} })
  assert.deepEqual(normaliser('{pas du json'), neuf)
  assert.deepEqual(normaliser('{"masquees":["ref","incident","client","x","client"],"largeurs":{"machine":9999,"incident":10,"y":5,"regle":"a"}}'),
    { masquees: ['client'], largeurs: { machine: LARGEUR_MAX } })
})

test('masquer, afficher, régler', () => {
  const p = basculerColonne(neuf, 'client')
  assert.equal(visibles(p).length, COLONNES.length - 1)
  assert.deepEqual(basculerColonne(p, 'client'), neuf)
  assert.equal(fixerLargeur(neuf, 'machine', 3).largeurs.machine, LARGEUR_MIN)
})

test('poignées : la colonne, sa voisine pour « Incident », aucune sur la dernière', () => {
  assert.equal(poignee(neuf, 'ref').cible.id, 'ref')
  const p = poignee(basculerColonne(neuf, 'machine'), 'incident')
  assert.equal(p.cible.id, 'regle'); assert.equal(p.sens, -1)
  assert.equal(poignee(neuf, 'assigne'), null)
})
