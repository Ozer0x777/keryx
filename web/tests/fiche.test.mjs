// Fiche ticket : un seul envoi à la fois, ticket clos, relecture après refus, ordre des lectures, destination du commentaire.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ENVOI_IGNORE, unSeulEnvoi } from '../src/envoi.js'
import { destinationCommentaire, doitRelire, estOuvert, memoTexte, noticeClos, ordre, refsAvecReponse } from '../src/fiche.js'

test('double clic : un seul envoi part, le second est ignoré, puis le bouton redevient utilisable', async () => {
  const etats = []
  const envoyer = unSeulEnvoi((v) => etats.push(v))
  let appels = 0
  let finir
  const lent = () => { appels += 1; return new Promise((r) => { finir = r }) }
  const premier = envoyer(lent)
  const second = await envoyer(lent)
  assert.equal(second, ENVOI_IGNORE)
  assert.equal(appels, 1)
  assert.equal(envoyer.enCours(), true)
  finir('fait')
  assert.equal(await premier, 'fait')
  assert.equal(envoyer.enCours(), false)
  assert.deepEqual(etats, [true, false])
  assert.equal(await envoyer(async () => 'encore'), 'encore')
  assert.equal(appels, 1)
})

test('un envoi qui échoue libère le bouton et laisse passer l\'erreur', async () => {
  const envoyer = unSeulEnvoi()
  await assert.rejects(envoyer(async () => { throw new Error('refus') }), /refus/)
  assert.equal(envoyer.enCours(), false)
  assert.equal(await envoyer(async () => 1), 1)
})

test('ticket clos : seuls les trois statuts ouverts acceptent une réponse', () => {
  for (const s of ['nouveau', 'en_evaluation', 'en_reponse']) assert.equal(estOuvert(s), true)
  for (const s of ['cloture', 'faux_positif', 'retour_experience', undefined]) assert.equal(estOuvert(s), false)
  assert.match(noticeClos(true), /réouverture/)
  assert.match(noticeClos(false), /Ticket clos/)
})

test('refus du serveur : la fiche est relue pour un conflit, un droit retiré ou un ticket disparu, pas pour une saisie invalide', () => {
  for (const status of [403, 404, 409]) assert.equal(doitRelire({ status }), true)
  for (const status of [400, 413, 422, 500, undefined]) assert.equal(doitRelire({ status }), false)
  assert.equal(doitRelire(new Error('coupure')), false)
  assert.equal(doitRelire(null), false)
})

test('lectures proches : seule la réponse de la dernière lecture est appliquée', () => {
  const o = ordre()
  const a = o.depart()
  const b = o.depart()
  assert.equal(o.aJour(a), false)
  assert.equal(o.aJour(b), true)
})

test('texte des commentaires : calculé une seule fois tant que le contenu ne change pas', () => {
  let n = 0
  const texte = memoTexte((html) => { n += 1; return html.startsWith('<p>') ? html.slice(3, -4) : html }, 2)   // texte du paragraphe
  assert.equal(texte(1, '<p>un</p>'), 'un')
  assert.equal(texte(1, '<p>un</p>'), 'un')
  assert.equal(n, 1)
  assert.equal(texte(1, '<p>modifié</p>'), 'modifié')
  assert.equal(n, 2)
  texte(2, 'deux'); texte(3, 'trois')          // taille bornée : la plus ancienne entrée sort
  assert.equal(texte(3, 'trois'), 'trois')
  assert.equal(n, 4)
  texte(1, '<p>modifié</p>')
  assert.equal(n, 5)
})

test('destination du commentaire : dite avant l\'envoi, client nommé', () => {
  const interne = destinationCommentaire({ isClient: false, visible: false, client: 'Client A' })
  assert.equal(interne.cls, 'interne')
  assert.match(interne.texte, /restera interne/)
  assert.match(interne.texte, /Client A/)
  const visible = destinationCommentaire({ isClient: false, visible: true, client: 'Client A' })
  assert.equal(visible.cls, 'client')
  assert.match(visible.texte, /publié au client Client A/)
  assert.equal(destinationCommentaire({ isClient: true, visible: true, client: 'Client A' }).cls, 'soc')
})

test('cloche : seules les réponses non lues désignent des tickets à relire', () => {
  const items = [
    { kind: 'reponse_client', ref: 'A-1', read: false }, { kind: 'reponse_soc', ref: 'A-2', read: false },
    { kind: 'reponse_client', ref: 'A-1', read: false }, { kind: 'reponse_client', ref: 'A-3', read: true },
    { kind: 'assignation', ref: 'A-4', read: false },
  ]
  assert.deepEqual(refsAvecReponse(items), ['A-1', 'A-2'])
  assert.deepEqual(refsAvecReponse(items, 1), ['A-1'])      // une seule nouvelle notification : la plus récente
  assert.deepEqual(refsAvecReponse(items, 0), [])
  assert.deepEqual(refsAvecReponse(undefined), [])
})
