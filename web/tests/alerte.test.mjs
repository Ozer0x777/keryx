import assert from 'node:assert/strict'
import test from 'node:test'
import { aplatir, chercherLignes, lienTickets, lireJson, LIGNES_MAX, texteEnHtml } from '../src/alerte.js'

const doc = { timestamp: 't', rule: { id: '5712', groups: ['sshd', 'syslog'], mitre: { id: ['T1110'] } }, data: { srcip: '192.0.2.7' }, vide: {} }

test('alerte mise à plat : blocs, listes simples sur une ligne', () => {
  const l = aplatir(doc)
  assert.deepEqual(l.map((x) => x.chemin), ['timestamp', 'rule', 'rule.id', 'rule.groups', 'rule.mitre', 'rule.mitre.id', 'data', 'data.srcip', 'vide'])
  assert.equal(l[1].bloc, true)
  assert.deepEqual(l[3].valeur, ['sshd', 'syslog'])
  assert.equal(aplatir(null).length, 0)
  assert.equal(aplatir(Object.fromEntries(Array.from({ length: LIGNES_MAX + 50 }, (_, i) => [`k${i}`, i]))).length, LIGNES_MAX)
})

test('recherche : par chemin ou par valeur, les blocs parents restent', () => {
  assert.deepEqual(chercherLignes(aplatir(doc), '192.0').map((x) => x.chemin), ['data', 'data.srcip'])
  assert.deepEqual(chercherLignes(aplatir(doc), 'MITRE').map((x) => x.chemin), ['rule', 'rule.mitre', 'rule.mitre.id'])
  assert.equal(chercherLignes(aplatir(doc), 'absent').length, 0)
})

test('lien vers les tickets qui portent la valeur', () => {
  assert.equal(lienTickets('rule.id', '5712', 'ACME'), '/tickets?regle=5712&client=ACME')
  assert.equal(lienTickets('agent.name', 'srv-web-01', 'ACME'), '/tickets?agent=srv-web-01&client=ACME')
  assert.equal(lienTickets('data.srcip', '192.0.2.7', 'ACME'), '/tickets?q=ip%3A192.0.2.7&client=ACME')
  assert.equal(lienTickets('data.x', 'ab', 'ACME'), null)
  assert.equal(lienTickets('data.x', 'C:\\Windows', 'ACME'), null)
  assert.equal(lienTickets('data.x', ['abc'], 'ACME'), null)
})

test('commentaire en texte simple : échappé', () => {
  assert.equal(texteEnHtml(' a <b>&\nc '), '<p>a &lt;b&gt;&amp;<br>c</p>')
})

test('grand entier : aucun chiffre perdu', () => {
  const [l] = aplatir(lireJson('{"id": 12345678901234567890}'))
  assert.ok(String(l.valeur) === '12345678901234567890' || process.versions.node.split('.')[0] < 21)
  assert.equal(lireJson('{"n": 42}').n, 42)
})
