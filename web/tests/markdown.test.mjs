import assert from 'node:assert/strict'
import { test } from 'node:test'
import { blocs, enLigne, lienSur } from '../src/markdown.js'

test('titres, paragraphes et listes imbriquées', () => {
  const b = blocs('## Consignes\n- Ne pas isoler **dc-01**\n  - sauf accord\n- [x] vu\n\nTexte\nsuite')
  assert.deepEqual(b.map((x) => x.t), ['titre', 'liste', 'para'])
  assert.equal(b[0].niveau, 2)
  assert.equal(b[1].items.length, 2)
  assert.equal(b[1].items[0].enfants[1].t, 'gras')
  assert.equal(b[1].items[0].blocs[0].items.length, 1)
  assert.equal(b[1].items[1].coche, true)
  assert.equal(b[2].lignes.length, 2)
})

test('une balise reste du texte ; un lien dangereux aussi', () => {
  assert.deepEqual(enLigne('<img src=x onerror=alert(1)>'), [{ t: 'texte', v: '<img src=x onerror=alert(1)>' }])
  for (const u of ['javascript:alert(1)', 'data:text/html,x', '//exemple.test', '/\\exemple.test', 'JAVASCRIPT:x']) assert.ok(!lienSur(u), u)
  assert.ok(!enLigne('[clic](javascript:x)').some((n) => n.t === 'lien'))
  assert.deepEqual(enLigne('[DER-12](/tickets/ACME-1)')[0], { t: 'lien', url: '/tickets/ACME-1', enfants: [{ t: 'texte', v: 'DER-12' }] })
  assert.equal(enLigne('voir https://exemple.test/a.').find((n) => n.t === 'lien').url, 'https://exemple.test/a')
})

test('code, tableau, citation, filet', () => {
  const b = blocs('```\n# pas un titre\n```\n| a | b |\n|---|---|\n| 1 | 2 |\n\n> cité\n\n---')
  assert.deepEqual(b.map((x) => x.t), ['code', 'table', 'citation', 'filet'])
  assert.equal(b[0].v, '# pas un titre')
  assert.equal(b[1].rangs[0].length, 2)
})

test('saisie hostile : lue vite, sans débordement', () => {
  const debut = Date.now()
  for (const s of ['*'.repeat(20000), '['.repeat(20000), '> '.repeat(10000), '- '.repeat(10000), '|'.repeat(10000) + '\n' + '-|'.repeat(5000), '`'.repeat(20000), Array.from({ length: 199 }, (_, i) => ' '.repeat(i) + '- x').join('\n')]) assert.ok(Array.isArray(blocs(s)))
  assert.ok(Date.now() - debut < 2000)
})

test('jokers : les étoiles d\'un nom de fichier ou de machine restent lisibles', () => {
  for (const s of ['Ignorer *.exe et *.dll', '*.corp.local, *.lab.local', 'srv-*,dc-*', '*.exe,*.dll', 'C:\\Temp\\*, D:\\*', '10.0.*.* et 10.1.*']) assert.deepEqual(enLigne(s).map((n) => n.v ?? '?').join(''), s)
  assert.deepEqual(enLigne('un *mot important* ici').map((n) => n.t), ['texte', 'italique', 'texte'])
  assert.equal(enLigne('(*a*)')[1].t, 'italique')
})

test('liste numérotée coupée par une ligne vide : les numéros écrits sont gardés', () => {
  assert.deepEqual(blocs('1. a\n\n2. b\n\n3. c').map((b) => b.debut), [1, 2, 3])
})
