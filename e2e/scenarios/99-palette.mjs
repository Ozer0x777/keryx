import { eventually } from '../harness.mjs'

// Palette Ctrl+K (ADR-0052) : ouverture, recherche d'une adresse, clavier, commandes sur le ticket visé, vue regroupée.
export default async ({ BASE, check, login, stack, sql }) => {
  const send = (a) => fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${stack.seeds.apiKey}`, 'Content-Type': 'application/json' }, body: JSON.stringify(a) }).then((r) => r.json())
  const alerte = (id, agent) => ({ timestamp: new Date().toISOString(), id, rule: { id: '100980', level: 10, description: 'palette : sshd', groups: ['sshd'] }, agent: { id: agent.slice(-3), name: agent, ip: '10.20.8.2' }, data: { srcip: '203.0.113.88' }, full_log: 'Failed password from 203.0.113.88' })
  const r1 = (await send(alerte('pa1', 'srv-palette-081'))).ticket
  const r2 = (await send(alerte('pa2', 'srv-palette-082'))).ticket
  const m = await login('analyste')
  await m.goto(`${BASE}/endpoints`)
  await m.locator('main h1').first().waitFor()
  const pal = m.locator('dialog.palette')
  await m.keyboard.press('Control+k')
  await pal.waitFor()
  check(await pal.getByRole('combobox').evaluate((e) => e === document.activeElement), 'Ctrl+K : palette ouverte, saisie prête')
  check((await pal.getByRole('option', { name: /M'assigner/ }).count()) === 0, 'aucun ticket visé : pas de commande sur un ticket')
  await m.keyboard.type('203.0.113')
  const o1 = pal.getByRole('option', { name: new RegExp(r1) })
  check(await eventually(async () => (await o1.count()) === 1 && (await o1.innerText()).includes('data.srcip = 203.0.113.88')), 'adresse partielle : ticket trouvé, champ et valeur complète')
  if (process.env.E2E_SHOTS) await m.screenshot({ path: `${process.env.E2E_SHOTS}/palette.png` })
  check((await pal.locator('.palette-option').first().getAttribute('aria-selected')) === 'true', 'premier résultat choisi')
  await pal.getByRole('option', { name: 'Filtrer la liste sur data.srcip = 203.0.113.88' }).click()
  check(await eventually(async () => new URL(m.url()).searchParams.get('q') === 'ip:203.0.113.88' && (await pal.count()) === 0), 'filtrer la liste : file filtrée sur l\'adresse, palette fermée')
  await m.locator('table.queue tbody a', { hasText: r1 }).waitFor()

  await m.keyboard.press('g')
  check(await eventually(async () => (await m.locator('tr.file-groupe').count()) === 1 && (await m.locator('tr.file-groupe').innerText()).includes('100980')), 'touche g : file regroupée par règle')
  await m.getByRole('button', { name: 'Regroupé par : Rule' }).click()
  await m.getByRole('button', { name: 'Machine', exact: true }).click()
  check(await eventually(async () => (await m.locator('tr.file-groupe').count()) === 2), 'regroupée par machine')

  await m.getByRole('checkbox', { name: `Sélectionner ${r2}` }).check()
  await m.keyboard.press('Control+k')
  await pal.waitFor()
  await m.keyboard.type('assigner')
  const oa = pal.getByRole('option', { name: /M'assigner/ })
  check(await eventually(async () => (await oa.count()) === 1 && (await oa.innerText()).includes(r2)), 'ligne cochée : la commande nomme le ticket')
  await oa.click()
  const fiche = async (ref) => (await m.request.get(`${BASE}/api/v1/tickets/${ref}`)).json()
  check(await eventually(async () => !!(await fiche(r2)).assignee), 'ticket pris en charge depuis la palette')

  await m.goto(`${BASE}/tickets/${r1}`)
  await m.locator('.fiche-colonnes').waitFor()
  await m.keyboard.press('f')
  const fp = m.locator('.verdicts input[value=faux_positif]')
  check(await eventually(async () => fp.isChecked()), 'touche f : verdict faux positif coché')
  check(!(await fiche(r1)).verdict, 'verdict non enregistré sans validation')
  await m.locator('.verdicts input[value=faux_positif]').blur()
  await m.keyboard.press('/')
  await pal.waitFor()
  await m.keyboard.type(r2.toLowerCase())
  await eventually(async () => (await pal.locator('.palette-option').first().innerText()).includes(r2))
  await m.keyboard.press('Escape')
  check(await eventually(async () => (await pal.count()) === 0 && m.url().includes(r1)), 'Échap : palette fermée, page inchangée')
  // Un indicateur d'attaque est une recherche normale : le pare-feu applicatif ne doit pas la refuser (ADR-0035).
  const codes = []
  for (const q of ['<script>alert(1)</script>', "' OR 1=1--", '../../etc/passwd', 'cat /etc/passwd; whoami']) codes.push((await m.request.get(`${BASE}/api/v1/recherche`, { params: { q } })).status())
  check(codes.every((s) => s === 200), `recherche d'une charge d'attaque acceptée (${codes.join(', ')})`)
  check(m.errors.length === 0, 'aucune erreur JavaScript')

  const c = await login('client')
  await c.goto(`${BASE}/tickets`)
  await c.keyboard.press('Control+k')
  await c.waitForTimeout(300)
  check((await c.locator('dialog.palette').count()) === 0, 'client : pas de palette')
}
