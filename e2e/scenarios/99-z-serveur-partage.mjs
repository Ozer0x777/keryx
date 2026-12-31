import { eventually, sql } from '../harness.mjs'

// Serveur Wazuh partagé (ADR-0056) : clé créée par l'Admin, alerte reconnue, alerte à attribuer, écran du manager.
export default async ({ BASE, check, login, stack }) => {
  const API = 'https://wazuh-commun.exemple.test:55000'
  sql(stack, 'create table e2e_avant as select key, wazuh_api_url as url, wazuh_api_group as groupe from tenants')
  for (const cle of ['ACME', 'DELTA']) sql(stack, 'update tenants set wazuh_api_url = ?, wazuh_api_group = ? where key = ?', API, cle.toLowerCase(), cle)
  const a = await login('admin')
  await a.goto(`${BASE}/admin/cles`)
  await a.locator('select[name="client"]').selectOption(API)
  await a.locator('input[name="name"]').fill('manager-commun')
  await a.locator('input[name="name"]').press('Enter')
  let cle = ''
  check(await eventually(async () => { cle = /(kx_[\w-]+)/.exec(await a.locator('.onetime').innerText())?.[1] || ''; return cle !== '' }), 'admin : clé du serveur partagé créée')
  check((await a.locator('tr', { hasText: 'manager-commun' }).innerText()).includes('ACME, DELTA'), 'admin : la clé nomme ses clients')
  if (process.env.E2E_SHOTS) await a.screenshot({ path: `${process.env.E2E_SHOTS}/partage-cles.png` })
  check(a.errors.length === 0, 'admin : aucune erreur JavaScript')

  const envoyer = (id, agent, level = 7) => fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${cle}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ timestamp: new Date().toISOString(), id, rule: { id: '100993', level, description: 'service stopped', groups: ['t'] }, agent, full_log: 'x' }) }).then((r) => r.json())
  for (const [id, nom] of [['part-1', 'poste-inconnu'], ['part-2', 'poste-inconnu'], ['part-3', 'poste-bruit']]) check((await envoyer(id, { id: '950', name: nom }, id === 'part-1' ? 13 : 7)).status === 'a_attribuer', `${id} : aucun client deviné`)

  const m = await login('manager')
  await m.goto(`${BASE}/tickets`)
  const bandeau = m.getByTestId('a-attribuer')
  check(await eventually(async () => /3 alerte\(s\) sans client reconnu, dont 1 High ou Critical/.test(await bandeau.innerText())), 'manager : bandeau')
  await bandeau.getByRole('link').click()
  check(await eventually(async () => (await m.locator('tbody tr').count()) === 3), 'manager : trois alertes à attribuer')
  await m.getByRole('button', { name: 'Full JSON' }).first().click()
  check((await m.locator('pre.code-bloc').innerText()).includes('part-3'), 'manager : alerte entière')
  await m.getByRole('button', { name: 'Full JSON' }).first().click()
  for (const l of await m.locator('tbody tr', { hasText: 'poste-inconnu' }).all()) await l.getByRole('checkbox').check()
  check(await m.getByRole('button', { name: 'Attribuer…' }).isDisabled(), 'manager : aucun client proposé d\'office')
  if (process.env.E2E_SHOTS) await m.screenshot({ path: `${process.env.E2E_SHOTS}/partage-liste.png` })
  await m.locator('.bulkbar select').selectOption('DELTA')
  await m.getByRole('button', { name: 'Attribuer…' }).click()
  await m.getByRole('dialog').getByRole('button', { name: 'Attribuer', exact: true }).click()
  check(await eventually(async () => (await m.locator('tbody tr').count()) === 1 && (await m.locator('.live').innerText()).includes('2 alerte(s) attribuée(s)')), 'manager : deux alertes attribuées')
  await m.locator('tbody').getByRole('checkbox').check()
  await m.getByRole('button', { name: 'Écarter…' }).click()
  await m.getByRole('dialog').getByRole('textbox').fill('Poste de test, sans suite.')
  await m.getByRole('dialog').getByRole('button', { name: 'Écarter', exact: true }).click()
  check(await eventually(async () => (await m.locator('tbody').innerText()).includes('Aucune alerte à attribuer')), 'manager : liste vide')
  await m.getByRole('button', { name: 'Écartées' }).click()
  check(await eventually(async () => (await m.locator('tbody').innerText()).includes('Poste de test, sans suite.')), 'manager : alerte écartée et son motif')
  check(m.errors.length === 0, 'manager : aucune erreur JavaScript')

  const an = await login('analyste')
  await an.goto(`${BASE}/a-attribuer`)
  check(await eventually(async () => new URL(an.url()).pathname === '/tickets') && (await an.getByTestId('a-attribuer').count()) === 0, 'analyste : ni page ni bandeau')
  sql(stack, 'update serveurs_partages set revoked = 1')
  sql(stack, 'update tenants set wazuh_api_url = (select url from e2e_avant e where e.key = tenants.key), wazuh_api_group = (select groupe from e2e_avant e where e.key = tenants.key)')
  sql(stack, 'drop table e2e_avant')
}
