import { eventually } from '../harness.mjs'

// Contexte d'un client (ADR-0053) : écrit en Markdown par l'équipe, montré sur la fiche, versionné, jamais vu du client.
export default async ({ BASE, check, login, stack }) => {
  const ref = (await (await fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${stack.seeds.apiKey}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ timestamp: new Date().toISOString(), id: 'cx1', rule: { id: '100990', level: 10, description: 'contexte : essai', groups: ['t'] }, agent: { id: '099', name: 'srv-contexte', ip: '10.20.9.9' }, full_log: 'x' }) })).json()).ticket
  const m = await login('analyste')
  await m.goto(`${BASE}/tickets/${ref}`)
  const bloc = m.locator('section[data-section=contexte-client]')
  await bloc.getByRole('link', { name: 'Écrire' }).click()
  const saisie = m.getByLabel('Texte (Markdown)')
  await saisie.fill('## Consignes\n- Ne jamais isoler **dc-01**\n- [ ] prévenir <b>RSSI</b>\n\n[piège](javascript:alert(1))')
  const apercu = m.locator('section[aria-label="Aperçu"]')
  check((await apercu.locator('strong').innerText()) === 'dc-01' && (await apercu.innerText()).includes('<b>RSSI</b>') && (await apercu.locator('a').count()) === 0, 'aperçu : Markdown rendu, balise et lien dangereux laissés en texte')
  await m.getByRole('button', { name: 'Enregistrer' }).click()
  check(await eventually(async () => (await m.locator('.contexte-versions li').count()) === 1), 'version 1 enregistrée')
  await saisie.fill('## Consignes\n- Suite')
  await m.getByRole('button', { name: 'Enregistrer' }).click()
  check(await eventually(async () => (await m.locator('.contexte-versions li').count()) === 2), 'version 2 enregistrée')
  await m.getByRole('button', { name: 'Voir la version 1' }).click()
  await m.getByRole('button', { name: 'Reprendre ce texte' }).click()
  check(await eventually(async () => (await saisie.inputValue()).includes('dc-01')), 'ancienne version reprise dans la saisie')
  await m.getByRole('button', { name: 'Enregistrer' }).click()
  await eventually(async () => (await m.locator('.contexte-versions li').count()) === 3)
  await m.goto(`${BASE}/tickets/${ref}`)
  await bloc.locator('.markdown').waitFor()
  check((await bloc.innerText()).includes('Ne jamais isoler dc-01') && (await bloc.innerText()).includes('Interne au SOC'), 'fiche : contexte du client affiché')
  check(m.errors.length === 0, 'aucune erreur JavaScript')
  const c = await login('client')
  check((await c.request.get(`${BASE}/api/v1/contexte/ACME`)).status() === 403, 'client : lecture refusée')
  await c.goto(`${BASE}/tickets/${ref}`)
  await c.locator('h1').first().waitFor()
  check(!(await c.locator('body').innerText()).includes('dc-01'), 'client : rien sur sa fiche')
}
