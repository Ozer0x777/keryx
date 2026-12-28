import { eventually } from '../harness.mjs'

// Rafale (ADR-0048, section 17) : 21 tickets d'une règle en moins de 10 minutes, un bandeau qui mène à la file filtrée.
export default async ({ BASE, check, login, stack }) => {
  for (let i = 0; i < 21; i++) {
    await fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${stack.seeds.apiKey}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ timestamp: new Date().toISOString(), id: `raf-${i}`, rule: { id: '100991', level: 7, description: 'rafale : essai', groups: ['t'] }, agent: { id: `8${i}`, name: `poste-${i}`, ip: '10.20.8.8' }, full_log: 'x' }) })
  }
  const m = await login('analyste')
  await m.goto(`${BASE}/tickets`)
  const bandeau = m.getByTestId('rafales')
  check(await eventually(async () => (await bandeau.innerText()).includes('règle 100991, 21 tickets')), 'bandeau : client, règle et nombre')
  await bandeau.getByRole('link', { name: /100991/ }).click()
  check(await eventually(async () => new URL(m.url()).searchParams.get('regle') === '100991'), 'lien : file filtrée sur la règle')
  check(m.errors.length === 0, 'aucune erreur JavaScript')
  const c = await login('client')
  await c.goto(`${BASE}/`)
  await c.locator('h1').first().waitFor()
  check((await c.getByTestId('rafales').count()) === 0 && (await c.request.get(`${BASE}/api/v1/rafales`)).status() === 403, 'client : ni bandeau, ni lecture')
}
