import { eventually } from '../harness.mjs'

// Fiche de l'équipe (ADR-0051) : faits de l'alerte, JSON complet, repères de la machine et de la règle, note interne.
export default async ({ BASE, check, login, stack }) => {
  const send = (a) => fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${stack.seeds.apiKey}`, 'Content-Type': 'application/json' }, body: JSON.stringify(a) }).then((r) => r.json())
  const alerte = (id, port) => ({ timestamp: new Date().toISOString(), id, rule: { id: '100970', level: 10, description: 'fiche : sshd', groups: ['sshd'] }, agent: { id: '071', name: 'srv-fiche', ip: '10.20.7.2' }, data: { srcip: '203.0.113.71', dstuser: 'root', srcport: port }, location: '/var/log/auth.log', full_log: 'Failed password for root from 203.0.113.71' })
  const ref = (await send(alerte('fe1', '4001'))).ticket
  check((await send(alerte('fe2', '4002'))).ticket === ref, 'deux alertes regroupées')
  const m = await login('analyste')
  await m.goto(`${BASE}/tickets/${ref}`)
  const desc = m.locator('section[aria-label="Description"]')
  await desc.waitFor()
  const faits = await desc.locator('.faits').innerText()
  check(['Acme Industrie', '203.0.113.71', 'root', '/var/log/auth.log'].every((x) => faits.includes(x)), 'faits : client, source, compte et emplacement')
  check(!(await m.locator('h1').innerText()).includes('srv-fiche') && (await m.locator('section[data-section=machine]').innerText()).includes('srv-fiche'), 'machine dans sa colonne, pas dans le titre')

  await desc.locator('.alerte-json > summary').click()
  const json = desc.locator('.json-lignes')
  await json.waitFor()
  check((await json.innerText()).includes('"4001"'), 'JSON : alerte d\'origine affichée')
  await desc.getByRole('button', { name: 'Alerte suivante' }).click()
  check(await eventually(async () => (await json.innerText()).includes('"4002"')), 'JSON : alerte suivante')
  await desc.getByLabel('Chercher un champ ou une valeur').fill('srcip')
  check(await eventually(async () => (await json.locator('li').count()) === 2), 'JSON : la recherche ne garde que le champ et son bloc')
  const lien = desc.getByRole('link', { name: 'Tickets avec la même valeur de data.srcip' })
  check((await lien.getAttribute('href')) === '/tickets?q=ip%3A203.0.113.71&client=ACME', 'JSON : lien vers les tickets de la même adresse')

  const note = m.getByLabel('Commentaire interne')
  await note.fill('Note <b>rapide</b>')
  await m.getByRole('button', { name: 'Publier en interne' }).click()
  const act = m.locator('section[aria-label="Activité"]')
  check(await eventually(async () => (await act.locator('.activite').innerText()).includes('Note <b>rapide</b>')), 'note interne publiée, balises affichées telles quelles')
  const c = (await (await m.request.get(`${BASE}/api/v1/tickets/${ref}`)).json()).comments.at(-1)
  check(c.visible_client === false, 'note : jamais visible du client')
  await act.getByRole('button', { name: /Registre complet/ }).click()
  check(await eventually(async () => m.locator('section[aria-label="Registre des actions"]').isVisible()), 'registre complet : mène à l\'onglet Preuves')

  await m.goto(`${BASE}/tickets/${ref}`)
  await m.locator('section[data-section=machine] dd a').first().click()
  await m.waitForSelector('table.queue tbody a')
  check(new URL(m.url()).searchParams.get('agent') === 'srv-fiche' && (await m.locator('table.queue tbody').innerText()).includes(ref), 'tickets de la machine : file filtrée')
  check(m.errors.length === 0, 'aucune erreur JavaScript')
}
