import { eventually, unfold } from '../harness.mjs'

// Saisie pendant un envoi : l'éditeur est suspendu le temps de la réponse, aucun texte tapé n'est effacé en silence.
export default async ({ BASE, check, login, stack }) => {
  const r = await fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${stack.seeds.apiKey}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ timestamp: new Date().toISOString(), id: 'saisie1', rule: { id: '100990', level: 10, description: 'saisie pendant un envoi', groups: ['t'] }, agent: { id: '090', name: 'srv-saisie', ip: '10.20.9.9' }, full_log: 'x' }) }).then((x) => x.json())
  const m = await login('analyste')
  await m.goto(`${BASE}/tickets/${r.ticket}?onglet=communication`)
  await unfold(m, 'Commentaires')
  const zone = m.locator('section[aria-label="Commentaires"]')
  const editeur = zone.locator('.editor .rich-content')
  await editeur.click()
  await m.keyboard.type('premier commentaire')
  let suite
  const attente = new Promise((ok) => { suite = ok })
  await m.route('**/comments', async (route) => { if (route.request().method() === 'POST') await attente; await route.continue() })
  await zone.getByRole('button', { name: 'Publier', exact: true }).click()
  check(await eventually(async () => await editeur.getAttribute('contenteditable') === 'false'), "commentaire : saisie suspendue pendant l'envoi")
  suite()
  check(await eventually(async () => await editeur.getAttribute('contenteditable') === 'true' && (await editeur.innerText()).trim() === ''), 'commentaire publié : éditeur vidé et de nouveau utilisable')
  await editeur.click()
  await m.keyboard.type('second commentaire')
  check((await editeur.innerText()).includes('second commentaire'), 'nouvelle saisie gardée')
  await m.context().close()
}
