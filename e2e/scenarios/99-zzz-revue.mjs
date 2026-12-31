// Correctifs de la revue de code du 22/12/2026, vus dans le navigateur : qualification sans retour à vide, cloche qui
// annonce encore une réponse après « Tout marquer comme lu », affectation groupée limitée aux personnes communes aux
// clients sélectionnés. Dernier scénario : il crée un ticket chez DELTA, que les autres parcours ne comptent pas.
import { eventually, unfold, until } from '../harness.mjs'

export default async ({ stack, BASE, check, login }) => {
  const csrf = async (p) => (await p.context().cookies()).find((c) => c.name === 'keryx_csrf').value
  const post = async (p, url, data) => p.request.post(`${BASE}${url}`, { data, headers: { 'X-CSRF-Token': await csrf(p) } })
  const ingest = (key, id, agent) => fetch(`${BASE}/api/v1/ingest/wazuh`, {
    method: 'POST', headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, timestamp: '2026-12-22T09:00:00.000+0000', rule: { id: '5712', level: 10, description: `Revue e2e ${id}`, groups: ['sshd'] }, agent: { id: agent, name: `poste-revue-${agent}` } }),
  }).then((r) => r.json()).then((r) => r.ticket)

  const m = await login('manager')
  const qualifie = await ingest(stack.seeds.apiKey, 'e2e-revue-1', '201')
  const repondu = await ingest(stack.seeds.apiKey, 'e2e-revue-2', '202')

  // 1. Qualification : une fois un verdict et des dommages enregistrés, plus de choix vide (le serveur n'efface rien)
  const q = await post(m, `/api/v1/tickets/${qualifie}/qualification`, { verdict: 'vrai_positif_non_avere', dommages: 'limites' })
  check(q.ok(), `qualification enregistrée par l'API (${qualifie})`)
  await m.goto(`${BASE}/tickets/${qualifie}`)
  await unfold(m, 'Qualification')
  const sec = m.locator('section[aria-label="Qualification"]')
  // choix vide d'une liste ; la liste doit exister, sinon le contrôle ne prouverait rien
  const vides = async (label) => { const l = sec.locator('label', { hasText: label }).locator('select'); await l.waitFor({ state: 'attached' }); return l.locator('option[value=""]').count() }
  check(await sec.getByRole('radio', { name: /non avéré/ }).isChecked() && await vides('Dommages') === 0, 'qualification : verdict coché, plus de « - » une fois verdict et dommages enregistrés')
  const nouveau = await ingest(stack.seeds.apiKey, 'e2e-revue-3', '203')
  await m.goto(`${BASE}/tickets/${nouveau}`)
  await unfold(m, 'Qualification')
  check(await sec.locator('input[type=radio]:checked').count() === 0 && await vides('Dommages') === 1, 'qualification : aucun verdict coché, choix vide proposé tant que rien n\'est enregistré')

  // 2. Notifications : après « Marquer lu », la réponse suivante du client recharge encore la fiche ouverte
  check((await post(m, `/api/v1/tickets/${repondu}/assign`, { username: 'analyste' })).ok(), `${repondu} affecté à l'analyste`)
  const a = await login('analyste')
  await a.clock.install()
  await a.goto(`${BASE}/tickets/${repondu}`)
  await a.waitForSelector('.bell-count')
  await a.locator('.nav-link.bell').click()
  await a.waitForSelector('.notifs')
  for (const liste of await a.locator('.notifs').all()) {
    if (await liste.getByLabel('Tout choisir').count()) { await liste.getByLabel('Tout choisir').check(); await liste.getByRole('button', { name: 'Marquer lu', exact: true }).click() }
  }
  await until(async () => await a.locator('.bell-count').count() === 0, 'cloche à zéro')
  await a.goBack()
  await a.waitForSelector('.ticket-head')
  const c = await login('client')
  const rep = await post(c, `/api/v1/tickets/${repondu}/comments`, { body_html: '<p>Réponse du client après lecture e2e</p>', visible_client: true })
  check(rep.status() === 201, 'le client répond sur le ticket')
  await a.clock.fastForward(61000)    // relevé de la cloche (toutes les 60 s)
  const relue = await eventually(async () => (await a.locator('body').innerText()).includes('Nouvelle réponse reçue : la fiche a été mise à jour.'), 15000)
  // le commentaire est dans le panneau replié : présent dans la page seulement si la fiche a été relue
  check(relue && await a.locator('section[aria-label="Commentaires"] >> text=Réponse du client après lecture e2e').count() === 1, 'cloche : après « Tout marquer comme lu », la réponse suivante du client recharge la fiche ouverte')

  // 3. Affectation groupée : seules les personnes qui peuvent recevoir les tickets de chaque client sélectionné
  const adm = await login('admin')
  const cle = await post(adm, '/api/v1/admin/api-keys', { client: 'DELTA', name: 'wazuh-e2e-delta' })
  check(cle.status() === 201, 'clé d\'API du client DELTA créée')
  const delta = await ingest((await cle.json()).key, 'e2e-revue-4', '301')
  check(/^DELTA-\d+$/.test(delta || ''), `ticket DELTA créé (${delta})`)
  await m.goto(`${BASE}/tickets?q=${encodeURIComponent('Revue e2e')}`)
  await m.locator(`input[aria-label="Sélectionner ${qualifie}"]`).check()
  const options = () => m.locator('.bulkbar select option').allInnerTexts()
  await until(async () => (await options()).includes('Test analyste'), 'liste ACME')
  check((await options()).includes('Test manager'), 'affectation groupée : un ticket ACME propose l\'analyste et le manager d\'ACME')
  await m.locator(`input[aria-label="Sélectionner ${delta}"]`).check()
  await until(async () => !(await options()).includes('Test analyste'), 'liste commune ACME et DELTA')
  check((await options()).includes('Test manager'), 'affectation groupée : ACME et DELTA sélectionnés, seul le manager des deux clients est proposé')
  await m.locator(`input[aria-label="Sélectionner ${qualifie}"]`).uncheck()
  await m.locator(`input[aria-label="Sélectionner ${delta}"]`).uncheck()
  check(await m.locator('.bulkbar').count() === 0, 'sélection vidée : barre d\'actions groupées retirée')
  for (const p of [m, a, c, adm]) check(p.errors.length === 0, `aucune erreur JavaScript ni violation de CSP (${p.errors.join(' | ') || 'aucune'})`)
}
