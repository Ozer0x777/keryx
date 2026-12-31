import { eventually } from '../harness.mjs'

// Console des tickets (ADR-0050) : filtres depuis les cellules, période, colonnes masquées et élargies, mémorisées.
export default async ({ stack, BASE, check, login }) => {
  const send = (a) => fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${stack.seeds.apiKey}`, 'Content-Type': 'application/json' }, body: JSON.stringify(a) }).then((r) => r.json())
  const ref = (await send({ timestamp: new Date().toISOString(), id: 'cs1', rule: { id: '100950', level: 12, description: 'console : essai', groups: ['t'] }, agent: { id: '095', name: 'srv-console', ip: '10.20.9.5' }, full_log: 'x' })).ticket
  const m = await login('manager')
  await m.setViewportSize({ width: 1400, height: 900 })
  await m.goto(`${BASE}/tickets`)
  const ligne = m.locator('table.queue tbody tr', { hasText: ref })
  await ligne.waitFor()
  check((await ligne.locator('.incident-titre').innerText()) === 'console : essai' && (await ligne.locator('.c-machine').innerText()) === 'srv-console', 'la machine est dans sa colonne, plus dans le titre')
  check(!(await m.locator('table.queue thead').innerText()).includes('Severity'), 'pas de colonne « Gravité »')
  const seule = async () => (await m.locator('table.queue tbody tr').count()) === 1 && (await ligne.count()) === 1
  await ligne.locator('.c-regle button').click()
  check(await eventually(async () => m.url().includes('regle=100950') && await seule()), 'clic sur la règle : seuls ses tickets restent')
  await ligne.locator('.c-criticite button').click()
  check(await eventually(async () => new URL(m.url()).searchParams.get('criticite') === 'Élevée' && await seule()), 'clic sur la criticité : filtre ajouté')
  await m.getByRole('button', { name: 'Retirer le filtre Rule' }).click()
  await m.getByRole('button', { name: 'Retirer le filtre Criticality' }).click()
  check(await eventually(async () => new URL(m.url()).search === ''), 'étiquettes retirées : URL vide')
  await m.getByRole('button', { name: '24 h', exact: true }).click()
  check(await eventually(async () => m.url().includes('periode=24h') && (await ligne.count()) === 1), 'période de 24 h : le ticket récent reste')
  // Colonnes
  await m.getByRole('button', { name: 'Colonnes affichées' }).click()
  await m.getByLabel('Client', { exact: true }).uncheck()
  await m.keyboard.press('Escape')
  check(await eventually(async () => (await m.locator('td.c-client').count()) === 0), 'colonne « Client » masquée')
  const th = m.locator('table.queue th', { hasText: 'Machine' })
  const avant = (await th.boundingBox()).width
  const p = await th.locator('.col-poignee').boundingBox()
  await m.mouse.move(p.x + p.width / 2, p.y + 8); await m.mouse.down(); await m.mouse.move(p.x + p.width / 2 + 60, p.y + 8, { steps: 4 }); await m.mouse.up()
  const apres = (await th.boundingBox()).width
  check(Math.abs(apres - avant - 60) <= 2, `colonne « Machine » élargie à la souris (${Math.round(avant)} → ${Math.round(apres)} px)`)
  await th.locator('.col-poignee').focus(); await m.keyboard.press('ArrowLeft')
  check(await eventually(async () => Math.abs((await th.boundingBox()).width - apres + 10) <= 2), 'largeur réglable au clavier')
  await m.reload(); await ligne.waitFor()
  check((await m.locator('td.c-client').count()) === 0 && Math.abs((await th.boundingBox()).width - apres + 10) <= 2, 'colonnes retrouvées après rechargement')
  if (process.env.E2E_SHOTS) await m.screenshot({ path: `${process.env.E2E_SHOTS}/console.png` })
  check(m.errors.length === 0, 'aucune erreur JavaScript')
  await m.context().close()
}
