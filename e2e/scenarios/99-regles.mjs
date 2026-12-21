import { eventually, sql } from '../harness.mjs'

// Catalogue des règles (ADR-0040) : la règle apparaît avec son taux de faux positifs, le détail s'ouvre à côté.
export default async ({ BASE, check, login, stack }) => {
  const send = (alert) => fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${stack.seeds.apiKey}`, 'Content-Type': 'application/json' }, body: JSON.stringify(alert) }).then((r) => r.json())
  const refs = []
  for (let i = 1; i <= 4; i++) {
    const r = await send({ timestamp: new Date().toISOString().replace('Z', '+0000'), id: `e2e-regles.${i}`,
      rule: { id: '100777', level: 10, description: 'E2E : tâche planifiée bruyante', groups: ['e2e_regles'] },
      agent: { id: `7${i}`, name: `e2e-regles-${i}` } })
    refs.push(r.ticket)
  }
  for (const ref of refs.slice(0, 3)) sql(stack, "UPDATE tickets SET verdict = 'faux_positif', qualified_at = created_at WHERE ref = ?", ref)
  sql(stack, "UPDATE tickets SET verdict = 'vrai_positif_avere', qualified_at = created_at WHERE ref = ?", refs[3])

  const m = await login('manager')
  await m.goto(`${BASE}/regles?q=100777`)
  const row = m.locator('tr', { hasText: 'E2E : tâche planifiée bruyante' })
  check(await eventually(async () => (await row.count()) === 1), 'règle listée au catalogue')
  const txt = await row.innerText()
  check(/75 %/.test(txt) && /1 avéré\(s\) sur 180 j/.test(txt), 'taux de faux positifs et incident avéré affichés')
  await row.getByRole('button', { name: '100777' }).click()
  const aside = m.locator('aside[aria-label="Détail de la règle"]')
  check(await eventually(async () => /Règle 100777 chez ACME/.test(await aside.innerText())), 'détail de la règle ouvert')
  check(/e2e-regles-1/.test(await aside.innerText()) && (await aside.getByRole('link', { name: refs[0] }).count()) === 1, 'répartition par agent et tickets récents')
  check(/regle=ACME%2F100777|regle=ACME\/100777/.test(m.url()), 'règle choisie dans l\'adresse')
  check((await m.locator('.sidebar a', { hasText: 'Règles' }).count()) === 1, 'entrée « Règles » au menu')
  if (process.env.E2E_SHOTS) await m.screenshot({ path: `${process.env.E2E_SHOTS}/regles.png`, fullPage: true })
  check(m.errors.length === 0, `aucune erreur JavaScript (${m.errors.join(' ; ')})`)
  await m.context().close()
}
