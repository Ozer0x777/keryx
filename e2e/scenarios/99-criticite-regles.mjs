import { eventually } from '../harness.mjs'

// Criticité par règle Wazuh : le manager l'impose pour tous ses clients, puis la retire pour l'un d'eux.
export default async ({ BASE, check, login }) => {
  const m = await login('manager')
  await m.goto(`${BASE}/politique`)
  const s = m.locator('section[aria-label="Criticality par rule Wazuh"]')
  await s.waitFor()
  await s.getByLabel('Identifiant de la rule').fill('60148')
  await s.getByLabel('Criticality initiale').selectOption('Élevée')
  await s.getByRole('button', { name: 'Appliquer' }).click()
  check(await eventually(async () => /ACME : High · DELTA : High/.test(await s.innerText())), 'règle imposée pour tous les clients')
  await s.getByLabel('Transports Delta').check()
  await s.getByRole('button', { name: 'Retirer cette rule' }).click()
  check(await eventually(async () => /ACME : High/.test(await s.innerText()) && !/DELTA : High/.test(await s.innerText())), 'règle retirée pour un seul client')
  await s.getByLabel('Tous mes clients').check()
  await s.getByRole('button', { name: 'Retirer cette rule' }).click()
  check(await eventually(async () => /Aucune criticality imposée/.test(await s.innerText())), 'règle retirée partout')
}
