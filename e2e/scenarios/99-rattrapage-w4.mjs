import { eventually } from '../harness.mjs'

// Rattrapage des alertes de Wazuh 4.x (ADR-0049) : état dans l'administration du client, coupure par l'Admin avec son
// avertissement, ligne d'« État du système ». La relecture elle-même est essayée par tests/test_rattrapage_wazuh4.py.
export default async ({ BASE, check, login }) => {
  const adm = await login('admin')
  const etat = async () => (await (await adm.request.get(`${BASE}/api/v1/admin/clients`)).json()).items.find((c) => c.key === 'DELTA').rattrapage
  await adm.goto(`${BASE}/admin/clients`)
  const block = adm.locator('.client-block', { hasText: 'Transports Delta' })
  await block.getByRole('button', { name: 'Paramétrer' }).click()
  const titre = block.locator('h3', { hasText: 'Rattrapage des alertes de Wazuh 4' })
  check((await titre.textContent()).includes("sans objet : l'indexeur n'est pas réglé"), "admin : rattrapage sans objet tant que l'indexeur du client n'est pas réglé")
  const choix = block.getByLabel('Relire dans l\'indexeur les alertes de Wazuh 4.x', { exact: false })
  check(await choix.isChecked(), 'admin : rattrapage actif par défaut')
  check(await block.locator('.banner.warn', { hasText: 'Rattrapage coupé' }).count() === 0, 'admin : aucun avertissement tant que le rattrapage est actif')

  // Coupure : avertissement avant d'enregistrer, puis état gardé par le serveur
  await choix.uncheck()
  check(await block.locator('.banner.warn[role=alert]', { hasText: 'Rattrapage coupé' }).count() === 1, 'admin : avertissement affiché dès que la case est décochée')
  await block.getByRole('button', { name: 'Enregistrer' }).click()
  check(await eventually(async () => (await etat()).active === false), 'admin : coupure enregistrée')

  // État du système : ligne du rattrapage, sans alerte rattrapée
  await adm.goto(`${BASE}/admin/systeme`)
  const pastille = adm.locator('[data-testid=rattrapage-w4]')
  await pastille.waitFor()
  check((await pastille.textContent()).trim() === '0', 'état du système : aucune alerte rattrapée')
  check(await adm.getByText('Rattrapage des alertes de Wazuh 4 : Keryx relit', { exact: false }).count() === 1, 'état du système : explication du rattrapage')

  // Reprise
  await adm.goto(`${BASE}/admin/clients`)
  const block2 = adm.locator('.client-block', { hasText: 'Transports Delta' })
  await block2.getByRole('button', { name: 'Paramétrer' }).click()
  const choix2 = block2.getByLabel('Relire dans l\'indexeur les alertes de Wazuh 4.x', { exact: false })
  check(!(await choix2.isChecked()), 'admin : la case reflète la coupure')
  await choix2.check()
  await block2.getByRole('button', { name: 'Enregistrer' }).click()
  check(await eventually(async () => (await etat()).active === true), 'admin : reprise enregistrée')
  check(adm.errors.length === 0, 'aucune erreur JavaScript (admin)')
  await adm.context().close()
}
