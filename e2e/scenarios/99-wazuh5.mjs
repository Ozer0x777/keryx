import { eventually, sql, until } from '../harness.mjs'

// Wazuh 5 (ADR-0047) : alerte au format de Wazuh 5 (finding) reçue comme une autre, importance d'un équipement réglée
// sur sa fiche du parc, version de Wazuh choisie dans la Politique, lecture des findings réglée par l'Admin.
const ts = (msAgo) => new Date(Date.now() - msAgo).toISOString().replace('T', ' ').replace('Z', '').padEnd(26, '0')

export default async ({ stack, BASE, check, login }) => {
  const send = (alert) => fetch(`${BASE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${stack.seeds.apiKey}`, 'Content-Type': 'application/json' }, body: JSON.stringify(alert) }).then((r) => r.json())
  const finding = (regle, niveau) => ({
    '@timestamp': new Date(Date.now() - 60e3).toISOString(), message: 'Accepted password for root from 198.51.100.23 port 51234 ssh2',
    source: { ip: '198.51.100.23' }, user: { name: 'root' }, event: { original: 'sshd[999]: Accepted password for root', doc_id: 'e2e-ev-w5' },
    wazuh: {
      rule: { id: regle, level: niveau, title: 'SSH root login via password authentication', tags: [niveau, 'linux', 'attack.t1078'],
        mitre: { technique: { id: ['T1078'], name: ['Valid Accounts'] }, tactic: { id: ['TA0001'], name: ['Initial Access'] } } },
      agent: { id: '077', name: 'srv-w5-01', groups: ['default', 'acme'], host: { ip: ['10.20.0.77'] } },
      cluster: { name: 'wazuh-acme', node: 'node01' }, integration: { name: 'linux', category: 'system-activity' },
      protocol: { location: '/var/log/auth.log' }, space: { name: 'standard' },
    },
  })

  // 1. Importance réglée par le manager sur la fiche de l'agent
  const tenant = "(select id from tenants where key = 'ACME')"
  sql(stack, `insert into wazuh_agents (id, tenant_id, agent_id, name, ip, os_name, os_version, version, status, groups, node,
    last_keepalive, registered_at, last_event_at, status_since, updated_at) values ('e2e-agent-w5', ${tenant}, '077', 'srv-w5-01', '10.20.0.77', 'Ubuntu', '24.04', '5.0.0', 'active', '["default","acme"]', null, ?, ?, null, ?, ?)`,
  ts(60e3), ts(30 * 24 * 3600e3), ts(0), ts(0))
  const m = await login('manager')
  await m.goto(`${BASE}/endpoints?client=ACME&agent=077`)
  await m.waitForSelector('.parc-detail h2:has-text("srv-w5-01")')
  const choix = m.locator('.parc-detail').getByLabel('Importance')
  check(await choix.inputValue() === '', 'parc : importance non réglée par défaut')
  await choix.selectOption('vital')
  await m.locator('.parc-detail .action-status.ok').waitFor()
  check((await m.locator('.parc-detail .action-status.ok').innerText()).includes('Importance enregistrée'), 'parc : importance enregistrée, annoncée')
  await m.reload()
  await m.waitForSelector('.parc-detail h2:has-text("srv-w5-01")')
  check(await eventually(async () => await m.locator('.parc-detail').getByLabel('Importance').inputValue() === 'vital'), 'parc : importance « vital » relue sur la fiche')
  const a = await login('analyste')
  await a.goto(`${BASE}/endpoints?client=ACME&agent=077`)
  await a.waitForSelector('.parc-detail h2:has-text("srv-w5-01")')
  check(await a.locator('.parc-detail select').count() === 0 && (await a.locator('.parc-detail').innerText()).includes('réglée dans Keryx'), "parc : l'analyste lit l'importance sans pouvoir la régler")
  await a.context().close()

  // 2. Un finding Wazuh 5 devient un ticket : niveau d'origine affiché, importance de la fiche
  const made = await send(finding('6c47af5a-cb11-52de-b1e4-55daec23d704', 'high'))
  check(made.status === 'created' && /^ACME-\d+$/.test(made.ticket), `finding Wazuh 5 ingéré (${made.ticket})`)
  check((await send(finding('30a6422e-512b-55a6-b941-b4002edfd99c', 'low'))).status === 'ignored', 'finding de niveau « low » : pas de ticket')
  await m.goto(`${BASE}/tickets/${made.ticket}`)
  await m.waitForSelector('.ticket-head')
  const tete = await m.locator('.ticket-head').innerText()
  check(/Niveau\s*high/.test(await m.locator('section[data-section=machine]').innerText()) && tete.includes('Criticality : Medium'), 'fiche : niveau de Wazuh 5 affiché tel quel, criticité initiale Moyenne')
  const vue = await (await m.request.get(`${BASE}/api/v1/tickets/${made.ticket}`)).json()
  check(vue.importance === 'vital' && vue.rule.format === '5', "ticket né avec l'importance de la fiche de l'équipement")

  // 3. Version de Wazuh du client, choisie par le manager
  await m.goto(`${BASE}/politique`)
  const acme = m.locator('section[aria-label="Acme Industrie"]')
  await acme.waitFor()
  const version = acme.getByLabel('Version de Wazuh de ce client')
  check((await version.locator('option').first().innerText()).includes('Automatique'), 'politique : version de Wazuh automatique par défaut')
  await version.selectOption('5')
  await acme.getByRole('button', { name: 'Enregistrer' }).click()
  check(await eventually(async () => /Enregistré/.test(await acme.innerText())), 'politique : version de Wazuh enregistrée')
  const pol = await (await m.request.get(`${BASE}/api/v1/politique`)).json()
  check(pol.items.find((c) => c.key === 'ACME').wazuh_version === '5', 'politique : le client est tenu pour un Wazuh 5')
  await version.selectOption('')
  await acme.getByRole('button', { name: 'Enregistrer' }).click()
  await until(async () => (await (await m.request.get(`${BASE}/api/v1/politique`)).json()).items.find((c) => c.key === 'ACME').wazuh_version_forcee === null, 'retour en automatique')
  check(m.errors.length === 0, 'aucune erreur JavaScript (manager)')
  await m.context().close()

  // 4. Admin : lecture des findings, refusée tant que l'indexeur du client n'est pas réglé
  const adm = await login('admin')
  await adm.goto(`${BASE}/admin/clients`)
  const block = adm.locator('.client-block', { hasText: 'Transports Delta' })
  await block.getByRole('button', { name: 'Paramétrer' }).click()
  check((await block.locator('h3', { hasText: 'Alertes de Wazuh 5' }).textContent()).includes('lecture coupée'), 'admin : lecture des alertes de Wazuh 5 coupée par défaut')
  check(await block.getByLabel("Source Wazuh dans l'indexer : type").locator('option[value=groupe]').count() === 1, "admin : source de type « groupe d'agents » proposée")
  await block.getByLabel('Lire les alertes de Wazuh 5', { exact: false }).check()
  await block.getByRole('button', { name: 'Enregistrer' }).click()
  await block.locator('.error[role=alert]').waitFor()
  check((await block.locator('.error[role=alert]').innerText()).includes('indexer'), "admin : activation refusée sans indexeur réglé, erreur affichée")
  check(adm.errors.length === 0, 'aucune erreur JavaScript (admin)')
  await adm.context().close()
}
