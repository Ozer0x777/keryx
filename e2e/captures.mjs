// Captures du README et du site, sur un jeu de données fictif : npx vite build (web/), puis node captures.mjs <dossier>
// Fenêtre de 1400 x 900. Copier ensuite les images utiles dans docs/captures/.
import { mkdirSync } from 'node:fs'
import { BASE, launch, login, sql, startStack, waitUp } from './harness.mjs'
const out = process.argv[2]
if (!out) throw new Error('usage : node captures.mjs <dossier>')
mkdirSync(out, { recursive: true })
const stack = startStack()
const H = 3600e3, ts = (ms) => new Date(Date.now() - ms).toISOString().replace('T', ' ').replace('Z', '').padEnd(26, '0')
try {
  await waitUp()
  let n = 0
  const envoyer = async (key, [level, id, description, agent, ip, importance, mitre, extra = {}]) => (await fetch(BASE + '/api/v1/ingest/wazuh', { method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify({ id: Math.floor(Date.now() / 1000) + '.' + (100000 + ++n), timestamp: new Date().toISOString(), rule: { id, level, description, groups: ['windows', 'authentication_failed'].slice(0, 1 + (n % 2)), firedtimes: 3, mitre }, agent: { id: agent.split('|')[1], name: agent.split('|')[0], ip, labels: { importance } }, manager: { name: 'wazuh-manager-01' }, location: extra.location || '/var/log/auth.log', decoder: { name: extra.decoder || 'sshd' }, data: extra.data || {}, full_log: extra.log || description }) })).json()
  const T = (id, technique, tactic) => ({ id: [id], technique: [technique], tactic: [tactic] })
  const a = await launch()
  const admin = await login(a, stack, 'admin')
  const appel = (p, methode, url, corps) => p.evaluate(async ([m, u, c]) => { const j = decodeURIComponent((/keryx_csrf=([^;]+)/.exec(document.cookie) || [])[1] || ''); const r = await fetch('/api/v1' + u, { method: m, headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': j }, body: c ? JSON.stringify(c) : undefined }); const t = await r.text(); if (!r.ok) console.log('ERR', m, u, r.status, t.slice(0, 200)); return t ? JSON.parse(t) : null }, [methode, url, corps])
  admin.on('console', (x) => { if (x.text().startsWith('ERR')) console.log(x.text()) })
  const delta = (await appel(admin, 'POST', '/admin/api-keys', { client: 'DELTA', name: 'wazuh-manager-02' })).key
  const acme = stack.seeds.apiKey
  const alertes = [
    [acme, [7, '5503', "Échecs d'ouverture de session SSH en série", 'srv-web-01|003', '10.20.1.15', 'standard', T('T1110', 'Brute Force', 'Credential Access'), { data: { srcip: '203.0.113.77', srcuser: 'admin' }, log: 'Dec 31 18:02:11 srv-web-01 sshd[2211]: Failed password for admin from 203.0.113.77 port 51522 ssh2' }]],
    [delta, [10, '31151', "Balayage web : nombreuses erreurs 400 depuis une même source", 'srv-portail-02|021', '10.40.1.12', 'standard', T('T1595', 'Active Scanning', 'Reconnaissance'), { data: { srcip: '198.51.100.23', url: '/admin/login' }, decoder: 'web-accesslog', location: '/var/log/nginx/access.log' }]],
    [acme, [12, '52502', 'Fichier reconnu malveillant par l\'antivirus du poste', 'pc-compta-02|008', '10.20.5.41', 'sensible', T('T1204.002', 'Malicious File', 'Execution'), { decoder: 'windows_eventchannel', location: 'EventChannel', data: { win: { system: { computer: 'pc-compta-02', eventID: '1116' }, eventdata: { user: 'ACME\\\\c.martin' } } } }]],
    [acme, [15, '100900', 'Exfiltration corrélée vers une adresse externe', 'srv-db-01|006', '10.20.2.20', 'vital', T('T1048', 'Exfiltration Over Alternative Protocol', 'Exfiltration'), { data: { srcip: '10.20.2.20', dstip: '203.0.113.145', dstport: '443', bytes: '48211034' }, decoder: 'suricata', location: '/var/log/suricata/eve.json', log: 'alert: outbound transfer 46 MB to 203.0.113.145:443 from 10.20.2.20 (srv-db-01), user svc-backup' }]],
    [delta, [8, '5402', 'Élévation de privilèges par sudo vers root', 'srv-tms-01|022', '10.40.2.20', 'sensible', T('T1548.003', 'Sudo and Sudo Caching', 'Privilege Escalation'), { data: { srcuser: 'deploy', dstuser: 'root' } }]],
    [acme, [9, '92201', 'Exécution de PowerShell encodé depuis un processus Office', 'pc-direction-01|010', '10.20.5.12', 'sensible', T('T1059.001', 'PowerShell', 'Execution'), { decoder: 'windows_eventchannel', location: 'EventChannel', data: { win: { system: { computer: 'pc-direction-01', eventID: '1' } } } }]],
    [acme, [7, '60122', "Échecs d'ouverture de session Windows en série", 'srv-ad-01|001', '10.20.0.10', 'vital', T('T1110.003', 'Password Spraying', 'Credential Access'), { decoder: 'windows_eventchannel', location: 'EventChannel', data: { srcip: '10.20.8.44' } }]],
    [delta, [13, '100320', "Désactivation de la journalisation d'audit", 'srv-tms-01|022', '10.40.2.20', 'vital', T('T1562.001', 'Disable or Modify Tools', 'Defense Evasion')]],
    [acme, [7, '554', 'Fichier ajouté dans un répertoire surveillé', 'srv-web-01|003', '10.20.1.15', 'standard', undefined, { decoder: 'syscheck_new_entry', location: 'syscheck' }]],
    [acme, [10, '100210', "Accès à un partage RH hors du périmètre habituel", 'srv-mail-01|007', '10.20.3.32', 'sensible', T('T1039', 'Data from Network Shared Drive', 'Collection')]],
  ]
  const refs = []
  for (const [k, x] of alertes) refs.push((await envoyer(k, x)).ticket)
  // Bruit d'une tâche planifiée : preuves d'un tuning
  const bruit = []
  for (const [i, m] of ['srv-backup-01|009', 'srv-web-01|003', 'srv-mail-01|007'].entries()) bruit.push((await envoyer(acme, [8, '100777', 'Tâche planifiée créée par un compte de service', m, '10.20.4.' + (10 + i), 'standard', T('T1053.005', 'Scheduled Task', 'Persistence')])).ticket)
  const vpn = (await envoyer(acme, [7, '100778', 'Échecs de connexion répétés au VPN', 'srv-vpn-01|011', '10.20.0.5', 'standard', T('T1110', 'Brute Force', 'Credential Access'), { data: { srcip: '198.51.100.90' } }])).ticket
  for (let i = 0; i < 6; i++) await envoyer(acme, alertes[0][1])
  // Parc
  const tenant = "(select id from tenants where key = 'ACME')"
  sql(stack, "update tenants set wazuh_manager_version = '4.14.1', wazuh_agents_polled_at = ? where key = 'ACME'", ts(2 * 60e3))
  for (const [id, name, status, version, since, os, osv] of [['001', 'srv-ad-01', 'active', '4.14.1', 0, 'Windows Server', '2022'], ['002', 'srv-web-02', 'disconnected', '4.9.2', 50 * H, 'Ubuntu', '24.04'], ['003', 'srv-web-01', 'active', '4.14.1', 0, 'Ubuntu', '24.04'], ['004', 'pc-rh-03', 'disconnected', '4.14.1', 2 * H, 'Windows', '11'], ['005', 'pc-dev-12', 'never_connected', null, 144 * H, 'Windows', '11'], ['006', 'srv-db-01', 'active', '4.14.1', 0, 'Debian', '12'], ['007', 'srv-mail-01', 'active', '4.14.1', 0, 'Debian', '12'], ['008', 'pc-compta-02', 'active', '4.12.0', 0, 'Windows', '11'], ['009', 'srv-backup-01', 'active', '4.14.1', 0, 'Debian', '12'], ['010', 'pc-direction-01', 'active', '4.14.1', 0, 'Windows', '11'], ['011', 'srv-vpn-01', 'active', '4.14.1', 0, 'Ubuntu', '22.04']]) {
    sql(stack, 'insert into wazuh_agents (id, tenant_id, agent_id, name, ip, os_name, os_version, version, status, groups, node, last_keepalive, registered_at, last_event_at, status_since, updated_at) values (?, ' + tenant + ", ?, ?, ?, ?, ?, ?, ?, '[\"acme\"]', 'worker-01', ?, ?, null, ?, ?)", 'cap-' + id, id, name, '10.20.0.' + Number(id), os, osv, version, status, status === 'active' ? ts(60e3) : ts(since), ts(60 * 24 * H), ts(since || 9 * 24 * H), ts(0))
    sql(stack, 'insert into wazuh_agent_events (id, tenant_id, agent_id, status, previous, source, at) values (?, ' + tenant + ", ?, 'active', null, '', ?)", 'cap-a-' + id, id, ts(9 * 24 * H))
    if (status !== 'active') sql(stack, 'insert into wazuh_agent_events (id, tenant_id, agent_id, status, previous, source, at) values (?, ' + tenant + ", ?, ?, 'active', '', ?)", 'cap-b-' + id, id, status, ts(since))
  }
  const an = await login(a, stack, 'analyste'), m = await login(a, stack, 'manager'), c = await login(a, stack, 'client')
  for (const p of [an, m, c]) p.on('console', (x) => { if (x.text().startsWith('ERR')) console.log(x.text()) })
  const grave = refs[3]
  // Équipe au travail
  await appel(m, 'PUT', '/contexte/ACME', { version: 0, markdown: '## Consignes\n- Prévenir le RSSI par téléphone pour tout incident **High** ou **Critical**.\n- Sauvegardes chaque nuit de 1 h à 3 h : trafic élevé normal depuis `srv-backup-01`.\n\n## Périmètre\n- 11 endpoints, siège et atelier.\n' })
  await appel(m, 'POST', '/tickets/' + grave + '/assign', { username: 'analyste' })
  await appel(an, 'POST', '/tickets/' + grave + '/qualification', { verdict: 'vrai_positif_avere', dommages: 'graves', importance: 'vital', impact: 'Copie possible de la base commerciale.', risque: 'Divulgation de données client.' })
  await appel(an, 'POST', '/tickets/' + grave + '/status', { status: 'en_evaluation' })
  await appel(an, 'POST', '/tickets/' + grave + '/status', { status: 'en_reponse' })
  await appel(an, 'POST', '/tickets/' + grave + '/comments', { body_html: '<p>Compte <strong>svc-backup</strong> utilisé hors de sa plage horaire. Transfert de 46 Mo vers 203.0.113.145, adresse jamais vue chez ce client.</p>', visible_client: false })
  await appel(an, 'POST', '/tickets/' + grave + '/comments', { body_html: '<p>Bonjour, un transfert inhabituel a été détecté depuis srv-db-01. Le serveur est isolé du réseau. Pouvez-vous confirmer si une copie de la base était prévue ce soir ?</p>', visible_client: true })
  await appel(c, 'POST', '/tickets/' + grave + '/comments', { body_html: '<p>Bonjour, aucune copie n\'était prévue. Le compte svc-backup ne sert qu\'aux sauvegardes de nuit.</p>', visible_client: true })
  await appel(an, 'POST', '/tickets/' + refs[5] + '/assign', { username: 'analyste' })
  await appel(an, 'POST', '/tickets/' + refs[5] + '/qualification', { verdict: 'a_approfondir', note: 'Hash absent des bases, accès au poste demandé au client.' })
  await appel(m, 'POST', '/tickets/' + refs[2] + '/assign', { username: 'analyste' })
  await appel(an, 'POST', '/tickets/' + refs[2] + '/qualification', { verdict: 'vrai_positif_avere', dommages: 'limites', importance: 'sensible' })
  for (const r of bruit) { await appel(an, 'POST', '/tickets/' + r + '/status', { status: 'en_evaluation' }); await appel(an, 'POST', '/tickets/' + r + '/qualification', { verdict: 'faux_positif' }); await appel(an, 'POST', '/tickets/' + r + '/status', { status: 'faux_positif', reason: 'Tâche de sauvegarde planifiée, connue du client.' }) }
  const tuning = async (rule_id, tickets, agents, motif) => (await appel(an, 'POST', '/reglages', { client: 'ACME', rule_id, type: 'exception', origine: 'faux_positifs', motif, definition: { agents }, tickets })).ref
  const r1 = await tuning('100777', bruit, ['srv-backup-01'], 'Tâche planifiée de sauvegarde, lancée chaque nuit par svc-backup sur srv-backup-01 : bruit connu du client.')
  await appel(an, 'POST', '/reglages/' + r1 + '/statut', { statut: 'propose' })
  await appel(m, 'POST', '/reglages/' + r1 + '/statut', { statut: 'valide' })
  await appel(m, 'POST', '/reglages/' + r1 + '/statut', { statut: 'deploye', version_regles: 'rules-2026-12' })
  const r2 = await tuning('100778', [vpn], ['srv-vpn-01'], 'Client VPN ancien qui réessaie en boucle : mise à jour prévue par le client.')
  await appel(an, 'POST', '/reglages/' + r2 + '/statut', { statut: 'propose' })
  await tuning('554', [refs[8]], ['srv-web-01'], 'Fichiers de cache du site, créés à chaque mise en ligne.')

  const prendre = async (p, chemin, nom, avant, h = 900) => {
    await p.setViewportSize({ width: 1400, height: h })
    await p.goto(BASE + chemin); await p.waitForLoadState('networkidle').catch(() => {}); await p.waitForTimeout(900)
    if (avant) await avant(p)
    await p.waitForTimeout(300); await p.screenshot({ path: out + '/' + nom + '.png' }); console.log(nom)
  }
  await prendre(m, '/tickets', 'file-de-triage')
  await prendre(m, '/kanban', 'kanban')
  await prendre(an, '/tickets/' + grave, 'fiche-ticket')
  await prendre(c, '/tickets/' + grave, 'vue-client')
  await prendre(m, '/endpoints?client=ACME&agent=002', 'endpoints')
  await prendre(m, '/pilotage', 'pilotage')
  await prendre(an, '/notifications', 'notifications')
  await prendre(m, '/regles/reglages', 'tuning-kanban')
  await prendre(m, '/regles/reglages/' + r1, 'tuning-fiche')
  await prendre(m, '/tickets', 'recherche', async (p) => { await p.keyboard.press('Control+k'); await p.waitForTimeout(400); await p.keyboard.type('srv-db'); await p.waitForTimeout(900) })
  await prendre(admin, '/admin/systeme', 'administration')
  // Serveur partagé : alertes sans client reconnu
  const API = 'https://wazuh.exemple.test:55000'
  for (const k of ['ACME', 'DELTA']) sql(stack, 'update tenants set wazuh_api_url = ?, wazuh_api_group = ? where key = ?', API, k.toLowerCase(), k)
  const part = (await appel(admin, 'POST', '/admin/api-keys', { serveur: API, name: 'wazuh-mutualise' })).key
  await envoyer(part, [7, '502', 'Redémarrage du serveur Wazuh', 'wazuh-mutualise|000', '10.0.0.2', 'standard'])
  await envoyer(part, [12, '52502', "Fichier reconnu malveillant par l'antivirus du poste", 'pc-atelier-14|118', '10.20.6.14', 'standard'])
  await envoyer(part, [7, '5503', "Échecs d'ouverture de session SSH en série", 'srv-nouveau-01|119', '10.40.1.30', 'standard'])
  await prendre(m, '/a-attribuer', 'a-attribuer')
  await a.close()
} finally { stack.stop() }
