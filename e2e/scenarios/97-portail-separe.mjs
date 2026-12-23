import { execFileSync, spawn } from 'node:child_process'
import { mkdtempSync, openSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// Portail séparé par client (ADR-0027, ADR-0037), de bout en bout : une console et le portail du client ACME, chacun
// avec sa base et sa clé maîtresse, joints en TLS mutuel par les certificats de l'autorité interne (keryx pki). Le
// navigateur du client passe par le pare-feu applicatif du kit (E2E_WAF) : activation du compte avec le code remis
// hors bande, enrôlement du second facteur, lecture du ticket, réponse ; la réponse arrive dans la console.
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const PY = process.env.KERYX_PYTHON || join(ROOT, '..', 'venv', 'bin', 'python')
const [P_CONSOLE, P_WEB, P_PUBLIC, P_SYNC] = [8140, 8141, 8142, 8143]
const NOUVEAU = 'portail-mot-de-passe-du-client'
const attendre = (ms) => new Promise((r) => setTimeout(r, ms))

export default async ({ browser, check }) => {
  const dir = mkdtempSync(join(tmpdir(), 'keryx-portail-'))
  const run = (env, ...args) => execFileSync(PY, ['-m', 'keryx.cli', ...args], { cwd: ROOT, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
  const base = { ...process.env, KERYX_COOKIE_SECURE: 'false', PYTHONWARNINGS: 'ignore', KERYX_LOGIN_IP_LIMIT: '1000', KERYX_LOGIN_USER_LIMIT: '1000' }
  run(base, 'pki', 'init', `${dir}/pki`)
  run(base, 'pki', 'console', `${dir}/pki`)
  run(base, 'pki', 'portail', `${dir}/pki`, 'ACME')
  const cle = () => run(base, 'gen-key').trim()
  const publique = process.env.E2E_WAF ? P_PUBLIC : P_WEB
  const consoleEnv = { ...base, KERYX_MODE: 'console', KERYX_SECRET_KEY: cle(), KERYX_DATABASE_URL: `sqlite:///${dir}/console.db`,
    KERYX_ATTACHMENTS_DIR: `${dir}/pj-console`, KERYX_PUBLIC_URL: `http://127.0.0.1:${P_CONSOLE}`, KERYX_SYNC_INTERVAL_S: '5',
    KERYX_SYNC_CA: `${dir}/pki/autorite.pem`, KERYX_SYNC_CERT: `${dir}/pki/console.pem`, KERYX_SYNC_KEY: `${dir}/pki/console.key` }
  const portailEnv = { ...base, KERYX_MODE: 'portail', KERYX_PORTAIL_CLIENT: 'ACME', KERYX_SECRET_KEY: cle(),
    KERYX_DATABASE_URL: `sqlite:///${dir}/portail.db`, KERYX_ATTACHMENTS_DIR: `${dir}/pj-portail`, KERYX_HOST: '127.0.0.1',
    KERYX_PORT: String(P_WEB), KERYX_SYNC_HOST: '127.0.0.1', KERYX_SYNC_PORT: String(P_SYNC),
    KERYX_SYNC_CA: `${dir}/pki/autorite.pem`, KERYX_SYNC_CERT: `${dir}/pki/portail-acme.pem`, KERYX_SYNC_KEY: `${dir}/pki/portail-acme.key` }
  for (const env of [consoleEnv, portailEnv]) execFileSync(PY, ['-m', 'alembic', 'upgrade', 'head'], { cwd: ROOT, env, stdio: 'ignore' })
  run(consoleEnv, 'add-client', 'ACME', 'Acme Industrie')
  const cleApi = /(kx_[\w-]+)/.exec(run(consoleEnv, 'add-api-key', 'ACME', 'wazuh-portail'))[1]
  // Compte du client créé dans la console : aucun mot de passe, un code d'activation remis hors bande.
  const creation = run(consoleEnv, 'add-user', 'rssi-acme', 'RSSI Acme', 'client', '--clients', 'ACME', '--activation')
  const code = creation.trim().split('\n').pop().trim()
  run(consoleEnv, 'declarer-portail', 'ACME', `https://127.0.0.1:${P_SYNC}`, `http://127.0.0.1:${publique}`,
    '--cle-audit', run(portailEnv, 'portail', 'cle-audit').trim())

  const logs = (n) => openSync(`${dir}/${n}.log`, 'a')
  const procs = [
    spawn(PY, ['-m', 'uvicorn', 'keryx.api:create_app', '--factory', '--host', '127.0.0.1', '--port', String(P_CONSOLE)], { cwd: ROOT, env: consoleEnv, stdio: ['ignore', logs('console'), logs('console')] }),
    spawn(PY, ['-m', 'keryx.cli', 'portail-serve'], { cwd: ROOT, env: portailEnv, stdio: ['ignore', logs('portail'), logs('portail')] }),
    // Console : les tâches de fond (synchronisation des portails, notifications) tournent dans le worker, comme dans
    // le kit (KERYX_TACHES=worker, défaut du mode console ; ADR-0043).
    spawn(PY, ['-m', 'keryx.cli', 'worker'], { cwd: ROOT, env: consoleEnv, stdio: ['ignore', logs('worker'), logs('worker')] }),
  ]
  const waf = `keryx-e2e-waf-portail-${process.pid}`
  if (process.env.E2E_WAF) {
    procs.push(spawn('docker', ['run', '--rm', '--name', waf, '--network', 'host', '--user', `${process.getuid()}:${process.getgid()}`,
      '--tmpfs', '/data', '--tmpfs', '/config', '-v', `${join(ROOT, 'deploy', 'docker', 'caddy')}:/etc/caddy:ro`, '-v', `${join(ROOT, 'e2e', 'waf')}:/e2e:ro`,
      '-e', `E2E_PORT=${P_PUBLIC}`, '-e', `E2E_UPSTREAM=${P_WEB}`, '-e', `KERYX_WAF=${process.env.E2E_WAF}`, '-e', 'E2E_KC_PORT=8998',
      process.env.E2E_WAF_IMAGE || 'keryx-caddy:2.11.9-coraza', 'caddy', 'run', '--config', '/e2e/Caddyfile', '--adapter', 'caddyfile'],
    { stdio: ['ignore', logs('waf'), logs('waf')] }))
  }
  const sql = (base_, q) => execFileSync(PY, ['-c', 'import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute(sys.argv[2]).fetchone()[0])', `${dir}/${base_}.db`, q], { encoding: 'utf8' }).trim()
  const jusqua = async (f, ms = 30000) => { for (let t = 0; t < ms; t += 500) { try { if (await f()) return true } catch { /* pas prêt */ } await attendre(500) } return false }
  try {
    const pret = await jusqua(async () => (await fetch(`http://127.0.0.1:${P_CONSOLE}/healthz`)).ok && (await fetch(`http://127.0.0.1:${publique}/healthz`)).ok)
    check(pret, 'portail séparé : console et portail démarrés (pare-feu devant le portail)')
    // Une alerte arrive dans la console ; le portail du client reçoit le ticket par la synchronisation.
    const r = await fetch(`http://127.0.0.1:${P_CONSOLE}/api/v1/ingest/wazuh`, { method: 'POST', headers: { Authorization: `Bearer ${cleApi}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ timestamp: new Date().toISOString(), id: 'portail1', rule: { id: '5712', level: 10, description: 'sshd: brute force', groups: ['sshd'] }, agent: { id: '003', name: 'srv-web-01', ip: '10.20.1.15' }, full_log: 'BRUT-INTERNE Failed password' }) })
    check(r.ok, 'portail séparé : alerte reçue par la console')
    check(await jusqua(() => sql('portail', "select count(*) from tickets where ref='ACME-1'") === '1'), 'portail séparé : ticket synchronisé vers le portail (TLS mutuel)')
    check(sql('portail', "select count(*) from raw_alerts") === '0', 'portail séparé : aucune alerte brute sur le portail')
    // Le portail ne sert que le client : l'administration et l'ingestion n'y existent pas.
    check((await fetch(`http://127.0.0.1:${publique}/api/v1/admin/users`)).status === 404 && (await fetch(`http://127.0.0.1:${publique}/api/v1/ingest/wazuh`, { method: 'POST' })).status === 404,
      'portail séparé : routes d\'administration et d\'ingestion absentes')
    // Activation du compte sur le portail : le code d'activation sert de mot de passe temporaire.
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
    const page = await ctx.newPage()
    const erreurs = []
    page.on('pageerror', (e) => erreurs.push(e.message))
    await page.goto(`http://127.0.0.1:${publique}/`)
    await page.locator('#u').fill('rssi-acme')
    await page.locator('#p').fill(code)
    await page.getByRole('button').first().click()
    await page.locator('#act').fill(code)
    await page.getByRole('button').first().click()
    const secret = (await page.getByTestId('totp-secret').innerText()).trim()
    const totp = execFileSync(PY, ['-c', `import pyotp;print(pyotp.TOTP('${secret}').now())`], { encoding: 'utf8' }).trim()
    await page.locator('#ecode').fill(totp)
    await page.locator('#np').fill(NOUVEAU)
    await page.locator('#np2').fill(NOUVEAU)
    await page.getByRole('button').first().click()
    // Codes de secours affichés une fois : les noter pour entrer.
    await page.getByRole('button', { name: "J'ai noté ces valeurs" }).click()
    await page.waitForSelector('.sidebar', { timeout: 15000 })
    check(true, 'portail séparé : compte activé sur le portail (code d\'activation, TOTP, mot de passe choisi)')
    check(sql('console', "select password_hash from users where username='rssi-acme'") === '!' && sql('console', "select totp_secret from users where username='rssi-acme'") === '',
      'portail séparé : aucun secret du client dans la console')
    await page.goto(`http://127.0.0.1:${publique}/tickets/ACME-1`)
    await page.getByText('ACME-1').first().waitFor()
    check(!(await page.locator('body').innerText()).includes('BRUT-INTERNE'), 'portail séparé : fiche du ticket lue sur le portail, sans donnée interne')
    // Réponse du client : écrite sur le portail, rapatriée et rejouée dans la console.
    const rep = await page.evaluate(async () => {
      const csrf = document.cookie.split('; ').find((c) => c.startsWith('keryx_csrf='))?.split('=')[1]
      const r1 = await fetch('/api/v1/tickets/ACME-1/comments', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify({ body_html: '<p>Réponse du client depuis son portail.</p>' }) })
      const r2 = await fetch('/api/v1/tickets/ACME-1/etat-client', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify({ etat: 'en_cours' }) })
      return [r1.status, r2.status]
    })
    check(rep[0] === 201 && rep[1] === 200, 'portail séparé : réponse et état saisis sur le portail, au travers du pare-feu')
    check(await jusqua(() => sql('console', "select count(*) from comments where body_html like '%depuis son portail%'") === '1'
      && sql('console', "select etat_client from tickets where ref='ACME-1'") === 'en_cours'), 'portail séparé : saisies du client rapatriées dans la console')
    const remplaces = await jusqua(() => sql('portail', "select count(*) from saisies where etat='en_attente'") === '0'
      && sql('portail', "select count(*) from comments where body_html like '%depuis son portail%'") === '1')
    if (!remplaces) {
      console.error('saisies', sql('portail', "select group_concat(op || ':' || etat || ':' || coalesce(motif,''), ' | ') from saisies"))
      console.error('commentaires portail', sql('portail', "select group_concat(id || ':' || visible_client || ':' || substr(body_html,1,30), ' | ') from comments"))
      console.error('recus', sql('portail', "select group_concat(type || ':' || objet_id || ':' || version, ' | ') from sync_recus where type in ('commentaire','ticket')"))
      console.error('versions console', sql('console', "select group_concat(type || ':' || objet_id || ':' || version || ':' || supprime, ' | ') from sync_versions where type in ('commentaire','ticket')"))
      console.error('commentaires console', sql('console', "select group_concat(id || ':' || visible_client, ' | ') from comments"))
      console.error(readFileSync(`${dir}/console.log`, 'utf8').split('\n').filter((l) => /synchro|Synchronisation|Error|Traceback/i.test(l)).slice(-15).join('\n'))
    }
    check(remplaces, 'portail séparé : objets provisoires remplacés, sans doublon')
    check(await jusqua(() => Number(sql('console', "select count(*) from audit_portails where action='auth.enroll_done' and verifie=1")) === 1), 'portail séparé : journal du portail rapatrié, scellement vérifié')
    if (process.env.E2E_WAF) {
      const bloques = readFileSync(`${dir}/waf.log`, 'utf8').split('\n').filter((l) => /Access denied|"status":403/.test(l))
      check(bloques.length === 0, `portail séparé : aucun parcours du client bloqué par le pare-feu (${bloques.length})`)
    }
    check(erreurs.length === 0, 'aucune erreur JavaScript (portail séparé)')
    await ctx.close()
  } finally {
    for (const p of procs) p.kill('SIGTERM')
    if (process.env.E2E_WAF) { try { execFileSync('docker', ['rm', '-f', waf], { stdio: 'ignore' }) } catch { /* déjà arrêté */ } }
  }
}
