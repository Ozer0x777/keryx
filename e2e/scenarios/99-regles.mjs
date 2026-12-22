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

  // Réglage (lot 3) : l'analyste propose depuis le catalogue, le manager valide puis déclare le déploiement.
  const a = await login('analyste')
  await a.goto(`${BASE}/regles?q=100777&regle=ACME%2F100777`)
  await a.getByRole('link', { name: 'Proposer un réglage' }).click()
  await a.getByLabel('Motif').fill('Tâche planifiée de sauvegarde qui échoue chaque nuit sur e2e-regles-1 : bruit connu du client.')
  await a.getByRole('checkbox', { name: 'e2e-regles-1' }).check()
  await a.getByRole('button', { name: 'Créer le réglage' }).click()
  check(await eventually(async () => /ACME-R1/.test(await a.locator('h1').innerText())), 'réglage créé, fiche ouverte')
  check(/Preuves \(3\)/.test(await a.locator('body').innerText()), 'faux positifs cités en preuve d\'office')
  await a.getByRole('button', { name: 'Proposer', exact: true }).click()
  await a.locator('dialog').getByRole('button', { name: 'Proposer', exact: true }).click()
  check(await eventually(async () => (await a.getByRole('button', { name: 'Valider' }).count()) === 1), 'réglage proposé')
  check(a.errors.length === 0, `aucune erreur JavaScript côté analyste (${a.errors.join(' ; ')})`)
  await a.context().close()

  const m2 = await login('manager')
  await m2.goto(`${BASE}/regles/reglages`)
  const col = m2.locator('section[aria-label="Proposé"]')
  check(await eventually(async () => /ACME-R1/.test(await col.innerText())), 'carte dans la colonne « Proposé »')
  if (process.env.E2E_SHOTS) await m2.screenshot({ path: `${process.env.E2E_SHOTS}/reglages-kanban.png`, fullPage: true })
  await col.getByRole('link', { name: /100777/ }).click()
  const wazuh = m2.locator('section[aria-label="Règle Wazuh 4.x"]')
  check(await eventually(async () => /provisoire/.test(await wazuh.innerText())), 'règle Wazuh 4.x en aperçu, numéro provisoire avant validation')
  await m2.getByRole('button', { name: 'Valider' }).click()
  await m2.locator('dialog').getByRole('button', { name: 'Valider' }).click()
  check(await eventually(async () => /Règle n° 11\d{4}\. Incluse dans le fichier keryx_ACME\.xml/.test(await wazuh.innerText())), 'numéro de règle attribué à la validation')
  const xml = await wazuh.locator('pre').innerText()
  check(xml.includes('<if_sid>100777</if_sid>') && xml.includes('<location type="pcre2">^\\((?:e2e\\x2dregles\\x2d1)\\) </location>') && /level="0"/.test(xml),
    'règle fille générée : exception visant l\'agent par son nom, valeur échappée')
  await m2.getByRole('button', { name: 'Déclarer déployé' }).click()
  const version = m2.locator('dialog').getByLabel('Version du jeu de règles déployée chez le client')
  check(await eventually(async () => /^keryx_ACME\.xml [0-9a-f]{12}$/.test(await version.inputValue())), 'version proposée au déploiement : nom et empreinte du fichier généré')
  await version.fill('regles-e2e-1')
  await m2.locator('dialog').getByRole('button', { name: 'Déclarer déployé' }).click()
  check(await eventually(async () => /regles-e2e-1/.test(await m2.locator('body').innerText())), 'déploiement déclaré avec la version du jeu de règles')
  if (process.env.E2E_SHOTS) await m2.screenshot({ path: `${process.env.E2E_SHOTS}/reglage-fiche.png`, fullPage: true })

  // Fichier de règles Wazuh du client (lot 5) : réglages inclus, contenu, téléchargement journalisé.
  await m2.getByRole('link', { name: 'Voir le fichier du client' }).click()
  const inclus = m2.locator('section[aria-label="Réglages du fichier"]')
  check(await eventually(async () => /ACME-R1/.test(await inclus.innerText())), 'fichier du client : réglage déployé inclus')
  const contenu = await m2.locator('section[aria-label="Contenu du fichier"] pre').innerText()
  check(contenu.includes('<group name="keryx,keryx_ACME,">') && contenu.includes('Keryx ACME-R1 : exception à la règle 100777'), 'contenu du fichier affiché')
  check(/Tenu pour partagé/.test(await m2.locator('main').innerText()), 'manager tenu pour partagé par défaut')
  const [dl] = await Promise.all([m2.waitForEvent('download'), m2.getByRole('button', { name: 'Télécharger keryx_ACME.xml' }).click()])
  const fs = await import('node:fs')
  const recu = fs.readFileSync(await dl.path(), 'utf8')
  check(dl.suggestedFilename() === 'keryx_ACME.xml' && recu.trim() === contenu.trim(), 'fichier téléchargé identique à l\'aperçu')
  check(await eventually(async () => /journal d’audit/.test(await m2.locator('main').innerText())), 'téléchargement annoncé comme journalisé')
  if (process.env.E2E_SHOTS) await m2.screenshot({ path: `${process.env.E2E_SHOTS}/regles-fichier.png`, fullPage: true })
  check(m2.errors.length === 0, `aucune erreur JavaScript côté manager (${m2.errors.join(' ; ')})`)
  await m2.context().close()

  // Seuil de faux positifs (lot 4) : abaissé dans la Politique, il ouvre seul un réglage « à examiner ».
  const bruit = []
  for (let i = 1; i <= 3; i++) {
    const r = await send({ timestamp: new Date().toISOString().replace('Z', '+0000'), id: `e2e-seuil.${i}`,
      rule: { id: '100778', level: 10, description: 'E2E : seuil de bruit', groups: ['e2e_regles'] },
      agent: { id: `8${i}`, name: `e2e-seuil-${i}` } })
    bruit.push(r.ticket)
  }
  for (const ref of bruit) sql(stack, "UPDATE tickets SET verdict = 'faux_positif', qualified_at = created_at WHERE ref = ?", ref)
  const m3 = await login('manager')
  await m3.goto(`${BASE}/politique`)
  const acme = m3.locator('section[aria-label="Acme Industrie"]')
  check(await eventually(async () => (await acme.getByLabel('Manager Wazuh dédié à ce client').count()) === 1), 'Politique : manager dédié à déclarer, non coché par défaut')
  check(!(await acme.getByLabel('Manager Wazuh dédié à ce client').isChecked()), 'manager non déclaré dédié par défaut')
  await acme.getByLabel('Tickets qualifiés, au moins').fill('3')
  await acme.getByRole('button', { name: 'Enregistrer' }).click()
  check(await eventually(async () => /réglage\(s\) de règle ouvert\(s\) par le seuil/.test(await acme.innerText())), 'seuil abaissé : réglage ouvert par Keryx annoncé')
  await m3.goto(`${BASE}/regles/reglages?client=ACME`)
  const aExaminer = m3.locator('section[aria-label="À examiner"]')
  check(await eventually(async () => { const t = await aExaminer.innerText(); return /100778/.test(t) && /Keryx/.test(t) }), 'carte « à examiner » ouverte par Keryx sur la règle bruyante')
  await aExaminer.getByRole('link', { name: /100778/ }).click()
  check(await eventually(async () => /100 % de faux positifs \(3 sur 3/.test(await m3.locator('body').innerText())), 'motif chiffré et preuves reprises sur la fiche')
  await m3.goto(`${BASE}/politique`)
  if (process.env.E2E_SHOTS) await acme.getByLabel('Tickets qualifiés, au moins').screenshot({ path: `${process.env.E2E_SHOTS}/politique-seuil-champ.png` }).catch(() => {})
  if (process.env.E2E_SHOTS) { await acme.locator('h3', { hasText: 'Réglage des règles de détection' }).scrollIntoViewIfNeeded(); await m3.screenshot({ path: `${process.env.E2E_SHOTS}/politique-seuil.png` }) }
  await acme.getByLabel('Tickets qualifiés, au moins').fill('10')
  await acme.getByRole('button', { name: 'Enregistrer' }).click()
  check(await eventually(async () => /Enregistré/.test(await acme.innerText())), 'seuil remis à sa valeur par défaut')
  check(m3.errors.length === 0, `aucune erreur JavaScript (seuil) (${m3.errors.join(' ; ')})`)
  await m3.context().close()
}
