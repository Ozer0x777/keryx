// Contrôle large, en fin de suite (données de tous les scénarios présentes) : chaque lien interne de l'interface,
// pour chaque rôle, mène à une vraie page (pas de renvoi vers l'accueil, pas d'erreur affichée, pas d'appel d'API en
// échec, pas d'erreur JavaScript), les ancres de la page existent, et aucune page ne déborde horizontalement.
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
const axeSource = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')

const MAX_PAGES = 140      // par rôle
const PAR_MODELE = 3       // pages visitées par modèle d'adresse (ex. /tickets/{ref})
const modele = (path) => path.replace(/\/[A-Z][A-Z0-9]*-R?\d+/g, '/{ref}').replace(/[0-9a-f-]{36}/g, '{id}').replace(/\?.*$/, '')

async function explorer(p, BASE, role) {
  const vus = new Set(), parModele = new Map(), pb = [], visites = []
  const echecs = []
  p.on('response', (r) => { const u = r.url(); if (u.startsWith(`${BASE}/api/`) && r.status() >= 400 && r.status() !== 401) echecs.push(`${r.status()} ${u.slice(BASE.length)}`) })
  await p.goto(`${BASE}/`); await p.waitForTimeout(900)
  const accueil = new URL(p.url()).pathname   // page d'arrivée du rôle
  const file = [accueil]
  while (file.length && visites.length < MAX_PAGES) {
    const path = file.shift()
    if (vus.has(path)) continue
    vus.add(path)
    const m = modele(path); const n = parModele.get(m) || 0
    if (n >= PAR_MODELE) continue
    parModele.set(m, n + 1)
    echecs.length = 0
    const err0 = p.errors.length
    await p.goto(`${BASE}${path}`); await p.waitForTimeout(900)
    visites.push(path)
    const fin = new URL(p.url())
    const attendu = new URL(`${BASE}${path}`)
    if (fin.pathname !== attendu.pathname && !(path === '/admin' && fin.pathname.startsWith('/admin/'))) pb.push(`${path} : renvoyé vers ${fin.pathname}`)
    const etat = await p.evaluate(() => {
      const alertes = [...document.querySelectorAll('main .error')].map((e) => e.innerText.trim()).filter(Boolean)
      const ancres = [...document.querySelectorAll('a[href^="#"]')].map((a) => a.getAttribute('href')).filter((h) => h.length > 1 && !document.getElementById(decodeURIComponent(h.slice(1))))
      const vides = [...document.querySelectorAll('main a[href]')].filter((a) => a.checkVisibility() && !a.innerText.trim() && !a.getAttribute('aria-label') && !a.querySelector('img[alt]')).length
      const liens = [...document.querySelectorAll('a[href]')].filter((a) => !a.hasAttribute('download') && a.target !== '_blank').map((a) => a.getAttribute('href'))
      const d = document.documentElement
      return { alertes, ancres, vides, liens, deborde: d.scrollWidth - window.innerWidth }
    })
    if (etat.alertes.length) pb.push(`${path} : erreur affichée « ${etat.alertes[0].slice(0, 80)} »`)
    if (etat.ancres.length) pb.push(`${path} : ancre sans cible ${etat.ancres.join(', ')}`)
    if (etat.vides) pb.push(`${path} : ${etat.vides} lien(s) sans texte`)
    if (etat.deborde > 1) pb.push(`${path} : déborde de ${etat.deborde}px`)
    if (echecs.length) pb.push(`${path} : API en échec ${[...new Set(echecs)].slice(0, 3).join(', ')}`)
    if (p.errors.length > err0) pb.push(`${path} : erreur JavaScript ${p.errors.slice(err0).join(' ; ').slice(0, 120)}`)
    for (const h of etat.liens) {
      if (!h.startsWith('/') || h.startsWith('//') || h.startsWith('/api/')) continue
      const sans = h.split('#')[0]
      if (sans && !vus.has(sans)) file.push(sans)
    }
  }
  return { pb, visites }
}

export default async ({ BASE, check, login }) => {
  for (const role of ['manager', 'analyste', 'client', 'admin']) {
    const p = await login(role)
    const { pb, visites } = await explorer(p, BASE, role)
    if (process.env.E2E_SHOTS) (await import('node:fs')).writeFileSync(`${process.env.E2E_SHOTS}/liens-${role}.txt`, visites.join('\n') + '\n\n' + pb.join('\n') + '\n')
    check(visites.length > 5, `${role} : ${visites.length} pages atteintes en suivant les liens`)
    check(pb.length === 0, `${role} : tous les liens mènent à une page saine${pb.length ? ' — ' + pb.slice(0, 8).join(' ;; ') : ''}`)
    await p.context().close()
  }

  // Pages des règles : largeurs, accessibilité (clair et sombre), anglais.
  const PAGES = ['/regles', '/regles?client=ACME&regle=ACME%2F100777', '/regles/reglages', '/regles/reglages/ACME-R1', '/regles/reglages/nouveau?client=ACME&regle=100777', '/regles/fichier?client=ACME', '/regles/bulletin?client=ACME', '/regles/reglages/ACME-R3']
  const m = await login('manager')
  for (const width of [1400, 1024, 768, 390]) {
    await m.setViewportSize({ width, height: 900 })
    const bad = []
    for (const path of PAGES) {
      await m.goto(`${BASE}${path}`); await m.waitForTimeout(700)
      const over = await m.evaluate(() => {
        const wide = [...document.querySelectorAll('main *')].filter((e) => {
          const r = e.getBoundingClientRect(); if (!r.width) return false
          if (e.closest('.table-wrap, .kanban, pre')) return false
          return r.right > window.innerWidth + 1 || r.left < -1
        }).slice(0, 2).map((e) => `${e.tagName.toLowerCase()}.${(e.className || '').toString().split(' ')[0]}`)
        // Cartes du Kanban : rien ne dépasse de sa carte.
        const cartes = [...document.querySelectorAll('.kcard')].flatMap((c) => { const rc = c.getBoundingClientRect(); return [...c.querySelectorAll('*')].filter((e) => { const r = e.getBoundingClientRect(); return r.width && (r.right > rc.right + 1 || r.left < rc.left - 1) }).map((e) => `carte > ${e.tagName.toLowerCase()}.${(e.className || '').toString().split(' ')[0]}`) }).slice(0, 2)
        return { x: document.documentElement.scrollWidth - window.innerWidth, wide: [...wide, ...cartes] }
      })
      if (over.x > 1 || over.wide.length) bad.push(`${path} (+${over.x}px ${over.wide.join(',')})`)
      if (process.env.E2E_SHOTS && [1400, 390].includes(width)) await m.screenshot({ path: `${process.env.E2E_SHOTS}/regles-${width}-${PAGES.indexOf(path)}.png`, fullPage: true })
    }
    check(bad.length === 0, `règles à ${width}px : aucun débordement${bad.length ? ' — ' + bad.join(' ; ') : ''}`)
  }
  await m.setViewportSize({ width: 1400, height: 900 })
  for (const theme of ['clair', 'sombre']) {
    await m.evaluate((t) => localStorage.setItem('keryx_theme', t), theme)
    for (const path of PAGES) {
      await m.goto(`${BASE}${path}`); await m.waitForTimeout(1000)
      await m.evaluate(axeSource)  // eslint-disable-line
      const res = await m.evaluate(async () => (await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] } })).violations
        .map((v) => ({ id: v.id, nodes: v.nodes.length, sample: v.nodes[0].target.join(' ') })))
      check(res.length === 0, `accessibilité ${theme} ${path}${res.length ? ' : ' + JSON.stringify(res) : ''}`)
    }
  }
  await m.evaluate(() => { localStorage.setItem('keryx_theme', 'clair'); localStorage.setItem('keryx_lang', 'en') })
  const FR = /[àâçéèêëîïôûùüÿœÀÂÇÉÈÊËÎÏÔÛÙÜŒ]|\b(le|la|les|des|du|une|pour|avec|dans|est|sur|vos|votre|aucun|aucune|cette|ces|nous|sans)\b/
  const fuites = []
  for (const path of PAGES) {
    await m.goto(`${BASE}${path}`); await m.waitForTimeout(1000)
    const text = await m.locator('main').first().evaluate((el) => { const h = [...el.querySelectorAll('[translate="no"]')]; h.forEach((n) => { n.style.display = 'none' }); const t = el.innerText; h.forEach((n) => { n.style.display = '' }); return t })
    for (const l of text.split('\n').map((x) => x.trim()).filter(Boolean)) if (FR.test(l) && !/E2E|e2e-|Tâche planifiée|Acme|ACME/.test(l)) fuites.push(`${path} : ${l.slice(0, 80)}`)
  }
  check(fuites.length === 0, `pages des règles traduites en anglais${fuites.length ? ' — ' + [...new Set(fuites)].slice(0, 6).join(' ;; ') : ''}`)
  await m.evaluate(() => localStorage.setItem('keryx_lang', 'fr'))
  check(m.errors.length === 0, `aucune erreur JavaScript (${m.errors.join(' ; ')})`)
  await m.context().close()
}
