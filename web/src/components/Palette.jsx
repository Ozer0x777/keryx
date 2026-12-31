import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { t as tr } from '../i18n.js'
import { commandesPour, estReference, preuve, VUES } from '../palette.js'
import { DEFAULTS, filtersToSearchEquipe, queuePath, titreSansMachine } from '../queue.js'
import { useShortcuts } from '../shortcuts.js'

// Palette Ctrl+K de l'équipe (ADR-0052) : tickets, actions sur la valeur cherchée, commandes. Ouverte par Ctrl+K (même
// pendant une saisie) ou « / » depuis toute page ; jamais par-dessus une autre fenêtre de dialogue.

// Ticket visé par « m'assigner » et « faux positif » : la fiche ouverte, sinon la seule ligne cochée de la file, sinon la
// ligne qui a le focus.
function ticketVise(pathname) {
  const m = pathname.match(/^\/tickets\/([^/]+)/)
  if (m) return decodeURIComponent(m[1])
  if (pathname !== '/tickets') return null
  const lignes = [...document.querySelectorAll('table.queue tbody tr')]
  const cochees = lignes.filter((l) => l.querySelector('td.pick input')?.checked)
  const ligne = cochees.length === 1 ? cochees[0] : cochees.length === 0 ? document.activeElement?.closest?.('table.queue tbody tr') : null
  return ligne?.querySelector('td.mono a')?.textContent || null
}

export default function Palette() {
  const { pathname, search } = useLocation()
  const navigate = useNavigate()
  const [vue, setVue] = useState(null)            // { cible, erreur } quand la palette est ouverte
  const ouvrir = useCallback((erreur = '') => setVue({ cible: ticketVise(pathname), erreur }), [pathname])
  const fermer = useCallback(() => setVue(null), [])

  const assigner = useCallback(async (ref) => {
    await api(`/tickets/${encodeURIComponent(ref)}/prise-en-charge`, { method: 'POST' })
    window.dispatchEvent(new CustomEvent('keryx:ticket-modifie', { detail: { ref, message: tr('{ref} : pris en charge.', { ref }) } }))
  }, [])
  // La fiche s'ouvre avec le verdict coché : rien n'est enregistré avant un clic sur « Enregistrer ».
  const fauxPositif = useCallback((ref) => navigate(`/tickets/${encodeURIComponent(ref)}`, { state: { verdict: 'faux_positif' } }), [navigate])

  useEffect(() => {
    const touche = (e) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== 'k') return
      if (document.querySelector('dialog[open]:not(.palette)')) return
      e.preventDefault()
      if (document.querySelector('dialog.palette[open]')) fermer(); else ouvrir()
    }
    const demande = () => ouvrir()
    document.addEventListener('keydown', touche)
    window.addEventListener('keryx:palette', demande)
    return () => { document.removeEventListener('keydown', touche); window.removeEventListener('keryx:palette', demande) }
  }, [ouvrir, fermer])
  useShortcuts(useMemo(() => ({
    '/': () => ouvrir(),
    // Sur une fiche, « a » appartient à la fiche, qui connaît l'état du ticket et affiche le résultat.
    ...(/^\/tickets\/[^/]/.test(pathname) ? {} : { a: () => { const ref = ticketVise(pathname); if (ref) assigner(ref).catch((e) => ouvrir(e.message)) } }),
    f: () => { const ref = ticketVise(pathname); if (ref) fauxPositif(ref) },
  }), [ouvrir, pathname, assigner, fauxPositif]), !vue)

  return vue && <Fenetre {...vue} fermer={fermer} navigate={navigate} assigner={assigner} fauxPositif={fauxPositif}
    file={pathname === '/tickets' ? `/tickets${search}` : queuePath()} />
}

function Fenetre({ cible, erreur: erreurInitiale, fermer, navigate, assigner, fauxPositif, file }) {
  const dialogue = useRef(null)
  const [q, setQ] = useState('')
  const [res, setRes] = useState(null)            // { q, items, valeurs, wazuh } : réponse et saisie dont elle vient
  const [filtres, setFiltres] = useState([])
  const [actif, setActif] = useState(null)        // identifiant de l'option choisie : des résultats qui arrivent ne la déplacent pas
  const [erreur, setErreur] = useState(erreurInitiale)
  useEffect(() => { const d = dialogue.current; d?.showModal?.(); return () => d?.close?.() }, [])
  useEffect(() => { api('/me/filters').then((r) => setFiltres(r.items)).catch(() => {}) }, [])
  const v = q.trim()
  // Recherche après une courte pause de frappe ; une réponse dépassée par une plus récente est ignorée.
  useEffect(() => {
    if (v.length < 2) return undefined
    let actuel = true
    const id = setTimeout(() => {
      api('/recherche', { params: { q: v } }).then((r) => { if (actuel) { setRes({ q: v, ...r }); setErreur('') } }).catch((e) => actuel && setErreur(e.message))
    }, 200)
    return () => { actuel = false; clearTimeout(id) }
  }, [v])
  const r = v.length >= 2 && res?.q === v ? res : null

  const aller = (chemin, options) => { fermer(); navigate(chemin, options) }
  const groupes = []
  const tickets = (r?.items || []).map((t) => ({
    id: `t-${t.ref}`, faire: () => aller(`/tickets/${encodeURIComponent(t.ref)}`),
    contenu: <><span className="mono palette-ref">{t.ref}</span><span className="palette-titre">{titreSansMachine(t)}</span>{t.agent_name && <span className="nowrap">· {t.agent_name}</span>}</>,
    droite: <span className="mono muted small palette-preuve">{preuve(t.trouve)}</span>,
  }))
  if (estReference(v) && !r?.items.some((t) => t.ref === v.toUpperCase())) {
    tickets.unshift({ id: 't-direct', faire: () => aller(`/tickets/${encodeURIComponent(v.toUpperCase())}`), contenu: tr('Aller au ticket {ref}', { ref: v.toUpperCase() }) })
  }
  if (tickets.length) groupes.push([tr('Tickets'), tickets])

  const actions = []
  if (v) {
    const x = r?.valeurs[0]
    const champ = x && r.items.flatMap((t) => t.trouve).find((h) => h.valeur === x.value)?.champ
    actions.push(x
      ? { id: 'filtrer', faire: () => aller(`/tickets?${new URLSearchParams({ q: `${x.kind}:${x.value}` })}`), contenu: tr('Filtrer la liste sur {champ} = {valeur}', { champ: champ || x.kind, valeur: x.value }) }
      : { id: 'filtrer', faire: () => aller(`/tickets?${new URLSearchParams({ q: v })}`), contenu: tr('Filtrer la liste sur « {q} »', { q: v }) })
    for (const w of (r?.wazuh || []).filter((l) => l.url.startsWith('https://'))) {
      actions.push({
        id: `wazuh-${w.client}`, faire: () => { fermer(); window.open(w.url, '_blank', 'noopener,noreferrer') },
        contenu: <>{x.kind === 'ip' ? tr('Chercher cette IP dans Wazuh') : tr('Chercher cette valeur dans Wazuh')}{r.wazuh.length > 1 ? ` (${w.client})` : ''}<span aria-hidden="true"> ↗</span><span className="sr-only"> {tr('(nouvel onglet)')}</span></>,
      })
    }
  }
  groupes.push([tr('Actions'), actions, tr('Aller à un ticket : tapez sa référence (ex. ACME-1042)')])

  const commandes = [
    ...(cible ? [
      { id: 'assigner', texte: tr("M'assigner le ticket sélectionné"), touche: 'A', detail: cible, faire: () => assigner(cible).then(fermer, (e) => setErreur(e.message)) },
      { id: 'faux-positif', texte: tr('Qualifier en false positive'), touche: 'F', detail: cible, faire: () => { fermer(); fauxPositif(cible) } },
    ] : []),
    { id: 'regrouper', texte: tr('Passer en vue regroupée'), touche: 'G', faire: () => {
      const sp = new URLSearchParams(file.split('?')[1] || ''); sp.set('groupe', sp.get('groupe') || 'regle'); aller(`/tickets?${sp}`)
    } },
    ...VUES.map(([nom, patch]) => ({ id: `vue-${nom}`, texte: tr('Mes vues : « {nom} »', { nom: tr(nom) }), faire: () => aller(`/tickets?${new URLSearchParams(patch)}`) })),
    ...filtres.map((f) => ({ id: `filtre-${f.id}`, texte: tr('Mes vues : « {nom} »', { nom: f.name }), faire: () => aller(`/tickets?${new URLSearchParams(filtersToSearchEquipe({ ...DEFAULTS, ...f.params }))}`) })),
  ]
  groupes.push([tr('Commandes'), commandesPour(commandes, v).map((c) => ({
    id: c.id, faire: c.faire, contenu: <>{c.texte}{c.detail && <span className="muted small mono"> {c.detail}</span>}</>, droite: c.touche && <kbd>{c.touche}</kbd>,
  }))])

  const options = groupes.flatMap(([, l]) => l)
  const choisi = Math.max(0, options.findIndex((o) => o.id === actif))
  const idDe = (o) => `palette-${o.id}`
  useEffect(() => { document.getElementById(`palette-${options[choisi]?.id}`)?.scrollIntoView({ block: 'nearest' }) }, [choisi]) // eslint-disable-line react-hooks/exhaustive-deps
  const touche = (e) => {
    if (e.nativeEvent.isComposing) return
    const pas = { ArrowDown: 1, ArrowUp: -1 }[e.key]
    if (pas) { e.preventDefault(); setActif(options[(choisi + pas + options.length) % options.length]?.id) }
    else if (e.key === 'Enter') { e.preventDefault(); options[choisi]?.faire() }
  }
  return (
    <dialog ref={dialogue} className="dialog palette" aria-label={tr('Recherche et commandes')} onCancel={(e) => { e.preventDefault(); fermer() }}
      onPointerDown={(e) => { if (e.target === dialogue.current) fermer() }}>
      <div className="palette-corps">
        <div className="palette-saisie">
          <span aria-hidden="true">⌕</span>
          <input type="text" autoFocus role="combobox" aria-expanded="true" aria-controls="palette-liste" aria-autocomplete="list" autoComplete="off" spellCheck={false} maxLength={200}
            aria-activedescendant={options[choisi] ? idDe(options[choisi]) : undefined} aria-label={tr('Rechercher un ticket, une machine, une IP…')}
            placeholder={tr('Rechercher un ticket, une machine, une IP…')} value={q} onChange={(e) => { setQ(e.target.value); setActif(null) }} onKeyDown={touche} />
          <button type="button" className="palette-fermer" aria-label={tr('Fermer')} onClick={fermer}><kbd>{tr('Échap')}</kbd></button>
        </div>
        {erreur && <p className="error" role="alert">{erreur}</p>}
        <p className="sr-only" role="status">{r ? tr('{n} ticket(s)', { n: r.items.length }) : ''}</p>
        <div className="palette-liste" id="palette-liste" role="listbox" aria-label={tr('Résultats')}>
          {groupes.map(([titre, liste, aide]) => (liste.length > 0 || aide) && (
            <div key={titre} role={liste.length ? 'group' : 'presentation'} aria-label={liste.length ? titre : undefined}>
              <div className="palette-groupe" aria-hidden="true">{titre}</div>
              {liste.map((o) => {
                const i = options.indexOf(o)
                return <div key={o.id} id={idDe(o)} role="option" aria-selected={i === choisi} className="palette-option" onPointerMove={() => i !== choisi && setActif(o.id)} onClick={o.faire}>
                  <span className="palette-contenu">{o.contenu}</span>{o.droite}{i === choisi && <kbd aria-hidden="true">↵</kbd>}
                </div>
              })}
              {aide && <div className="palette-aide muted" role="presentation">{aide}</div>}
            </div>
          ))}
        </div>
        <div className="palette-pied muted small" aria-hidden="true">
          <span><kbd>↑</kbd><kbd>↓</kbd> {tr('naviguer')}</span><span><kbd>↵</kbd> {tr('ouvrir')}</span>
          <span><kbd>Ctrl</kbd><kbd>K</kbd> {tr('ou')} <kbd>/</kbd> {tr("depuis n'importe quelle page")}</span>
        </div>
      </div>
    </dialog>
  )
}
