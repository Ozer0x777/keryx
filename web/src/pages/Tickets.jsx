import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../App.jsx'
import ChoixListe from '../components/ChoixListe.jsx'
import { Severity, Tlp } from '../components/Badges.jsx'
import { StatutClient } from '../components/ClientVue.jsx'
import { useConfirm } from '../components/Confirm.jsx'
import { BarreFiltres, MenuColonnes, MenuGroupes, TableEquipe } from '../components/FileEquipe.jsx'
import Menu from '../components/Menu.jsx'
import Pager from '../components/Pager.jsx'
import ShortcutsHelp from '../components/ShortcutsHelp.jsx'
import VueTickets from '../components/VueTickets.jsx'
import { useShortcuts } from '../shortcuts.js'
import { COLONNES, garderColonnes, lireColonnes } from '../colonnes.js'
import { utcClock } from '../dates.js'
import { t as tr } from '../i18n.js'
import { formatUtc, STATUS } from '../labels.js'
import {
  bornesPeriode, cardActive, cardPatch, DEFAULTS, RESOLVED_STATUSES, filtersFromSearch, filtersToSearch, filtersToSearchEquipe, OPEN_STATUSES, pageInfo, PER_PAGE,
  rememberQueue, SEVERITIES, TO_QUALIFY, TRI_EQUIPE,
} from '../queue.js'

const REFRESH_MS = 45000
// Libellés sources (français) : traduits à l'affichage par tr(label).
const VIEWS = [['Tous', ''], ['Mes tickets', 'me'], ['Non assignés', 'none']]
// Cartes de chiffres : chacune est un filtre rapide (voir queue.js) et affiche le nombre de tickets qu'elle listerait.
// Les nombres viennent du point d'API de comptage (/tickets/counts), calculés par le serveur sur tous les tickets
// visibles : le relevé de la file ne recharge plus 500 tickets pour les compter.
const CARDS = [
  { label: 'Critical non assignés', hint: 'ouverts, personne dessus', patch: { critical_unassigned: true }, count: (c) => c.critical_unassigned, hot: true },
  { label: 'En retard', hint: 'échéance dépassée', patch: { overdue: true }, count: (c) => c.overdue, hot: true },
  { label: 'À qualifier', hint: 'nouveaux ou en évaluation', patch: { status: TO_QUALIFY, approfondir: 'non' }, count: (c) => c.a_qualifier },
  { label: 'À approfondir', hint: 'examen plus poussé demandé', patch: { approfondir: 'oui' }, count: (c) => c.a_approfondir },
  { label: 'En réponse', hint: 'containment / éradication', patch: { status: 'en_reponse' }, count: (c) => c.by_status.en_reponse },
  { label: 'Critical ouverts', hint: 'severity ou criticality', patch: { status: OPEN_STATUSES, severity: 'Critique' }, count: (c) => c.open_by_severity.Critique },
  { label: 'Post-mortem en attente', hint: 'obligatoire si High ou Critical', patch: { rex_en_attente: true }, count: (c) => c.rex_en_attente },
]
// Vues de priorisation (ADR-0025) : ce qui demande une action de l'équipe. Chacune a son propre critère, calculé par le
// serveur ; aucune ne modifie la vue d'assigné (Tous, Mes tickets, Non assignés).
const PRIORITIES = [
  { label: 'En attente du client', hint: 'sa réponse n\'est pas arrivée', patch: { awaiting_client: true }, count: (c) => c.awaiting_client },
  { label: 'Dossiers incomplets', hint: 'severity, assigné ou synthèse manquants', patch: { incomplete: true }, count: (c) => c.incomplete },
]

function SortHeader({ label, col, filters, set, className }) {
  const on = filters.sort === col
  const next = on && filters.order === 'desc' ? 'asc' : 'desc'
  return (
    <th scope="col" className={className} aria-sort={on ? (filters.order === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button type="button" className={`th-btn${on ? ' on' : ''}`} onClick={() => set({ sort: col, order: next })}>
        {label}<span className="sort-mark" aria-hidden="true">{on ? (filters.order === 'asc' ? '▲' : '▼') : ''}</span>
      </button>
    </th>
  )
}

// Carte de chiffre = filtre rapide : enfoncée quand ses critères sont appliqués, un second clic les retire.
function StatCard({ c, counts, filters, set }) {
  const on = cardActive(filters, c.patch)
  return (
    <button type="button" className={`card stat stat-filter${on ? ' on' : ''}${c.hot && counts && c.count(counts) > 0 ? ' hot' : ''}`} aria-pressed={on}
      onClick={() => set(cardPatch(on ? {} : c.patch))}>
      <span className="stat-label">{tr(c.label)}</span>
      <strong>{counts ? c.count(counts) : '…'}</strong>
      <span className="stat-hint small">{on ? tr('filtre actif') : tr(c.hint)}</span>
    </button>
  )
}

export default function Tickets() {
  const { me } = useAuth()
  const isClient = me.role === 'client'
  const [search, setSearch] = useSearchParams()
  // Équipe : la file est triée par dernière occurrence tant qu'aucun tri n'est choisi (ADR-0050) ; le client, par date.
  const filters = useMemo(() => {
    const f = filtersFromSearch(search)
    return !isClient && !search.has('sort') ? { ...f, ...TRI_EQUIPE } : f
  }, [search, isClient])
  const [items, setItems] = useState(null)
  const [counts, setCounts] = useState(null) // synthèse : compteurs de tous les tickets visibles, indépendants des filtres
  const [total, setTotal] = useState(0)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState([])
  const [picked, setPicked] = useState(new Set())
  const [people, setPeople] = useState([])
  const [msg, setMsg] = useState('')
  const [draftQ, setDraftQ] = useState(filters.q)
  const [updatedAt, setUpdatedAt] = useState(null)
  const [refreshing, setRefreshing] = useState(false)
  const [ask, dialog] = useConfirm()
  const request = useRef(0)
  const lastLoad = useRef(0)

  // L'URL est la source de vérité : au retour d'un ticket (bouton Précédent ou fil d'Ariane), la file retrouve ses
  // filtres, son tri et sa vue. Le champ de recherche suit l'URL (sinon il garderait l'ancienne saisie).
  useEffect(() => { setDraftQ(filters.q) }, [filters.q])
  useEffect(() => { rememberQueue(search.toString()) }, [search])

  const key = search.toString()
  const params = useMemo(() => {
    const f = filtersFromSearch(key)
    if (!isClient && !new URLSearchParams(key).has('sort')) Object.assign(f, TRI_EQUIPE)   // tri par défaut de l'équipe
    return { ...f, rex_en_attente: f.rex_en_attente || undefined, overdue: f.overdue || undefined,
      critical_unassigned: f.critical_unassigned || undefined, awaiting_client: f.awaiting_client || undefined,
      // La période est traduite en dates à chaque relevé (voir reload) : une fenêtre de 24 h glisse avec l'heure.
      criticite: f.criticite || undefined, regle: f.regle || undefined, agent: f.agent || undefined,
      groupe: undefined, incomplete: f.incomplete || undefined, approfondir: f.approfondir || undefined, a_decider: f.a_decider || undefined, limit: Number(f.per_page), offset: (Number(f.page) - 1) * Number(f.per_page) }
  }, [key, isClient])

  // Relevé de la liste (premier affichage, changement de filtre, bouton, minuterie). La liste affichée reste en place
  // pendant le relevé et la sélection est conservée ; une réponse dépassée par une plus récente est ignorée.
  const reload = useCallback(async () => {
    const n = ++request.current
    setRefreshing(true)
    try {
      const { periode, du, au, ...criteres } = params
      const r = await api('/tickets', { params: { ...criteres, ...bornesPeriode({ periode, du, au }) } })
      if (n !== request.current) return
      const pi = pageInfo(r.total ?? r.items.length, params.offset / params.limit + 1, params.limit)
      if (pi.page !== params.offset / params.limit + 1) {
        // Page au-delà de la fin (tickets clos ou filtrés entre-temps) : aller à la dernière page qui existe.
        setSearch((sp) => { const n = new URLSearchParams(sp); n.set('page', String(pi.page)); return n }, { replace: true })
        return
      }
      setItems(r.items); setTotal(r.total ?? r.items.length); setError('')
      setUpdatedAt(new Date()); lastLoad.current = Date.now()
      // Une ligne sortie de la liste (affectée ailleurs, close…) quitte aussi la sélection.
      const still = new Set(r.items.map((t) => t.ref))
      setPicked((s) => ([...s].every((ref) => still.has(ref)) ? s : new Set([...s].filter((ref) => still.has(ref)))))
    } catch (e) {
      if (n === request.current) setError(e.message)
    } finally {
      if (n === request.current) setRefreshing(false)
    }
  }, [params, setSearch])
  useEffect(() => { reload() }, [reload])

  // Rafraîchissement automatique toutes les 45 s, seulement quand l'onglet est visible ; au retour sur l'onglet,
  // relevé immédiat si le dernier date de plus de 45 s.
  useEffect(() => {
    const visible = () => document.visibilityState === 'visible'
    const id = setInterval(() => { if (visible()) reload() }, REFRESH_MS)
    const onVisible = () => { if (visible() && Date.now() - lastLoad.current >= REFRESH_MS) reload() }
    document.addEventListener('visibilitychange', onVisible)
    return () => { clearInterval(id); document.removeEventListener('visibilitychange', onVisible) }
  }, [reload])

  useEffect(() => {
    if (isClient) return undefined
    let alive = true
    api('/tickets/counts', { params: { client: filters.client || undefined } }).then((r) => alive && setCounts(r)).catch(() => alive && setCounts(null))
    return () => { alive = false }
  }, [filters.client, isClient, items])

  useEffect(() => {
    if (isClient) return
    api('/me/filters').then((r) => setSaved(r.items)).catch(() => {})
  }, [isClient])

  // Un filtre, un tri ou une vue qui change ramène à la première page ; changer de page garde l'historique (Précédent).
  // Le tri par défaut de l'équipe (dernière occurrence d'abord) n'est pas écrit dans l'URL : sans filtre, l'URL reste vide.
  const base = isClient ? DEFAULTS : { ...DEFAULTS, ...TRI_EQUIPE }
  const toSearch = isClient ? filtersToSearch : filtersToSearchEquipe
  // Densité de la file (S12), mémorisée par navigateur ; raccourcis clavier (S13).
  const [compact, setCompact] = useState(() => { try { return localStorage.getItem('keryx_densite') === 'compacte' } catch { return false } })
  const toggleDensite = () => { const v = !compact; setCompact(v); try { localStorage.setItem('keryx_densite', v ? 'compacte' : 'confortable') } catch { /* stockage indisponible */ } }
  const [aide, setAide] = useState(false)
  // Largeur et visibilité des colonnes, mémorisées par navigateur ; pendant un glissement, l'écriture attend le relâchement.
  const [prefs, setPrefsEtat] = useState(lireColonnes)
  const setPrefs = (p, garder = true) => { setPrefsEtat(p); if (garder) garderColonnes(p) }
  const shortcuts = useMemo(() => {
    const liens = () => [...document.querySelectorAll('table.queue tbody tr td.mono a')]
    const bouger = (pas) => {
      const l = liens(); if (!l.length) return
      const i = l.indexOf(document.activeElement)
      const n = l[Math.min(l.length - 1, Math.max(0, i < 0 ? 0 : i + pas))]
      n.focus(); n.closest('tr')?.scrollIntoView({ block: 'nearest' })
    }
    return { j: () => bouger(1), k: () => bouger(-1), g: () => setSearch((sp) => { const n = new URLSearchParams(sp); if (n.has('groupe')) n.delete('groupe'); else n.set('groupe', 'regle'); return n }, { replace: true }), '?': () => setAide(true) }
  }, [setSearch])
  // Ticket pris en charge depuis la palette ou par la touche a : la file est relue et le dit.
  useEffect(() => {
    const maj = (e) => { reload().then(() => setMsg(e.detail.message)) }
    window.addEventListener('keryx:ticket-modifie', maj)
    return () => window.removeEventListener('keryx:ticket-modifie', maj)
  }, [reload])
  useShortcuts(shortcuts, !isClient)
  const apply = (next) => { setPicked(new Set()); setMsg(''); setSearch(toSearch({ ...next, page: '1' }), { replace: true }) }
  const goPage = (page) => { setPicked(new Set()); setMsg(''); setSearch(toSearch({ ...filters, page: String(page) })) }
  const pages = pageInfo(total, filters.page, filters.per_page)
  const set = (patch) => apply({ ...filters, ...patch })

  const saveFilter = async () => {
    const p = Object.fromEntries(Object.entries(filters).filter(([, v]) => v !== '' && v !== false))
    const r = await ask({
      title: tr('Enregistrer les filtres actuels comme filtre personnel'),
      body: <p>{tr("Le filtre apparaît dans la barre des vues, pour vous seul ; il reprend la recherche, les filtres et le tri affichés.")}</p>,
      fields: [{ name: 'name', label: tr('Nom du filtre'), maxLength: 80 }],
      confirm: tr('Enregistrer le filtre'),
      action: async ({ name }) => { await api('/me/filters', { method: 'POST', json: { name, params: p } }); return (await api('/me/filters')).items },
    })
    if (r) { setSaved(r.result); setMsg(tr('Filtre « {name} » enregistré.', { name: r.values.name })) }
  }
  const dropFilter = async (f) => {
    const r = await ask({
      title: tr('Supprimer le filtre enregistré « {name} » ?', { name: f.name }),
      body: <p>{tr("Seul le raccourci est supprimé : les tickets ne sont pas modifiés.")}</p>,
      confirm: tr('Supprimer le filtre'), danger: true,
      action: () => api(`/me/filters/${f.id}`, { method: 'DELETE' }),
    })
    if (r) { setSaved((list) => list.filter((x) => x.id !== f.id)); setMsg(tr('Filtre « {name} » supprimé.', { name: f.name })) }
  }

  const toggle = (ref) => setPicked((s) => { const n = new Set(s); n.has(ref) ? n.delete(ref) : n.add(ref); return n })
  const pageRefs = (items || []).map((t) => t.ref)
  const allPicked = pageRefs.length > 0 && pageRefs.every((ref) => picked.has(ref))
  const toggleAll = () => setPicked(allPicked ? new Set() : new Set(pageRefs))

  const bulkAssign = async (username) => {
    try {
      const r = await api('/tickets/bulk-assign', { method: 'POST', json: { refs: [...picked], username: username || null } })
      setMsg(r.done < r.results.length
        ? tr('{n} ticket(s) affecté(s), {k} refusé(s).', { n: r.done, k: r.results.length - r.done })
        : tr('{n} ticket(s) affecté(s).', { n: r.done }))
      setPicked(new Set()); reload()
    } catch (e) { setError(e.message) }
  }
  // Clôture groupée en false positive (ADR-0048, lot 7) : un seul motif, par tranches de 200. Les tickets refusés
  // (protégés, en réponse, déjà qualifiés autrement) restent sélectionnés et sont nommés.
  const bulkFauxPositif = async () => {
    const refs = [...picked]
    const r = await ask({
      title: tr('Clore {n} ticket(s) en false positive ?', { n: refs.length }),
      body: <p>{tr('Chaque ticket est qualifié false positive et clos avec ce motif. Les tickets High ou Critical et les équipements sensibles ou vitaux sont refusés : ils se traitent un par un.')}</p>,
      fields: [{ name: 'reason', type: 'textarea', label: tr('Motif (interne, jamais montré au client)'), minLength: 10, maxLength: 1000 }],
      confirm: tr('Clore en false positive'),
      action: async ({ reason }) => {
        const out = []
        for (let i = 0; i < refs.length; i += 200) out.push(...(await api('/tickets/bulk-false-positive', { method: 'POST', json: { refs: refs.slice(i, i + 200), reason } })).results)
        return out
      },
    })
    if (!r) return
    const refuses = r.result.filter((x) => !x.ok)
    setMsg(tr('{n} ticket(s) clos en false positive.', { n: r.result.length - refuses.length }))
    setError(refuses.length ? tr('{n} ticket(s) refusé(s), encore sélectionné(s) : {l}', { n: refuses.length, l: refuses.slice(0, 5).map((x) => `${x.ref} (${tr(x.error)})`).join(', ') + (refuses.length > 5 ? '…' : '') }) : '')
    setPicked(new Set(refuses.map((x) => x.ref))); reload()
  }
  // Affectation groupée : seules les personnes qui peuvent recevoir les tickets de chaque client sélectionné sont
  // proposées (un ticket par client suffit, la liste dépend du client). Relue quand l'ensemble des clients change.
  const representants = useMemo(() => {
    const parClient = new Map()
    for (const ref of picked) { const c = ref.slice(0, ref.lastIndexOf('-')); if (!parClient.has(c)) parClient.set(c, ref) }
    return [...parClient.values()].sort().join(' ')
  }, [picked])
  useEffect(() => {
    setPeople([])
    if (!representants) return undefined
    let actuel = true
    Promise.all(representants.split(' ').map((ref) => api('/tickets/' + encodeURIComponent(ref) + '/assignables')))
      .then((rs) => { if (actuel) setPeople(rs.slice(1).reduce((acc, r) => acc.filter((p) => r.items.some((q) => q.username === p.username)), rs[0].items)) })
      .catch(() => {})
    return () => { actuel = false }
  }, [representants])

  const statusChoices = [
    ['', tr('Tous')], [OPEN_STATUSES, tr('Ouverts')], [TO_QUALIFY, tr('À qualifier')], ['cloture,faux_positif', tr('Clôturés et false positives')],
    ...Object.entries(STATUS).map(([k, v]) => [k, v.label]),
  ]
  const multi = me.clients.length > 1
  const cols = 5
  const vue = VIEWS.find(([, a]) => a === filters.assignee)?.[0]
  const triActif = COLONNES.find((c) => c.tri === filters.sort)
  // Marquage le plus courant des tickets affichés (C08) : dit une fois ; une ligne ne le montre que s'il en diffère. Le
  // plancher du client (politique interne) n'est jamais exposé.
  const tlpCourant = useMemo(() => { const n = {}; for (const x of items || []) n[x.tlp] = (n[x.tlp] || 0) + 1; return Object.entries(n).sort((a, b) => b[1] - a[1])[0]?.[0] || '' }, [items])
  return (
    <>
      {isClient ? (
        <header className="page-head">
          <div>
            <h1>{tr('Mes incidents')}</h1>
            <p className="muted">{tr('Les incidents de votre organisation suivis par le SOC.')}</p>
          </div>
        </header>
      ) : (
        <header className="file-tete">
          <h1>{tr('Tickets')}</h1>
          <VueTickets filtres={filters} />
          <form className="file-recherche" role="search" onSubmit={(e) => { e.preventDefault(); set({ q: draftQ.trim() }) }}>
            <input type="search" aria-label={tr('Recherche')} value={draftQ} onChange={(e) => setDraftQ(e.target.value)}
              placeholder={tr('Rechercher un ticket, une machine, une IP…')}
              title={tr('Par champ : ip:, hote:, agent:, regle:, compte:, hash:, domaine:, ref: ; ou texte libre (titre, description, raw alert, commentaires).')} />
            <button type="button" className="ouvre-palette" onClick={() => window.dispatchEvent(new Event('keryx:palette'))}><span className="sr-only">{tr('Recherche et commandes')} </span><kbd>Ctrl</kbd> <kbd>K</kbd></button>
          </form>
          <div className="file-outils">
            <Menu label={<>{tr('Vue : {vue}', { vue: tr(vue || 'Tous') })} <span aria-hidden="true">▾</span></>} nom={tr('Vue : {vue}', { vue: tr(vue || 'Tous') })} aligne="droite">
              {(fermer) => (<>
                {VIEWS.map(([label, assignee]) => (
                  <button type="button" key={label} aria-pressed={filters.assignee === assignee} onClick={() => { set({ assignee }); fermer() }}>{tr(label)}</button>
                ))}
                {saved.length > 0 && <span className="muted small deroulant-titre">{tr('Mes filtres')}</span>}
                {saved.map((f) => (
                  <span key={f.id} className="row between">
                    <button type="button" className="grow" onClick={() => { apply({ ...base, ...f.params }); fermer() }}>{f.name}</button>
                    <button type="button" className="x" aria-label={tr('Supprimer le filtre {name}', { name: f.name })} onClick={() => { fermer(); dropFilter(f) }}>×</button>
                  </span>
                ))}
                <button type="button" className="deroulant-separe" onClick={() => { fermer(); saveFilter() }}>{tr('Enregistrer ce filtre')}</button>
              </>)}
            </Menu>
            <MenuGroupes filters={filters} set={set} />
            <MenuColonnes prefs={prefs} setPrefs={setPrefs} />
            <Menu label={<span aria-hidden="true">⋯</span>} nom={tr("Autres options d'affichage")} aligne="droite">
              {(fermer) => (<>
                <button type="button" aria-pressed={compact} onClick={toggleDensite} title={tr('Lignes plus serrées, pour les écrans de supervision')}>{compact ? tr('Affichage compact') : tr('Affichage confortable')}</button>
                <button type="button" onClick={() => { fermer(); reload() }} disabled={refreshing} title={tr('Relevé automatique toutes les 45 s quand cet onglet est affiché')}>{tr('Actualiser')}</button>
                <button type="button" onClick={() => { fermer(); setAide(true) }}>{tr('Raccourcis clavier')}</button>
                <span className="muted small deroulant-titre">{updatedAt ? tr('Mis à jour à {h}', { h: utcClock(updatedAt) }) : ''}</span>
              </>)}
            </Menu>
          </div>
        </header>
      )}

      {!isClient && (
        <>
          <section className="stats stats-row" aria-label={tr('Synthèse : filtres rapides')}>
            {[...CARDS, ...PRIORITIES].map((c) => <StatCard key={c.label} c={c} counts={counts} filters={filters} set={set} />)}
          </section>
        </>
      )}

      {isClient && (
        <div className="row wrap gap views" role="group" aria-label={tr('Afficher')}>
          {[[tr('En cours'), { status: OPEN_STATUSES, a_decider: false }], [tr('Votre réponse attendue'), { status: '', a_decider: true }],
            [tr('Résolus'), { status: RESOLVED_STATUSES, a_decider: false }], [tr('Tous'), { status: '', a_decider: false }]].map(([label, patch]) => {
            const on = filters.status === patch.status && filters.a_decider === patch.a_decider
            return <button type="button" key={label} className={`vchip${on ? ' on' : ''}`} aria-pressed={on} onClick={() => set(patch)}>{label}</button>
          })}
        </div>
      )}
      {!isClient && (
        <BarreFiltres filters={filters} set={set} reset={() => apply(base)} clients={me.clients} statuts={statusChoices}>
          <span className="list-count" role="status">{items === null ? tr('Chargement…') : total > items.length
          ? tr('Tickets {from} à {to} sur {total}', { from: pages.from, to: pages.to, total })
          : tr('{n} ticket(s)', { n: items.length })}</span>
          {triActif && <span className="muted small">{tr('tri : {nom}', { nom: tr(triActif.label) })} {filters.order === 'asc' ? '↑' : '↓'}</span>}
        </BarreFiltres>
      )}
      {isClient && <section className="filters" aria-label={tr('Filtres')}>
        <form className="filter grow" role="search" onSubmit={(e) => { e.preventDefault(); set({ q: draftQ.trim() }) }}>
          <label>{tr('Recherche')}
            <input type="search" value={draftQ} onChange={(e) => setDraftQ(e.target.value)}
              placeholder={tr('Titre, rule, agent, IP, commentaire…')} />
          </label>
        </form>
        <label className="filter">{tr('Statut')}
          <select value={filters.status} onChange={(e) => set({ status: e.target.value })}>
            {statusChoices.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
            {!statusChoices.some(([k]) => k === filters.status) && <option value={filters.status}>{filters.status}</option>}
          </select>
        </label>
        <label className="filter">{tr('Severity')}
          <select value={filters.severity} onChange={(e) => set({ severity: e.target.value })} title={tr('Severity qualifiée ou, à défaut, criticality initiale')}>
            <option value="">{tr('Toutes')}</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{tr(s)}</option>)}
          </select>
        </label>
        {multi && (
          <label className="filter">{tr('Client')}
            <select value={filters.client} onChange={(e) => set({ client: e.target.value })}>
              <option value="">{tr("Tous")}</option>
              {me.clients.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}
            </select>
          </label>
        )}
        <div className="row gap">
          <button type="button" onClick={() => apply(base)}>{tr('Réinitialiser')}</button>
        </div>
      </section>}

      {error && <p className="error" role="alert">{error}</p>}
      {dialog}

      {isClient && <div className="row wrap gap between list-bar">
        <p className="list-count" role="status">{items === null ? tr('Chargement…') : total > items.length
          ? tr('Tickets {from} à {to} sur {total}', { from: pages.from, to: pages.to, total })
          : tr('{n} ticket(s)', { n: items.length })}</p>
        <div className="row gap refresh">
          <span className="muted small">{updatedAt ? tr('Mis à jour à {h}', { h: utcClock(updatedAt) }) : ''}</span>
          <button type="button" className="small-btn" onClick={reload} disabled={refreshing} title={tr('Relevé automatique toutes les 45 s quand cet onglet est affiché')}>{tr('Actualiser')}</button>
        </div>
      </div>}
      <p className="live" role="status">{msg}</p>

      {picked.size > 0 && (
        <div className="bulkbar card" role="region" aria-label={tr('Actions groupées')}>
          <strong>{picked.size} {tr('sélectionné(s)')}</strong>
          <label className="check">{tr('Affecter à')}
            <ChoixListe value="" onChoose={(v) => bulkAssign(v === '__none' ? null : v)}>
              <option value="" disabled>{tr('Choisir…')}</option>
              <option value="__none">{tr('Personne')}</option>
              {people.map((p) => <option key={p.username} value={p.username}>{p.display_name}</option>)}
            </ChoixListe>
          </label>
          <button type="button" onClick={bulkFauxPositif}>{tr('Clore en false positive…')}</button>
          <button type="button" onClick={() => setPicked(new Set())}>{tr('Désélectionner')}</button>
        </div>
      )}

      <div className="table-wrap card">
        {aide && <ShortcutsHelp onClose={() => setAide(false)} keys={[['j', tr('Ticket suivant')], ['k', tr('Ticket précédent')], ['Entrée', tr('Ouvrir le ticket')], ['g', tr('Regrouper par rule')], ['a', tr('Prendre le ticket')], ['f', tr('Qualifier en false positive')], ['Ctrl+K, /', tr('Recherche et commandes')], ['?', tr('Cette aide')]]} />}
        {isClient && items?.length > 0 && <p className="muted small marking-note">{tr('Marquage de vos incidents : {tlp}, sauf mention contraire sur la ligne.', { tlp: tlpCourant })}</p>}
        {!isClient ? (
          <TableEquipe items={items} filters={filters} set={set} reset={() => apply(base)} picked={picked} toggle={toggle} toggleAll={toggleAll}
            compact={compact} prefs={prefs} setPrefs={setPrefs} />
        ) : <table className="grid queue-client">
          <thead>
            <tr>
                {/* Portail client (C02) : référence, incident en mots de client, statut, priorité, dernière mise à jour. */}
                <SortHeader label={tr('Réf.')} col="ref" filters={filters} set={set} /><th scope="col">{tr('Incident')}</th>
                <th scope="col">{tr('Statut')}</th>
                <SortHeader label={tr('Priorité')} col="gravite" filters={filters} set={set} />
                <SortHeader label={tr('Mis à jour')} col="updated" filters={filters} set={set} />
            </tr>
          </thead>
          <tbody>
            {items === null && <tr><td colSpan={cols} className="muted">{tr('Chargement…')}</td></tr>}
            {items?.length === 0 && <tr><td colSpan={cols} className="muted">{tr('Aucun ticket ne correspond.')} <button type="button" className="link" onClick={() => apply(base)}>{tr('Retirer tous les filtres')}</button></td></tr>}
            {items?.map((t) => (
              <tr key={t.ref} className={t.a_decider ? 'a-decider' : ''}>
                <td className="mono"><Link to={`/tickets/${encodeURIComponent(t.ref)}`}>{t.ref}</Link></td>
                <td className="title-cell"><span className="strong">{t.titre_client || t.title}</span>
                  <span className="ctx">{[t.agent_name, multi ? t.client : null].filter(Boolean).join(' · ')}{t.tlp !== tlpCourant && <> <Tlp value={t.tlp} /></>}</span></td>
                <td><StatutClient t={t} aDecider={t.a_decider} /></td>
                <td><Severity value={t.gravite || t.criticite_initiale} /></td>
                <td className="small">{formatUtc(t.updated_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>}
      </div>
      {items !== null && (total > Number(PER_PAGE[0]) || pages.pages > 1) && (
        <Pager info={pages} label={tr('Pages de la liste')} onPage={goPage} perPage={filters.per_page}
          perPageOptions={PER_PAGE} onPerPage={(v) => set({ per_page: v })} perPageLabel={tr('Tickets par page')} />
      )}
      {isClient && <p className="muted small">{tr('Criticality initiale calculée depuis le niveau de rule Wazuh · severity fixée à la qualification.')}</p>}
    </>
  )
}
