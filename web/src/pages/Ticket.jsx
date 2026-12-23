import { t as tr } from '../i18n.js'
import { useCallback, useEffect, useId, useMemo, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { api, downloadBlob } from '../api.js'
import { useAuth } from '../App.jsx'
import { tlpAuMoins, tlpSous } from '../tlp.js'
import { fmtMin } from '../components/Acquittement.jsx'
import SuiviClient from '../components/SuiviClient.jsx'
import Html from '../components/Html.jsx'
import { aFaire, CeQuiSePasse, ClientTodo, Frise, StatutClient, VueClientEditor } from '../components/ClientVue.jsx'
import LinkDialog from '../components/LinkDialog.jsx'
import ShortcutsHelp from '../components/ShortcutsHelp.jsx'
import { useShortcuts } from '../shortcuts.js'
import Pris, { Mesures } from '../components/Pris.jsx'

const NIVEAUX_CLASSIFICATION = ['Non protégé', 'Diffusion Restreinte']
import { ActionStatus, useActionStatus } from '../components/ActionStatus.jsx'
import { Severity, Status, Tlp } from '../components/Badges.jsx'
import { useConfirm } from '../components/Confirm.jsx'
import Crisis from '../components/Crisis.jsx'
import IsiPanel from '../components/IsiPanel.jsx'
import Section, { OPEN_BY_STATUS, OPEN_FOR_CLIENT, PhaseContext } from '../components/Section.jsx'
import Stamps from '../components/Stamps.jsx'
import { TabBar, TabPanel } from '../components/Tabs.jsx'
import WazuhContext from '../components/WazuhContext.jsx'
import AnalyseLlm from '../components/AnalyseLlm.jsx'
import { useVirusTotal, VirusTotalPanel, VtPieceButton, VtPieceState } from '../components/VirusTotal.jsx'
import RichEditor from '../components/RichEditor.jsx'
import {
  draftKey, readDraft, UnsavedBadge, UnsavedProvider, UnsavedSummary, useLeaveGuard, useUnsaved,
  useUnsavedRegistry, writeDraft,
} from '../components/Unsaved.jsx'
import { dureeLisible, isoToUtcInput, untilUtc, utcClock, utcInputNow, utcInputToIso } from '../dates.js'
import { queuePath } from '../queue.js'
import { destinationCommentaire, doitRelire, estOuvert, memoTexte, noticeClos, ordre } from '../fiche.js'
import { confirmTransition, needsConfirm } from '../transitions.jsx'
import {
  DOMMAGES, formatUtc, heureAction, IMPORTANCES, LIFECYCLE, MITRE_SOURCE, SCAN, STATUS, TLPS, TRANSITIONS, VERDICTS, isole } from '../labels.js'

// Le HTML affiché (description, commentaires, synthèse) est assaini côté serveur : composant partagé components/Html.jsx.

// Texte visible d'un HTML assaini. Analyse inerte : le document produit n'exécute ni ne charge rien.
const textOf = (html) => (new DOMParser().parseFromString(html || '', 'text/html').body.textContent || '').replace(/\s+/g, ' ')
// La description générée à l'ingestion reprend la règle, sa description et l'agent de l'alerte : tant qu'elle les
// contient encore, le panneau « Alerte Wazuh » ferait doublon et seules ses données propres sont montrées.
function alertInDescription(t) {
  const text = textOf(t.body_html)
  const has = (v) => { const x = String(v ?? '').replace(/\s+/g, ' ').trim(); return !x || text.includes(x) }
  return has(t.rule.id) && has(t.rule.description) && has(t.agent.name || t.agent.id)
}

// Étape suivante normale du cycle de vie : c'est le seul bouton primaire de l'en-tête, les autres sont secondaires.
// Onglets de la fiche pour l'équipe (ADR-0026). `zones` : les zones de saisie (components/Unsaved.jsx) qui s'y trouvent.
const TABS = [
  { id: 'general', label: 'Vue générale', zones: ['description', 'qualification', 'lien', 'crise'] },
  { id: 'investigation', label: 'Investigation', zones: ['mitre', 'isi'] },
  { id: 'preuves', label: 'Preuves', zones: ['piece', 'preuve-externe', 'virustotal'] },
  { id: 'communication', label: 'Communication', zones: ['commentaire'] },
  { id: 'rex', label: 'REX', zones: ['synthese'] },
]
const TAB_IDS = TABS.map((x) => x.id)

const MAIN_NEXT = { nouveau: 'en_evaluation', en_evaluation: 'en_reponse', en_reponse: 'cloture', cloture: 'retour_experience' }

// Écart d'horloge (ADR-0028) : « détecté » vient du manager Wazuh, « reçu » de Keryx. Reçu AVANT d'être détecté :
// l'horloge du manager avance. Reçu longtemps après : file d'attente ou coupure entre Wazuh et Keryx.
const CLOCK_AHEAD_S = 60
const LATE_S = 15 * 60
// Enveloppe facultative : un <div> quand une classe est donnée, sinon rien (les enfants restent à leur place).
function PageWrap({ className, children }) {
  return className ? <div className={className}>{children}</div> : <>{children}</>
}

function ClockNote({ delay }) {
  if (delay == null) return null
  const min = Math.round(Math.abs(delay) / 60)
  if (delay < -CLOCK_AHEAD_S) {
    return <span className="pill warn" title={tr("Date de détection fournie par Wazuh, date de réception par Keryx : comparer les horloges (NTP).")}>
      {tr("Horloge du manager Wazuh en avance d'environ {n} min sur Keryx", { n: Math.max(min, 1) })}</span>
  }
  if (delay > LATE_S) return <span className="pill">{tr('Reçu {d} après la détection', { d: dureeLisible(delay) })}</span>
  return null
}

// Échéance de l'en-tête : la date (UTC) et le temps restant ou dépassé, recalculé chaque minute.
function Deadline({ label, iso, start }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 60000); return () => clearInterval(id) }, [])
  const d = untilUtc(iso, now)
  const span = d.days ? tr('{d} j {h} h', { d: d.days, h: d.hours }) : d.hours ? tr('{h} h {m} min', { h: d.hours, m: String(d.minutes).padStart(2, '0') }) : tr('{m} min', { m: d.minutes })
  // Barre : part du délai déjà écoulée depuis la réception du ticket ; orange au dernier quart, rouge une fois dépassée.
  const total = start ? new Date(iso).getTime() - new Date(start).getTime() : 0
  const used = total > 0 ? Math.min(1, Math.max(0, (now - new Date(start).getTime()) / total)) : null
  return (
    <div className={`deadline${d.late ? ' late' : used !== null && used > 0.75 ? ' near' : ''}`}>
      <dt>{label}</dt>
      <dd><span className="mono">{formatUtc(iso)}</span>{' '}
        {d.late ? <span className="pill danger">{tr('Dépassée depuis {d}', { d: span })}</span> : <span className="muted">{tr('dans {d}', { d: span })}</span>}
        {used !== null && <span className="dl-bar" aria-hidden="true"><i style={{ width: `${Math.round(used * 100)}%` }} /></span>}</dd>
    </div>
  )
}

// « Pour avancer » : ce qui manque pour l'étape suivante, d'après les règles déjà vérifiées par le serveur (cycle de vie
// et dossiers incomplets). Chaque point mène au champ, désigné par l'identifiant stable de son panneau (le titre du
// panneau est traduit, pas son identifiant). Rien n'est inventé : un ticket clos n'affiche rien.
const VRAI_POSITIF = ['vrai_positif_avere', 'vrai_positif_non_avere']
function NextSteps({ t, goTo }) {
  const s = t.synthese || {}
  const items = []
  const add = (ok, label, tab, section, action) => items.push({ ok, label, tab, section, action })
  if (['nouveau', 'en_evaluation', 'en_reponse'].includes(t.status)) add(Boolean(t.assignee), tr('Ticket assigné'), 'general', 'affectation', tr('Assigner'))
  if (t.status === 'en_evaluation' || t.status === 'nouveau') {
    add(Boolean(t.verdict), tr('Verdict qualifié'), 'general', 'qualification', tr('Qualifier'))
    if (!t.verdict || VRAI_POSITIF.includes(t.verdict)) add(Boolean(t.gravite), tr('Gravité retenue'), 'general', 'qualification', tr('Retenir'))
    add(t.mitre.length > 0, tr('Technique MITRE'), 'investigation', 'mitre', tr('Ajouter'))
  }
  if (t.status === 'en_reponse') {
    add(Boolean(t.gravite), tr('Gravité retenue'), 'general', 'qualification', tr('Retenir'))
    add(Boolean(s.chronologie && s.mode_operatoire && s.perimetre), tr('Synthèse : chronologie, mode opératoire, périmètre'), 'rex', 'synthese', tr('Rédiger'))
  }
  if (t.status === 'cloture' && t.rex_required) add(Boolean(s.rex_html), tr("Retour d'expérience (obligatoire)"), 'rex', 'synthese', tr('Rédiger'))
  if (!items.length) return null
  const rule = { nouveau: tr("Passer en évaluation ne demande rien d'autre."),
    en_evaluation: tr('Passer en réponse exige un vrai positif ; clore en faux positif exige le verdict faux positif et un motif.'),
    en_reponse: tr('Dossier complet : gravité, assigné et synthèse (liste « Dossiers incomplets »).'),
    cloture: tr("Le retour d'expérience est obligatoire pour un incident Élevé ou Critique.") }[t.status]
  return (
    <section className="card section next-steps" aria-label={tr('Pour avancer')}>
      <h2>{tr('Pour avancer')}</h2>
      <ul className="check-list">
        {items.map((x) => (
          <li key={x.label} className={x.ok ? 'ok' : ''}>
            <span className="mark" aria-hidden="true">{x.ok ? '✓' : '○'}</span>
            <span>{x.label}<span className="sr-only"> : {x.ok ? tr('fait') : tr('à faire')}</span></span>
            {!x.ok && <button type="button" className="link strong" onClick={() => goTo(x.tab, x.section)}>{x.action}</button>}
          </li>
        ))}
      </ul>
      {rule && <p className="field-hint">{rule}</p>}
    </section>
  )
}

export default function Ticket() {
  const { ref } = useParams()
  const { me } = useAuth()
  const [t, setT] = useState(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [headStatus, trackHead, , headBusy] = useActionStatus()
  const [ask, dialog] = useConfirm()
  const isClient = me.role === 'client'
  const isTeam = me.role === 'analyst' || me.role === 'manager'
  const enc = encodeURIComponent(ref)

  // Lecture de la fiche. Deux lectures proches : seule la réponse de la dernière est appliquée. Un échec ne retire
  // rien de l'écran : la fiche déjà affichée et les saisies restent, l'erreur s'affiche avec « Réessayer ».
  const lectures = useMemo(() => ordre(), [])
  const [reading, setReading] = useState(false)
  const load = useCallback(async () => {
    const n = lectures.depart()
    setReading(true)
    try {
      const fiche = await api(`/tickets/${enc}`)
      if (lectures.aJour(n)) { setT(fiche); setError('') }
    } catch (e) {
      if (lectures.aJour(n)) setError(e.message)
    } finally {
      if (lectures.aJour(n)) setReading(false)
    }
  }, [enc, lectures])
  useEffect(() => { load() }, [load])
  // Une réponse est arrivée sur ce ticket (annoncée par la cloche) : la fiche est relue, les saisies restent.
  const refFiche = t?.ref
  useEffect(() => {
    if (!refFiche) return undefined
    const onReponse = (e) => {
      if (!e.detail?.refs?.includes(refFiche)) return
      load().then(() => setNotice(tr('Nouvelle réponse reçue : la fiche a été mise à jour.')))
    }
    window.addEventListener('keryx:reponse', onReponse)
    return () => window.removeEventListener('keryx:reponse', onReponse)
  }, [refFiche, load])
  // Recherche d'empreinte sur VirusTotal (ADR-0022) : null pour le client, pour l'Admin, et quand l'instance l'a coupée.
  const vt = useVirusTotal(isTeam && !!me.features?.virustotal, enc, { announce: setNotice, reload: load })
  const [tpls, setTpls] = useState([])
  useEffect(() => { if (isTeam) api('/templates').then((r) => setTpls(r.items)).catch(() => {}) }, [isTeam])
  const templates = (kind) => tpls.filter((x) => x.kind === kind)

  // Exécute une action sur le ticket, annonce son succès dans la zone live (lecteurs d'écran) et recharge la fiche.
  // Un échec est levé à l'appelant : chaque section l'affiche à côté de son bouton (useActionStatus) ou dans son
  // dialogue, jamais dans un bandeau éloigné du déclencheur.
  // Après un refus qui dit que la fiche n'est plus à jour (conflit, ticket clos, droit retiré), elle est relue avant
  // de lever l'erreur : ni l'ancien statut ni les anciens boutons ne restent affichés.
  const run = async (fn, okMessage) => {
    setNotice('')
    let out
    try { out = await fn() } catch (e) {
      if (doitRelire(e)) await load()
      throw e
    }
    if (okMessage) setNotice(okMessage)
    await load()
    return out
  }

  // Onglet courant : dans l'URL (?onglet=…), pour qu'un rechargement ou un lien retrouve le même onglet.
  const [params, setParams] = useSearchParams()
  const tab = TAB_IDS.includes(params.get('onglet')) ? params.get('onglet') : 'general'
  const selectTab = useCallback((id) => {
    setParams((p) => { const n = new URLSearchParams(p); if (id === 'general') n.delete('onglet'); else n.set('onglet', id); return n }, { replace: true })
    if (window.scrollY > 0) window.scrollTo({ top: 0 })   // le nouvel onglet se lit depuis son début
  }, [setParams])
  // Mène à un panneau : son onglet, puis le panneau déplié, amené à l'écran et son premier champ en focus.
  // Le panneau est désigné par son identifiant (data-section), jamais par son titre : le titre change avec la langue.
  const goTo = useCallback((tabId, sectionId) => {
    selectTab(tabId)
    setTimeout(() => {
      const sec = document.querySelector(`section[data-section="${sectionId}"]`)
      if (!sec) return
      const det = sec.querySelector(':scope > details'); if (det && !det.open) det.open = true
      sec.scrollIntoView({ block: 'start', behavior: 'smooth' })
      sec.querySelector('select, input, textarea, [contenteditable=true], button:not(summary *)')?.focus({ preventScroll: true })
    }, 60)
  }, [selectTab])

  // Barre collante : le titre n'y apparaît qu'une fois l'en-tête de la fiche sorti de l'écran (pas de doublon, A03).
  const [headVisible, setHeadVisible] = useState(true)
  useEffect(() => {
    const head = document.querySelector('.ticket-head')
    if (!head || typeof IntersectionObserver === 'undefined') return undefined
    const obs = new IntersectionObserver(([e]) => setHeadVisible(e.isIntersecting), { threshold: 0 })
    obs.observe(head)
    return () => obs.disconnect()
  }, [t?.ref])
  // Raccourcis de la fiche (équipe, S13) : a pour prendre le ticket, c pour commenter, ? pour l'aide.
  const [aide, setAide] = useState(false)
  // « Je prends » (bouton et raccourci a) : un refus du serveur s'affiche dans la barre de la fiche, comme pour un
  // changement de statut, et un second déclenchement pendant l'envoi est ignoré.
  const prendre = () => trackHead(() => run(() => api(`/tickets/${enc}/prise-en-charge`, { method: 'POST' }), tr('Ticket pris en charge.')),
    tr('Pris en charge à {h}', { h: utcClock() }))
  const raccourcis = useMemo(() => ({
    a: () => { if (t && estOuvert(t.status) && t.assignee_username !== me.username) prendre() },
    c: () => {
      goTo('communication', 'commentaires')
      setTimeout(() => document.querySelector('section[data-section="commentaires"] .rich-content[contenteditable=true]')?.focus(), 120)
    },
    '?': () => setAide(true),
  }), [t, me.username, enc, goTo]) // eslint-disable-line react-hooks/exhaustive-deps
  useShortcuts(raccourcis, isTeam && !!t)

  // Saisies non enregistrées : indicateur de l'en-tête et garde-fou de sortie (ADR-0024).
  const unsaved = useUnsavedRegistry()
  useLeaveGuard(unsaved.labels, ask)

  const status = t?.status
  const phase = useMemo(() => ({ status, open: isClient ? OPEN_FOR_CLIENT : OPEN_BY_STATUS[status] || null }), [status, isClient])
  const alertMerged = useMemo(() => (t ? alertInDescription(t) : false), [t])

  // Erreur pleine page seulement si aucune fiche n'a pu être lue ; sinon bandeau dans la page (plus bas).
  if (!t) {
    return error
      ? <p className="error" role="alert">{error} <button type="button" className="small-btn" onClick={load} disabled={reading}>{tr('Réessayer')}</button></p>
      : <p className="loading">{tr("Chargement…")}</p>
  }
  const open = estOuvert(t.status)

  // Image insérée depuis l'éditeur : déposée sans visibilité client (embedded). Le serveur la rend visible au moment où
  // un contenu visible par le client (commentaire visible, description) qui la référence est enregistré.
  const uploadImage = async (file) => {
    const r = await ask({
      title: tr("Insérer l'image « {name} » et l'inscrire au registre des preuves", { name: file.name }),
      body: <p>{tr("L'image est déposée comme pièce du ticket : sa description figure dans le registre de collecte.")}</p>,
      fields: [{ name: 'description', label: tr("Description de l'image (registre de collecte)"), initial: tr("Capture d'écran"), minLength: 3, maxLength: 500 }],
      confirm: tr("Insérer l'image"),
      action: ({ description }) => {
        const form = new FormData()
        form.append('file', file)
        form.append('description', description)
        form.append('collected_at', new Date().toISOString())
        form.append('method', isClient ? tr('Capture fournie par le client') : tr("Capture d'écran par l'analyste"))
        form.append('sensitivity', tlpAuMoins(t.tlp, t.tlp_plancher))
        form.append('embedded', 'true')
        return api(`/tickets/${enc}/attachments`, { method: 'POST', form })
      },
    })
    if (!r) return null
    await load()
    return `/api/v1/attachments/${r.result.id}/content`
  }

  const exportIodef = () => trackHead(async () => {
    const doc = await api(`/tickets/${enc}/iodef`)
    downloadBlob(new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' }), `${t.ref}.iodef.json`)
  }, tr('Export IODEF téléchargé.'))

  const setStatus = (s) => () => run(() => api(`/tickets/${enc}/status`, { method: 'POST', json: { status: s } }), tr('Statut : {s}.', { s: STATUS[s].label }))
  // Réouverture d'un ticket clos (ADR-0027) : par l'équipe, vers « En évaluation », avec un motif interne.
  const rouvrir = async () => {
    const r = await ask({
      title: tr('Rouvrir {ref} ?', { ref: t.ref }),
      body: <>
        <p>{tr("Le ticket repasse au statut « En évaluation » : commentaires, dépôts et qualification redeviennent possibles.")}</p>
        <p>{tr("Le client {client} voit le changement de statut et en est prévenu, mais pas le motif ci-dessous : il reste interne et figure au registre des actions.", { client: t.client })}</p>
      </>,
      fields: [{ name: 'reason', type: 'textarea', label: tr('Motif de la réouverture (interne)'), minLength: 10, maxLength: 1000 }],
      confirm: tr('Rouvrir le ticket'),
      action: ({ reason }) => run(() => api(`/tickets/${enc}/status`, { method: 'POST', json: { status: 'en_evaluation', reason } }), tr('Statut : {s}.', { s: STATUS.en_evaluation.label })),
    })
    if (r) trackHead(async () => {}, tr('Ticket rouvert à {h}', { h: utcClock() }))
  }
  const transition = async (s) => {
    const msg = tr('Statut : {s}.', { s: STATUS[s].label })
    if (!needsConfirm(s)) { trackHead(setStatus(s), msg); return }
    const done = await confirmTransition(ask, {
      ref: t.ref, client: t.client, target: s,
      send: (reason) => run(() => api(`/tickets/${enc}/status`, { method: 'POST', json: reason ? { status: s, reason } : { status: s } }), msg),
    })
    if (done) trackHead(async () => {}, msg)
  }


  return (
    // Client : la page entière tient dans une colonne centrée. Équipe : pas d'enveloppe, la barre collante de la fiche
    // doit avoir pour conteneur la zone de contenu entière.
    <PageWrap className={isClient ? 'ticket-page-client' : null}>
      <nav className="breadcrumb" aria-label={tr("Fil d'Ariane")}>
        {/* Retour à la file telle qu'on l'a quittée : filtres, tri et vue (voir queue.js). */}
        <Link to={queuePath()}>{isClient ? tr('Mes incidents') : tr('Tickets')}</Link> / {t.client} / <span className="mono">{t.ref}</span>
      </nav>
      <header className="ticket-head">
        <div className="grow">
          <h1>{isClient ? (t.titre_client || t.title) : t.title}</h1>
          {/* Ligne 2 : étiquettes ; ligne 3 : faits (détection, réception, règle qui a créé le ticket, occurrences, agent). */}
          {isClient ? (
            <div className="row wrap gap head-tags">
              <StatutClient t={t} aDecider={aFaire(t).length > 0} />
              <Severity value={t.gravite || t.criticite_initiale} prefix={tr('Priorité : ')} />
              <Tlp value={t.tlp} />
            </div>
          ) : (
          <div className="row wrap gap head-tags">
            <Status value={t.status} />
            <Severity value={t.criticite_initiale} prefix={tr("Criticité initiale : ")} />
            {t.gravite ? <Severity value={t.gravite} prefix={tr("Gravité : ")} /> : isTeam && <span className="pill">{tr('Gravité : à qualifier')}</span>}
            <Tlp value={t.tlp} />
            {t.crisis && <span className="pill danger strong">{tr('CRISE')}</span>}
          </div>
          )}
          <p className="head-facts muted small">
            <span>{tr('Détecté {when}', { when: formatUtc(t.detected_at) })}</span>
            {isTeam && <span>{tr('créé par la règle {rule} (niveau {level})', { rule: t.rule.id, level: t.rule.niveau ?? t.rule.level })}</span>}
            <span>{tr('{n} occurrence(s)', { n: t.occurrences })}{t.occurrences > 1 && t.last_seen_at ? `, ${tr('la dernière {when}', { when: formatUtc(t.last_seen_at) })}` : ''}</span>
            {t.agent?.name && <span>{isTeam ? tr('agent') : tr('machine')} <span className="mono">{isTeam ? [t.agent.id, t.agent.name, t.agent.ip].filter(Boolean).join(' ') : t.agent.name}</span></span>}
            <ClockNote delay={t.reception_delay_s} />
          </p>
        </div>
        {isTeam && (
          <div className="ticket-actions">
            {/* Rapports, Wazuh et IODEF dans un menu : le seul bouton bleu de la fiche reste l'étape suivante. */}
            <details className="menu">
              <summary className="btn-link">{tr('Actions')} <span aria-hidden="true">▾</span></summary>
              <div className="menu-list">
                <Link to={`/tickets/${enc}/rapport`} className="menu-item">{tr("Rapport imprimable")}</Link>
                <Link to={`/tickets/${enc}/rapport-analyse`} className="menu-item">{tr("Rapport d'analyse")}</Link>
                <Link to={`/tickets/${enc}/point-situation`} className="menu-item">{tr('Point de situation')}</Link>
                {/* Lien calculé par le serveur pour l'équipe seulement (absent pour le client) ; HTTPS exigé ici aussi. */}
                {t.wazuh?.alert_url?.startsWith('https://') && (
                  <a className="menu-item" href={t.wazuh.alert_url} target="_blank" rel="noopener noreferrer">
                    {tr("Ouvrir l'alerte dans Wazuh")}<span aria-hidden="true"> ↗</span><span className="sr-only"> {tr("(nouvel onglet)")}</span>
                  </a>
                )}
                <button type="button" onClick={exportIodef}>{tr("Exporter (IODEF JSON)")}</button>
              </div>
            </details>
          </div>
        )}
        {isTeam && (
          <dl className="ticket-facts">
            {t.due_qualification && <Deadline label={tr("Qualifier avant")} iso={t.due_qualification} start={t.received_at} />}
            {t.due_resolution && <Deadline label={tr("Résoudre avant")} iso={t.due_resolution} start={t.received_at} />}
            <div>
              <dt>{tr('Assigné à')}</dt>
              <dd>{t.assignee
                ? <>{t.assignee}{t.assignee_active === false ? ` ${tr('(inactif)')}` : ''}</>
                : open ? <span className="pill warn">{tr('Non assigné')}</span> : tr('Personne')}
                {open && t.assignee_username !== me.username && (
                  <> <button type="button" className="small" onClick={prendre} disabled={headBusy} aria-busy={headBusy || undefined}>{tr('Je prends')}</button></>
                )}</dd>
            </div>
            <div>
              <dt>{tr('Acquitté')}</dt>
              <dd title={tr("De la détection Wazuh à la première action de l'équipe (prise en charge, affectation, statut, qualification)")}>
                {t.acquitted_at ? tr('en {d}, par {who}', { d: fmtMin(t.acquittement_s / 60), who: t.acquitted_by }) : open ? <span className="pill warn">{tr('Pas encore')}</span> : tr('Jamais')}</dd>
            </div>
          </dl>
        )}
      </header>
      {aide && <ShortcutsHelp onClose={() => setAide(false)} keys={[['a', tr('Prendre le ticket')], ['c', tr('Écrire un commentaire')], ['?', tr('Cette aide')]]} />}
      {/* Zone live conservée pour les lecteurs d'écran ; le retour visible est au bouton de chaque section. */}
      <p className="sr-only" role="status" aria-live="polite">{notice}</p>
      {dialog}
      {error && (
        <p className="banner danger reload-error" role="alert">
          {tr('Mise à jour de la fiche impossible : {e}', { e: error })} {tr("L'affichage et vos saisies sont conservés.")}{' '}
          <button type="button" className="small-btn" onClick={load} disabled={reading} aria-busy={reading || undefined}>{tr('Réessayer')}</button>
        </p>
      )}
      {t.rex_en_attente && <p className="banner warn">{tr("Incident {sev} clôturé : le retour d'expérience est obligatoire (section Synthèse).", { sev: tr(t.gravite || t.criticite_initiale) })}</p>}

      {t.crisis && <p className="sr-only" role="status">{tr("MODE CRISE actif sur ce ticket : toute décision et toute action sont consignées dans le registre de crise.")}</p>}
      <PhaseContext.Provider value={phase}>
      <UnsavedProvider value={unsaved.report}>
      {isTeam ? (
        <>
          {/* Barre fixe : identité du ticket, étapes du cycle de vie, retour d'action et onglets restent à l'écran
              quand on fait défiler la page (ADR-0026). */}
          <div className={`ticket-sticky${headVisible ? ' head-visible' : ''}`}>
            <div className="ticket-bar-top">
              <div className="ticket-bar-id"><span className="mono strong">{t.ref}</span><span className="title muted">{t.title}</span></div>
              <div className="head-status"><UnsavedSummary labels={unsaved.labels} /><ActionStatus state={headStatus} /></div>
              <div className="row wrap gap ticket-steps">
                {/* Un seul bouton primaire : l'étape suivante normale, placée en dernier ; l'issue alternative est secondaire. */}
                {[...(TRANSITIONS[t.status] || [])].sort((a, b) => (a === MAIN_NEXT[t.status]) - (b === MAIN_NEXT[t.status])).map((s) => (
                  <button type="button" key={s} className={s === MAIN_NEXT[t.status] ? 'primary' : undefined} onClick={() => transition(s)}
                    disabled={headBusy} aria-busy={headBusy || undefined}>
                    → {STATUS[s].label}
                  </button>
                ))}
                {!open && <button type="button" onClick={rouvrir} disabled={headBusy}>{tr('Rouvrir le ticket…')}</button>}
              </div>
            </div>
            <TabBar idBase="ticket" label={tr('Sections de la fiche')} active={tab} onSelect={selectTab}
              tabs={TABS.map((x) => ({
                id: x.id, label: tr(x.label),
                badge: <>
                  {x.id === 'preuves' && t.attachments.length > 0 && <span className="count">{t.attachments.length}</span>}
                  {x.id === 'communication' && t.comments.length > 0 && <span className="count">{t.comments.length + (t.comments_older || 0)}</span>}
                  {x.id === 'rex' && t.rex_required && <span className="pill warn">{tr('obligatoire')}</span>}
                  {x.zones.some((z) => unsaved.ids.includes(z)) && <span className="unsaved-dot"><span aria-hidden="true">●</span><span className="sr-only"> {tr('Modifications non enregistrées')}</span></span>}
                </>,
              }))} />
          </div>
          <TabPanel id="general" idBase="ticket" active={tab === 'general'}>
            <div className="ticket-layout">
              <div className="ticket-main">
                <Crisis t={t} enc={enc} isManager={me.role === 'manager'} open={open} onChange={load} />
                <Description t={t} enc={enc} canEdit={open} run={run} onImage={uploadImage} alertMerged={alertMerged} />
              </div>
              <aside className="ticket-aside" aria-label={tr("Pilotage du ticket")}>
                <NextSteps t={t} goTo={goTo} />
                <Qualification t={t} enc={enc} run={run} open={open} />
                <Assignment t={t} enc={enc} run={run} open={open} />
                <Links t={t} enc={enc} run={run} open={open} />
                <Details t={t} />
              </aside>
            </div>
          </TabPanel>
          <TabPanel id="investigation" idBase="ticket" active={tab === 'investigation'}>
            {/* Monté pour toute l'équipe : fonction coupée, l'historique des analyses reste consultable (actions grisées). */}
            <AnalyseLlm t={t} enc={enc} reload={load} actifInstance={!!me.features?.analyse_llm} />
            {!alertMerged && <AlertBlock t={t} />}
            {t.wazuh?.context && <WazuhContext t={t} enc={enc} run={run} open={open} />}
            <Mitre t={t} enc={enc} run={run} open={open} />
            <IsiPanel t={t} enc={enc} run={run} open={open} />
            <Pris t={t} enc={enc} run={run} open={open} />
            {alertMerged && !t.wazuh?.context && <p className="muted">{tr("L'alerte Wazuh est reprise dans la description (onglet Vue générale).")}</p>}
          </TabPanel>
          <TabPanel id="preuves" idBase="ticket" active={tab === 'preuves'}>
            <Attachments t={t} enc={enc} me={me} run={run} vt={vt} open={open} />
            {vt && <VirusTotalPanel t={t} enc={enc} vt={vt} />}
            <Events t={t} />
          </TabPanel>
          <TabPanel id="communication" idBase="ticket" active={tab === 'communication'}>
            <VueClientEditor t={t} enc={enc} run={run} open={open} />
            <SuiviClient t={t} enc={enc} isClient={false} run={run} open={open} />
            <Comments t={t} enc={enc} isClient={isClient} me={me} run={run} onImage={uploadImage} templates={templates('commentaire')} open={open} />
          </TabPanel>
          <TabPanel id="rex" idBase="ticket" active={tab === 'rex'}>
            <Synthese t={t} enc={enc} run={run} onImage={uploadImage} templates={templates('synthese')} />
          </TabPanel>
        </>
      ) : (
        // Portail client : peu de contenu, une seule page, sans onglets.
        <>
        <div className="head-status"><UnsavedSummary labels={unsaved.labels} /></div>
        {/* Ordre du portail client : ce qu'on attend de lui, l'avancement, ce qui se passe, les échanges ; la technique
            (alerte, journal brut, registre) en fin de page, repliée (C05 à C11). */}
        <div className="ticket-layout ticket-client">
          <div className="ticket-main">
            <ClientTodo t={t} enc={enc} run={run} open={open} />
            <Frise t={t} />
            <CeQuiSePasse t={t} />
            <Mesures t={t} enc={enc} run={run} isClient open={open} />
            <SuiviClient t={t} enc={enc} isClient run={run} open={open} />
            <Comments t={t} enc={enc} isClient={isClient} me={me} run={run} onImage={uploadImage} templates={templates('commentaire')} open={open} />
            <Attachments t={t} enc={enc} me={me} run={run} vt={vt} open={open} />
            <details className="card section tech-details">
              <summary><h2>{tr("Détails techniques de l'alerte")}</h2><span className="fold-summary">{tr('règle, machine, journal brut, registre des actions')}</span></summary>
              <Description t={t} enc={enc} canEdit={false} run={run} onImage={uploadImage} alertMerged={false} />
              <Events t={t} />
            </details>
          </div>
        </div>
        </>
      )}
      </UnsavedProvider>
      </PhaseContext.Provider>
    </PageWrap>
  )
}

function BodyHistory({ enc, current }) {
  const [h, setH] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => { api(`/tickets/${enc}/body-history`).then(setH).catch((e) => setError(e.message)) }, [enc, current])
  if (error) return <p className="error" role="alert">{error}</p>
  if (!h) return <p className="muted small">{tr("Chargement…")}</p>
  if (h.versions.length === 0) return <p className="muted small">{tr("Aucune modification depuis la création du ticket.")}</p>
  return (
    <ol className="versions" aria-label={tr("Versions de la description")}>
      {[...h.versions].reverse().map((v, i) => (
        <li key={v.ts + i}>
          <details>
            <summary>{tr("Avant la modification du")} <span className="mono">{formatUtc(v.ts)}</span> {tr("par")} <strong>{v.actor}</strong>{v.truncated ? tr(' (aperçu tronqué)') : ''}</summary>
            <Html html={v.html} />
            {v.truncated && <p className="muted small">{tr('Version complète de {n} caractères ; empreinte SHA-256', { n: v.length })} <span className="mono">{v.sha256}</span>.</p>}
          </details>
        </li>
      ))}
    </ol>
  )
}

function Description({ t, enc, canEdit, run, onImage, alertMerged }) {
  const [status, track, , busy] = useActionStatus()
  const [ask, dialog] = useConfirm()
  const [editing, setEditing] = useState(false)
  const [showHistory, setShowHistory] = useState(false)
  const [html, setHtml] = useState(t.body_html)
  const isTeam = t.raw_alerts !== undefined
  const dirty = editing && html !== t.body_html
  useUnsaved('description', tr('description'), dirty)
  return (
    <Section id="description" title={tr("Description")} summary={<UnsavedBadge show={dirty} />} tools={(isTeam || (canEdit && !editing)) && <>
      {isTeam && <button type="button" aria-expanded={showHistory} onClick={() => setShowHistory(!showHistory)}>{showHistory ? tr("Masquer l'historique") : tr('Historique')}</button>}
      {canEdit && !editing && <button type="button" onClick={() => { setHtml(t.body_html); setEditing(true) }}>{tr("Modifier")}</button>}</>}>
      {showHistory && <BodyHistory enc={enc} current={t.body_html} />}
      {editing ? (
        <>
          <RichEditor value={html} onChange={setHtml} label={tr("Description du ticket")} onImage={onImage} minHeight={200} />
          <div className="row gap end">
            <button type="button" disabled={busy} onClick={async () => {
              // Une saisie modifiée n'est pas jetée sur un seul clic.
              if (dirty && !await ask({ title: tr('Abandonner les modifications de la description ?'), body: <p>{tr('Le texte saisi sera perdu ; la description enregistrée ne change pas.')}</p>,
                confirm: tr('Abandonner les modifications'), cancel: tr('Continuer la saisie'), danger: true })) return
              setEditing(false)
            }}>{tr("Annuler")}</button>
            <button type="button" className="primary" disabled={busy} aria-busy={busy || undefined} onClick={async () => {
              if (await track(() => run(() => api(`/tickets/${enc}/body`, { method: 'PUT', json: { body_html: html } }), tr('Description enregistrée (version précédente conservée).')))) setEditing(false)
            }}>{tr("Enregistrer")}</button>
          </div>
          {status?.error && <ActionStatus state={status} />}
        </>
      ) : <Html html={t.body_html} highlight />}
      {!editing && status?.ok && <p className="saved-note"><ActionStatus state={status} /></p>}
      {dialog}
      {alertMerged && (
        // La description reprend déjà la règle, sa description et l'agent : seules les autres données de l'alerte sont ajoutées.
        <div className="alert-extra">
          <h3>{tr("Autres données de l'alerte Wazuh")}</h3>
          <dl className="kv">
            <dt>{tr("Groupes")}</dt><dd className="mono">{t.rule.groups.join(', ') || '—'}</dd>
            <dt>{tr("Classification")}</dt><dd className="mono small">{t.classification.join(', ') || '—'}</dd>
            <LienAlerte t={t} />
          </dl>
          <p className="muted small">{tr('{n} alerte(s) brute(s) conservée(s) avec empreinte SHA-256', { n: t.raw_alerts })}</p>
        </div>
      )}
    </Section>
  )
}

// Identifiant de l'alerte Wazuh d'origine et lien vers le tableau de bord (équipe seulement) ; sans réglage, où le régler.
function LienAlerte({ t }) {
  const a = t.wazuh_alerte
  if (!a) return null
  const url = t.wazuh?.alert_url?.startsWith('https://') ? t.wazuh.alert_url : null
  return (
    <>
      <dt>{tr("Alerte Wazuh")}</dt>
      <dd>
        <span className="mono">{a.id || tr("identifiant non conservé")}</span>
        {url && <> · <a href={url} target="_blank" rel="noopener noreferrer">{tr("Ouvrir dans Wazuh")}<span aria-hidden="true"> ↗</span><span className="sr-only"> {tr("(nouvel onglet)")}</span></a></>}
        {!url && !a.lien_regle && <div className="field-hint">{tr("Lien vers le tableau de bord Wazuh non réglé : l'Admin le règle dans Administration > Clients > Paramétrer > Contexte Wazuh.")}</div>}
      </dd>
    </>
  )
}

function AlertBlock({ t }) {
  return (
    <Section id="alerte" title={tr("Alerte Wazuh")} summary={tr('{n} alerte(s) brute(s) conservée(s) avec empreinte SHA-256', { n: t.raw_alerts })}>
      <dl className="kv">
        <dt>{tr("Règle")}</dt><dd className="mono">{tr('{id} · niveau {level}', { id: t.rule.id, level: t.rule.niveau ?? t.rule.level })}{t.rule.version ? ` · ${tr('version {v}', { v: t.rule.version })}` : ''}</dd>
        <dt>{tr("Description")}</dt><dd>{t.rule.description}</dd>
        <dt>{tr("Groupes")}</dt><dd className="mono">{t.rule.groups.join(', ') || '—'}</dd>
        <dt>{tr("Agent")}</dt><dd className="mono">{[t.agent.id, t.agent.name, t.agent.ip].filter(Boolean).join(' · ') || '—'}</dd>
        <dt>{tr("Collecteur")}</dt><dd className="mono">{t.collecteur || '—'}</dd>
        <dt>{tr("Classification")}</dt><dd className="mono small">{t.classification.join(', ') || '—'}</dd>
        <LienAlerte t={t} />
      </dl>
    </Section>
  )
}

function Attachments({ t, enc, me, run, vt, open }) {
  const isClient = me.role === 'client'
  const isTeam = !isClient
  const [form, setFormState] = useState(null)
  const [ext, setExtState] = useState(null)
  // Formulaires non contrôlés : « modifié » dès la première saisie, remis à zéro à l'ouverture, à l'annulation et au succès.
  const [formDirty, setFormDirty] = useState(false)
  const [extDirty, setExtDirty] = useState(false)
  const setForm = (v) => { setFormState(v); setFormDirty(false) }
  const setExt = (v) => { setExtState(v); setExtDirty(false) }
  useUnsaved('piece', tr('dépôt de pièce'), open && !!form && formDirty)
  useUnsaved('preuve-externe', tr('preuve externe'), open && !!ext && extDirty)
  const [status, track, , busy] = useActionStatus()   // dépôt et déclaration : à côté du bouton du formulaire
  const closedId = useId()
  const [rowStatus, setRowStatus] = useState(null)   // { id, ok | error } : dans la ligne de la pièce concernée
  const [ask, dialog] = useConfirm()

  const fetchContent = async (a, params) => {
    const blob = await api(`/attachments/${a.id}/content`, { params })
    downloadBlob(blob, a.filename + (isole(a.scan_status) ? '.quarantaine.zip' : ''))
  }
  const download = async (a) => {
    const quarantined = isole(a.scan_status)
    setRowStatus(null)
    if (a.kind !== 'fichier' && !quarantined) {   // image insérée dans un texte : pas de motif demandé
      try { await fetchContent(a, {}) } catch (e) { setRowStatus({ id: a.id, error: e.message }) }
      return
    }
    await ask({
      title: quarantined
        ? tr('Télécharger « {name} », détecté comme malveillant ?', { name: a.filename })
        : tr('Télécharger « {name} »', { name: a.filename }),
      body: <>
        {quarantined && <p>{tr("Le fichier sera fourni dans une archive ZIP chiffrée (mot de passe : voir le guide d'exploitation), pour analyse uniquement.")}</p>}
        <p>{tr("Le téléchargement et son motif sont inscrits dans la chaîne de possession de la pièce.")}</p>
      </>,
      fields: [{ name: 'motif', label: tr('Motif du téléchargement (chaîne de possession)'), minLength: 3, maxLength: 500 }],
      confirm: tr('Télécharger'), danger: quarantined,
      action: ({ motif }) => fetchContent(a, quarantined ? { motif, confirmer_malveillant: 'true' } : { motif }),
    })
  }

  const lifecycle = async (a, value) => {
    const destroy = value === 'detruit'
    setRowStatus(null)
    // Une phrase complète par état : pas de mot construit par concaténation (intraduisible).
    const r = await ask({
      title: destroy
        ? tr('Détruire définitivement la pièce « {name} » ?', { name: a.filename })
        : tr('Restituer la pièce « {name} » ?', { name: a.filename }),
      body: <p>{destroy
        ? tr("Le contenu de la pièce est effacé de Keryx et ne pourra pas être récupéré. Sa ligne, son empreinte et sa chaîne de possession restent au registre.")
        : tr("La pièce est marquée comme restituée : elle ne pourra plus être téléchargée depuis Keryx. L'opération est inscrite dans la chaîne de possession.")}</p>,
      fields: [{ name: 'reason', label: destroy ? tr('Motif de la destruction') : tr('Motif de la restitution'), minLength: 3, maxLength: 500 }],
      confirm: destroy ? tr('Détruire la pièce') : tr('Restituer la pièce'), danger: destroy,
      action: ({ reason }) => run(() => api(`/attachments/${a.id}/lifecycle`, { method: 'POST', json: { lifecycle: value, reason } }), destroy ? tr('Pièce détruite.') : tr('Pièce restituée.')),
    })
    if (r) setRowStatus({ id: a.id, ok: destroy ? tr('Pièce détruite à {h}', { h: utcClock() }) : tr('Pièce restituée à {h}', { h: utcClock() }) })
  }

  const submit = async (e) => {
    e.preventDefault()
    const fd = new FormData(e.target)
    fd.set('collected_at', utcInputToIso(fd.get('collected_at')))
    if (!isClient) fd.set('visible_client', fd.get('visible_client') ? 'true' : 'false')
    if (await track(() => run(() => api(`/tickets/${enc}/attachments`, { method: 'POST', form: fd }), tr('Pièce déposée.')), tr('Pièce déposée à {h}', { h: utcClock() }))) setForm(null)
  }

  const submitExt = async (e) => {
    e.preventDefault()
    const fd = Object.fromEntries(new FormData(e.target))
    const json = { ...fd, collected_at: utcInputToIso(fd.collected_at), size: Number(fd.size || 0), sha256: fd.sha256.toLowerCase() }
    if (await track(() => run(() => api(`/tickets/${enc}/preuves-externes`, { method: 'POST', json }), tr('Preuve externe déclarée.')), tr('Preuve externe déclarée à {h}', { h: utcClock() }))) setExt(null)
  }

  return (
    <Section id="preuves" filled={t.attachments.length > 0} title={isClient ? tr('Éléments déposés') : tr('Registre des preuves')} summary={<>{t.attachments.length || null}<UnsavedBadge show={open && ((!!form && formDirty) || (!!ext && extDirty))} /></>} tools={<>
        {/* Ticket clos : le serveur refuse tout dépôt (409). Les boutons restent visibles, grisés, avec le motif. */}
        {isTeam && <button type="button" disabled={!open} aria-describedby={open ? undefined : closedId} onClick={() => { setExt(true); setForm(null) }}>{tr("Déclarer une preuve externe")}</button>}
        <button type="button" className="dark" disabled={!open} aria-describedby={open ? undefined : closedId} onClick={() => { setForm(true); setExt(null) }}>{tr('Déposer un fichier ({n} Mo max)', { n: t.attachment_max_mb ?? 20 })}</button>
      </>}>
      {!open && <p className="field-hint closed-note" id={closedId}>{tr("Ticket clos : aucun dépôt n'est possible, la chaîne de possession est figée. Les pièces restent consultables.")}</p>}
      {open && form && (
        <form className="subform" onSubmit={submit} onInput={() => setFormDirty(true)}>
          <label>{tr("Fichier (archive ZIP, PNG, JPEG ou WebP)")}<input type="file" name="file" accept=".zip,image/png,image/jpeg,image/webp" required /></label>
          <label>{tr("Description (obligatoire)")}<input name="description" minLength={3} required /></label>
          <div className="grid2">
            <label>{tr("Date et heure de collecte (UTC)")}<input type="datetime-local" name="collected_at" defaultValue={utcInputNow()} required /></label>
            <label>{tr("Sensibilité")}<select name="sensitivity" defaultValue={tlpAuMoins(t.tlp, t.tlp_plancher)}>{TLPS.map((x) => <option key={x} disabled={tlpSous(x, t.tlp_plancher)}>{x}</option>)}</select></label>
          </div>
          <label>{tr("Méthode de collecte (obligatoire)")}<input name="method" minLength={3} placeholder={tr("ex. export du journal du pare-feu")} required /></label>
          {!isClient && <label className="check"><input type="checkbox" name="visible_client" value="true" /> {tr("Visible par le client")}</label>}
          <p className="muted small">{tr("L'archive n'est jamais extraite par Keryx : elle est seulement contrôlée en mémoire. Analyse antivirus automatique quand ClamAV est configuré.")}</p>
          <div className="row gap end"><button type="button" onClick={() => setForm(null)} disabled={busy}>{tr("Annuler")}</button><button className="primary" disabled={busy} aria-busy={busy || undefined}>{tr("Déposer")}</button></div>
          {status?.error && <ActionStatus state={status} />}
        </form>
      )}
      {open && ext && (
        <form className="subform" onSubmit={submitExt} onInput={() => setExtDirty(true)}>
          <p className="muted small">{tr('Pour une preuve de plus de {n} Mo (image disque, dump mémoire, pcap) conservée hors de Keryx, sur un support hors ligne.', { n: t.attachment_max_mb ?? 20 })}</p>
          <label>{tr("Nom")}<input name="filename" required /></label>
          <label>{tr("Description")}<input name="description" minLength={3} required /></label>
          <div className="grid2">
            <label>{tr("Date et heure de collecte (UTC)")}<input type="datetime-local" name="collected_at" defaultValue={utcInputNow()} required /></label>
            <label>{tr("Taille (octets)")}<input type="number" name="size" min="0" /></label>
          </div>
          <label>{tr("Méthode de collecte")}<input name="method" minLength={3} required /></label>
          <label>{tr("Empreinte SHA-256")}<input name="sha256" pattern="[0-9a-fA-F]{64}" className="mono" required /></label>
          <label>{tr("Lieu de conservation")}<input name="location" minLength={3} placeholder={tr("ex. coffre hors ligne n°2")} required /></label>
          <label>{tr("Sensibilité")}<select name="sensitivity" defaultValue={tlpAuMoins(t.tlp, t.tlp_plancher)}>{TLPS.map((x) => <option key={x} disabled={tlpSous(x, t.tlp_plancher)}>{x}</option>)}</select></label>
          <div className="row gap end"><button type="button" onClick={() => setExt(null)} disabled={busy}>{tr("Annuler")}</button><button className="primary" disabled={busy} aria-busy={busy || undefined}>{tr("Déclarer")}</button></div>
          {status?.error && <ActionStatus state={status} />}
        </form>
      )}
      {!form && !ext && status?.ok && <p className="saved-note"><ActionStatus state={status} /></p>}
      {t.attachments.length === 0 ? <p className="muted">{tr("Aucune pièce.")}</p> : (
        <div className="table-wrap">
          <table className="grid">
            <thead><tr><th scope="col">{tr("Élément")}</th><th scope="col">{tr("Collecte · méthode")}</th><th scope="col">{tr("SHA-256")}</th><th scope="col">{tr("Antivirus")}</th><th scope="col">{tr("Sort")}</th><th scope="col"><span className="sr-only">{tr("Actions")}</span></th></tr></thead>
            <tbody>
              {t.attachments.map((a) => (
                <tr key={a.id}>
                  <td><strong>{a.filename}</strong><div className="muted small">{a.description} · {a.sensitivity}{a.location ? ` · ${a.location}` : ''}</div></td>
                  <td className="small">{formatUtc(a.collected_at)}<div className="muted">{a.method}</div></td>
                  <td className="small"><span className="mono" title={a.sha256}>{a.sha256.slice(0, 12)}…{a.sha256.slice(-6)}</span>
                    {a.lifecycle === 'conserve' && <Stamps attachmentId={a.id} canStamp={isTeam && !!me.features?.timestamping} />}</td>
                  <td><span className={`pill ${a.scan_status === 'quarantaine' ? 'danger' : a.scan_status === 'non_analysable' ? 'warn' : a.scan_status === 'sain' ? 'ok' : ''}`} title={a.scan_detail || undefined}>{SCAN[a.scan_status]}</span></td>
                  <td>{a.kind === 'preuve_externe' ? tr('Hors Keryx') : LIFECYCLE[a.lifecycle]}</td>
                  <td>
                    <div className="row gap wrap">
                      {a.kind !== 'preuve_externe' && a.lifecycle === 'conserve' && !(isClient && isole(a.scan_status)) &&
                        <button type="button" className="small-btn" onClick={() => download(a)}>{tr("Télécharger")}</button>}
                      {isTeam && a.lifecycle === 'conserve' && <button type="button" className="small-btn" onClick={() => lifecycle(a, 'restitue')}>{tr("Restituer")}</button>}
                      {/* Seule l'empreinte de la pièce part vers VirusTotal ; c'est le serveur qui la prend. */}
                      <VtPieceButton vt={vt} a={a} />
                      {me.role === 'manager' && a.lifecycle !== 'detruit' && <button type="button" className="small-btn danger" onClick={() => lifecycle(a, 'detruit')}>{tr("Détruire")}</button>}
                    </div>
                    {rowStatus?.id === a.id && <ActionStatus state={rowStatus} />}
                    <VtPieceState vt={vt} a={a} lookups={t.virustotal?.lookups} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small">{tr("Chaque dépôt, téléchargement, restitution ou destruction est inscrit dans la chaîne de possession.")}</p>
      {dialog}
    </Section>
  )
}

function Synthese({ t, enc, run, onImage, templates }) {
  const s = t.synthese || {}
  const [v, setV] = useState({
    compromission_initiale: isoToUtcInput(s.compromission_initiale),
    chronologie: s.chronologie || '', mode_operatoire: s.mode_operatoire || '', perimetre: s.perimetre || '', rex_html: s.rex_html || '',
  })
  const [status, track, , busy] = useActionStatus()
  const editable = !['faux_positif', 'retour_experience'].includes(t.status)
  const [saved, setSaved] = useState(v)   // dernier état enregistré
  const dirty = editable && JSON.stringify(v) !== JSON.stringify(saved)
  useUnsaved('synthese', tr('synthèse'), dirty)
  const save = async () => {
    if (await track(() => run(() => api(`/tickets/${enc}/synthese`, {
      method: 'PUT',
      json: { ...v, compromission_initiale: utcInputToIso(v.compromission_initiale) },
    }), tr('Synthèse enregistrée.')))) setSaved(v)
  }
  const rexNote = t.rex_required ? <span className="pill warn">{tr("REX obligatoire")}</span> : null
  if (!editable) {
    return (
      <Section id="synthese" title={tr("Synthèse de l'incident et retour d'expérience")}>
        <h3>{tr("Chronologie")}</h3><Html html={s.chronologie} />
        <h3>{tr("Mode opératoire")}</h3><Html html={s.mode_operatoire} />
        <h3>{tr("Périmètre")}</h3><Html html={s.perimetre} />
        <h3>{tr("Retour d'expérience")}</h3><Html html={s.rex_html} />
      </Section>
    )
  }
  return (
    <Section id="synthese" filled={['compromission_initiale', 'chronologie', 'mode_operatoire', 'perimetre', 'rex_html'].some((k) => s[k])} title={tr("Synthèse de l'incident et retour d'expérience")} summary={<>{rexNote}<UnsavedBadge show={dirty} /></>}>
      <p className="muted small">{tr("PRIS VI.5.3.e · ISO 27035")}</p>
      <label>{tr("Date de compromission initiale (UTC)")}
        <input type="datetime-local" value={v.compromission_initiale} onChange={(e) => setV({ ...v, compromission_initiale: e.target.value })} />
      </label>
      <h3>{tr("Chronologie")}</h3>
      <RichEditor value={v.chronologie} onChange={(x) => setV({ ...v, chronologie: x })} label={tr("Chronologie")} templates={templates} minHeight={80} />
      <h3>{tr("Mode opératoire")}</h3>
      <RichEditor value={v.mode_operatoire} onChange={(x) => setV({ ...v, mode_operatoire: x })} label={tr("Mode opératoire")} templates={templates} minHeight={80} />
      <h3>{tr("Périmètre")}</h3>
      <RichEditor value={v.perimetre} onChange={(x) => setV({ ...v, perimetre: x })} label={tr("Périmètre")} templates={templates} minHeight={80} />
      <h3>{tr("Retour d'expérience")} {t.rex_required && <span className="pill warn">{tr("obligatoire")}</span>}</h3>
      <RichEditor value={v.rex_html} onChange={(x) => setV({ ...v, rex_html: x })} label={tr("Retour d'expérience")} templates={templates} onImage={onImage} minHeight={80} />
      <div className="row gap end wrap"><ActionStatus state={status} /><button type="button" className="primary" onClick={save} disabled={busy} aria-busy={busy || undefined}>{tr("Enregistrer la synthèse")}</button></div>
    </Section>
  )
}

function fmtDetail(v) {
  if (v === null || v === undefined || v === '') return '—'
  if (Array.isArray(v)) return v.map(fmtDetail).join(', ')
  if (typeof v === 'object') return Object.entries(v).map(([k, x]) => `${k} : ${fmtDetail(x)}`).join(', ')
  return String(v)
}

// Entrées plus anciennes d'un ticket (commentaires ou historique), chargées à la demande par paquets : la fiche ne
// reçoit que les plus récentes. Un nouveau relevé de la fiche repart des plus récentes.
function useOlder(ref, kind, items, older) {
  // Les entrées ajoutées sont liées à la liste reçue avec la fiche : une fiche relue les efface dès le rendu suivant,
  // et une réponse arrivée après une relecture est ignorée.
  const [extra, setExtra] = useState({ base: items, items: [], older: null, error: '' })
  const [busy, setBusy] = useState(false)
  const current = extra.base === items ? extra : { base: items, items: [], older: null, error: '' }
  const all = [...current.items, ...items]
  const remaining = current.older ?? older ?? 0
  const error = current.error
  const more = async () => {
    setBusy(true)
    try {
      const r = await api(`/tickets/${encodeURIComponent(ref)}/${kind}`, { params: { before: all[0].id } })
      // Liée à la liste de la fiche au moment de la demande : si la fiche a été relue entre-temps, `base` ne correspond
      // plus et ces entrées ne sont pas affichées.
      setExtra((x) => ({ base: items, items: [...r.items, ...(x.base === items ? x.items : [])], older: r.older, error: '' }))
    } catch (e) {
      setExtra((x) => ({ ...(x.base === items ? x : { base: items, items: [], older: null }), error: e.message }))
    } finally { setBusy(false) }
  }
  const button = remaining > 0 && (
    <p className="row gap older">
      <button type="button" className="small-btn" onClick={more} disabled={busy}>{tr('Afficher les plus anciens ({n} restants)', { n: remaining })}</button>
      {error && <span className="error" role="alert">{error}</span>}
    </p>
  )
  return { all, total: items.length + (older || 0), button }
}

// Texte brut d'un commentaire (HTML assaini par le serveur) pour le fil d'activité : jamais réinjecté comme HTML.
// L'analyse est inerte (textOf) : les images du commentaire ne sont pas demandées au serveur, donc aucune consultation
// n'est inscrite dans la chaîne de possession. Le texte est mémorisé par commentaire.
const texteCommentaire = memoTexte((html) => textOf(html).trim())

// Registre des actions, avec un fil d'activité unifié au choix (S09) : « Actions » (le registre tel quel), « Tout »
// (actions et commentaires dans un seul fil daté, les occurrences d'alerte successives regroupées en une ligne),
// « Commentaires ».
function Events({ t }) {
  const ev = useOlder(t.ref, 'events', t.events, t.events_older)
  const [vue, setVue] = useState('actions')
  const lignes = useMemo(() => {
    const actions = ev.all.map((e) => ({ kind: 'action', ts: e.ts, e }))
    const comments = (t.comments || []).map((c) => ({ kind: 'comment', ts: c.created_at, c, texte: texteCommentaire(c.id, c.body_html).slice(0, 280) }))
    if (vue === 'actions') return actions
    if (vue === 'commentaires') return comments
    const fil = [...actions, ...comments].sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0))
    const out = []
    for (const x of fil) {
      const prev = out[out.length - 1]
      if (x.kind === 'action' && x.e.action === 'occurrence' && prev?.kind === 'occurrences') { prev.n += 1; prev.last = x.ts }
      else if (x.kind === 'action' && x.e.action === 'occurrence') out.push({ kind: 'occurrences', ts: x.ts, last: x.ts, n: 1 })
      else out.push(x)
    }
    return out
  }, [ev.all, t.comments, vue])
  return (
    <Section id="actions" filled={(ev.total || 0) > 0} title={tr("Registre des actions")} summary={ev.total || null}>
      <div className="row gap wrap activity-filter" role="group" aria-label={tr('Afficher')}>
        {[['actions', tr('Actions')], ['tout', tr('Tout')], ['commentaires', tr('Commentaires')]].map(([k, l]) => (
          <button key={k} type="button" className={`vchip${vue === k ? ' on' : ''}`} aria-pressed={vue === k} onClick={() => setVue(k)}>{l}</button>
        ))}
      </div>
      {vue !== 'commentaires' && ev.button}
      <ol className="timeline">
        {lignes.map((x, i) => x.kind === 'action' ? (
          <li key={x.e.id || i}>
            <span className="mono small muted">{formatUtc(x.e.ts)}</span>
            <span className="strong">{x.e.actor}</span>
            <span>{x.e.action}{x.e.details && Object.keys(x.e.details).length > 0 && x.e.action !== 'description'
              ? ` — ${Object.entries(x.e.details).map(([k, v]) => `${k} : ${fmtDetail(v)}`).join(' · ')}` : ''}</span>
          </li>
        ) : x.kind === 'occurrences' ? (
          <li key={`occ-${x.ts}`} className="muted">
            <span className="mono small">{formatUtc(x.ts)}</span>
            <span className="strong">Wazuh</span>
            <span>{tr("{n} occurrence(s) de l'alerte", { n: x.n })}{x.n > 1 ? ` · ${tr('jusqu\'à {when}', { when: formatUtc(x.last) })}` : ''}</span>
          </li>
        ) : (
          <li key={`c-${x.c.id}`} className="activity-comment">
            <span className="mono small muted">{formatUtc(x.c.created_at)}</span>
            <span className="strong">{x.c.author}</span>
            <span><span className="muted">{x.c.visible_client ? tr('a commenté · visible du client') : tr('a commenté · interne')}</span>
              <span className="comment-snippet">{x.texte}</span></span>
          </li>
        ))}
      </ol>
    </Section>
  )
}

function Comments({ t, enc, isClient, me, run, onImage, templates, open }) {
  // Brouillon de la zone de saisie : sessionStorage de l'onglet seulement (ADR-0024), restauré au retour sur la fiche.
  const cm = useOlder(t.ref, 'comments', t.comments, t.comments_older)
  const key = draftKey(me.username, t.ref)
  const [html, setHtmlState] = useState(() => readDraft(key))
  const [restored, setRestored] = useState(() => !!readDraft(key))
  const setHtml = (v) => { setHtmlState(v); writeDraft(key, v); setRestored(false) }
  const [visible, setVisible] = useState(isClient)
  const [status, track, setStatus, busy] = useActionStatus()
  const [ask, dialog] = useConfirm()
  const destId = useId()
  // Ticket clos : le serveur refuse tout commentaire (409) ; un brouillon resté là n'est plus une saisie à enregistrer.
  const dirty = open && !!html.trim()
  useUnsaved('commentaire', tr('commentaire'), dirty)
  const dest = destinationCommentaire({ isClient, visible, client: t.client })
  const post = async () => {
    if (busy || !open) return
    if (!html.trim()) { setStatus({ error: tr('Le commentaire est vide.') }); return }
    const send = () => run(() => api(`/tickets/${enc}/comments`, { method: 'POST', json: { body_html: html, visible_client: visible } }), tr('Commentaire publié.'))
    let ok
    if (!isClient && visible) {
      // Un commentaire visible par le client ne peut ni être modifié ni être retiré : la confirmation nomme le client.
      const r = await ask({
        title: tr('Publier ce commentaire au client {client} ?', { client: t.client }),
        body: <p>{tr("Ce commentaire sera lu par les utilisateurs du client {client}. Il ne pourra plus être modifié ni retiré. Pour un échange interne, décocher « Visible par le client ».", { client: t.client })}</p>,
        confirm: tr('Publier au client {client}', { client: t.client }),
        action: send,
      })
      ok = !!r
      if (ok) track(async () => {}, tr('Publié au client à {h}', { h: heureAction() }))
    } else {
      ok = await track(send, isClient ? tr('Publié à {h}', { h: heureAction() }) : tr('Publié en interne à {h}', { h: heureAction() }))
    }
    // Après l'envoi, le choix revient à « interne » : la publication au client se décide à chaque commentaire.
    if (ok) { writeDraft(key, ''); setHtmlState(''); setRestored(false); setVisible(isClient) }
  }
  const saveTemplate = async () => {
    const r = await ask({
      title: tr('Enregistrer ce commentaire comme modèle pour {client}', { client: t.client }),
      body: <p>{tr("Le modèle sera proposé dans l'éditeur des commentaires de ce client, pour toute l'équipe.")}</p>,
      fields: [{ name: 'name', label: tr('Nom du modèle (propre à ce client)'), maxLength: 120 }],
      confirm: tr('Enregistrer le modèle'),
      action: ({ name }) => run(() => api('/templates', { method: 'POST', json: { kind: 'commentaire', name, body_html: html, client: t.client_key } }), tr('Modèle enregistré.')),
    })
    if (r) setStatus({ ok: tr('Modèle enregistré à {h}', { h: utcClock() }) })
  }
  return (
    <Section id="commentaires" filled={isClient || (cm.total || 0) > 0} title={isClient ? tr('Échanges avec le SOC') : tr('Commentaires')} summary={cm.total || null}>
      {cm.total === 0 && <p className="muted">{tr("Aucun commentaire.")}</p>}
      {cm.button}
      {cm.all.map((c, i) => (
        <div key={c.id || i} className={`comment ${c.visible_client ? 'public' : 'internal'}${c.source === 'llm' ? ' llm' : ''}${isClient && c.author === me.display_name ? ' mine' : ''}`}>
          <div className="comment-head">{c.visible_client ? (isClient ? '' : tr('VISIBLE CLIENT · ')) : tr('INTERNE · ')}{c.source === 'llm' ? tr('ANALYSE AUTOMATIQUE · ') : c.source === 'retour' ? tr("RETOUR SUR L'ANALYSE · ") : ''}{c.author} · {formatUtc(c.created_at)}</div>
          <Html html={c.body_html} />
        </div>
      ))}
      {open ? (
        <>
          <h3>{isClient ? tr('Votre réponse') : tr('Nouveau commentaire')} <UnsavedBadge show={dirty} /></h3>
          {restored && <p className="muted small" role="status">{tr("Brouillon retrouvé : il n'a pas été publié. Il reste dans cet onglet seulement.")}</p>}
          <RichEditor value={html} onChange={setHtml} label={isClient ? tr('Votre réponse') : tr("Nouveau commentaire")} templates={templates} onImage={onImage} />
          <div className="row gap between">
            {!isClient ? <label className="check"><input type="checkbox" checked={visible} disabled={busy} aria-describedby={destId} onChange={(e) => setVisible(e.target.checked)} /> {tr("Visible par le client")}</label> : <span />}
            <div className="row gap">
              {!isClient && <button type="button" onClick={saveTemplate} disabled={busy || !html.trim()}>{tr("Enregistrer comme modèle")}</button>}
              <button type="button" className="dark" onClick={post} disabled={busy} aria-busy={busy || undefined} aria-describedby={destId}>{tr("Publier")}</button>
            </div>
          </div>
          {/* À qui part le commentaire, dit avant l'envoi : interne par défaut pour l'équipe, et le client ne voit alors rien. */}
          <p id={destId} className={`comment-dest ${dest.cls}`}>
            {!isClient && <strong>{visible ? tr('Visible du client') : tr('Interne')}</strong>}{!isClient && ' · '}{dest.texte}
          </p>
          <div className="row end">{busy ? <span className="muted small" role="status">{tr('Publication en cours…')}</span> : <ActionStatus state={status} />}</div>
          {!isClient && <p className="muted small">{tr("Mentionnez un collègue avec @identifiant : il recevra une notification.")}</p>}
        </>
      ) : (
        <>
          <p className="banner warn closed-note" role="note">{noticeClos(isClient)}</p>
          {html.trim() && (
            // Brouillon resté dans l'onglet : montré en texte seul pour pouvoir le recopier, il ne peut plus être publié.
            <div className="draft-kept">
              <p className="muted small">{tr("Brouillon non publié, conservé dans cet onglet :")}</p>
              <p className="prewrap">{textOf(html).trim()}</p>
              <button type="button" className="small-btn" onClick={() => { writeDraft(key, ''); setHtmlState(''); setRestored(false) }}>{tr('Effacer le brouillon')}</button>
            </div>
          )}
          <div className="row end"><ActionStatus state={status} /></div>
        </>
      )}
      {dialog}
    </Section>
  )
}

function Qualification({ t, enc, run, open }) {
  const { me } = useAuth()
  const [v, setV] = useState({ verdict: t.verdict || '', dommages: t.dommages || '', importance: t.importance, impact: t.impact || '', risque: t.risque || '', tlp: t.tlp, niveau: t.niveau_classification })
  // TLP plancher du client (ADR-0033) : l'analyste ne descend pas en dessous ; le manager le peut, avec un motif.
  const [motifTlp, setMotifTlp] = useState('')
  const sousPlancher = v.tlp !== t.tlp && tlpSous(v.tlp, t.tlp_plancher)
  const verdictLocked = !['nouveau', 'en_evaluation'].includes(t.status)
  // Réouverture : le verdict effacé par le serveur l'est aussi dans le formulaire, la requalification est à refaire.
  useEffect(() => { if (!t.verdict) setV((x) => ({ ...x, verdict: '' })) }, [t.verdict])
  const [status, track, setStatus, busy] = useActionStatus()
  const motifTlpCourt = sousPlancher && me.role === 'manager' && motifTlp.trim().length < 10
  // Modifié = différent de ce que la fiche affiche (rechargée après un enregistrement).
  const dirty = open && (v.verdict !== (t.verdict || '') || v.dommages !== (t.dommages || '') || v.importance !== t.importance
    || v.impact !== (t.impact || '') || v.risque !== (t.risque || '') || v.tlp !== t.tlp || v.niveau !== t.niveau_classification)
  useUnsaved('qualification', tr('qualification'), dirty)
  const save = () => {
    // Le motif est contrôlé ici : le champ n'est pas dans un formulaire, ses attributs seuls ne bloquent rien.
    if (motifTlpCourt) { setStatus({ error: tr('Le motif du passage sous le TLP plancher doit compter au moins 10 caractères.') }); return }
    const json = { importance: v.importance, impact: v.impact, risque: v.risque, tlp: v.tlp, niveau_classification: v.niveau }
    if (sousPlancher) json.motif_tlp = motifTlp
    if (v.verdict && !verdictLocked) json.verdict = v.verdict
    if (v.dommages) json.dommages = v.dommages
    track(() => run(() => api(`/tickets/${enc}/qualification`, { method: 'POST', json }), tr('Qualification enregistrée.')))
  }
  return (
    <Section id="qualification" title={tr("Qualification")} summary={<>{t.verdict ? VERDICTS[t.verdict] : <span className="pill warn">{tr("À qualifier")}</span>}<UnsavedBadge show={dirty} /></>}>
      <label>{tr("Verdict")}
        <select value={v.verdict} disabled={!open || verdictLocked} onChange={(e) => setV({ ...v, verdict: e.target.value })}>
          {/* Pas de retour à « À qualifier » une fois un verdict enregistré : le serveur n'efface rien (mise à jour
              partielle) ; seule une réouverture remet le verdict à blanc. */}
          {!t.verdict && <option value="">{tr("À qualifier")}</option>}
          {Object.entries(VERDICTS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
      </label>
      {verdictLocked && open && <p className="muted small">{tr("Verdict figé hors de la phase d'évaluation.")}</p>}
      <div className="grid2">
        <label>{tr("Dommages")}
          <select value={v.dommages} disabled={!open} onChange={(e) => setV({ ...v, dommages: e.target.value })}>
            {!t.dommages && <option value="">—</option>}
            {Object.entries(DOMMAGES).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
        </label>
        <label>{tr("Importance")}
          <select value={v.importance} disabled={!open} onChange={(e) => setV({ ...v, importance: e.target.value })}>
            {Object.entries(IMPORTANCES).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
        </label>
      </div>
      {t.severity_hint && open && (
        // Explication repliée : la grille reste consultable sans occuper le panneau en permanence (S10).
        <details className="hint-fold"><summary className="small">{tr('Comment la gravité est calculée ?')}</summary>
          <p className="muted small" data-testid="severity-hint">{tr("Selon l'importance « {imp} » de l'équipement : dommages limités → {a}, significatifs → {b}, graves → {c} (grille du client). La gravité est fixée par votre qualification.", { imp: IMPORTANCES[v.importance], a: tr(t.severity_hint.limites), b: tr(t.severity_hint.significatifs), c: tr(t.severity_hint.graves) })}</p>
        </details>
      )}
      {t.proposition && open && !t.dommages && (
        // Gravité proposée (ADR-0028) : jamais appliquée seule ; un clic la retient, et le registre dit qu'elle venait
        // de la proposition.
        <div className="proposal" data-testid="severity-proposal">
          <p className="small">{tr('Gravité proposée : {g}, avec des dommages « {d} » (d\'après la criticité initiale {c} et l\'importance de l\'équipement). À confirmer.', { g: tr(t.proposition.gravite), d: DOMMAGES[t.proposition.dommages], c: tr(t.proposition.criticite) })}</p>
          <button type="button" disabled={busy} onClick={() => {
            setV({ ...v, dommages: t.proposition.dommages })
            track(() => run(() => api(`/tickets/${enc}/qualification`, { method: 'POST', json: { dommages: t.proposition.dommages, from_proposal: true } }), tr('Gravité proposée retenue.')))
          }}>{tr('Retenir cette gravité')}</button>
        </div>
      )}
      <div className="row between gravity"><span className="muted">{tr("Gravité qualifiée")}</span><Severity value={t.gravite} /></div>
      <label>{tr("Impact constaté")}<textarea rows="2" value={v.impact} disabled={!open} onChange={(e) => setV({ ...v, impact: e.target.value })} /></label>
      <label>{tr("Risque induit")}<textarea rows="2" value={v.risque} disabled={!open} onChange={(e) => setV({ ...v, risque: e.target.value })} /></label>
      <label>{tr("Marquage")}<select value={v.tlp} disabled={!open} aria-describedby={t.tlp_plancher ? `tlp-plancher-${t.ref}` : undefined}
        onChange={(e) => setV({ ...v, tlp: e.target.value })}>
        {TLPS.map((x) => <option key={x} disabled={me.role !== 'manager' && x !== t.tlp && tlpSous(x, t.tlp_plancher)}>{x}</option>)}
      </select></label>
      {t.tlp_plancher && <p className="field-hint" id={`tlp-plancher-${t.ref}`}>{me.role === 'manager'
        ? tr('TLP plancher de ce client : {p}. Descendre en dessous demande un motif, inscrit au registre.', { p: t.tlp_plancher })
        : tr('TLP plancher de ce client : {p}. On peut monter, pas descendre en dessous (politique fixée par le manager).', { p: t.tlp_plancher })}</p>}
      <label>{tr('Niveau de classification (IGI 1300 / II 901)')}<select value={v.niveau} disabled={!open} onChange={(e) => setV({ ...v, niveau: e.target.value })}>
        {NIVEAUX_CLASSIFICATION.map((x, i) => <option key={x} value={x} disabled={me.role !== 'manager' && i < NIVEAUX_CLASSIFICATION.indexOf(t.niveau_classification)}>{tr(x)}</option>)}
      </select></label>
      {sousPlancher && me.role === 'manager' && (
        <label>{tr('Motif du passage sous le TLP plancher (10 caractères au moins)')}
          <textarea rows="2" value={motifTlp} required minLength={10} aria-invalid={status?.error && motifTlpCourt ? 'true' : undefined} onChange={(e) => setMotifTlp(e.target.value)} />
        </label>
      )}
      {open && <button type="button" className="primary wide" onClick={save} disabled={busy} aria-busy={busy || undefined}>{tr("Enregistrer")}</button>}
      <ActionStatus state={status} />
    </Section>
  )
}

function Mitre({ t, enc, run, open }) {
  const [text, setText] = useState(t.mitre.join(', '))
  const canon = (x) => x.split(/[\s,;]+/).filter(Boolean).map((y) => y.toUpperCase()).join(',')
  const mitreDirty = open && canon(text) !== canon(t.mitre.join(','))
  useUnsaved('mitre', tr('MITRE'), mitreDirty)
  const [q, setQ] = useState('')
  const [found, setFound] = useState([])
  const [status, track, , busy] = useActionStatus()
  useEffect(() => {
    if (q.trim().length < 2) { setFound([]); return undefined }
    const h = setTimeout(() => api('/mitre/techniques', { params: { q } }).then((r) => setFound(r.items)).catch(() => setFound([])), 250)
    return () => clearTimeout(h)
  }, [q])
  return (
    <Section id="mitre" filled={t.mitre.length > 0} title={tr("MITRE ATT&CK")} summary={<>{t.mitre.length ? <span className="mono">{t.mitre.join(', ')}</span> : tr("À compléter.")}<UnsavedBadge show={mitreDirty} /></>}>
      {t.mitre_detail.length === 0 && <p className="muted">{tr("À compléter.")}</p>}
      {t.mitre_detail.map((m) => (
        <div key={m.id} className="mitre">
          <a className="mono chip" href={`https://attack.mitre.org/techniques/${m.id.replace('.', '/')}/`} target="_blank" rel="noopener noreferrer">{m.id}</a>
          <span>{m.technique}</span>
          {m.tactics?.length > 0 && <span className="muted small">{m.tactics.join(', ')}</span>}
        </div>
      ))}
      <p className="muted small">{tr("Source :")} <strong>{MITRE_SOURCE[t.mitre_source]}</strong></p>
      {open && (
        <>
          <label>{tr("Rechercher une technique (nom ou identifiant)")}<input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={tr("ex. brute force")} /></label>
          {found.length > 0 && (
            <ul className="found">{found.map((f) => (
              <li key={f.id}><button type="button" className="link" onClick={() => { setText((x) => [...new Set([...x.split(/[\s,;]+/).filter(Boolean), f.id])].join(', ')); setQ('') }}>
                <span className="mono">{f.id}</span> {f.name}</button></li>))}</ul>
          )}
          <label>{tr("Techniques (ex. T1110, T1543.003)")}<input className="mono" value={text} onChange={(e) => setText(e.target.value)} /></label>
          <div className="row gap wrap">
            <button type="button" disabled={busy} aria-busy={busy || undefined} onClick={() => track(() => run(() => api(`/tickets/${enc}/mitre`, {
              method: 'POST', json: { techniques: text.split(/[\s,;]+/).filter(Boolean).map((x) => x.toUpperCase()) },
            }), tr('MITRE corrigé (tracé).')))}>{tr("Corriger (tracé)")}</button>
            <ActionStatus state={status} />
          </div>
        </>
      )}
    </Section>
  )
}

function Assignment({ t, enc, run, open }) {
  const [people, setPeople] = useState([])
  const [status, track, , busy] = useActionStatus()
  useEffect(() => { api(`/tickets/${enc}/assignables`).then((r) => setPeople(r.items)).catch(() => {}) }, [enc])
  return (
    <Section id="affectation" title={tr("Affectation")} summary={t.assignee || tr('Personne')}>
      <label>{tr('Assigné à')}
        {/* Valeur fondée sur l'identifiant de l'assigné (unique), pas sur son nom affiché (deux comptes peuvent porter le même). */}
        <select disabled={!open || busy} aria-busy={busy || undefined} value={t.assignee_username || ''}
          onChange={(e) => { const username = e.target.value || null; track(() => run(() => api(`/tickets/${enc}/assign`, { method: 'POST', json: { username } }), tr('Affectation enregistrée.'))) }}>
          <option value="">{tr("Personne")}</option>
          {t.assignee_username && !people.some((p) => p.username === t.assignee_username) &&
            <option value={t.assignee_username} disabled>{t.assignee}{t.assignee_active === false ? ` ${tr('(inactif)')}` : ''}</option>}
          {people.map((p) => <option key={p.username} value={p.username}>{p.display_name}</option>)}
        </select>
      </label>
      <ActionStatus state={status} />
    </Section>
  )
}

// Liens vus de ce ticket, regroupés : le parent, les enfants, les tickets liés, les doublons (dans les deux sens).
const LINK_GROUPS = [
  ['parent', () => tr('Parent')], ['enfant', () => tr('Enfants')], ['lie', () => tr('Liés')],
  ['doublon', () => tr('Doublon de')], ['doublon_de_celui-ci', () => tr('Doublons de ce ticket')],
]
const OBS = { ip: () => tr('la même adresse'), compte: () => tr('le même compte'), hash: () => tr('la même empreinte'),
  domaine: () => tr('le même domaine'), hote: () => tr('le même hôte') }

function Links({ t, enc, run, open }) {
  const [items, setItems] = useState([])
  const [sugg, setSugg] = useState([])
  const [dlg, setDlg] = useState(null)          // null, ou la recherche de départ de la fenêtre de lien
  const [err, setErr] = useState('')
  const load = useCallback(() => {
    api(`/tickets/${enc}/links`).then((r) => setItems(r.items)).catch(() => {})
    api(`/tickets/${enc}/links/suggestions`).then((r) => setSugg(r.items)).catch(() => setSugg([]))
  }, [enc])
  useEffect(() => { load() }, [load, t.status])
  const drop = async (id) => { try { setItems((await api(`/tickets/${enc}/links/${id}`, { method: 'DELETE' })).items); load() } catch (x) { setErr(x.message) } }
  const [ask, dialog] = useConfirm()
  const [status, setStatus] = useState(null)
  const merge = async (into = '') => {
    const r = await ask({
      title: tr('Fusionner {ref} dans un autre ticket et le clore comme doublon ?', { ref: t.ref }),
      body: <p>{tr("Les alertes brutes et les commentaires de {ref} sont rattachés au ticket conservé. {ref} est clos en faux positif (doublon) : l'opération ne s'annule pas.", { ref: t.ref })}</p>,
      fields: [
        { name: 'into', label: tr('Référence du ticket à conserver'), placeholder: tr('ex. ACME-1'), mono: true, maxLength: 32, initial: into,
          validate: (v) => (v.toUpperCase() === t.ref.toUpperCase() ? tr('Indiquer un autre ticket que celui-ci.') : '') },
        { name: 'reason', label: tr('Motif de la fusion'), minLength: 3, maxLength: 500 },
      ],
      confirm: tr('Fusionner et clore'), danger: true,
      action: ({ into: i, reason }) => run(() => api(`/tickets/${enc}/merge`, { method: 'POST', json: { into: i.toUpperCase(), reason } }), tr('Ticket fusionné.')),
    })
    if (r) setStatus({ ok: tr('Ticket fusionné dans {ref} à {h}', { ref: r.values.into.toUpperCase(), h: utcClock() }) })
  }
  return (
    <Section id="liens" title={tr("Tickets liés")} filled={items.length > 0 || sugg.length > 0} summary={items.length || null}>
      {items.length === 0 && <p className="muted small">{tr("Aucun lien.")}</p>}
      <div className="linkgroups">
        {LINK_GROUPS.filter(([k]) => items.some((l) => l.kind === k)).map(([k, label]) => (
          <div key={k} className="linkgroup">
            <h3>{label()}</h3>
            <ul className="linklist">
              {items.filter((l) => l.kind === k).map((l) => (
                <li key={l.id}>
                  <Link to={`/tickets/${encodeURIComponent(l.ref)}`} className="mono">{l.ref}</Link>
                  <span className="lr-title">{l.title}</span>
                  <span className="muted small">{STATUS[l.status]?.label || l.status}</span>
                  <button type="button" className="x" aria-label={tr('Supprimer le lien avec {ref}', { ref: l.ref })} onClick={() => drop(l.id)}>×</button>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      {/* Suggestions : tickets du même client qui partagent une valeur relevée dans les alertes (IP, compte…). */}
      {sugg.length > 0 && (
        <div className="suggest">
          {sugg.slice(0, 3).map((s) => (
            <p key={`${s.kind}:${s.value}`}>
              <strong>{tr('Peut-être lié')}</strong> : {tr('{n} autre(s) ticket(s) avec {quoi}', { n: s.total, quoi: (OBS[s.kind] || (() => s.kind))() })} <code>{s.value}</code>
              {' '}({s.tickets.slice(0, 3).map((x) => x.ref).join(', ')}{s.total > 3 ? '…' : ''})
              {open && <> <button type="button" className="link strong" onClick={() => setDlg(`${s.kind}:${s.value}`)}>{tr('Voir et lier')}</button></>}
            </p>
          ))}
        </div>
      )}
      {err && <p className="error" role="alert">{err}</p>}
      <div className="row gap wrap">
        {open && <button type="button" onClick={() => setDlg('')}>{tr('Lier un ticket…')}</button>}
        {open && <button type="button" className="small-btn danger" onClick={() => merge()}>{tr("Fusionner dans un autre ticket…")}</button>}
      </div>
      {dlg !== null && <LinkDialog t={t} enc={enc} initialQuery={dlg} onClose={() => setDlg(null)} onLinked={(its) => { setItems(its); load() }} onMerge={(into) => merge(into)} />}
      <ActionStatus state={status} />
      {dialog}
    </Section>
  )
}

function Details({ t }) {
  return (
    <Section id="details" title={tr("Détails")}>
      {/* Les échéances et l'assigné sont dans l'en-tête de la fiche. */}
      <dl className="kv">
        <dt>{tr("Client")}</dt><dd>{t.client}</dd>
        <dt>{tr("Détecté (horloge Wazuh)")}</dt><dd className="mono small">{formatUtc(t.detected_at)}</dd>
        {t.received_at && <><dt>{tr("Reçu par Keryx")}</dt><dd className="mono small">{formatUtc(t.received_at)}</dd></>}
        <dt>{tr("Dernière occurrence")}</dt><dd className="mono small">{formatUtc(t.last_seen_at)}</dd>
        <dt>{tr("REX")}</dt><dd>{t.rex_required ? tr('Obligatoire') : tr('Non requis')}</dd>
      </dl>
    </Section>
  )
}
