import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { aplatir, chercherLignes, lireJson, lienTickets, LIGNES_MAX, texteEnHtml, texteValeur, valeurACopier } from '../alerte.js'
import { api } from '../api.js'
import { untilUtc, utcClock } from '../dates.js'
import { t as tr } from '../i18n.js'
import { formatUtc, IMPORTANCES, STATUS } from '../labels.js'
import { fmtMin } from './Acquittement.jsx'
import { ActionStatus, useActionStatus } from './ActionStatus.jsx'
import { surligner } from './Html.jsx'
import ChoixListe from './ChoixListe.jsx'
import Section from './Section.jsx'
import { UnsavedBadge, useUnsaved } from './Unsaved.jsx'

// Fiche ticket de l'équipe (ADR-0051) : en-tête, colonne « machine et règle », faits et JSON de l'alerte, activité.

// Échéance de l'en-tête : temps restant ou dépassé, recalculé chaque minute ; la date UTC en infobulle.
export function Echeance({ label, iso, start }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 60000); return () => clearInterval(id) }, [])
  const d = untilUtc(iso, now)
  const span = d.days ? tr('{d} j {h} h', { d: d.days, h: d.hours }) : d.hours ? tr('{h} h {m} min', { h: d.hours, m: String(d.minutes).padStart(2, '0') }) : tr('{m} min', { m: d.minutes })
  const total = start ? new Date(iso).getTime() - new Date(start).getTime() : 0
  const pres = total > 0 && (now - new Date(start).getTime()) / total > 0.75
  return (
    <div className={`deadline${d.late ? ' late' : pres ? ' near' : ''}`} title={formatUtc(iso)}>
      <dt>{label}</dt>
      <dd>{d.late ? tr('Dépassée depuis {d}', { d: span }) : tr('dans {d}', { d: span })}<span className="sr-only"> ({formatUtc(iso)})</span></dd>
    </div>
  )
}

// Assigné : la liste enregistre dès le choix. « Je prends » reste à un clic.
export function Assigne({ t, enc, run, open, prendre, occupe, moi }) {
  const [people, setPeople] = useState([])
  const [status, track, , busy] = useActionStatus()
  useEffect(() => { api(`/tickets/${enc}/assignables`).then((r) => setPeople(r.items)).catch(() => {}) }, [enc])
  return (
    <div className="assigne" data-section="affectation">
      <dt>{tr('Assigné à')}</dt>
      <dd>
        {/* Valeur fondée sur l'identifiant de l'assigné (unique), pas sur son nom affiché (deux comptes peuvent porter le même). */}
        <ChoixListe aria-label={tr('Assigné à')} disabled={!open || busy} aria-busy={busy || undefined} value={t.assignee_username || ''}
          onChoose={(v) => { const username = v || null; track(() => run(() => api(`/tickets/${enc}/assign`, { method: 'POST', json: { username } }), tr('Affectation enregistrée.'))) }}>
          <option value="">{tr('Personne')}</option>
          {t.assignee_username && !people.some((p) => p.username === t.assignee_username) &&
            <option value={t.assignee_username} disabled>{t.assignee}{t.assignee_active === false ? ` ${tr('(inactif)')}` : ''}</option>}
          {people.map((p) => <option key={p.username} value={p.username}>{p.display_name}</option>)}
        </ChoixListe>
        {open && t.assignee_username !== moi && <button type="button" className="small-btn" onClick={prendre} disabled={occupe} aria-busy={occupe || undefined}>{tr('Je prends')}</button>}
        <ActionStatus state={status} />
      </dd>
    </div>
  )
}

const file = (p) => `/tickets?${new URLSearchParams(p)}`

// Colonne de gauche : la machine et la règle, avec leur passé chez ce client.
export function MachineEtRegle({ t, open }) {
  const r = t.reperes || {}
  const client = t.client_key
  return (
    <Section id="machine" title={tr('Machine et règle')} fixe titreMasque>
      <h2>{tr('Machine')}</h2>
      <dl className="kv serre">
        <dt>{tr('Nom')}</dt><dd className="strong">{t.agent.name || '—'}</dd>
        {t.agent.ip && <><dt>{tr('IP')}</dt><dd className="mono">{t.agent.ip}</dd></>}
        {t.agent.id && <><dt>{tr('Agent')}</dt><dd className="mono">{t.agent.id}</dd></>}
        <dt>{tr('Importance')}</dt><dd>{IMPORTANCES[t.importance] || t.importance}</dd>
        {r.machine_30j != null && <><dt>{tr('Tickets, 30 j')}</dt><dd><Link to={file({ agent: t.agent.name, client, periode: '30j' })}>{r.machine_30j}</Link></dd></>}
      </dl>
      <hr />
      <h2>{tr('Règle {id}', { id: t.rule.id })}</h2>
      <dl className="kv serre">
        <dt>{tr('Niveau')}</dt><dd>{t.rule.niveau ?? t.rule.level}{t.rule.version ? ` · ${tr('version {v}', { v: t.rule.version })}` : ''}</dd>
        <dt>{tr('MITRE')}</dt><dd>{t.mitre_detail.length === 0 ? <span className="muted">{tr('À compléter')}</span> : t.mitre_detail.map((m) => (
          <div key={m.id}><a className="mono" href={`https://attack.mitre.org/techniques/${m.id.replace('.', '/')}/`} target="_blank" rel="noopener noreferrer">{m.id}</a> {m.technique}</div>))}</dd>
        {r.regle_tickets != null && <><dt>{tr('Ses tickets')}</dt><dd><Link to={file({ regle: t.rule.id, client })}>{tr('{n}, dont {a} avéré(s)', { n: r.regle_tickets, a: r.regle_averes })}</Link></dd></>}
        <dt>{tr('Réglage')}</dt><dd>{r.reglages?.map((x) => <div key={x}><Link className="mono" to={`/regles/reglages/${encodeURIComponent(x)}`}>{x}</Link></div>)}
          {open || !r.reglages?.length ? <Link to={`/regles/reglages/nouveau?${new URLSearchParams({ client, regle: t.rule.id })}`}>{tr('en proposer un')}</Link> : null}</dd>
      </dl>
    </Section>
  )
}

function Journal({ texte }) {
  const ref = useRef(null)
  useEffect(() => { if (ref.current) surligner(ref.current) }, [texte])
  return <div ref={ref} className="journal"><pre key={texte} tabIndex={0} aria-label={tr('Journal brut')}><code>{texte}</code></pre></div>
}

// Faits du ticket, en tête de la description : ceux de l'alerte d'origine tant qu'elle est conservée.
export function Faits({ t }) {
  const a = t.alerte || {}
  const mono = (v) => <span className="mono">{v}</span>
  const faits = [
    [tr('Client'), <strong key="c">{t.client}</strong>],
    [tr('Occurrences'), <span key="o"><strong>{t.occurrences}</strong>{t.occurrences > 1 && t.last_seen_at ? `, ${tr('la dernière {when}', { when: formatUtc(t.last_seen_at) })}` : ''}</span>],
    a.source && [tr('Source'), mono(a.source)],
    [tr('Détecté'), formatUtc(t.detected_at)],
    a.compte && [tr('Compte visé'), mono(a.compte)],
    t.received_at && [tr('Reçu par Keryx'), formatUtc(t.received_at)],
    a.emplacement && [tr('Emplacement'), mono(a.emplacement)],
    t.collecteur && [tr('Collecteur'), mono(t.collecteur)],
  ].filter(Boolean)
  return (
    <>
      <dl className="faits">{faits.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      {/* Titre coupé dans la file (règle qui recopie une ligne de commande) : la description entière est ici. */}
      {t.alerte && !t.title.includes(t.rule.description) && <p className="regle-entiere">{t.rule.description}</p>}
      {a.journal && <Journal texte={a.journal} />}
    </>
  )
}

// Alerte complète, telle que reçue : lue au premier dépliage. Recherche, copie, et tickets qui portent la même valeur.
export function AlerteJson({ t, enc }) {
  const [ouvert, setOuvert] = useState(false)
  const [position, setPosition] = useState(0)
  const [d, setD] = useState(null)
  const [erreur, setErreur] = useState('')
  const [q, setQ] = useState('')
  const [copie, setCopie] = useState(null)
  useEffect(() => {
    if (!ouvert) return undefined
    let actif = true
    setErreur('')
    api(`/tickets/${enc}/alertes`, { params: { position } }).then((r) => { if (actif) setD(r) }).catch((e) => { if (actif) setErreur(e.message) })
    return () => { actif = false }
  }, [ouvert, position, enc])
  const lignes = useMemo(() => { try { return d ? aplatir(lireJson(d.brut)) : [] } catch { return null } }, [d])
  const vues = useMemo(() => (lignes ? chercherLignes(lignes, q) : []), [lignes, q])
  if (!t.raw_alerts) return <p className="muted small">{tr("Alerte brute purgée par la rétention.")}</p>
  const copier = async (texte, quoi) => {
    try { await navigator.clipboard.writeText(texte); setCopie({ ok: tr('Copié : {x}', { x: quoi }) }) } catch { setCopie({ error: tr('Copie refusée par le navigateur.') }) }
  }
  const url = t.wazuh?.alert_url?.startsWith('https://')
  return (
    <details className="pli alerte-json" onToggle={(e) => { if (e.target === e.currentTarget) setOuvert(e.currentTarget.open) }}>
      <summary><strong>{tr('Alerte complète (JSON)')}</strong> <span className="muted small">{tr('{n} alerte(s) brute(s) conservée(s) avec empreinte SHA-256', { n: t.raw_alerts })}</span></summary>
      {erreur && <p className="error" role="alert">{erreur}</p>}
      {!d && !erreur && <p className="muted small">{tr('Chargement…')}</p>}
      {d && (
        <>
          <div className="row gap wrap json-outils">
            <input type="search" className="grow" value={q} onChange={(e) => setQ(e.target.value)} aria-label={tr('Chercher un champ ou une valeur')} placeholder={tr('Chercher un champ ou une valeur')} />
            {d.total > 1 && (
              <div className="row gap" role="group" aria-label={tr('Alertes du ticket')}>
                <button type="button" aria-label={tr('Alerte précédente')} disabled={position === 0} onClick={() => setPosition(position - 1)}>‹</button>
                <span className="small">{tr('{i} sur {n}', { i: d.position + 1, n: d.total })}</span>
                <button type="button" aria-label={tr('Alerte suivante')} disabled={position + 1 >= d.total} onClick={() => setPosition(position + 1)}>›</button>
              </div>)}
            <button type="button" onClick={() => copier(d.brut, 'JSON')}>{tr('Copier le JSON')}</button>
          </div>
          <p className="muted small json-empreinte">{tr('Reçue le {when}', { when: formatUtc(d.recue_le) })} · SHA-256 <span className="mono">{d.sha256}</span></p>
          <div role="status" className="small"><ActionStatus state={copie} /></div>
          {lignes === null ? <pre className="json-brut" tabIndex={0}>{d.brut}</pre> : (
            <ul className="json-lignes" translate="no" aria-label={tr("Champs de l'alerte")}>
              {vues.map((l, i) => {
                const lien = l.bloc ? null : lienTickets(l.chemin, l.valeur, t.client_key)
                return (
                  <li key={`${l.chemin}:${i}`} style={{ paddingLeft: `${8 + Math.min(l.niveau, 8) * 16}px` }}>
                    {l.bloc ? <strong>{l.cle}</strong> : <>
                      <span>{l.cle}: <span className="json-valeur">{texteValeur(l.valeur)}</span></span>
                      <span className="json-actions">
                        <button type="button" className="link" aria-label={tr('Copier {champ}', { champ: l.chemin })} onClick={() => copier(valeurACopier(l.valeur), l.chemin)}>{tr('copier')}</button>
                        {lien && <Link to={lien} aria-label={tr('Tickets avec la même valeur de {champ}', { champ: l.chemin })}>{tr('filtrer les tickets')}</Link>}
                      </span></>}
                  </li>)
              })}
            </ul>)}
          {lignes?.length === 0 || (lignes && vues.length === 0) ? <p className="muted small">{tr('Aucun champ trouvé.')}</p> : null}
          {lignes?.length >= LIGNES_MAX && <p className="muted small">{tr('Affichage limité aux {n} premiers champs ; « Copier le JSON » donne tout.', { n: LIGNES_MAX })}</p>}
          {!url && t.wazuh_alerte && !t.wazuh_alerte.lien_regle && <p className="field-hint">{tr("Lien vers le tableau de bord Wazuh non réglé : l'Admin le règle dans Administration > Clients > Paramétrer > Contexte Wazuh.")}</p>}
        </>
      )}
    </details>
  )
}

// Activité : derniers commentaires, prise en charge, et une note interne rapide. Le fil complet reste dans Communication.
export function Activite({ t, enc, run, open, goTo, texte }) {
  const [note, setNote] = useState('')
  const [status, track, , busy] = useActionStatus()
  const sale = !!note.trim()
  useUnsaved('note', tr('note interne'), sale)
  const derniers = t.comments.slice(-3)
  const nCom = t.comments.length + (t.comments_older || 0)
  const publier = async (e) => {
    e.preventDefault()
    if (!note.trim()) return
    const envoyee = note
    if (await track(() => run(() => api(`/tickets/${enc}/comments`, { method: 'POST', json: { body_html: texteEnHtml(note), visible_client: false } }), tr('Commentaire publié.')),
      tr('Publié en interne à {h}', { h: utcClock() }))) setNote((x) => (x === envoyee ? '' : x))
  }
  return (
    <Section id="activite" title={tr('Activité')} fixe summary={<UnsavedBadge show={sale} />}
      tools={<button type="button" className="link" onClick={() => goTo('preuves', 'actions')}>{tr('Registre complet ({n})', { n: t.events.length + (t.events_older || 0) })}</button>}>
      {nCom > derniers.length && <p className="small"><button type="button" className="link" onClick={() => goTo('communication', 'commentaires')}>{tr('Voir les {n} commentaires', { n: nCom })}</button></p>}
      <ul className="activite">
        {derniers.map((c) => (
          <li key={c.id}>
            <div><strong>{c.author}</strong> <span className="muted small">· {c.visible_client ? tr('visible du client') : tr('interne')} · {formatUtc(c.created_at)}</span></div>
            <p>{texte(c.id, c.body_html).slice(0, 400)}</p>
          </li>))}
      </ul>
      <p className="muted small acquittement">
        {t.acquitted_at ? tr('Pris en charge en {d} par {who}', { d: fmtMin(t.acquittement_s / 60), who: t.acquitted_by }) : open ? tr('Pas encore pris en charge') : tr('Jamais pris en charge')}
        {' · '}{tr('statut {s}', { s: STATUS[t.status]?.label || t.status })}
        {t.occurrences > 1 && ` · ${tr('{n} occurrences regroupées', { n: t.occurrences })}`}
      </p>
      {open && (
        <form className="note-rapide" onSubmit={publier}>
          <textarea rows={note ? 3 : 1} value={note} maxLength={10000} onChange={(e) => setNote(e.target.value)} aria-label={tr('Commentaire interne')} placeholder={tr('Écrire un commentaire interne…')} />
          {(sale || busy) && <button className="dark" disabled={busy} aria-busy={busy || undefined}>{tr('Publier en interne')}</button>}
        </form>)}
      {!open && sale && (
        // Ticket clos pendant la saisie : la note ne peut plus être publiée, elle reste lisible pour être recopiée.
        <div className="draft-kept">
          <p className="muted small">{tr('Brouillon non publié, conservé dans cet onglet :')}</p>
          <p className="prewrap">{note.trim()}</p>
          <button type="button" className="small-btn" onClick={() => setNote('')}>{tr('Effacer le brouillon')}</button>
        </div>)}
      <ActionStatus state={status} />
    </Section>
  )
}
