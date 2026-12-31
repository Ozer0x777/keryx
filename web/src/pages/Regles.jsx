import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../App.jsx'
import { t as tr } from '../i18n.js'
import { formatUtc, STATUS, VERDICTS } from '../labels.js'

// Catalogue des règles de détection Wazuh par client (ADR-0040 ; PDIS IV.2.1.i, IV.5.1.e) : volume, tickets et taux
// de faux positifs par règle sur une fenêtre glissante. Équipe seulement. Filtres, tri et règle choisie vivent dans
// l'URL (retour arrière, lien partagé). Keryx ne modifie rien dans Wazuh.

const FENETRES = [7, 30, 90, 180, 365]
const TRIS = [['fp', 'Taux de false positives'], ['alertes', 'Alertes'], ['tickets', 'Tickets'], ['derniere', 'Dernière alerte'], ['regle', 'Client et rule']]
const PAR_PAGE = 100

// Onglets communs au catalogue et au Kanban des réglages.
export function ReglesOnglets({ actif }) {
  return (
    <div className="segmented" role="group" aria-label={tr('Vue des rules')}>
      <Link to="/regles" className={actif === 'catalogue' ? 'on' : undefined} aria-current={actif === 'catalogue' ? 'page' : undefined}>{tr('Catalogue')}</Link>
      <Link to="/regles/reglages" className={actif === 'reglages' ? 'on' : undefined} aria-current={actif === 'reglages' ? 'page' : undefined}>{tr('Tunings')}</Link>
      <Link to="/regles/fichier" className={actif === 'fichier' ? 'on' : undefined} aria-current={actif === 'fichier' ? 'page' : undefined}>{tr('Fichier Wazuh')}</Link>
      <Link to="/regles/bulletin" className={actif === 'bulletin' ? 'on' : undefined} aria-current={actif === 'bulletin' ? 'page' : undefined}>{tr('Bulletin')}</Link>
    </div>
  )
}

const pct = (v) => (v == null ? '-' : `${v.toLocaleString()} %`)

export default function Regles() {
  const { me } = useAuth()
  const [params, setParams] = useSearchParams()
  const client = params.get('client') || ''
  const q = params.get('q') || ''
  const fenetre = Number(params.get('fenetre')) || 30
  const tri = params.get('tri') || 'fp'
  const page = Math.max(0, Number(params.get('page')) || 0)
  const choisie = params.get('regle') || ''
  const [qDraft, setQDraft] = useState(q)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const request = useRef(0)
  const setParam = (changes) => {
    const p = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) { if (v) p.set(k, v); else p.delete(k) }
    if (!('page' in changes)) p.delete('page')
    setParams(p, { replace: true })
  }

  useEffect(() => {
    const n = ++request.current
    setError('')
    api('/regles', { params: { client: client || undefined, q: q || undefined, fenetre, tri, limit: PAR_PAGE, offset: page * PAR_PAGE } })
      .then((r) => { if (n === request.current) setData(r) })
      .catch((e) => { if (n === request.current) setError(e.message) })
  }, [client, q, fenetre, tri, page])

  const items = data?.items || []
  const pages = data ? Math.max(1, Math.ceil(data.total / PAR_PAGE)) : 1
  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>{tr('Rules de détection')}</h1>
          <p className="muted">{tr('Rules Wazuh vues chez vos clients, avec leur bruit sur les {n} derniers jours. Le taux de false positives se calcule sur les tickets qualifiés.', { n: fenetre })}</p>
        </div>
        <ReglesOnglets actif="catalogue" />
      </header>
      <form className="row wrap gap filters" role="search" onSubmit={(e) => { e.preventDefault(); setParam({ q: qDraft.trim() }) }}>
        {me.clients.length > 1 && <label className="filter">{tr('Client')}<select value={client} onChange={(e) => setParam({ client: e.target.value, regle: '' })}>
          <option value="">{tr('Tous')}</option>{me.clients.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}</select></label>}
        <label className="filter">{tr('Fenêtre')}<select value={fenetre} onChange={(e) => setParam({ fenetre: e.target.value === '30' ? '' : e.target.value })}>
          {FENETRES.map((n) => <option key={n} value={n}>{tr('{n} jours', { n })}</option>)}</select></label>
        <label className="filter">{tr('Tri')}<select value={tri} onChange={(e) => setParam({ tri: e.target.value === 'fp' ? '' : e.target.value })}>
          {TRIS.map(([v, l]) => <option key={v} value={v}>{tr(l)}</option>)}</select></label>
        <label className="filter">{tr('Recherche')}<input type="search" value={qDraft} maxLength={200} placeholder={tr('Identifiant, description ou groupe')} onChange={(e) => setQDraft(e.target.value)} /></label>
        <button type="submit">{tr('Rechercher')}</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      {!data && !error && <p className="muted">{tr('Chargement…')}</p>}
      {data && (
        <div className={choisie ? 'regles-layout with-detail' : 'regles-layout'}>
          <div>
            <p className="muted small" role="status">{data.total === 1 ? tr('1 rule') : tr('{n} rules', { n: data.total })}</p>
            <div className="table-wrap card">
              <table className="grid">
                <caption className="sr-only">{tr('Rules de détection et indicateurs')}</caption>
                <thead><tr>
                  {me.clients.length > 1 && <th scope="col">{tr('Client')}</th>}
                  <th scope="col">{tr('Rule')}</th><th scope="col">{tr('Description')}</th>
                  <th scope="col" className="num">{tr('Niveau')}</th><th scope="col" className="num">{tr('Alertes')}</th>
                  <th scope="col" className="num">{tr('Tickets')}</th><th scope="col" className="num">{tr('Qualifiés')}</th>
                  <th scope="col" className="num">{tr('False positives')}</th><th scope="col">{tr('Signal')}</th>
                </tr></thead>
                <tbody>
                  {items.length === 0 && <tr><td colSpan={9} className="muted">{tr('Aucune rule ne correspond.')}</td></tr>}
                  {items.map((x) => {
                    const id = `${x.client}/${x.rule_id}`
                    return (
                      <tr key={id} className={choisie === id ? 'selected' : undefined}>
                        {me.clients.length > 1 && <td className="mono">{x.client}</td>}
                        <td className="mono"><button type="button" className="link" aria-pressed={choisie === id} onClick={() => setParam({ regle: choisie === id ? '' : id, page: page ? String(page) : '' })}>{x.rule_id}</button></td>
                        <td>{x.description || '-'}</td>
                        <td className="num">{x.niveau_texte ?? x.niveau ?? '-'}</td>
                        <td className="num">{x.alertes_fenetre}</td>
                        <td className="num">{x.tickets}</td>
                        <td className="num">{x.qualifies}</td>
                        <td className="num strong">{pct(x.taux_fp)}</td>
                        <td>
                          {x.averes_180j > 0 && <span className="pill danger">{tr('{n} avéré(s) sur 180 j', { n: x.averes_180j })}</span>}
                          {x.criticite_imposee && <span className="pill">{tr('Criticality imposée : {c}', { c: tr(x.criticite_imposee) })}</span>}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            {pages > 1 && (
              <nav className="row gap" aria-label={tr('Pages')}>
                <button type="button" disabled={page === 0} onClick={() => setParam({ page: String(page - 1) })}>{tr('Précédente')}</button>
                <span className="muted small">{tr('Page {p} sur {n}', { p: page + 1, n: pages })}</span>
                <button type="button" disabled={page + 1 >= pages} onClick={() => setParam({ page: String(page + 1) })}>{tr('Suivante')}</button>
              </nav>
            )}
          </div>
          {choisie && <RegleDetail id={choisie} fenetre={fenetre} onClose={() => setParam({ regle: '', page: page ? String(page) : '' })} />}
        </div>
      )}
    </div>
  )
}

function RegleDetail({ id, fenetre, onClose }) {
  const [d, setD] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    setD(null); setError('')
    const [client, regle] = id.split('/')
    api(`/regles/${encodeURIComponent(client)}/${encodeURIComponent(regle)}`, { params: { fenetre } }).then(setD).catch((e) => setError(e.message))
  }, [id, fenetre])
  const label = tr('Détail de la rule')
  if (error) return <aside className="card regle-detail" aria-label={label}><p className="error" role="alert">{error}</p></aside>
  if (!d) return <aside className="card regle-detail" aria-label={label}><p className="muted">{tr('Chargement…')}</p></aside>
  return (
    <aside className="card regle-detail" aria-label={label}>
      <div className="row between">
        <p className="muted small strong">{tr('Rule {r} chez {c}', { r: d.rule_id, c: d.client })}</p>
        <button type="button" className="link" onClick={onClose}>{tr('Fermer')}</button>
      </div>
      <h2>{d.description || d.rule_id}</h2>
      <p><Link className="btn-link" to={`/regles/reglages/nouveau?client=${encodeURIComponent(d.client)}&regle=${encodeURIComponent(d.rule_id)}`}>{tr('Proposer un tuning')}</Link></p>
      <p className="mono small muted">{(d.groupes || []).join(', ') || '-'}</p>
      <dl className="kv">
        <dt>{tr('Niveau Wazuh')}</dt><dd>{d.niveau_texte ?? d.niveau ?? '-'}</dd>
        <dt>{tr('Première alerte')}</dt><dd>{d.premiere_vue_at ? formatUtc(d.premiere_vue_at) : '-'}</dd>
        <dt>{tr('Dernière alerte')}</dt><dd>{d.derniere_vue_at ? formatUtc(d.derniere_vue_at) : '-'}</dd>
        <dt>{tr('Alertes reçues')}</dt><dd>{tr('{n} au total, {f} sur {j} jours', { n: d.alertes_total, f: d.alertes_fenetre, j: d.fenetre_jours })}</dd>
        <dt>{tr('False positives')}</dt><dd>{tr('{p} ({fp} sur {q} tickets qualifiés)', { p: pct(d.taux_fp), fp: d.faux_positifs, q: d.qualifies })}</dd>
        <dt>{tr('Pondéré par les alertes')}</dt><dd>{pct(d.taux_fp_pondere)}</dd>
        <dt>{tr('Non qualifiés')}</dt><dd>{d.non_qualifies}</dd>
        <dt>{tr('Qualification moyenne')}</dt><dd>{d.qualification_moyenne_h == null ? '-' : tr('{h} h', { h: d.qualification_moyenne_h })}</dd>
        <dt>{tr('Incidents avérés (180 j)')}</dt><dd>{d.averes_180j}</dd>
        <dt>{tr('Criticality imposée')}</dt><dd>{d.criticite_imposee ? tr(d.criticite_imposee) : tr('aucune')}</dd>
      </dl>
      <div>
        <h3>{tr('Par agent sur {j} jours', { j: d.fenetre_jours })}</h3>
        {d.agents.length === 0 ? <p className="muted small">{tr('Aucun ticket sur la fenêtre.')}</p> : (
          <table className="grid">
            <thead><tr><th scope="col">{tr('Agent')}</th><th scope="col" className="num">{tr('Tickets')}</th><th scope="col" className="num">{tr('False positives')}</th><th scope="col" className="num">{tr('True positives')}</th></tr></thead>
            <tbody>{d.agents.map((a) => <tr key={a.agent}><td className="mono">{a.agent || '-'}</td><td className="num">{a.tickets}</td><td className="num">{a.faux_positifs}</td><td className="num">{a.vrais_positifs}</td></tr>)}</tbody>
          </table>
        )}
      </div>
      <div>
        <h3>{tr('Tickets les plus récents')}</h3>
        <ul className="plain">
          {d.tickets_recents.map((t) => (
            <li key={t.ref}><Link className="mono" to={`/tickets/${encodeURIComponent(t.ref)}`}>{t.ref}</Link>{' '}
              <span className="muted small">{formatUtc(t.cree_le)} · {STATUS[t.statut]?.label || t.statut}{t.verdict ? ` · ${VERDICTS[t.verdict] || t.verdict}` : ''}</span></li>
          ))}
        </ul>
      </div>
    </aside>
  )
}
