import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, downloadBlob } from '../api.js'
import { useAuth } from '../App.jsx'
import { ActionStatus, useActionStatus } from '../components/ActionStatus.jsx'
import { formatUtc } from '../labels.js'
import { t as tr } from '../i18n.js'
import { APPLICATIONS, ORIGINES, STATUTS, TYPES } from '../reglages.jsx'
import { ReglesOnglets } from './Regles.jsx'

// Bulletin d'état des règles d'un client (ADR-0040, lot 7 ; PDIS IV.2.1.j, k, l) : règles créées, modifiées ou retirées
// sur la période avec leur motif, règles vues pour la première fois, réglages en service et en cours. Le PDF, marqué
// TLP:AMBER, est remis au client ; chaque production est inscrite au journal d'audit avec son empreinte. Le registre
// des règles (IV.2.1.i) s'exporte en CSV depuis la même page.
const EFFETS = { get creee() { return tr('Créée') }, get modifiee() { return tr('Modifiée') }, get retiree() { return tr('Retirée') }, get retablie() { return tr('Rétablie') } }
const EVENEMENTS = { get mise_en_service() { return tr('Mise en service') }, get retrait() { return tr('Retrait') }, get expiration() { return tr('Fin de l’exception') } }
const iso = (d) => d.toISOString().slice(0, 10)

function periodes() {
  const now = new Date()
  const debutMois = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1))
  const debutPrec = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1))
  const finPrec = new Date(debutMois.getTime() - 86400000)
  return [
    [tr('Mois en cours'), iso(debutMois), iso(now)],
    [tr('Mois précédent'), iso(debutPrec), iso(finPrec)],
    [tr('7 derniers jours'), iso(new Date(now.getTime() - 6 * 86400000)), iso(now)],
  ]
}

function Tableau({ label, head, rows, vide }) {
  if (!rows.length) return <p className="muted">{vide}</p>
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label={label}>
      <table className="grid">
        <thead><tr>{head.map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c ?? '—'}</td>)}</tr>)}</tbody>
      </table>
    </div>
  )
}

const lien = (ref) => <Link className="mono" to={`/regles/reglages/${encodeURIComponent(ref)}`}>{ref}</Link>

export default function ReglesBulletin() {
  const { me } = useAuth()
  const [params, setParams] = useSearchParams()
  const client = params.get('client') || me.clients[0]?.key || ''
  const [, defDebut, defFin] = periodes()[0]
  const debut = params.get('from') || defDebut
  const fin = params.get('to') || defFin
  const [b, setB] = useState(null)
  const [erreur, setErreur] = useState('')
  const [status, track] = useActionStatus()
  const qs = `from=${encodeURIComponent(debut)}&to=${encodeURIComponent(fin)}`
  useEffect(() => {
    if (!client) return
    setB(null); setErreur('')
    api(`/bulletin-regles/${encodeURIComponent(client)}?${qs}`).then(setB).catch((e) => setErreur(e.message))
  }, [client, qs])
  const regler = (p) => setParams({ client, from: debut, to: fin, ...p }, { replace: true })
  const pdf = () => track(async () => {
    downloadBlob(await api(`/bulletin-regles/${encodeURIComponent(client)}/pdf?${qs}`), `bulletin-regles-${client}-${debut}_${fin}.pdf`)
  }, tr('Bulletin téléchargé : sa production et son empreinte sont inscrites au journal d’audit.'))
  const registre = () => track(async () => {
    downloadBlob(await api(`/registre-regles/${encodeURIComponent(client)}?format=csv`), `registre-regles-${client}.csv`)
  }, tr('Registre téléchargé : l’export est inscrit au journal d’audit.'))
  const s = b?.resume
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{tr('Bulletin d’état des règles')}</h1>
          <p className="muted">{tr('Règles de détection créées, modifiées ou retirées chez le client, avec leur motif. À remettre au client au moins chaque mois (PDIS IV.2.1.j).')}</p>
        </div>
        <ReglesOnglets actif="bulletin" />
      </header>
      <form className="row wrap gap filters" aria-label={tr('Période du bulletin')} onSubmit={(e) => e.preventDefault()}>
        {me.clients.length > 1 && (
          <label className="filter">{tr('Client')}<select value={client} onChange={(e) => regler({ client: e.target.value })}>
            {me.clients.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}</select></label>
        )}
        <label className="filter">{tr('Du')}<input type="date" value={debut} max={fin} onChange={(e) => e.target.value && regler({ from: e.target.value })} /></label>
        <label className="filter">{tr('Au')}<input type="date" value={fin} min={debut} onChange={(e) => e.target.value && regler({ to: e.target.value })} /></label>
        <div className="row wrap gap">
          {periodes().map(([l, d, f]) => <button key={l} type="button" aria-pressed={d === debut && f === fin} onClick={() => regler({ from: d, to: f })}>{l}</button>)}
        </div>
      </form>
      {erreur && <p className="error" role="alert">{erreur}</p>}
      {!b && !erreur && client && <p className="muted">{tr('Chargement…')}</p>}
      {b && (
        <>
          <section className="card section" aria-label={tr('Synthèse')}>
            <h2>{tr('Synthèse')}</h2>
            <dl className="kv">
              <dt>{tr('Règles de détection connues')}</dt><dd>{s.regles_connues}</dd>
              <dt>{tr('Règles déclenchées sur la période')}</dt><dd>{s.regles_vues}</dd>
              <dt>{tr('Règles créées / modifiées / retirées')}</dt><dd>{s.creees} / {s.modifiees} / {s.retirees}</dd>
              <dt>{tr('Règles vues pour la première fois')}</dt><dd>{s.nouvelles_regles}</dd>
              <dt>{tr('Réglages en service')}</dt><dd>{s.reglages_en_service}</dd>
              <dt>{tr('Réglages en cours d’examen')}</dt><dd>{s.reglages_en_cours}</dd>
              <dt>{tr('Délai moyen après une demande du client')}</dt><dd>{s.delai_demande_client_j == null ? '—' : tr('{n} j', { n: s.delai_demande_client_j })}</dd>
              <dt>{tr('Version du jeu de règles')}</dt><dd className="mono">{b.version_regles || '—'}</dd>
            </dl>
            <div className="row wrap gap">
              <button type="button" className="primary" onClick={pdf}>{tr('Télécharger le bulletin (PDF)')}</button>
              <button type="button" onClick={registre}>{tr('Registre des règles (CSV)')}</button>
            </div>
            <ActionStatus state={status} />
            <p className="field-hint">{tr('Le bulletin est destiné au client et marqué TLP:AMBER : les motifs des réglages y figurent tels qu’ils ont été écrits.')}</p>
          </section>
          <section className="card section" aria-label={tr('Règles créées, modifiées ou retirées')}>
            <h2>{tr('Règles créées, modifiées ou retirées ({n})', { n: b.changements.length })}</h2>
            {Object.keys(s.par_origine).length > 0 && (
              <Tableau label={tr('Par origine')} head={[tr('Origine'), tr('Créées'), tr('Modifiées'), tr('Retirées')]}
                rows={Object.entries(s.par_origine).map(([k, v]) => [ORIGINES[k] || k, v.creees, v.modifiees, v.retirees])} vide="" />
            )}
            <Tableau label={tr('Changements de la période')} vide={tr('Aucune règle créée, modifiée ou retirée sur la période.')}
              head={[tr('Date'), tr('Règle'), tr('Effet'), tr('Réglage'), tr('Type'), tr('Origine'), tr('Motif')]}
              rows={b.changements.map((x) => [<span key="d" className="mono small">{formatUtc(x.date)}</span>,
                <span key="r"><span className="mono">{x.regle || '—'}</span> <span translate="no">{x.description}</span></span>, EFFETS[x.effet],
                <span key="g">{lien(x.reglage)} · {EVENEMENTS[x.evenement]}</span>, TYPES[x.type], ORIGINES[x.origine], <span key="m" translate="no">{x.motif}</span>])} />
          </section>
          <section className="card section" aria-label={tr('Règles vues pour la première fois')}>
            <h2>{tr('Règles vues pour la première fois ({n})', { n: b.nouvelles_regles.length })}</h2>
            <Tableau label={tr('Nouvelles règles')} vide={tr('Aucune.')} head={[tr('Règle'), tr('Description'), tr('Niveau'), tr('Première alerte')]}
              rows={b.nouvelles_regles.map((n) => [<span key="r" className="mono">{n.regle}</span>, <span key="t" translate="no">{n.description}</span>, n.niveau, <span key="d" className="mono small">{formatUtc(n.premiere_vue_at)}</span>])} />
          </section>
          <section className="card section" aria-label={tr('Réglages en service')}>
            <h2>{tr('Réglages en service ({n})', { n: b.en_service.length })}</h2>
            <Tableau label={tr('Réglages en service')} vide={tr('Aucun.')} head={[tr('Réglage'), tr('Règle'), tr('Type'), tr('Application'), tr('Depuis'), tr('Fin'), tr('Alertes écartées')]}
              rows={b.en_service.map((x) => [lien(x.reglage), <span key="r" className="mono">{x.regle || '—'}</span>, TYPES[x.type], APPLICATIONS[x.application],
                <span key="d" className="mono small">{formatUtc(x.depuis)}</span>, x.fin ? <span key="f" className="mono small">{formatUtc(x.fin)}</span> : '—', x.alertes_ecartees])} />
            <h3>{tr('En cours d’examen ({n})', { n: b.en_cours.length })}</h3>
            <Tableau label={tr('Réglages en cours')} vide={tr('Aucun.')} head={[tr('Réglage'), tr('Règle'), tr('Type'), tr('État'), tr('Origine')]}
              rows={b.en_cours.map((x) => [lien(x.reglage), <span key="r" className="mono">{x.regle || '—'}</span>, TYPES[x.type], STATUTS[x.statut].label, ORIGINES[x.origine]])} />
          </section>
          <section className="card section" aria-label={tr('Les 20 règles les plus déclenchées')}>
            <h2>{tr('Les 20 règles les plus déclenchées')}</h2>
            <Tableau label={tr('Règles les plus déclenchées')} vide={tr('Aucune alerte sur la période.')} head={[tr('Règle'), tr('Description'), tr('Alertes')]}
              rows={b.plus_declenchees.map((x) => [<span key="r" className="mono">{x.regle}</span>, <span key="t" translate="no">{x.description}</span>, x.alertes])} />
          </section>
        </>
      )}
    </>
  )
}
