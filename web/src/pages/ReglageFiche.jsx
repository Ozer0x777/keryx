import { Fragment, useEffect, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { ActionStatus, useActionStatus } from '../components/ActionStatus.jsx'
import { useConfirm } from '../components/Confirm.jsx'
import ReglageForm from '../components/ReglageForm.jsx'
import { t as tr } from '../i18n.js'
import { motifAuto } from '../motifAuto.js'
import { formatUtc, VERDICTS } from '../labels.js'
import { useAuth } from '../App.jsx'
import { APPLICATIONS, demanderTransition, FIN_MAX_J, libelleTransition, ORIGINES, STATUTS, texteMessage, TYPES } from '../reglages.jsx'

const PREUVES_VUES = 20     // au-delà, la liste s'ouvre à la demande

// Fiche d'un réglage (ADR-0040) : intention, conditions, preuves, historique et actions permises par son état.
const ACTIONS = { create: 'Création', update: 'Modification', statut: "Changement d'état", preuve_ajout: 'Preuves ajoutées', preuve_retrait: 'Preuve retirée',
  numero_wazuh: 'Numéro de rule attribué', prolongation: 'Prolongation', alerte_ticket: 'Ticket ouvert depuis une alerte écartée' }

// Vérification avant et après (lot 7) : 14 jours avant la mise en service, et ce qui est écoulé depuis (14 jours au plus).
function Verification({ r }) {
  const [v, setV] = useState(null)
  const [erreur, setErreur] = useState('')
  useEffect(() => { api(`/reglages/${encodeURIComponent(r.ref)}/verification`).then(setV).catch((e) => setErreur(e.message)) }, [r.ref, r.statut])
  if (erreur) return <p className="error" role="alert">{erreur}</p>
  if (!v) return <p className="muted">{tr('Chargement…')}</p>
  if (!v.applicable) return <p className="muted">{tr(v.raison)}</p>
  const lignes = [
    [tr('Alertes de la rule'), 'alertes'],
    ...(r.type === 'exception' ? [[tr('dont visées par l’exception'), 'alertes_visees']] : []),
    ...(r.application === 'keryx' ? [[tr('Alertes écartées par Keryx'), 'alertes_ecartees']] : []),
    [tr('Tickets'), 'tickets'], [tr('False positives'), 'faux_positifs'], [tr('True positives'), 'vrais_positifs'],
    [tr('Non qualifiés'), 'non_qualifies'], [tr('Tickets par jour'), 'tickets_par_jour'],
  ]
  return (
    <>
      <p className="muted small">{v.complet ? tr('Les 14 jours qui suivent la mise en service sont écoulés : la comparaison est complète.')
        : tr('Mise en service il y a {n} jour(s) : la comparaison sera complète après 14 jours.', { n: Math.floor(v.apres.jours) })}</p>
      <div className="table-wrap" tabIndex={0} role="region" aria-label={tr('Comparaison avant et après')}>
        <table className="grid">
          <thead><tr><th scope="col">{tr('Indicateur')}</th><th scope="col">{tr('{n} jours avant', { n: v.jours })}</th><th scope="col">{tr('Après ({n} j)', { n: v.apres.jours })}</th></tr></thead>
          <tbody>{lignes.map(([l, k]) => <tr key={k}><th scope="row">{l}</th><td>{v.avant[k] ?? '-'}</td><td>{v.apres[k] ?? '-'}</td></tr>)}</tbody>
        </table>
      </div>
      {(v.avant.alertes_tronquees || v.apres.alertes_tronquees) && <p className="muted small">{tr('Plus de 5 000 alertes sur une fenêtre : seules les 5 000 premières sont comptées.')}</p>}
    </>
  )
}

// Alertes écartées par une exception appliquée par Keryx (lot 6) : gardées, consultables, et l'équipe peut en faire un ticket.
function Ecartees({ r, onChange }) {
  const [data, setData] = useState(null)
  const [erreur, setErreur] = useState('')
  const [ouverte, setOuverte] = useState({})
  const [status, track] = useActionStatus()
  const charger = () => api(`/reglages/${encodeURIComponent(r.ref)}/ecartees`).then(setData).catch((e) => setErreur(e.message))
  useEffect(() => { charger() }, [r.ref, r.ecartees]) // eslint-disable-line react-hooks/exhaustive-deps
  const voir = async (e) => {
    if (ouverte[e.id]) { setOuverte({ ...ouverte, [e.id]: null }); return }
    const x = await api(`/alertes-ecartees/${e.id}`)
    setOuverte({ ...ouverte, [e.id]: JSON.stringify(x.alerte, null, 2) })
  }
  const ticket = (e) => track(() => api(`/alertes-ecartees/${e.id}/ticket`, { method: 'POST' }).then(() => { charger(); onChange() }), tr('Ticket ouvert.'))
  if (erreur) return <p className="error" role="alert">{erreur}</p>
  if (!data) return <p className="muted">{tr('Chargement…')}</p>
  if (!data.items.length) return <p className="muted">{tr('Aucune alerte écartée pour l’instant.')}</p>
  return (
    <>
      <ActionStatus state={status} />
      <ul className="plain-list ecartees">
        {data.items.map((e) => (
          <li key={e.id}>
            <span className="mono small muted">{formatUtc(e.recue_le)}</span> <span className="mono">{e.agent || '?'}</span>
            {e.srcip && <span className="mono small"> · {e.srcip}</span>} <span className="muted small">· {tr(e.criticite)}</span>
            {e.extrait && <div className="small muted mono ecartee-extrait" translate="no">{e.extrait}</div>}
            <div className="row wrap gap">
              <button type="button" className="link small" aria-expanded={Boolean(ouverte[e.id])} onClick={() => voir(e).catch((x) => setErreur(x.message))}>{ouverte[e.id] ? tr('Masquer l’alerte') : tr('Voir l’alerte')}</button>
              {e.ticket ? <Link className="mono small" to={`/tickets/${encodeURIComponent(e.ticket)}`}>{e.ticket}</Link>
                : <button type="button" className="link small" onClick={() => ticket(e)}>{tr('Ouvrir un ticket')}</button>}
            </div>
            {ouverte[e.id] && <pre className="code-bloc" tabIndex={0} translate="no" aria-label={tr('Alerte écartée')}>{ouverte[e.id]}</pre>}
          </li>
        ))}
      </ul>
      {data.total > data.items.length && <p className="muted small">{tr('{n} alertes plus anciennes non affichées.', { n: data.total - data.items.length })}</p>}
    </>
  )
}

// Règle Wazuh générée pour ce réglage (lot 5) : aperçu, avertissements, ou raison de ne pas la générer. Wazuh 4.x : une
// règle fille numérotée. Wazuh 5 : la règle Sigma de l'indexeur, telle qu'elle sera une fois le réglage en service.
function RegleWazuh({ r }) {
  const [w, setW] = useState(null)
  const [erreur, setErreur] = useState('')
  useEffect(() => { api(`/reglages/${encodeURIComponent(r.ref)}/wazuh`).then(setW).catch((e) => setErreur(e.message)) }, [r.ref, r.updated_at])
  if (erreur) return <p className="error" role="alert">{erreur}</p>
  if (!w) return <p className="muted">{tr('Chargement…')}</p>
  if (!w.disponible || !w.generable) return <p className="muted">{texteMessage(w.raison_i18n)}</p>
  if (w.format === 'wazuh5_sigma') {
    return (
      <>
        <p className="muted small">
          {tr('Rule {id} (« {titre} ») de l’indexer, telle qu’elle sera une fois ce tuning en service.', { id: w.regle_id, titre: w.titre })}{' '}
          {w.dans_fichier ? tr('Incluse dans le fichier {f}.', { f: w.fichier }) : tr('Entrera dans le fichier {f} une fois validée.', { f: w.fichier })}{' '}
          <Link to={`/regles/fichier?client=${encodeURIComponent(r.client)}`}>{tr('Voir le fichier du client')}</Link>
        </p>
        {w.partage && <p className="muted small">{tr('Wazuh tenu pour partagé : {r}', { r: tr(w.partage) })}</p>}
        {w.avertissements.length > 0 && <ul className="avertissements small">{w.avertissements.map((a) => <li key={a.texte}>{texteMessage(a)}</li>)}</ul>}
        <pre className="code-bloc" tabIndex={0} translate="no" aria-label={tr('Rule Wazuh générée')}>{w.regle}</pre>
      </>
    )
  }
  return (
    <>
      <p className="muted small">
        {w.provisoire ? tr('Rule n° {n}, provisoire : le numéro est attribué à la validation.', { n: w.numero }) : tr('Rule n° {n}.', { n: w.numero })}{' '}
        {w.dans_fichier ? tr('Incluse dans le fichier {f}.', { f: w.fichier }) : tr('Entrera dans le fichier {f} une fois validée.', { f: w.fichier })}{' '}
        <Link to={`/regles/fichier?client=${encodeURIComponent(r.client)}`}>{tr('Voir le fichier du client')}</Link>
      </p>
      {w.partage && <p className="muted small">{tr('Manager tenu pour partagé : {r}', { r: tr(w.partage) })}</p>}
      {w.avertissements.length > 0 && <ul className="avertissements small">{w.avertissements.map((a) => <li key={a.texte}>{texteMessage(a)}</li>)}</ul>}
      <pre className="code-bloc" tabIndex={0} translate="no" aria-label={tr('Rule Wazuh générée')}>{w.xml}</pre>
    </>
  )
}

function Conditions({ r }) {
  const d = r.definition || {}
  const lignes = [
    ...(d.agents || []).map((a) => [tr('Agent'), a]),
    ...(d.ips || []).map((x) => [tr('Adresse IP source'), x]),
    ...(d.champs || []).map((c) => [tr('Champ'), `${c.nom} = ${c.valeur}`]),
    ...(d.niveau_cible ? [[tr('Niveau visé'), d.niveau_cible]] : []),
    ...(d.description ? [[tr('Comportement à détecter'), d.description]] : []),
  ]
  if (!lignes.length) return <p className="muted">{r.type === 'desactivation' ? tr('La rule entière est désactivée.') : tr('Aucune condition : à compléter avant de proposer le tuning.')}</p>
  return <dl className="kv">{lignes.map(([k, v], i) => <Fragment key={i}><dt>{k}</dt><dd className="mono">{v}</dd></Fragment>)}</dl>
}

export default function ReglageFiche() {
  const { me } = useAuth()
  const { ref } = useParams()
  const [qs] = useSearchParams()
  const navigate = useNavigate()
  const [r, setR] = useState(null)
  const [erreur, setErreur] = useState('')
  const [edition, setEdition] = useState(qs.get('edition') === '1')
  const [ajout, setAjout] = useState('')
  const [toutes, setToutes] = useState(false)
  const [status, track] = useActionStatus()
  const [ask, dialog] = useConfirm()
  useEffect(() => { api(`/reglages/${encodeURIComponent(ref)}`).then(setR).catch((e) => setErreur(e.message)) }, [ref])
  if (erreur) return <p className="error" role="alert">{erreur}</p>
  if (!r) return <p className="muted">{tr('Chargement…')}</p>
  const url = `/reglages/${encodeURIComponent(r.ref)}`
  const transition = async (vers) => { const out = await demanderTransition(ask, api, r, vers); if (out) setR(out) }
  const enregistrer = (v) => api(url, { method: 'PATCH', json: { type: v.type, application: v.application, origine: v.origine, motif: v.motif, definition: v.definition } })
    .then((out) => { setR(out); setEdition(false) })
  const ajouter = (e) => {
    e.preventDefault()
    const tickets = ajout.split(/[\s,]+/).filter(Boolean)
    if (!tickets.length) return
    track(() => api(`${url}/preuves`, { method: 'POST', json: { tickets } }).then((out) => { setR(out); setAjout('') }), tr('Preuves ajoutées.'))
  }
  const ajouterTous = () => track(() => api(`${url}/preuves`, { method: 'POST', json: { faux_positifs: true } }).then(setR), tr('Preuves ajoutées.'))
  const retirer = (t) => track(() => api(`${url}/preuves/${encodeURIComponent(t)}`, { method: 'DELETE' }).then(setR), tr('Preuve retirée.'))
  const clos = r.transitions.length === 0
  const keryx = r.application === 'keryx'
  const prolonger = async () => {
    const out = await ask({
      title: tr('Prolonger l’exception {ref} ?', { ref: r.ref }),
      body: <p>{tr('Nouvelle fin comptée à partir d’aujourd’hui. Le tuning dans Wazuh reste à faire : cette exception n’est qu’un pansement.')}</p>,
      fields: [
        { name: 'jours', type: 'number', label: tr('Durée (jours, {n} au plus)', { n: FIN_MAX_J }), initial: '30',
          validate: (v) => (/^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= FIN_MAX_J ? '' : tr('Entre 1 et {n} jours.', { n: FIN_MAX_J })) },
        { name: 'motif', type: 'textarea', label: tr('Motif'), minLength: 10, maxLength: 2000 },
      ],
      confirm: tr('Prolonger'),
      action: (v) => api(`${url}/prolonger`, { method: 'POST', json: { jours: Number(v.jours), motif: v.motif } }),
    })
    if (out) setR(out.result)
  }
  const recharger = () => api(url).then(setR)
  return (
    <>
      <header className="page-head">
        <div>
          <p className="muted small"><Link to="/regles/reglages">{tr('Tunings des rules')}</Link> · <span className="mono">{r.client}</span></p>
          <h1><span className="mono">{r.ref}</span> · {TYPES[r.type]}</h1>
          <p className="muted">{r.rule_id ? <>{tr('Rule')} <Link className="mono" to={`/regles?client=${r.client}&regle=${encodeURIComponent(`${r.client}/${r.rule_id}`)}`}>{r.rule_id}</Link> · {r.regle_description}</> : tr('Nouvelle rule')}</p>
        </div>
        <span className="pill etat-reglage"><span className="dot" aria-hidden="true" style={{ background: STATUTS[r.statut].color }} />{STATUTS[r.statut].label}</span>
      </header>
      {dialog}
      <div className="row wrap gap">
        {r.transitions.map((v, i) => <button key={v} type="button" className={v === 'abandonne' || (['deploye', 'verifie'].includes(r.statut) && v === 'valide') ? 'danger' : i === 0 ? 'primary' : undefined} onClick={() => transition(v).catch((e) => setErreur(e.message))}>{libelleTransition(r.statut, v, r.application)}</button>)}
        {keryx && ['deploye', 'verifie'].includes(r.statut) && me.role === 'manager' && <button type="button" onClick={() => prolonger().catch((e) => setErreur(e.message))}>{tr('Prolonger…')}</button>}
        {r.statut === 'a_examiner' && !edition && <button type="button" onClick={() => setEdition(true)}>{tr('Modifier')}</button>}
      </div>
      <ActionStatus state={status} />
      {edition ? (
        <section className="card section" aria-label={tr('Modifier le tuning')}>
          <h2>{tr('Modifier le tuning')}</h2>
          <ReglageForm initial={r} submitLabel={tr('Enregistrer')} onSubmit={enregistrer} />
          <button type="button" className="link" onClick={() => setEdition(false)}>{tr('Annuler')}</button>
        </section>
      ) : (
        <div className="reglage-grid">
          <section className="card section" aria-label={tr('Tuning')}>
            <h2>{tr('Tuning')}</h2>
            <dl className="kv">
              <dt>{tr('Origine')}</dt><dd>{ORIGINES[r.origine]}{r.demande_client_at ? ` · ${tr('demande du {d}', { d: formatUtc(r.demande_client_at) })}` : ''}</dd>
              <dt>{tr('Application')}</dt><dd>{APPLICATIONS[r.application]}
                {keryx && r.fin_at && <> · {r.actif_keryx ? tr('en service jusqu’au {d}', { d: formatUtc(r.fin_at) }) : tr('expirée le {d}', { d: formatUtc(r.fin_at) })}</>}</dd>
              <dt>{tr('Créé par')}</dt><dd>{r.cree_par === 'keryx' ? tr('Keryx, threshold de false positives franchi') : r.cree_par} · {formatUtc(r.created_at)}</dd>
              {r.propose_par && <><dt>{tr('Proposé par')}</dt><dd>{r.propose_par} · {formatUtc(r.dates.propose)}</dd></>}
              {r.valide_par && <><dt>{tr('Validé par')}</dt><dd>{r.valide_par} · {formatUtc(r.dates.valide)}</dd></>}
              {r.dates.deploye && <><dt>{tr('Déployé')}</dt><dd>{r.deploye_par} · {formatUtc(r.dates.deploye)}{r.version_regles && <> · <span className="mono">{r.version_regles}</span></>}</dd></>}
              {r.dates.verifie && <><dt>{tr('Vérifié')}</dt><dd>{r.verifie_par} · {formatUtc(r.dates.verifie)}</dd></>}
              {r.dates.clos && <><dt>{tr('Abandonné')}</dt><dd>{r.clos_par} · {formatUtc(r.dates.clos)}</dd></>}
            </dl>
            <h3>{tr('Motif')}</h3>
            <p className="pre-wrap">{motifAuto(r.motif) || (r.motif ? <span translate="no">{r.motif}</span> : <span className="muted">{tr('à rédiger')}</span>)}</p>
            <h3>{tr('Conditions')}</h3>
            <Conditions r={r} />
          </section>
          <section className="card section" aria-label={tr('Historique')}>
            <h2>{tr('Historique')}</h2>
            <ol className="plain-list">
              {r.historique.map((h, i) => (
                <li key={i}><span className="mono small muted">{formatUtc(h.at)}</span> {h.par === 'keryx' ? 'Keryx' : h.par} · {tr(ACTIONS[h.action] || h.action)}
                  {h.details?.vers && <> : {STATUTS[h.details.de]?.label} → {STATUTS[h.details.vers]?.label}</>}
                  {h.details?.motif && <span className="muted small"> · « {h.details.motif} »</span>}
                  {h.details?.verification?.avant && <span className="muted small"> · {tr('tickets {a} → {b}, false positives {c} → {d}', { a: h.details.verification.avant.tickets, b: h.details.verification.apres.tickets, c: h.details.verification.avant.faux_positifs, d: h.details.verification.apres.faux_positifs })}</span>}</li>
              ))}
            </ol>
          </section>
          <section className="card section pleine-largeur" aria-label={tr('Preuves')}>
            <h2>{tr('Preuves ({n})', { n: r.preuves })}</h2>
            {r.liste_preuves.length === 0 ? <p className="muted">{tr('Aucun ticket cité.')}</p> : (
              <div className="table-wrap" tabIndex={0} role="region" aria-label={tr('Tickets cités en preuve')}><table className="grid">
                <thead><tr><th scope="col">{tr('Ticket')}</th><th scope="col">{tr('Machine')}</th><th scope="col">{tr('Verdict')}</th><th scope="col">{tr('Créé le')}</th>{!clos && <th scope="col"><span className="sr-only">{tr('Action')}</span></th>}</tr></thead>
                <tbody>{(toutes ? r.liste_preuves : r.liste_preuves.slice(0, PREUVES_VUES)).map((p) => (
                  <tr key={p.ref}>
                    <td><Link className="mono" to={`/tickets/${encodeURIComponent(p.ref)}`}>{p.ref}</Link> {p.titre}</td>
                    <td>{p.agent}</td><td>{p.verdict ? VERDICTS[p.verdict] : tr('non qualifié')}</td><td className="mono small">{formatUtc(p.cree_le)}</td>
                    {!clos && <td><button type="button" className="link small" onClick={() => retirer(p.ref)} aria-label={tr('Retirer la preuve {ref}', { ref: p.ref })}>{tr('Retirer')}</button></td>}
                  </tr>))}</tbody>
              </table></div>)}
            {r.liste_preuves.length > PREUVES_VUES && <p><button type="button" className="link" aria-expanded={toutes} onClick={() => setToutes(!toutes)}>{toutes ? tr('Réduire la liste') : tr('Afficher les {n} preuves', { n: r.liste_preuves.length })}</button></p>}
            {!clos && r.faux_positifs_non_cites > 0 && (
              <p className="row gap wrap">{tr('{n} autre(s) false positive(s) de cette rule ne sont pas cités.', { n: r.faux_positifs_non_cites })}
                <button type="button" onClick={ajouterTous}>{tr('Tout ajouter')}</button></p>)}
            {!clos && (
              <form className="row gap" onSubmit={ajouter}>
                <label className="filter">{tr('Ajouter des tickets (références)')}<input value={ajout} onChange={(e) => setAjout(e.target.value)} placeholder={`${r.client}-12, ${r.client}-15`} /></label>
                <button type="submit">{tr('Ajouter')}</button>
              </form>
            )}
          </section>
        </div>
      )}
      {!edition && ['deploye', 'verifie'].includes(r.statut) && r.rule_id && (
        <section className="card section" aria-label={tr('Vérification avant et après')}>
          <h2>{tr('Vérification avant et après')}</h2>
          <Verification r={r} />
        </section>
      )}
      {!edition && keryx && (
        <section className="card section" aria-label={tr('Alertes écartées')}>
          <h2>{tr('Alertes écartées ({n})', { n: r.ecartees })}</h2>
          <p className="banner" role="note">{tr('Pansement : Wazuh produit toujours ces alertes. Keryx les garde sans ouvrir de ticket, jamais pour une criticality High ou Critical. Régler la rule dans Wazuh puis retirer cette exception.')}</p>
          <Ecartees r={r} onChange={() => recharger().catch((e) => setErreur(e.message))} />
        </section>
      )}
      {!edition && !keryx && r.type !== 'nouvelle_regle' && (
        <section className="card section" aria-label={tr('Rule Wazuh 4.x')}>
          <h2>{tr('Rule Wazuh 4.x')}</h2>
          <RegleWazuh r={r} />
        </section>
      )}
      <p><button type="button" className="link" onClick={() => navigate('/regles/reglages')}>{tr('Retour au Kanban des tunings')}</button></p>
    </>
  )
}
