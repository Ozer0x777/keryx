import { Fragment, useEffect, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { ActionStatus, useActionStatus } from '../components/ActionStatus.jsx'
import { useConfirm } from '../components/Confirm.jsx'
import ReglageForm from '../components/ReglageForm.jsx'
import { t as tr } from '../i18n.js'
import { formatUtc, VERDICTS } from '../labels.js'
import { demanderTransition, libelleTransition, ORIGINES, STATUTS, texteMessage, TYPES } from '../reglages.jsx'

// Fiche d'un réglage (ADR-0040) : intention, conditions, preuves, historique et actions permises par son état.
const ACTIONS = { create: 'Création', update: 'Modification', statut: "Changement d'état", preuve_ajout: 'Preuves ajoutées', preuve_retrait: 'Preuve retirée' }

// Règle Wazuh 4.x générée pour ce réglage (lot 5) : aperçu, numéro, avertissements, ou raison de ne pas la générer.
function RegleWazuh({ r }) {
  const [w, setW] = useState(null)
  const [erreur, setErreur] = useState('')
  useEffect(() => { api(`/reglages/${encodeURIComponent(r.ref)}/wazuh`).then(setW).catch((e) => setErreur(e.message)) }, [r.ref, r.updated_at])
  if (erreur) return <p className="error" role="alert">{erreur}</p>
  if (!w) return <p className="muted">{tr('Chargement…')}</p>
  if (!w.disponible || !w.generable) return <p className="muted">{texteMessage(w.raison_i18n)}</p>
  return (
    <>
      <p className="muted small">
        {w.provisoire ? tr('Règle n° {n}, provisoire : le numéro est attribué à la validation.', { n: w.numero }) : tr('Règle n° {n}.', { n: w.numero })}{' '}
        {w.dans_fichier ? tr('Incluse dans le fichier {f}.', { f: w.fichier }) : tr('Entrera dans le fichier {f} une fois validée.', { f: w.fichier })}{' '}
        <Link to={`/regles/fichier?client=${encodeURIComponent(r.client)}`}>{tr('Voir le fichier du client')}</Link>
      </p>
      {w.partage && <p className="muted small">{tr('Manager tenu pour partagé : {r}', { r: tr(w.partage) })}</p>}
      {w.avertissements.length > 0 && <ul className="avertissements small">{w.avertissements.map((a) => <li key={a.texte}>{texteMessage(a)}</li>)}</ul>}
      <pre className="code-bloc" tabIndex={0} translate="no" aria-label={tr('Règle Wazuh générée')}>{w.xml}</pre>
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
  if (!lignes.length) return <p className="muted">{r.type === 'desactivation' ? tr('La règle entière est désactivée.') : tr('Aucune condition : à compléter avant de proposer le réglage.')}</p>
  return <dl className="kv">{lignes.map(([k, v], i) => <Fragment key={i}><dt>{k}</dt><dd className="mono">{v}</dd></Fragment>)}</dl>
}

export default function ReglageFiche() {
  const { ref } = useParams()
  const [qs] = useSearchParams()
  const navigate = useNavigate()
  const [r, setR] = useState(null)
  const [erreur, setErreur] = useState('')
  const [edition, setEdition] = useState(qs.get('edition') === '1')
  const [ajout, setAjout] = useState('')
  const [status, track] = useActionStatus()
  const [ask, dialog] = useConfirm()
  useEffect(() => { api(`/reglages/${encodeURIComponent(ref)}`).then(setR).catch((e) => setErreur(e.message)) }, [ref])
  if (erreur) return <p className="error" role="alert">{erreur}</p>
  if (!r) return <p className="muted">{tr('Chargement…')}</p>
  const url = `/reglages/${encodeURIComponent(r.ref)}`
  const transition = async (vers) => { const out = await demanderTransition(ask, api, r, vers); if (out) setR(out) }
  const enregistrer = (v) => api(url, { method: 'PATCH', json: { type: v.type, origine: v.origine, motif: v.motif, definition: v.definition } })
    .then((out) => { setR(out); setEdition(false) })
  const ajouter = (e) => {
    e.preventDefault()
    const tickets = ajout.split(/[\s,]+/).filter(Boolean)
    if (!tickets.length) return
    track(() => api(`${url}/preuves`, { method: 'POST', json: { tickets } }).then((out) => { setR(out); setAjout('') }), tr('Preuves ajoutées.'))
  }
  const retirer = (t) => track(() => api(`${url}/preuves/${encodeURIComponent(t)}`, { method: 'DELETE' }).then(setR), tr('Preuve retirée.'))
  const clos = r.transitions.length === 0
  return (
    <>
      <header className="page-head">
        <div>
          <p className="muted small"><Link to="/regles/reglages">{tr('Réglages des règles')}</Link> · <span className="mono">{r.client}</span></p>
          <h1><span className="mono">{r.ref}</span> · {TYPES[r.type]}</h1>
          <p className="muted">{r.rule_id ? <>{tr('Règle')} <Link className="mono" to={`/regles?client=${r.client}&regle=${encodeURIComponent(`${r.client}/${r.rule_id}`)}`}>{r.rule_id}</Link> · {r.regle_description}</> : tr('Nouvelle règle')}</p>
        </div>
        <span className="pill etat-reglage"><span className="dot" aria-hidden="true" style={{ background: STATUTS[r.statut].color }} />{STATUTS[r.statut].label}</span>
      </header>
      {dialog}
      <div className="row wrap gap">
        {r.transitions.map((v, i) => <button key={v} type="button" className={v === 'abandonne' || (r.statut === 'deploye' && v === 'valide') ? 'danger' : i === 0 ? 'primary' : undefined} onClick={() => transition(v).catch((e) => setErreur(e.message))}>{libelleTransition(r.statut, v)}</button>)}
        {r.statut === 'a_examiner' && !edition && <button type="button" onClick={() => setEdition(true)}>{tr('Modifier')}</button>}
      </div>
      <ActionStatus state={status} />
      {edition ? (
        <section className="card section" aria-label={tr('Modifier le réglage')}>
          <h2>{tr('Modifier le réglage')}</h2>
          <ReglageForm initial={r} submitLabel={tr('Enregistrer')} onSubmit={enregistrer} />
          <button type="button" className="link" onClick={() => setEdition(false)}>{tr('Annuler')}</button>
        </section>
      ) : (
        <div className="reglage-grid">
          <section className="card section" aria-label={tr('Réglage')}>
            <h2>{tr('Réglage')}</h2>
            <dl className="kv">
              <dt>{tr('Origine')}</dt><dd>{ORIGINES[r.origine]}{r.demande_client_at ? ` · ${tr('demande du {d}', { d: formatUtc(r.demande_client_at) })}` : ''}</dd>
              <dt>{tr('Application')}</dt><dd>{tr('Dans Wazuh, déployé à la main')}</dd>
              <dt>{tr('Créé par')}</dt><dd>{r.cree_par === 'keryx' ? tr('Keryx, seuil de faux positifs franchi') : r.cree_par} · {formatUtc(r.created_at)}</dd>
              {r.propose_par && <><dt>{tr('Proposé par')}</dt><dd>{r.propose_par} · {formatUtc(r.dates.propose)}</dd></>}
              {r.valide_par && <><dt>{tr('Validé par')}</dt><dd>{r.valide_par} · {formatUtc(r.dates.valide)}</dd></>}
              {r.dates.deploye && <><dt>{tr('Déployé')}</dt><dd>{r.deploye_par} · {formatUtc(r.dates.deploye)} · <span className="mono">{r.version_regles}</span></dd></>}
              {r.dates.verifie && <><dt>{tr('Vérifié')}</dt><dd>{r.verifie_par} · {formatUtc(r.dates.verifie)}</dd></>}
              {r.dates.clos && <><dt>{tr('Abandonné')}</dt><dd>{r.clos_par} · {formatUtc(r.dates.clos)}</dd></>}
            </dl>
            <h3>{tr('Motif')}</h3>
            <p className="pre-wrap">{r.motif || <span className="muted">{tr('à rédiger')}</span>}</p>
            <h3>{tr('Conditions')}</h3>
            <Conditions r={r} />
          </section>
          <section className="card section" aria-label={tr('Preuves')}>
            <h2>{tr('Preuves ({n})', { n: r.preuves })}</h2>
            {r.liste_preuves.length === 0 && <p className="muted">{tr('Aucun ticket cité.')}</p>}
            <ul className="plain-list">
              {r.liste_preuves.map((p) => (
                <li key={p.ref}><Link className="mono" to={`/tickets/${encodeURIComponent(p.ref)}`}>{p.ref}</Link>{' '}
                  <span className="muted small">{p.agent} · {p.verdict ? VERDICTS[p.verdict] : tr('non qualifié')}</span>
                  {!clos && <> <button type="button" className="link small" onClick={() => retirer(p.ref)} aria-label={tr('Retirer la preuve {ref}', { ref: p.ref })}>{tr('Retirer')}</button></>}</li>
              ))}
            </ul>
            {!clos && (
              <form className="row gap" onSubmit={ajouter}>
                <label className="filter">{tr('Ajouter des tickets (références)')}<input value={ajout} onChange={(e) => setAjout(e.target.value)} placeholder={`${r.client}-12, ${r.client}-15`} /></label>
                <button type="submit">{tr('Ajouter')}</button>
              </form>
            )}
          </section>
          <section className="card section" aria-label={tr('Historique')}>
            <h2>{tr('Historique')}</h2>
            <ol className="plain-list">
              {r.historique.map((h, i) => (
                <li key={i}><span className="mono small muted">{formatUtc(h.at)}</span> {h.par === 'keryx' ? 'Keryx' : h.par} · {tr(ACTIONS[h.action] || h.action)}
                  {h.details?.vers && <> : {STATUTS[h.details.de]?.label} → {STATUTS[h.details.vers]?.label}</>}
                  {h.details?.motif && <span className="muted small"> · « {h.details.motif} »</span>}</li>
              ))}
            </ol>
          </section>
        </div>
      )}
      {!edition && r.type !== 'nouvelle_regle' && (
        <section className="card section" aria-label={tr('Règle Wazuh 4.x')}>
          <h2>{tr('Règle Wazuh 4.x')}</h2>
          <RegleWazuh r={r} />
        </section>
      )}
      <p><button type="button" className="link" onClick={() => navigate('/regles/reglages')}>{tr('Retour au Kanban des réglages')}</button></p>
    </>
  )
}
