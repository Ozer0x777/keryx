import { Fragment, useCallback, useEffect, useState } from 'react'
import { Navigate } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../App.jsx'
import { Severity } from '../components/Badges.jsx'
import { useConfirm } from '../components/Confirm.jsx'
import { t as tr } from '../i18n.js'
import { formatUtc } from '../labels.js'

const RAISONS = {
  serveur: 'Alerte du serveur Wazuh lui-même', sans_groupe: 'Agent sans groupe de client', plusieurs_clients: 'Agent dans les groupes de plusieurs clients',
  agent_inconnu: 'Agent absent des endpoints relevés', nom_different: 'Numéro connu, mais nom de machine différent', releve_ancien: 'Endpoints non relevés depuis 24 h',
  agent_deplace: 'Agent passé d\'un client à un autre', client_retire: 'Client retiré de ce serveur', sous_threshold: 'Sous le threshold d\'entrée',
}
const PAR_PAGE = 50

// Alertes d'un serveur Wazuh partagé dont le client n'est pas certain (ADR-0056). Réservé au manager affecté à tous les
// clients du serveur ; Keryx ne propose aucun client, il ne devine pas.
export default function AAttribuer() {
  const { me } = useAuth()
  const [d, setD] = useState(null)
  const [ecartees, setEcartees] = useState(false)
  const [page, setPage] = useState(0)
  const [choisis, setChoisis] = useState(new Set())
  const [client, setClient] = useState('')
  const [ouverte, setOuverte] = useState('')
  const [erreur, setErreur] = useState('')
  const [msg, setMsg] = useState('')
  const [ask, dialog] = useConfirm()
  const manager = me.role === 'manager'
  const lire = useCallback(() => api('/a-attribuer', { params: { ecartees: ecartees || undefined, limit: PAR_PAGE, offset: page * PAR_PAGE } }).then((r) => {
    setD(r); setErreur(''); setChoisis(new Set())
    if (!r.items.length && page > 0) setPage(page - 1)
  }).catch((e) => setErreur(e.message)), [ecartees, page])
  useEffect(() => { if (manager) lire() }, [lire, manager])
  if (!manager) return <Navigate to="/tickets" replace />

  const items = d?.items || []
  const pris = items.filter((x) => choisis.has(x.id))
  // Seuls les clients possibles pour TOUTES les alertes cochées.
  const clients = pris.length ? pris[0].clients.filter((c) => pris.every((x) => x.clients.some((y) => y.key === c.key))) : []
  const cible = clients.some((c) => c.key === client) ? client : ''
  // Le client se choisit à nouveau pour chaque sélection : jamais celui de la précédente.
  const cocher = (id) => { setClient(''); setChoisis((s) => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n }) }
  const attribuer = async () => {
    const nom = clients.find((c) => c.key === cible).name
    const r = await ask({
      title: tr('Attribuer {n} alerte(s) à {client} ?', { n: pris.length, client: nom }),
      body: <p>{tr('Un ticket est ouvert chez ce client, qui en est prévenu. Une alerte donnée au mauvais client lui montre les données d\'un autre : vérifier la machine.')}</p>,
      confirm: tr('Attribuer'), danger: true,
      action: () => api('/a-attribuer/attribuer', { method: 'POST', json: { ids: pris.map((x) => x.id), client: cible } }),
    })
    if (!r) return
    const restees = r.result.items.filter((x) => ['ignored', 'refusee'].includes(x.status)).length
    const deja = r.result.items.filter((x) => x.status === 'deja_traitee').length
    const echecs = r.result.items.filter((x) => x.status === 'echec').length
    setMsg([tr('{n} alerte(s) attribuée(s) à {client}.', { n: r.result.items.length - restees - deja - echecs, client: nom }),
      deja > 0 && tr('{n} alerte(s) déjà traitée(s) entre-temps, peut-être pour un autre client.', { n: deja }),
      restees > 0 && tr('{n} alerte(s) refusée(s) par l\'ingestion, gardée(s) ici.', { n: restees }),
      echecs > 0 && tr('{n} alerte(s) en erreur : vérifier la liste, puis réessayer.', { n: echecs })].filter(Boolean).join(' '))
    setClient(''); lire()
  }
  const ecarter = async () => {
    const r = await ask({
      title: tr('Écarter {n} alerte(s) ?', { n: pris.length }),
      body: <p>{tr('Aucun ticket n\'est ouvert. Les alertes restent consultables ici et peuvent encore être attribuées.')}</p>,
      fields: [{ name: 'motif', type: 'textarea', label: tr('Motif'), minLength: 10, maxLength: 1000 }],
      confirm: tr('Écarter'),
      action: ({ motif }) => api('/a-attribuer/ecarter', { method: 'POST', json: { ids: pris.map((x) => x.id), motif } }),
    })
    if (r) { setMsg(tr('{n} alerte(s) écartée(s).', { n: r.result.ecartees })); lire() }
  }
  const voir = (v) => { setEcartees(v); setPage(0); setMsg('') }
  const tous = items.length > 0 && pris.length === items.length
  return (
    <div className="a-attribuer">
      <div className="row gap wrap">
        <h1>{tr('Alertes à attribuer')}</h1>
        <div className="segmented" role="group" aria-label={tr('Afficher')}>
          <button type="button" aria-pressed={!ecartees} className={ecartees ? '' : 'on'} onClick={() => voir(false)}>{tr('À attribuer')}</button>
          <button type="button" aria-pressed={ecartees} className={ecartees ? 'on' : ''} onClick={() => voir(true)}>{tr('Écartées')}</button>
        </div>
      </div>
      <p className="muted">{tr('Ces alertes viennent d\'un serveur Wazuh commun à plusieurs clients, et Keryx n\'a pas pu dire auquel elles sont. Elles n\'ont pas de ticket.')}</p>
      {erreur && <p className="error" role="alert">{erreur}</p>}
      <p className="live" role="status">{msg}</p>
      {pris.length > 0 && (
        <div className="bulkbar" role="group" aria-label={tr('Actions groupées')}>
          <strong>{tr('{n} choisie(s)', { n: pris.length })}</strong>
          <label>{tr('Client')} <select value={cible} onChange={(e) => setClient(e.target.value)}>
            <option value="">{tr('Choisir…')}</option>
            {clients.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}
          </select></label>
          <button type="button" className="primary" disabled={!cible} onClick={attribuer}>{tr('Attribuer…')}</button>
          {!ecartees && <button type="button" onClick={ecarter}>{tr('Écarter…')}</button>}
        </div>)}
      <div className="table-wrap card" tabIndex={0} role="region" aria-label={tr('Alertes à attribuer')}><table className="grid">
        <thead><tr>
          <th scope="col"><input type="checkbox" aria-label={tr('Tout choisir')} checked={tous} disabled={!items.length} onChange={() => { setClient(''); setChoisis(new Set(tous ? [] : items.map((x) => x.id))) }} /></th>
          <th scope="col">{tr('Reçue')}</th><th scope="col">{tr('Machine')}</th><th scope="col">{tr('Rule')}</th><th scope="col">{tr('Criticality')}</th>
          <th scope="col">{tr('Serveur Wazuh')}</th><th scope="col">{ecartees ? tr('Écartée') : tr('Pourquoi')}</th><th scope="col"><span className="sr-only">{tr('Action')}</span></th>
        </tr></thead>
        <tbody>
          {!d && !erreur && <tr><td colSpan="8" className="muted">{tr('Chargement…')}</td></tr>}
          {d && !items.length && <tr><td colSpan="8" className="muted">{ecartees ? tr('Aucune alerte écartée.') : tr('Aucune alerte à attribuer.')}</td></tr>}
          {items.map((x) => (
            <Fragment key={x.id}><tr>
              <td><input type="checkbox" checked={choisis.has(x.id)} onChange={() => cocher(x.id)} aria-label={tr('Choisir : {quoi}, {ref}', { quoi: x.rule.description, ref: x.agent.name || x.agent.id })} /></td>
              <td className="mono small">{formatUtc(x.recue_le)}</td>
              <td>{x.agent.name || '-'} <span className="muted small mono">{x.agent.id}</span></td>
              <td><span className="mono">{x.rule.id}</span> {x.rule.description}</td>
              <td><Severity value={x.criticite} /></td>
              <td>{x.serveur}</td>
              <td className="small">{x.ecartee ? `${x.ecartee.par}, ${formatUtc(x.ecartee.le)} : ${x.ecartee.motif}` : tr(RAISONS[x.raison] || x.raison)}</td>
              <td><button type="button" className="link small" aria-expanded={ouverte === x.id} onClick={() => setOuverte(ouverte === x.id ? '' : x.id)}>Full JSON</button></td>
            </tr>
            {ouverte === x.id && <tr><td colSpan="8"><pre className="code-bloc" tabIndex={0} translate="no" aria-label="Full JSON">{x.alerte === null ? tr('Alerte illisible en base.') : JSON.stringify(x.alerte, null, 2)}</pre></td></tr>}</Fragment>))}
        </tbody>
      </table></div>
      {d && d.total > PAR_PAGE && (
        <div className="row gap">
          <button type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>{tr('Précédente')}</button>
          <span className="muted small">{tr('{from} à {to} sur {total}', { from: page * PAR_PAGE + 1, to: page * PAR_PAGE + items.length, total: d.total })}</span>
          <button type="button" disabled={(page + 1) * PAR_PAGE >= d.total} onClick={() => setPage(page + 1)}>{tr('Suivante')}</button>
        </div>)}
      {dialog}
    </div>
  )
}
