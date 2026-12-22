import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, downloadBlob } from '../api.js'
import { useAuth } from '../App.jsx'
import { ActionStatus, useActionStatus } from '../components/ActionStatus.jsx'
import { t as tr } from '../i18n.js'
import { STATUTS, texteMessage, TYPES } from '../reglages.jsx'
import { ReglesOnglets } from './Regles.jsx'

// Fichier de règles Wazuh 4.x d'un client (ADR-0040, lot 5) : règles générées à partir des réglages validés, déployés
// ou vérifiés, à déposer à la main dans etc/rules du manager. Keryx n'écrit rien dans Wazuh ; chaque téléchargement
// est inscrit au journal d'audit avec l'empreinte du fichier, à reprendre comme version au déploiement.
export default function ReglesFichier() {
  const { me } = useAuth()
  const [params, setParams] = useSearchParams()
  const client = params.get('client') || me.clients[0]?.key || ''
  const [f, setF] = useState(null)
  const [erreur, setErreur] = useState('')
  const [status, track] = useActionStatus()
  useEffect(() => {
    if (!client) return
    setF(null); setErreur('')
    api(`/fichier-regles/${encodeURIComponent(client)}`).then(setF).catch((e) => setErreur(e.message))
  }, [client])
  const telecharger = () => track(async () => {
    downloadBlob(await api(`/fichier-regles/${encodeURIComponent(client)}/telecharger`), f.nom)
  }, tr('Fichier téléchargé : le téléchargement et son empreinte sont inscrits au journal d’audit.'))
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{tr('Fichier de règles Wazuh')}</h1>
          <p className="muted">{tr('Règles Wazuh 4.x générées à partir des réglages validés, à déposer à la main sur le manager du client. Keryx n’écrit rien dans Wazuh.')}</p>
        </div>
        <ReglesOnglets actif="fichier" />
      </header>
      {me.clients.length > 1 && (
        <form className="filters" aria-label={tr('Client du fichier')} onSubmit={(e) => e.preventDefault()}>
          <label className="filter">{tr('Client')}<select value={client} onChange={(e) => setParams({ client: e.target.value }, { replace: true })}>
            {me.clients.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}</select></label>
        </form>
      )}
      {erreur && <p className="error" role="alert">{erreur}</p>}
      {!f && !erreur && client && <p className="muted">{tr('Chargement…')}</p>}
      {f && (
        <>
          <section className="card section" aria-label={tr('Fichier')}>
            <h2 className="mono">{f.nom}</h2>
            <dl className="kv">
              <dt>{tr('Empreinte SHA-256')}</dt><dd className="mono" style={{ overflowWrap: 'anywhere' }}>{f.sha256}</dd>
              <dt>{tr('Version à déclarer au déploiement')}</dt><dd className="mono">{f.version_suggeree}</dd>
              <dt>{tr('Manager Wazuh')}</dt><dd>{f.partage ? <>{tr('Tenu pour partagé')} · <span className="muted">{tr(f.partage)}</span></> : tr('Dédié à ce client')}</dd>
              <dt>{tr('Version de Wazuh relevée')}</dt><dd>{f.version_wazuh ? <span className="mono">{f.version_wazuh}</span> : <span className="muted">{tr('inconnue (parc non relevé)')}</span>}</dd>
            </dl>
            <div className="row wrap gap">
              <button type="button" className="primary" onClick={telecharger}>{tr('Télécharger {nom}', { nom: f.nom })}</button>
            </div>
            <ActionStatus state={status} />
            <h3>{tr('Dépôt sur le manager')}</h3>
            <ol className="steps">
              <li>{tr('Copier le fichier dans /var/ossec/etc/rules/ (il remplace la version précédente), propriétaire wazuh:wazuh, droits 660.')}</li>
              <li>{tr('Contrôler la configuration : /var/ossec/bin/wazuh-analysisd -t (aucune erreur attendue).')}</li>
              <li>{tr('Redémarrer le manager (systemctl restart wazuh-manager), puis déclarer chaque réglage déployé avec la version ci-dessus.')}</li>
            </ol>
            {f.partage && <p className="field-hint">{tr('Sur un manager partagé, chaque règle est limitée aux agents connus de ce client et aucune règle n’est désactivée : la syntaxe de Wazuh 4.x n’a pas de condition sur le groupe d’agents. Un manager dédié se déclare dans la Politique des clients.')}</p>}
          </section>
          <section className="card section" aria-label={tr('Réglages du fichier')}>
            <h2>{tr('Réglages inclus ({n})', { n: f.inclus.length })}</h2>
            {f.inclus.length === 0 ? <p className="muted">{tr('Aucun réglage validé à déployer.')}</p> : (
              <div className="table-wrap">
                <table className="grid">
                  <thead><tr><th scope="col">{tr('Réglage')}</th><th scope="col">{tr('Type')}</th><th scope="col">{tr('État')}</th><th scope="col">{tr('Règle')}</th><th scope="col">{tr('N° Keryx')}</th></tr></thead>
                  <tbody>{f.inclus.map((x) => (
                    <tr key={x.ref}><td><Link className="mono" to={`/regles/reglages/${encodeURIComponent(x.ref)}`}>{x.ref}</Link></td><td>{TYPES[x.type]}</td>
                      <td>{STATUTS[x.statut].label}</td><td className="mono">{x.rule_id}</td><td className="mono">{x.numero}</td></tr>
                  ))}</tbody>
                </table>
              </div>
            )}
            {f.exclus.length > 0 && (
              <>
                <h3>{tr('Réglages non générés ({n})', { n: f.exclus.length })}</h3>
                <ul className="plain-list">
                  {f.exclus.map((x) => <li key={x.ref}><Link className="mono" to={`/regles/reglages/${encodeURIComponent(x.ref)}`}>{x.ref}</Link> <span className="muted small">{STATUTS[x.statut].label}</span> · {texteMessage(x.raison_i18n)}</li>)}
                </ul>
              </>
            )}
          </section>
          <section className="card section" aria-label={tr('Contenu du fichier')}>
            <h2>{tr('Contenu')}</h2>
            {f.contenu
              ? <pre className="code-bloc" tabIndex={0} translate="no" aria-label={tr('Contenu de {nom}', { nom: f.nom })}>{f.contenu}</pre>
              : <p className="muted">{tr('Fichier vide : aucune règle à déployer. Déposé, il retire du manager les règles Keryx de ce client (Wazuh refuse un groupe sans règle).')}</p>}
          </section>
        </>
      )}
    </>
  )
}
