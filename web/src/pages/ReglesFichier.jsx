import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, downloadBlob } from '../api.js'
import { useAuth } from '../App.jsx'
import { ActionStatus, useActionStatus } from '../components/ActionStatus.jsx'
import { useConfirm } from '../components/Confirm.jsx'
import { formatUtc } from '../labels.js'
import { t as tr } from '../i18n.js'
import { STATUTS, texteMessage, TYPES } from '../reglages.jsx'
import { ReglesOnglets } from './Regles.jsx'

// Fichier de règles Wazuh d'un client (ADR-0040, lot 5) : règles générées à partir des réglages validés, déployés
// ou vérifiés. Wazuh 4.x : fichier XML à déposer dans etc/rules du manager. Wazuh 5 (complément du 23/12/2026) : règles
// Sigma de l'indexeur modifiées, une requête de l'API Content Manager par règle. Chaque téléchargement est inscrit au
// journal d'audit avec l'empreinte du fichier, à reprendre comme version au déploiement.
const ETATS_ENVOI = {
  get en_cours() { return tr('En cours') }, get refuse() { return tr('Essai refusé, fichier précédent remis') },
  get depose() { return tr('Déposé et testé, à recharger') }, get recharge() { return tr('Rechargé') },
  get annule() { return tr('Annulé, fichier précédent remis') }, get erreur() { return tr('Erreur') },
}
// Wazuh 5 : pas de fichier ni de rechargement, des règles promues de l'espace Test à l'espace Custom.
const ETATS_ENVOI_5 = {
  get en_cours() { return tr('En cours') }, get refuse() { return tr('Essai refusé, règles précédentes remises') },
  get depose() { return tr('En espace Test et essayé, à mettre en service') }, get recharge() { return tr('En service') },
  get annule() { return tr('Annulé, règles précédentes remises') }, get erreur() { return tr('Erreur') },
}
const estV5 = (x) => (x.fichier || '').endsWith('_wazuh5.json')
const VERDICTS_ESSAI = { get ok() { return tr('conforme') }, get ko() { return tr('non conforme') }, get non_concluant() { return tr('non concluant') } }

// Envoi du fichier au manager Wazuh par Keryx (ADR-0040, lot 8) : manager dédié, compte d'écriture et accord écrit du
// client. Dépôt testé par le rejeu des alertes conservées avant tout rechargement ; rechargement et retour arrière
// décidés par un manager.
function Envoi({ client, manager }) {
  const [e, setE] = useState(null)
  const [erreur, setErreur] = useState('')
  const [status, track] = useActionStatus()
  const [ask, dialog] = useConfirm()
  const charger = useCallback(() => api(`/envoi-regles/${encodeURIComponent(client)}`).then(setE).catch((x) => setErreur(x.message)), [client])
  useEffect(() => { setE(null); charger() }, [charger])
  if (erreur) return <section className="card section"><p className="error" role="alert">{erreur}</p></section>
  if (!e) return null
  const url = `/envoi-regles/${encodeURIComponent(client)}`
  const v5 = e.format === 'wazuh5_sigma'
  const envoyer = () => track(async () => { await api(url, { method: 'POST' }); await charger() }, tr('Envoi terminé : voir le résultat de l’essai ci-dessous.'))
  const recharger = async (x) => {
    const out = await ask(estV5(x) ? {
      title: tr('Mettre en service les règles de {c} ?', { c: client }),
      body: <p>{tr('Les règles essayées passent de l’espace Test à l’espace Custom de l’indexeur : elles entrent en service. Les réglages validés du fichier sont déclarés déployés, avec le nom et l’empreinte du fichier comme version.')}</p>,
      confirm: tr('Mettre en service'),
      action: () => api(`${url}/${x.id}/recharger`, { method: 'POST' }),
    } : {
      title: tr('Recharger les règles du manager Wazuh de {c} ?', { c: client }),
      body: <p>{tr('Le fichier déposé et testé entre en service dans l’analyse du manager. Les réglages validés du fichier sont déclarés déployés, avec le nom et l’empreinte du fichier comme version.')}</p>,
      confirm: tr('Recharger les règles'),
      action: () => api(`${url}/${x.id}/recharger`, { method: 'POST' }),
    })
    if (out) await charger()
  }
  const annuler = async (x) => {
    const out = await ask(estV5(x) ? {
      title: tr('Revenir aux règles précédentes ?'),
      body: <p>{tr('Les règles d’avant cet envoi sont remises dans les espaces Draft et Test de l’indexeur.')}{' '}
        {x.statut === 'recharge' ? tr('Elles sont remises en service et les réglages déployés par cet envoi repassent en « Validé ».') : ''}</p>,
      confirm: tr('Revenir aux règles précédentes'), danger: true,
      action: () => api(`${url}/${x.id}/annuler`, { method: 'POST' }),
    } : {
      title: tr('Revenir au fichier précédent ?'),
      body: <p>{x.precedent_absent ? tr('Le fichier keryx n’existait pas avant cet envoi : il est retiré du manager.') : tr('Le fichier qui était sur le manager avant cet envoi est remis.')}{' '}
        {x.statut === 'recharge' ? tr('Les règles sont rechargées et les réglages déployés par cet envoi repassent en « Validé ».') : ''}</p>,
      confirm: tr('Revenir au fichier précédent'), danger: true,
      action: () => api(`${url}/${x.id}/annuler`, { method: 'POST' }),
    })
    if (out) await charger()
  }
  return (
    <section className="card section" aria-label={v5 ? tr('Envoi à l’indexeur Wazuh') : tr('Envoi au manager Wazuh')}>
      {dialog}
      <h2>{v5 ? tr('Envoi à l’indexeur Wazuh') : tr('Envoi au manager Wazuh')}</h2>
      {!e.disponible ? (
        <>
          <p className="muted">{tr('Envoi par Keryx indisponible pour ce client : déposer le fichier à la main (ci-dessus).')}</p>
          <ul className="plain-list">{e.raisons_i18n.map((r, i) => <li key={i} className="small">{texteMessage(r)}</li>)}</ul>
        </>
      ) : (
        <>
          <p className="muted small">{v5
            ? tr('Keryx écrit les règles dans l’espace Draft de l’indexeur, les promeut dans l’espace Test, les relit, puis les essaie sur les événements conservés, avant et après la modification. Si l’essai échoue, les règles précédentes sont remises. Rien ne change en service avant la mise en service.')
            : tr('Keryx dépose le fichier, le teste en rejouant les alertes conservées (la règle doit s’appliquer aux alertes visées, et à elles seules), puis remet l’ancien fichier si l’essai échoue. Rien ne change dans l’analyse avant le rechargement.')}</p>
          <dl className="kv"><dt>{tr('Accord écrit du client')}</dt><dd>{e.accord}</dd>
            <dt>{tr('Fichier en service')}</dt><dd>{e.a_jour ? tr('à jour') : v5 ? tr('différent du fichier ci-dessus, ou non mis en service') : tr('différent du fichier ci-dessus, ou non rechargé')}</dd></dl>
          {manager && <div className="row wrap gap"><button type="button" className="primary" disabled={e.en_cours} onClick={envoyer}>{tr('Envoyer et tester')}</button></div>}
          <ActionStatus state={status} />
        </>
      )}
      {e.envois.length > 0 && (
        <>
          <h3>{tr('Derniers envois')}</h3>
          <ul className="plain-list envois">
            {e.envois.map((x) => (
              <li key={x.id}>
                <div><span className="mono small">{formatUtc(x.cree_le)}</span> · {x.par} · <strong>{(estV5(x) ? ETATS_ENVOI_5 : ETATS_ENVOI)[x.statut]}</strong> · <span className="mono small">{x.sha256.slice(0, 12)}</span></div>
                {x.essai?.rejouees !== undefined && <div className="small">{tr('Essai : {n} alerte(s) rejouée(s), {ok} conforme(s), {ko} non conforme(s), {nc} non concluante(s).', { n: x.essai.rejouees, ok: x.essai.ok, ko: x.essai.ko, nc: x.essai.non_concluant })}
                  {x.essai.sans_alerte?.length > 0 && <> {tr('Sans alerte à rejouer : {r}.', { r: x.essai.sans_alerte.join(', ') })}</>}
                  {x.essai.relues !== undefined && <> {tr('Règles écrites puis relues à l’identique dans l’espace Test : {n}.', { n: x.essai.relues })}</>}</div>}
                {x.message && <div className={x.statut === 'erreur' || x.statut === 'refuse' ? 'error small' : 'muted small'} translate={x.statut === 'recharge' ? 'no' : undefined}>{x.message}</div>}
                {x.avertissements.length > 0 && <div className="error small">{tr('Avertissements du rechargement : {c}.', { c: x.avertissements.join(', ') })}</div>}
                {x.recharge_le && <div className="muted small">{estV5(x) ? tr('Mis en service par {p} le {d}', { p: x.recharge_par, d: formatUtc(x.recharge_le) }) : tr('Rechargé par {p} le {d}', { p: x.recharge_par, d: formatUtc(x.recharge_le) })}{x.deployes.length > 0 && <> · {tr('déployés : {r}', { r: x.deployes.join(', ') })}</>}</div>}
                {x.essai?.details?.length > 0 && (
                  <details><summary className="small">{tr('Détail de l’essai')}</summary>
                    <ul className="plain-list small">{x.essai.details.map((d, i) => (
                      <li key={i}><span className="mono">{d.reglage}</span> · {d.vise ? tr('alerte visée') : tr('autre alerte')} · <span className="mono">{d.agent}</span> → {tr('règle')} <span className="mono">{d.regle_obtenue || '—'}</span> ({tr('niveau')} {d.niveau ?? '—'}) · {VERDICTS_ESSAI[d.verdict]}</li>
                    ))}</ul>
                  </details>
                )}
                {manager && x.dernier && (
                  <div className="row wrap gap">
                    {x.statut === 'depose' && <button type="button" className="primary" onClick={() => recharger(x).catch((y) => setErreur(y.message))}>{estV5(x) ? tr('Mettre en service…') : tr('Recharger les règles du manager…')}</button>}
                    {['depose', 'recharge'].includes(x.statut) && <button type="button" className="danger" onClick={() => annuler(x).catch((y) => setErreur(y.message))}>{estV5(x) ? tr('Revenir aux règles précédentes…') : tr('Revenir au fichier précédent…')}</button>}
                  </div>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  )
}

export default function ReglesFichier() {
  const { me } = useAuth()
  const [params, setParams] = useSearchParams()
  const client = params.get('client') || me.clients[0]?.key || ''
  const [f, setF] = useState(null)
  const [erreur, setErreur] = useState('')
  const [status, track] = useActionStatus()
  const [regle5, setRegle5] = useState('')
  const navigate = useNavigate()
  useEffect(() => {
    if (!client) return
    setF(null); setErreur('')
    api(`/fichier-regles/${encodeURIComponent(client)}`).then(setF).catch((e) => setErreur(e.message))
  }, [client])
  const telecharger = () => track(async () => {
    downloadBlob(await api(`/fichier-regles/${encodeURIComponent(client)}/telecharger`), f.nom)
  }, tr('Fichier téléchargé : le téléchargement et son empreinte sont inscrits au journal d’audit.'))
  const v5 = f?.format === 'wazuh5_sigma'
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{tr('Fichier de règles Wazuh')}</h1>
          <p className="muted">{tr('Règles Wazuh générées à partir des réglages validés (fichier XML pour Wazuh 4.x, règles Sigma pour Wazuh 5), à déposer chez le client : à la main, ou par Keryx sur un Wazuh dédié, avec l’accord écrit du client.')}</p>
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
              <dt>{v5 ? tr('Indexeur Wazuh') : tr('Manager Wazuh')}</dt><dd>{f.partage ? <>{tr('Tenu pour partagé')} · <span className="muted">{tr(f.partage)}</span></> : tr('Dédié à ce client')}</dd>
              <dt>{tr('Version de Wazuh relevée')}</dt><dd>{f.version_wazuh ? <span className="mono">{f.version_wazuh}</span> : <span className="muted">{tr('inconnue (parc non relevé)')}</span>}</dd>
            </dl>
            <div className="row wrap gap">
              <button type="button" className="primary" disabled={v5 && !f.contenu} onClick={telecharger}>{tr('Télécharger {nom}', { nom: f.nom })}</button>
            </div>
            <ActionStatus state={status} />
            {v5 ? (
              <>
                <h3>{tr('Dépôt dans l’indexeur')}</h3>
                <ol className="steps">
                  <li>{tr('Pour chaque règle du fichier : PUT /_plugins/_content_manager/rules/{id} sur l’indexeur, avec le corps « requete.corps ». La règle est modifiée dans l’espace Draft, rien ne change en service.', { id: '{id}' })}</li>
                  <li>{tr('Promouvoir ces seules règles de l’espace Draft vers l’espace Test (POST /_plugins/_content_manager/promote), puis les essayer (POST /_plugins/_content_manager/logtest/detection).')}</li>
                  <li>{tr('Promouvoir de l’espace Test vers l’espace Custom : les règles entrent en service. Déclarer ensuite chaque réglage déployé avec la version ci-dessus.')}</li>
                </ol>
                <p className="field-hint">{tr('Wazuh 5.0 ne permet de modifier que les règles personnalisées (espace Custom) : une règle fournie par Wazuh ne se modifie pas et ne se désactive pas seule.')}</p>
                <h3>{tr('Régler une règle Wazuh 5')}</h3>
                <form className="row wrap gap" onSubmit={(ev) => { ev.preventDefault(); navigate(`/regles/reglages/nouveau?client=${encodeURIComponent(client)}&regle=${encodeURIComponent(regle5.trim().toLowerCase())}`) }}>
                  <label>{tr('Identifiant de la règle (UUID)')}
                    <input className="mono" value={regle5} required size={38} maxLength={36} spellCheck={false} autoComplete="off"
                      pattern="[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}" aria-describedby="regle5-aide" onChange={(ev) => setRegle5(ev.target.value)} />
                  </label>
                  <button type="submit">{tr('Proposer un réglage')}</button>
                </form>
                <p className="field-hint" id="regle5-aide">{tr('L’identifiant que Wazuh affiche pour la règle, ou celui que portent ses alertes (wazuh.rule.id). Une règle Wazuh 5 entre au catalogue de Keryx à sa première alerte reçue.')}</p>
                {f.partage && <p className="field-hint">{tr('Sur un indexeur partagé, chaque exception est limitée au groupe d’agents du client, ou à ses agents connus, et ni le niveau ni l’état d’une règle ne changent : ils vaudraient pour tous les clients. Un Wazuh dédié se déclare dans la Politique des clients.')}</p>}
              </>
            ) : (
              <>
                <h3>{tr('Dépôt sur le manager')}</h3>
                <ol className="steps">
                  <li>{tr('Copier le fichier dans /var/ossec/etc/rules/ (il remplace la version précédente), propriétaire wazuh:wazuh, droits 660.')}</li>
                  <li>{tr('Contrôler la configuration : /var/ossec/bin/wazuh-analysisd -t (aucune erreur attendue).')}</li>
                  <li>{tr('Redémarrer le manager (systemctl restart wazuh-manager), puis déclarer chaque réglage déployé avec la version ci-dessus.')}</li>
                </ol>
                {f.partage && <p className="field-hint">{tr('Sur un manager partagé, chaque règle est limitée aux agents connus de ce client et aucune règle n’est désactivée : la syntaxe de Wazuh 4.x n’a pas de condition sur le groupe d’agents. Un manager dédié se déclare dans la Politique des clients.')}</p>}
              </>
            )}
          </section>
          <Envoi client={client} manager={me.role === 'manager'} />
          <section className="card section" aria-label={tr('Réglages du fichier')}>
            <h2>{tr('Réglages inclus ({n})', { n: f.inclus.length })}</h2>
            {f.inclus.length === 0 ? <p className="muted">{tr('Aucun réglage validé à déployer.')}</p> : (
              <div className="table-wrap">
                <table className="grid">
                  <thead><tr><th scope="col">{tr('Réglage')}</th><th scope="col">{tr('Type')}</th><th scope="col">{tr('État')}</th><th scope="col">{tr('Règle')}</th>{!v5 && <th scope="col">{tr('N° Keryx')}</th>}</tr></thead>
                  <tbody>{f.inclus.map((x) => (
                    <tr key={x.ref}><td><Link className="mono" to={`/regles/reglages/${encodeURIComponent(x.ref)}`}>{x.ref}</Link></td><td>{TYPES[x.type]}</td>
                      <td>{STATUTS[x.statut].label}</td><td className="mono">{x.rule_id}</td>{!v5 && <td className="mono">{x.numero}</td>}</tr>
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
          {v5 && f.regles.length > 0 && (
            <section className="card section" aria-label={tr('Règles modifiées')}>
              <h2>{tr('Règles modifiées ({n})', { n: f.regles.length })}</h2>
              <ul className="plain-list">
                {f.regles.map((x) => (
                  <li key={x.id}><span className="mono small">{x.id}</span> · <span translate="no">{x.titre}</span> · {x.reglages.length > 0 ? <span className="mono">{x.reglages.join(', ')}</span> : tr('plus aucun réglage')}{' '}
                    <span className="muted small">({x.retrait ? tr('remise à son état d’origine') : x.a_jour ? tr('déjà en service') : tr('à écrire')})</span></li>
                ))}
              </ul>
            </section>
          )}
          <section className="card section" aria-label={tr('Contenu du fichier')}>
            <h2>{tr('Contenu')}</h2>
            {f.contenu
              ? <pre className="code-bloc" tabIndex={0} translate="no" aria-label={tr('Contenu de {nom}', { nom: f.nom })}>{f.contenu}</pre>
              : <p className="muted">{v5 ? tr('Aucune règle à modifier dans Wazuh pour ce client.') : tr('Fichier vide : aucune règle à déployer. Déposé, il retire du manager les règles Keryx de ce client (Wazuh refuse un groupe sans règle).')}</p>}
          </section>
        </>
      )}
    </>
  )
}
