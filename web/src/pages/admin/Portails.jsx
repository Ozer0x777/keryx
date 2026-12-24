import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api.js'
import { ActionStatus, useActionStatus } from '../../components/ActionStatus.jsx'
import { t as tr } from '../../i18n.js'
import { formatUtc } from '../../labels.js'

// Portails séparés des clients (ADR-0027, ADR-0037), vus de la console : l'Admin les déclare et suit la
// synchronisation (dernier échange réussi, retard, file d'envoi, journal d'audit rapatrié). Aucun contenu de ticket.
function duree(s) {
  if (s == null) return '—'
  if (s < 120) return tr('{n} s', { n: s })
  if (s < 7200) return tr('{n} min', { n: Math.round(s / 60) })
  return tr('{n} h', { n: Math.round(s / 3600) })
}

function Portail({ p, reload }) {
  const [status, track, setStatus] = useActionStatus()
  const sync = async () => {
    const r = await track(() => api(`/admin/portails/${p.client}/synchroniser`, { method: 'POST' }))
    if (!r) return
    setStatus(r.ok
      ? { ok: tr('Synchronisé : {e} objet(s) envoyé(s), {r} retiré(s), {s} saisie(s) rapatriée(s).', { e: r.envoyes, r: r.retires, s: r.saisies }) }
      : { error: tr('Échec : {e}', { e: r.erreur }) })
    reload()
  }
  const basculer = () => track(async () => { await api(`/admin/portails/${p.client}`, { method: 'PATCH', json: { actif: !p.actif } }); reload() })
  const reprendre = () => track(async () => { await api(`/admin/portails/${p.client}`, { method: 'PATCH', json: { audit_reprise: true } }); reload() })
  // Portail réinstallé sur une base neuve : la console lui renvoie tout (ADR-0037, reprise d'un portail).
  const reinitialiser = async (e) => {
    e.preventDefault()
    const form = e.currentTarget
    const f = new FormData(form)
    const json = { confirmer: f.get('confirmer') }
    if (f.get('cle_audit')) json.cle_audit = f.get('cle_audit')
    const r = await track(() => api(`/admin/portails/${p.client}/reinitialiser`, { method: 'POST', json }))
    if (!r) return
    form.reset()
    const comptes = r.comptes_a_reactiver.length ? r.comptes_a_reactiver.join(', ') : tr('aucun')
    setStatus(r.ok
      ? { ok: tr('Portail réinitialisé : {e} objet(s) renvoyé(s). Comptes à réactiver (Administration > Comptes) : {c}.', { e: r.envoyes, c: comptes }) }
      : { error: tr('Portail réinitialisé, mais le premier envoi a échoué ({e}). Comptes à réactiver : {c}.', { e: r.erreur, c: comptes }) })
    reload()
  }
  return (
    <tr>
      <th scope="row">{p.client}<div className="muted small">{p.nom}</div>{!p.actif && <span className="pill">{tr('désactivé')}</span>}</th>
      <td className="small"><span className="mono">{p.url}</span><div className="muted">{tr('Certificat attendu : {n}', { n: p.nom_certificat })}</div><div className="muted mono">{p.adresse}</div></td>
      <td className="small">{p.dernier_succes_at ? formatUtc(p.dernier_succes_at) : tr('jamais')}<div className="muted">{tr('il y a {d}', { d: duree(p.retard_s) })}</div></td>
      <td className="small">{p.derniere_erreur ? <span className="error">{p.derniere_erreur}</span> : '—'}{p.dernier_echec_at && <div className="muted">{formatUtc(p.dernier_echec_at)}</div>}</td>
      <td className="small">{tr('{n} en file', { n: p.en_file })}<div className="muted">{tr('{n} notification(s) retenue(s)', { n: p.notifications_en_attente })}</div></td>
      <td className="small">{p.audit_rompu_seq ? <span className="error">{tr('Scellement rompu à l’entrée {n}', { n: p.audit_rompu_seq })}</span> : (p.cle_audit ? tr('vérifié') : tr('copié, sans clé de vérification'))}
        {p.recul_a_examiner && <div className="error">{tr('Revenu en arrière plusieurs fois en moins d’une heure : tous ses comptes sont remis à zéro, rattrapage au plus toutes les 5 minutes. Examiner le portail, puis le réinitialiser.')}</div>}
        {p.recul_at && <div className="warn-text">{tr('Revenu en arrière le {d} (sauvegarde restaurée ou copie ancienne) : tout lui a été renvoyé.', { d: formatUtc(p.recul_at) })}</div>}
        {p.comptes_a_reactiver.length > 0 && <div className="warn-text">{tr('Comptes à réactiver (Administration > Comptes, nouveau code d’activation) : {c}.', { c: p.comptes_a_reactiver.join(', ') })}</div>}
      </td>
      <td>
        <div className="row wrap gap">
          <button type="button" onClick={sync} disabled={!p.actif}>{tr('Synchroniser maintenant')}</button>
          <button type="button" onClick={basculer}>{p.actif ? tr('Désactiver') : tr('Réactiver')}</button>
          {p.audit_rompu_seq && <button type="button" onClick={reprendre}>{tr('Reprendre la copie du journal')}</button>}
        </div>
        <details className="small">
          <summary>{tr('Réinitialiser après une réinstallation')}</summary>
          <form onSubmit={reinitialiser} className="stack">
            <p className="muted">{tr('À faire seulement si le portail a été réinstallé sur une base neuve : la console lui renvoie tout ce que voit le client. Le journal de l’ancienne installation reste dans la console. Les comptes du client devront être réactivés avec un nouveau code d’activation.')}</p>
            <label>{tr('Clé de scellement du portail réinstallé (à donner si sa clé secrète a changé, sinon son journal sera signalé rompu)')}<input name="cle_audit" maxLength={100} autoComplete="off" className="mono" /></label>
            <label>{tr('Répéter la clé du client pour confirmer')}<input name="confirmer" required maxLength={16} autoComplete="off" placeholder={p.client} /></label>
            <div><button type="submit" className="danger">{tr('Réinitialiser le portail')}</button></div>
          </form>
        </details>
        <ActionStatus state={status} />
      </td>
    </tr>
  )
}

export default function Portails() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [status, track] = useActionStatus()
  const load = useCallback(() => api('/admin/portails').then(setData).catch((e) => setError(e.message)), [])
  useEffect(() => { load() }, [load])
  const create = async (e) => {
    e.preventDefault()
    const form = e.currentTarget
    const f = new FormData(form)
    const json = { client: f.get('client'), url: f.get('url'), adresse: f.get('adresse') }
    if (f.get('cle_audit')) json.cle_audit = f.get('cle_audit')
    const ok = await track(() => api('/admin/portails', { method: 'POST', json }), tr('Portail déclaré.'))
    if (ok) { form.reset(); load() }
  }
  const console_ = data?.mode === 'console'
  return (
    <>
      <section className="card section" aria-label={tr('Portails des clients')}>
        <h2>{tr('Portails des clients')}</h2>
        <p className="muted small">{tr("Un portail par client, dans la zone d'échange (PDIS IV.3.13.b). La console lui envoie ce que le client voit et vient chercher ce qu'il saisit ; le portail n'ouvre jamais de connexion vers la console. Liaison en TLS mutuel avec les certificats de l'autorité interne (`keryx pki`).")}</p>
        {error && <p className="error" role="alert">{error}</p>}
        {data === null && !error && <p className="loading">{tr('Chargement…')}</p>}
        {data && !console_ && <p className="muted">{tr("Cette instance est en mode « {m} » : les portails séparés se déclarent sur une console (KERYX_MODE=console).", { m: data.mode })}</p>}
        {console_ && !data.certificats && <p className="banner warn" role="alert">{tr('Certificats de synchronisation absents (KERYX_SYNC_CA, KERYX_SYNC_CERT, KERYX_SYNC_KEY) : aucun portail ne peut être joint.')}</p>}
        {console_ && data.items.length === 0 && <p className="muted">{tr('Aucun portail déclaré : les clients ne voient rien de cette console.')}</p>}
        {data?.items.length > 0 && (
          <div className="table-wrap" tabIndex={0} role="region" aria-label={tr('Liste des portails')}><table className="grid">
            <thead><tr><th scope="col">{tr('Client')}</th><th scope="col">{tr('Adresses')}</th><th scope="col">{tr('Dernier échange réussi')}</th><th scope="col">{tr('Dernière erreur')}</th><th scope="col">{tr('En attente')}</th><th scope="col">{tr("Journal d'audit")}</th><th scope="col">{tr('Actions')}</th></tr></thead>
            <tbody>{data.items.map((p) => <Portail key={p.client} p={p} reload={load} />)}</tbody>
          </table></div>
        )}
      </section>
      {console_ && (
        <section className="card section" aria-label={tr('Déclarer un portail')}>
          <h2>{tr('Déclarer un portail')}</h2>
          <form onSubmit={create} className="stack">
            <div className="grid2">
              <label>{tr('Clé du client')}<input name="client" required maxLength={16} placeholder="ACME" /></label>
              <label>{tr('Interface de synchronisation (HTTPS)')}<input name="url" type="url" required maxLength={300} placeholder="https://10.30.0.11:8443" /></label>
              <label>{tr('Adresse du portail pour le client (HTTPS)')}<input name="adresse" type="url" required maxLength={300} placeholder="https://acme.portail.exemple.fr" /></label>
              <label>{tr('Clé de scellement du journal (facultative)')}<input name="cle_audit" maxLength={100} autoComplete="off" className="mono" /></label>
            </div>
            <p className="muted small">{tr('La clé de scellement s’obtient sur le portail avec `keryx portail cle-audit` ; sans elle, le journal du portail est copié mais son scellement n’est pas vérifié.')}</p>
            <div><button type="submit" className="primary">{tr('Déclarer')}</button></div>
            <ActionStatus state={status} />
          </form>
        </section>
      )}
    </>
  )
}
