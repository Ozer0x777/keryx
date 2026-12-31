import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { dureeLisible } from '../dates.js'
import { t as tr } from '../i18n.js'
import { formatUtc } from '../labels.js'
import { OPEN_STATUSES } from '../queue.js'

const NATURES = {
  assignation: 'Ticket affecté', mention: 'Vous avez été mentionné', reponse_client: 'Réponse du client',
  decision_attendue: 'Décision attendue de votre part', reponse_soc: 'Réponse du SOC', incident_resolu: 'Incident résolu',
}
const LIMITE = 200
const BANDEAU = 'keryx:retards-masques'     // nombre de retards au moment où le bandeau a été masqué, pour la session
const ilYA = (iso) => tr('il y a {d}', { d: dureeLisible((Date.now() - new Date(iso).getTime()) / 1000) })
const masque = () => { try { return Number(sessionStorage.getItem(BANDEAU)) || 0 } catch { return 0 } }

// Une liste : barre d'actions sur les lignes cochées, puis une ligne par notification.
function Liste({ titre, aide, items, choisis, choisir, marquer, supprimer, occupe }) {
  const ici = items.filter((n) => choisis.has(n.id))
  const ids = ici.map((n) => n.id)
  return (
    <section aria-label={titre}>
      <h2>{titre}{aide && <span className="muted small"> : {aide}</span>}</h2>
      <div className="card notifs">
        {items.length === 0 ? <p className="muted notifs-vide">{tr('Rien ici.')}</p> : (
          <>
            <div className="notifs-barre">
              <label className="check"><input type="checkbox" checked={ici.length === items.length} onChange={(e) => choisir(items.map((n) => n.id), e.target.checked)} /> {ici.length ? tr('{n} choisie(s)', { n: ici.length }) : tr('Tout choisir')}</label>
              <button type="button" disabled={occupe || !ici.length} onClick={() => marquer(ids, true)}>{tr('Marquer lu')}</button>
              <button type="button" className="danger" disabled={occupe || !ici.length} onClick={() => supprimer({ ids })}>{tr('Supprimer')}</button>
            </div>
            <ul>
              {items.map((n) => (
                <li key={n.id} className={n.read ? '' : 'non-lue'}>
                  <input type="checkbox" checked={choisis.has(n.id)} onChange={(e) => choisir([n.id], e.target.checked)} aria-label={tr('Choisir : {quoi}, {ref}', { quoi: tr(NATURES[n.kind] || n.kind), ref: n.ref })} />
                  <span className="point" aria-hidden="true" />
                  <Link to={`/tickets/${encodeURIComponent(n.ref)}`} onClick={() => { if (!n.read) marquer([n.id], true) }}>
                    <span className="notif-titre">{!n.read && <span className="sr-only">{tr('Non lue')} : </span>}<span className="mono">{n.ref}</span> {n.titre}</span>
                    <span className="muted small">{tr(NATURES[n.kind] || n.kind)}{n.actor ? ` · ${n.actor}` : ''}</span>
                  </Link>
                  <time className="muted small" dateTime={n.ts} title={formatUtc(n.ts)}>{ilYA(n.ts)}</time>
                  <span className="notif-actions">
                    <button type="button" className="small-btn" disabled={occupe} aria-label={`${n.read ? tr('Marquer non lu') : tr('Marquer lu')} : ${n.ref}`} onClick={() => marquer([n.id], !n.read)}>{n.read ? tr('Marquer non lu') : tr('Marquer lu')}</button>
                    <button type="button" className="small-btn danger" disabled={occupe} aria-label={`${tr('Supprimer')} : ${n.ref}`} onClick={() => supprimer({ ids: [n.id] })}>{tr('Supprimer')}</button>
                  </span>
                </li>))}
            </ul>
          </>)}
      </div>
    </section>)
}

// Page Notifications (ADR-0054) : ce qui attend une action, puis le reste. Supprimer se défait par « Annuler ».
export default function Notifications() {
  const [d, setD] = useState(null)
  const [erreur, setErreur] = useState('')
  const [nonLues, setNonLues] = useState(false)
  const [choisis, setChoisis] = useState(new Set())
  const [occupe, setOccupe] = useState(false)
  const [annulable, setAnnulable] = useState(null)
  const [cache, setCache] = useState(masque)
  const titre = useRef(null)
  const lire = useCallback(() => api('/notifications', { params: { limit: LIMITE } }).then((r) => {
    setD(r); setErreur('')
    const ids = new Set(r.items.map((n) => n.id))
    setChoisis((c) => new Set([...c].filter((x) => ids.has(x))))
  }).catch((e) => setErreur(e.message)), [])
  useEffect(() => {
    lire()
    window.addEventListener('keryx:notifications-recues', lire)
    return () => window.removeEventListener('keryx:notifications-recues', lire)
  }, [lire])

  const agir = async (faire) => {
    setOccupe(true)
    try { await faire(); await lire(); window.dispatchEvent(new Event('keryx:notifications')) } catch (e) { setErreur(e.message) } finally { setOccupe(false) }
  }
  const marquer = (ids, lu) => agir(async () => { await api('/notifications/read', { method: 'POST', json: { ids, lu } }); choisir(ids, false) })
  const supprimer = (corps) => agir(async () => {
    const r = await api('/notifications/delete', { method: 'POST', json: corps })
    setAnnulable(r.ids.length ? r.ids : null)
    titre.current?.focus()      // la ligne qui portait le bouton n'existe plus
  })
  const annuler = () => agir(async () => { await api('/notifications/restore', { method: 'POST', json: { ids: annulable } }); setAnnulable(null); titre.current?.focus() })
  const choisir = (ids, oui) => setChoisis((c) => { const s = new Set(c); ids.forEach((i) => (oui ? s.add(i) : s.delete(i))); return s })

  if (!d) return erreur ? <p className="error" role="alert">{erreur}</p> : <p className="loading">{tr('Chargement…')}</p>
  const vues = d.items.filter((n) => !nonLues || !n.read)
  const commun = { choisis, choisir, marquer, supprimer, occupe }
  return (
    <div className="notifs-page">
      <div className="row gap wrap notifs-tete">
        <h1 ref={titre} tabIndex={-1}>{tr('Notifications')}</h1>
        <div className="segmented" role="group" aria-label={tr('Afficher')}>
          <button type="button" aria-pressed={!nonLues} className={nonLues ? '' : 'on'} onClick={() => setNonLues(false)}>{tr('Toutes')}</button>
          <button type="button" aria-pressed={nonLues} className={nonLues ? 'on' : ''} onClick={() => setNonLues(true)}>{tr('Non lues ({n})', { n: d.unread })}</button>
        </div>
        <button type="button" disabled={occupe || d.total === d.unread} onClick={() => supprimer({ lues: true })}>{tr('Supprimer les lues')}</button>
      </div>
      {erreur && <p className="error" role="alert">{erreur}</p>}
      <div role="status">{annulable && <p className="notifs-annuler">{tr('{n} notification(s) supprimée(s).', { n: annulable.length })} <button type="button" className="link" disabled={occupe} onClick={annuler}>{tr('Annuler')}</button></p>}</div>
      {d.en_retard > cache && (
        <div className="banner warn row gap wrap">
          <strong className="grow">{tr('{n} de vos tickets ont dépassé leur échéance.', { n: d.en_retard })}</strong>
          <Link className="btn-link" to={`/tickets?assignee=me&overdue=1&status=${encodeURIComponent(OPEN_STATUSES)}`}>{tr('Voir ces tickets')}</Link>
          <button type="button" onClick={() => { try { sessionStorage.setItem(BANDEAU, String(d.en_retard)) } catch { /* stockage indisponible */ } setCache(d.en_retard); titre.current?.focus() }}>{tr('Masquer')}</button>
        </div>)}
      <Liste titre={tr('À faire')} aide={tr('attend une action de votre part')} items={vues.filter((n) => n.a_faire)} {...commun} />
      <Liste titre={tr('Pour info')} items={vues.filter((n) => !n.a_faire)} {...commun} />
      {d.total > d.items.length && <p className="muted small">{tr('Les {n} plus récentes sont affichées, sur {t}.', { n: d.items.length, t: d.total })}</p>}
    </div>)
}
