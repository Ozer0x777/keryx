import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { refsAvecReponse } from '../fiche.js'
import { t, t as tr } from '../i18n.js'
import { formatUtc } from '../labels.js'

const KINDS = { get assignation() { return t('Ticket affecté') }, get mention() { return t('Vous avez été mentionné') }, get echeance() { return t('Échéance dépassée') }, get reponse_client() { return t('Réponse du client') },
  get decision_attendue() { return t('Décision attendue de votre part') }, get reponse_soc() { return t('Réponse du SOC') }, get incident_resolu() { return t('Incident résolu') } }

// Cloche : nombre de notifications non lues (relevé toutes les 60 s) et liste. Référence et nature seulement.
export default function NotificationBell() {
  const [unread, setUnread] = useState(0)
  const [open, setOpen] = useState(false)
  const [items, setItems] = useState([])
  const ref = useRef(null)
  const navigate = useNavigate()

  // Quand le nombre de non lues augmente, les tickets qui ont reçu une réponse sont annoncés à la page ouverte
  // (événement « keryx:reponse ») : la fiche concernée se relit sans toucher aux saisies en cours.
  const dernier = useRef(null)
  const count = useCallback(() => api('/notifications/count').then(async (r) => {
    setUnread(r.unread)
    const avant = dernier.current
    dernier.current = r.unread
    if (avant === null || r.unread <= avant) return
    const refs = refsAvecReponse((await api('/notifications')).items, r.unread - avant)
    if (refs.length) window.dispatchEvent(new CustomEvent('keryx:reponse', { detail: { refs } }))
  }).catch(() => {}), [])
  useEffect(() => { count(); const t = setInterval(count, 60000); return () => clearInterval(t) }, [count])
  useEffect(() => {
    if (!open) return undefined
    const onDoc = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false) }
    const onKey = (e) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', onDoc); document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('mousedown', onDoc); document.removeEventListener('keydown', onKey) }
  }, [open])

  const toggle = async () => {
    if (!open) {
      try {
        const r = await api('/notifications'); setItems(r.items); setUnread(r.unread)
        // Une baisse vue ici devient la référence ; une hausse reste à annoncer par le prochain relevé.
        if (dernier.current !== null && r.unread < dernier.current) dernier.current = r.unread
      } catch { /* silencieux */ }
    }
    setOpen(!open)
  }
  const go = async (n) => {
    try { await api('/notifications/read', { method: 'POST', json: { ids: [n.id] } }) } catch { /* silencieux */ }
    setOpen(false); count(); navigate(`/tickets/${encodeURIComponent(n.ref)}`)
  }
  // Tout lu : la référence repart de zéro, sinon la prochaine réponse ne serait pas vue comme une hausse.
  const readAll = async () => { try { await api('/notifications/read', { method: 'POST' }); setItems(items.map((n) => ({ ...n, read: true }))); setUnread(0); dernier.current = 0 } catch { /* silencieux */ } }

  return (
    <div className="bell" ref={ref}>
      <button type="button" className="nav-link bell-btn" aria-expanded={open} aria-haspopup="true" onClick={toggle}>
        {t('Notifications')}{unread > 0 && <span className="bell-count" role="img" aria-label={tr('{n} non lue(s)', { n: unread })}>{unread}</span>}
      </button>
      {open && (
        <div className="bell-panel card" role="region" aria-label={tr("Notifications")}>
          <div className="row between"><strong>{t('Notifications')}</strong>{unread > 0 && <button type="button" className="link" onClick={readAll}>{t('Tout marquer comme lu')}</button>}</div>
          {items.length === 0 && <p className="muted small">{t('Aucune notification.')}</p>}
          <ul>
            {items.map((n) => (
              <li key={n.id} className={n.read ? '' : 'unread'}>
                <button type="button" onClick={() => go(n)}>
                  <span className="strong">{KINDS[n.kind] || n.kind}</span> · <span className="mono">{n.ref}</span>
                  <span className="muted small">{n.actor ? ` · ${n.actor}` : ''} · {formatUtc(n.ts)}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
