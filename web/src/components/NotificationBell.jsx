import { useCallback, useEffect, useRef, useState } from 'react'
import { NavLink } from 'react-router-dom'
import { api } from '../api.js'
import { refsAvecReponse } from '../fiche.js'
import { t } from '../i18n.js'

// Entrée « Notifications » du menu : ouvre la page (ADR-0054) et montre le nombre de non lues, relevé toutes les 60 s.
export default function NotificationBell() {
  const [unread, setUnread] = useState(0)

  // Quand le nombre de non lues augmente, la page Notifications se relit, et les tickets qui ont reçu une réponse sont
  // annoncés à la page ouverte (événement « keryx:reponse ») : la fiche se relit sans toucher aux saisies en cours.
  const dernier = useRef(null)
  const relever = useCallback((annoncer) => api('/notifications/count').then(async (r) => {
    setUnread(r.unread)
    const avant = dernier.current
    dernier.current = r.unread
    if (!annoncer || avant === null || r.unread <= avant) return
    window.dispatchEvent(new Event('keryx:notifications-recues'))
    const refs = refsAvecReponse((await api('/notifications')).items, r.unread - avant)
    if (refs.length) window.dispatchEvent(new CustomEvent('keryx:reponse', { detail: { refs } }))
  }).catch(() => {}), [])
  useEffect(() => {
    relever(true)
    const minuterie = setInterval(() => relever(true), 60000)
    // Action faite sur la page : le nombre suit, sans rien annoncer (une notification remise non lue n'est pas neuve).
    const suivre = () => relever(false)
    window.addEventListener('keryx:notifications', suivre)
    return () => { clearInterval(minuterie); window.removeEventListener('keryx:notifications', suivre) }
  }, [relever])

  return (
    <NavLink to="/notifications" className={({ isActive }) => `nav-link bell${isActive ? ' active' : ''}`}>
      {t('Notifications')}{unread > 0 && <span className="bell-count" role="img" aria-label={t('{n} non lue(s)', { n: unread })}>{unread}</span>}
    </NavLink>
  )
}
