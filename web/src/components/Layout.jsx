import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from '../App.jsx'
import { t } from '../i18n.js'
import { ROLES } from '../labels.js'
import NotificationBell from './NotificationBell.jsx'
import ChaineBanner from './ChaineBanner.jsx'
import RafaleBanner from './RafaleBanner.jsx'
import Logo from './Logo.jsx'
import Palette from './Palette.jsx'

// Titre de page propre à chaque écran (RGAA 8.5) : « Écran - Keryx ».
const TITLES = [
  [/^\/tickets\/[^/]+\/rapport-analyse/, "Rapport d'analyse"], [/^\/tickets\/[^/]+\/point-situation/, 'Point de situation'], [/^\/tickets\/[^/]+\/rapport/, "Rapport d'incident"], [/^\/tickets\/[^/]+/, 'Ticket'], [/^\/tickets/, 'Tickets'], [/^\/notifications/, 'Notifications'], [/^\/kanban/, 'Kanban'], [/^\/endpoints/, 'Endpoints'], [/^\/regles\/reglages\/nouveau/, 'Proposer un tuning'], [/^\/regles\/reglages\/[^/]+/, 'Tuning'], [/^\/regles\/reglages/, 'Tunings des rules'], [/^\/regles\/fichier/, 'Fichier de rules Wazuh'], [/^\/regles\/bulletin/, 'Bulletin d’état des rules'], [/^\/regles/, 'Rules de détection'],
  [/^\/accueil/, 'Accueil'], [/^\/pilotage/, 'Pilotage'], [/^\/rapports/, 'Rapports'], [/^\/politique/, 'Politique des clients'], [/^\/a-attribuer/, 'Alertes à attribuer'], [/^\/contexte/, 'Contexte client'], [/^\/mitre/, 'Table MITRE'], [/^\/audit/, "Audit log"], [/^\/profil/, 'Mon profil'],
  [/^\/admin\/comptes/, 'Comptes'], [/^\/admin\/clients/, 'Clients'], [/^\/admin\/cles/, "Clés d'API"], [/^\/admin\/astreinte/, "Canaux on-call"], [/^\/admin\/mitre/, 'MITRE'],
  [/^\/admin\/revue/, 'Revue des comptes'], [/^\/admin\/audit/, "Audit log"], [/^\/admin\/systeme/, 'État du système'], [/^\/admin/, 'Administration'],
]

export default function Layout() {
  const { pathname } = useLocation()
  // Téléphone : la navigation est repliée derrière un bouton « Menu » et se referme à chaque changement de page.
  const [menuOpen, setMenuOpen] = useState(false)
  useEffect(() => { setMenuOpen(false) }, [pathname])
  useEffect(() => {
    const hit = TITLES.find(([re]) => re.test(pathname))
    document.title = hit ? `${t(hit[1])} - Keryx` : 'Keryx'
  }, [pathname])
  const { me, logout } = useAuth()
  const initials = me.display_name.split(/\s+/).map((p) => p[0]).join('').slice(0, 2).toUpperCase()
  const links = me.role === 'admin'
    ? [['/admin', t('Administration')]]
    : me.role === 'client'
      ? [['/accueil', t('Accueil')], ['/tickets', t('Mes incidents')], ['/endpoints', t('Mes endpoints')], ['/rapports', t('Rapports')]]
      // Le manager pilote : le Pilotage est en tête de son menu ; l'analyste garde sa file de tickets en premier.
      : [...(me.role === 'manager' ? [['/pilotage', t('Pilotage')]] : []), ['/tickets', t('Tickets')], ['/endpoints', t('Endpoints')], ['/regles', t('Rules')], ...(me.role === 'manager' ? [] : [['/pilotage', t('Pilotage')]]), ['/rapports', t('Rapports')], ...(me.role === 'manager' ? [['/politique', t('Politique des clients')], ['/mitre', t('Table MITRE')], ['/audit', t("Audit log")]] : [])]
  return (
    <div className="shell">
      <a className="skip" href="#contenu">{t('Aller au contenu')}</a>
      <nav className={`sidebar${menuOpen ? ' menu-open' : ''}`} aria-label={t('Navigation principale')}>
        <div className="brand"><Logo height={28} /></div>
        {me.role !== 'admin' && <NotificationBell />}
        <button type="button" className="menu-toggle" aria-expanded={menuOpen} aria-controls="nav-body" onClick={() => setMenuOpen(!menuOpen)}>
          {menuOpen ? t('Fermer') : t('Menu')}
        </button>
        <div className="nav-body" id="nav-body">
          <div className="nav-section">{{ client: t('Portail client'), admin: t('Administration') }[me.role] || t('Détection')}</div>
          {links.map(([to, label]) => (
            <NavLink key={to} to={to} className={({ isActive }) => `nav-link${isActive || (to === '/tickets' && pathname === '/kanban') ? ' active' : ''}`}>{label}</NavLink>
          ))}
          <NavLink to="/profil" className={({ isActive }) => `nav-link nav-profile${isActive ? ' active' : ''}`}>{t('Mon profil')}</NavLink>
          <div className="sidebar-user">
            <span className="avatar" aria-hidden="true">{initials}</span>
            <span className="who">
              <span className="name">{me.display_name}</span>
              <span className="role">{ROLES[me.role]} · {me.sso ? t('Session SSO') : t('2FA active')}</span>
            </span>
          </div>
          <button type="button" className="nav-logout" onClick={logout}>{t('Se déconnecter')}</button>
        </div>
      </nav>
      <main className="content" id="contenu" tabIndex={-1}>
        {(me.role === 'analyst' || me.role === 'manager') && <><ChaineBanner /><RafaleBanner /><Palette /></>}
        <Outlet />
      </main>
    </div>
  )
}
