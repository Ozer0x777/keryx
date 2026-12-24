import { t as tr } from '../i18n.js'
import { useEffect, useRef, useState } from 'react'
import { NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../App.jsx'
import { CONTROLE_EN_RETARD, CONTROLE_ROMPU } from '../controleAudit.js'
import { EXPORT_EN_ECHEC, EXPORT_EN_RETARD } from '../exportAudit.js'
import Audit from './admin/Audit.jsx'
import Canaux from './admin/Canaux.jsx'
import Clients from './admin/Clients.jsx'
import Keys from './admin/Keys.jsx'
import Mitre from './admin/Mitre.jsx'
import Portails from './admin/Portails.jsx'
import Review from './admin/Review.jsx'
import System from './admin/System.jsx'
import Users from './admin/Users.jsx'

const TABS = [['comptes', tr('Comptes')], ['clients', tr('Clients')], ['portails', tr('Portails')], ['cles', tr("Clés d'API")], ['astreinte', tr("Canaux d'astreinte")], ['mitre', tr('MITRE')],
  ['revue', tr('Revue des comptes')], ['audit', tr("Journal d'audit")], ['systeme', tr('État du système')]]

export default function Admin() {
  // Onglet actif ramené en vue quand la ligne d'onglets défile (téléphone).
  const tabsRef = useRef(null)
  const { pathname } = useLocation()
  useEffect(() => { tabsRef.current?.querySelector('.tab.on')?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' }) }, [pathname])
  const { me } = useAuth()
  const [sys, setSys] = useState(null)
  useEffect(() => { if (me.role === 'admin') api('/admin/system').then(setSys).catch(() => {}) }, [me.role])
  if (me.role !== 'admin') return <p className="error">{tr("Réservé au rôle Admin.")}</p>
  const alerts = sys ? [
    sys.clamav === 'injoignable' || sys.clamav === 'réponse inattendue' ? tr("L'antivirus ClamAV est indisponible : les pièces déposées ne sont pas analysées.") : null,
    sys.notifications_failed_24h > 0 ? tr('{n} notification(s) par courriel en échec ces 24 dernières heures.', { n: sys.notifications_failed_24h }) : null,
    sys.notifications_en_souffrance > 0 ? tr("{n} notification(s) en attente d'envoi depuis plus de 10 minutes : la tâche de relance ou la synchronisation des portails est peut-être arrêtée.", { n: sys.notifications_en_souffrance }) : null,
    sys.silent_sources > 0 ? tr('{n} source(s) Wazuh muette(s) depuis plus de 24 h.', { n: sys.silent_sources }) : null,
    sys.secours_a_essayer?.length > 0 ? tr('Moyen secondaire de notification à essayer (six mois au plus, PDIS IV.2.3.b) : {c}.', { c: sys.secours_a_essayer.join(', ') }) : null,
    sys.battements_manquants?.length > 0 ? tr('Battement de cœur manquant : la chaîne Wazuh vers Keryx est peut-être coupée pour {c}.', { c: sys.battements_manquants.join(', ') }) : null,
    sys.audit_controle?.etat === CONTROLE_ROMPU ? tr("JOURNAL D'AUDIT ROMPU à l'entrée {seq} : la vérification automatique a trouvé une entrée modifiée, manquante ou un point de contrôle qui ne correspond plus. Prévenir le RSSI (voir État du système).", { seq: sys.audit_controle.seq_defaut }) : null,
    sys.audit_controle?.etat === CONTROLE_EN_RETARD ? tr("Le contrôle automatique du journal d'audit n'a pas eu lieu à l'échéance : la tâche est peut-être arrêtée (voir État du système).") : null,
    sys.audit_controle?.portails_rompus?.length > 0 ? tr("Journal d'audit d'un portail rompu : {c} (voir Portails).", { c: sys.audit_controle.portails_rompus.map((p) => p.client).join(', ') }) : null,
    sys.audit_controle?.portails_revenus?.some((p) => p.a_examiner) ? tr('Portail revenu en arrière plusieurs fois en moins d’une heure, tous ses comptes sont à réactiver, à examiner : {c} (voir Portails).', { c: sys.audit_controle.portails_revenus.filter((p) => p.a_examiner).map((p) => p.client).join(', ') }) : null,
    sys.audit_controle?.portails_revenus?.some((p) => !p.a_examiner && p.comptes > 0) ? tr('Comptes clients à réactiver après le retour en arrière ou la réinitialisation d’un portail : {c} (voir Portails).', { c: sys.audit_controle.portails_revenus.filter((p) => !p.a_examiner && p.comptes > 0).map((p) => p.client).join(', ') }) : null,
    sys.syslog === EXPORT_EN_ECHEC ? tr("L'export syslog du journal d'audit est en échec : la copie externe du journal n'est plus alimentée (voir État du système).") : null,
    sys.syslog === EXPORT_EN_RETARD ? tr("L'export syslog du journal d'audit est en retard : {n} entrée(s) attendent leur envoi (voir État du système).", { n: sys.audit_export?.retard ?? 0 }) : null,
    sys.storage?.includes('injoignable') ? tr('Le stockage objet des pièces est injoignable.') : null,
    sys.disk_free_mb != null && sys.disk_free_mb < 500 ? tr('Espace disque faible pour les pièces : {n} Mo libres.', { n: sys.disk_free_mb }) : null,
  ].filter(Boolean) : []
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{tr("Administration")}</h1>
          <p className="muted">{tr("Le rôle Admin n'a pas accès au contenu des tickets (séparation administrateur / opérateur, PDIS IV.3.9).")}</p>
        </div>
      </header>
      {alerts.length > 0 && <div className="banner warn" role="alert"><strong>{tr("À traiter :")}</strong><ul>{alerts.map((a) => <li key={a}>{a}</li>)}</ul></div>}
      <nav className="tabs" ref={tabsRef} aria-label={tr("Sections d'administration")}>
        {TABS.map(([to, label]) => <NavLink key={to} to={`/admin/${to}`} className={({ isActive }) => `tab${isActive ? ' on' : ''}`}>{label}</NavLink>)}
      </nav>
      <Routes>
        <Route path="comptes" element={<Users />} />
        <Route path="clients" element={<Clients />} />
        <Route path="portails" element={<Portails />} />
        <Route path="cles" element={<Keys />} />
        <Route path="astreinte" element={<Canaux />} />
        <Route path="mitre" element={<Mitre />} />
        <Route path="revue" element={<Review />} />
        <Route path="audit" element={<Audit />} />
        <Route path="systeme" element={<System />} />
        <Route path="*" element={<Navigate to="comptes" replace />} />
      </Routes>
    </>
  )
}
