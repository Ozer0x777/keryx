import { Link } from 'react-router-dom'
import { t as tr } from '../i18n.js'

// Liste ou Kanban : deux vues des mêmes tickets. Les filtres connus des deux passent de l'une à l'autre.
export default function VueTickets({ kanban = false, filtres }) {
  const p = new URLSearchParams()
  for (const k of ['q', 'client', 'severity']) if (filtres[k]) p.set(k, filtres[k])
  if (filtres.assignee === 'me') p.set('assignee', 'me')
  const vers = (base) => `${base}${p.size ? `?${p}` : ''}`
  return (
    <div className="segmented" role="group" aria-label={tr('Type de vue')}>
      <Link to={vers('/tickets')} className={kanban ? '' : 'on'} aria-current={kanban ? undefined : 'page'}>{tr('Liste')}</Link>
      <Link to={vers('/kanban')} className={kanban ? 'on' : ''} aria-current={kanban ? 'page' : undefined}>{tr('Kanban')}</Link>
    </div>)
}
