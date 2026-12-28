import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { t as tr } from '../i18n.js'

// Rafale de tickets (ADR-0048, 16.1) : plus de 20 tickets d'une même règle chez un client en 10 minutes. Une ligne par
// rafale de la dernière heure, avec la file filtrée. Vérifié à l'ouverture puis chaque minute.
export default function RafaleBanner() {
  const [items, setItems] = useState([])
  useEffect(() => {
    let stop = false
    const load = () => api('/rafales').then((r) => { if (!stop) setItems(r.items) }).catch(() => {})
    load()
    const id = setInterval(load, 60000)
    return () => { stop = true; clearInterval(id) }
  }, [])
  if (items.length === 0) return null
  return (
    <div className="banner warn" role="status" data-testid="rafales">
      <strong>{tr('Rafale de tickets :')}</strong>{' '}
      {items.slice(0, 3).map((x, i) => <span key={x.client + x.rule_id}>{i > 0 && ' · '}
        {tr('{c}, règle {r}, {n} tickets', { c: x.name, r: x.rule_id, n: x.tickets })}{' '}
        <Link to={`/tickets?client=${encodeURIComponent(x.client)}&regle=${encodeURIComponent(x.rule_id)}`}
          aria-label={tr('Voir les tickets de la règle {r} chez {c}', { r: x.rule_id, c: x.name })}>{tr('Voir')}</Link></span>)}
      {items.length > 3 && ` · ${tr('et {n} autre(s)', { n: items.length - 3 })}`}
    </div>
  )
}
