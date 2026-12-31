import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { t as tr } from '../i18n.js'
import { formatUtc } from '../labels.js'

// Rafale de tickets (ADR-0048, 16.1) : plus de 20 tickets d'une même règle chez un client en 10 minutes. Une ligne par
// rafale de la dernière heure, avec la file filtrée. Vérifié à l'ouverture puis chaque minute.
export default function RafaleBanner() {
  const [items, setItems] = useState([])
  const [limites, setLimites] = useState([])
  const [aAttribuer, setAAttribuer] = useState({ nombre: 0, graves: 0 })
  useEffect(() => {
    let stop = false
    const load = () => api('/rafales').then((r) => { if (!stop) { setItems(r.items); setLimites(r.limites); setAAttribuer(r.a_attribuer) } }).catch(() => {})
    load()
    const id = setInterval(load, 60000)
    return () => { stop = true; clearInterval(id) }
  }, [])
  return (<>
    {aAttribuer.nombre > 0 && (
      <div className="banner warn" role="status" data-testid="a-attribuer">
        <strong>{tr('{n} alerte(s) sans client reconnu', { n: aAttribuer.nombre })}</strong>{aAttribuer.graves > 0 && `, ${tr('dont {n} High ou Critical', { n: aAttribuer.graves })}`}.{' '}
        <Link to="/a-attribuer">{tr('Les attribuer')}</Link>
      </div>)}
    {limites.length > 0 && (
      <div className="banner warn" role="status" data-testid="limites">
        <strong>{tr('Débit d’alertes limité :')}</strong>{' '}
        {limites.map((x) => tr(x.instance ? '{c}, depuis le {d} (plus de {n} alertes par minute, tous clients confondus)' : '{c}, depuis le {d} (plus de {n} alertes par minute)', { c: x.name, d: formatUtc(x.depuis), n: x.limite })).join(' · ')}.{' '}
        {tr('Une partie des alertes est refusée. Chercher la rule bruyante ou demander à l’Admin de relever la limite.')}
      </div>)}
    {items.length > 0 && (
    <div className="banner warn" role="status" data-testid="rafales">
      <strong>{tr('Burst de tickets :')}</strong>{' '}
      {items.slice(0, 3).map((x, i) => <span key={x.client + x.rule_id}>{i > 0 && ' · '}
        {tr('{c}, rule {r}, {n} tickets', { c: x.name, r: x.rule_id, n: x.tickets })}{' '}
        <Link to={`/tickets?client=${encodeURIComponent(x.client)}&regle=${encodeURIComponent(x.rule_id)}`}
          aria-label={tr('Voir les tickets de la rule {r} chez {c}', { r: x.rule_id, c: x.name })}>{tr('Voir')}</Link></span>)}
      {items.length > 3 && ` · ${tr('et {n} autre(s)', { n: items.length - 3 })}`}
    </div>)}
  </>)
}
