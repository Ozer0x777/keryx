import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import ReglageForm from '../components/ReglageForm.jsx'
import { t as tr } from '../i18n.js'

// Proposer un réglage sur une règle d'un client (ADR-0040), depuis le catalogue des règles.
export default function ReglageNouveau() {
  const [qs] = useSearchParams()
  const client = qs.get('client') || ''
  const regle = qs.get('regle') || ''
  const navigate = useNavigate()
  const [d, setD] = useState(null)
  const [erreur, setErreur] = useState('')
  useEffect(() => {
    if (!client || !regle) { setErreur(tr('Choisissez une règle dans le catalogue.')); return }
    api(`/regles/${encodeURIComponent(client)}/${encodeURIComponent(regle)}`).then(setD).catch((e) => setErreur(e.message))
  }, [client, regle])
  if (erreur) return <><p className="error" role="alert">{erreur}</p><Link to="/regles">{tr('Catalogue des règles')}</Link></>
  if (!d) return <p className="muted">{tr('Chargement…')}</p>
  const creer = (v) => api('/reglages', { method: 'POST', json: { client, rule_id: regle, ...v } })
    .then((r) => navigate(`/regles/reglages/${encodeURIComponent(r.ref)}`))
  return (
    <>
      <header className="page-head">
        <div>
          <p className="muted small"><Link to="/regles">{tr('Règles de détection')}</Link> · <span className="mono">{client}</span></p>
          <h1>{tr('Proposer un réglage')}</h1>
          <p className="muted"><span className="mono">{regle}</span> · {d.description} · {tr('{p} de faux positifs sur {j} jours', { p: d.taux_fp == null ? '—' : `${d.taux_fp} %`, j: d.fenetre_jours })}</p>
        </div>
      </header>
      <section className="card section">
        <ReglageForm agentsConnus={d.agents.map((a) => a.agent).filter(Boolean)} preuvesPossibles={d.tickets_recents}
          submitLabel={tr('Créer le réglage')} onSubmit={creer} />
      </section>
    </>
  )
}
