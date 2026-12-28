import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { t as tr } from '../i18n.js'
import Markdown from './Markdown.jsx'
import Section from './Section.jsx'

// Contexte du client sur la fiche ticket (ADR-0053) : consignes, périmètre, contacts. Interne au SOC.
export default function ContexteClient({ client }) {
  const [c, setC] = useState(null)
  const [erreur, setErreur] = useState('')
  const page = `/contexte/${encodeURIComponent(client)}`
  useEffect(() => {
    let actuel = true
    api(`/contexte/${encodeURIComponent(client)}`).then((r) => actuel && setC(r)).catch((e) => actuel && setErreur(e.message))
    return () => { actuel = false }
  }, [client])
  return (
    <Section id="contexte-client" title={tr('Contexte client')} fixe tools={<Link to={page}>{c && !c.markdown ? tr('Écrire') : tr('Modifier')}</Link>}>
      {erreur && <p className="error" role="alert">{erreur}</p>}
      {!c && !erreur && <p className="muted small">{tr('Chargement…')}</p>}
      {c && (c.markdown
        ? <div className="contexte-texte" tabIndex={0} role="region" aria-label={tr('Texte du contexte client')}><Markdown texte={c.markdown} /></div>
        : <p className="muted small">{tr('Rien pour ce client. Consignes, périmètre, contacts : ce qui est écrit ici est montré sur tous ses tickets.')}</p>)}
      <p className="muted small contexte-pied">{tr('Interne au SOC')}{c?.version > 0 && <> · <Link to={`${page}#historique`}>{tr('historique')}</Link></>}</p>
    </Section>
  )
}
