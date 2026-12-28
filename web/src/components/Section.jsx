import { createContext, useContext, useEffect, useRef, useState } from 'react'

// Panneaux repliables de la fiche ticket (<details> natif). Chaque panneau a un identifiant ; ceux qui sont ouverts
// d'entrée dépendent de la phase du ticket (au statut Nouveau : l'alerte, la qualification et l'affectation ; le reste
// est replié). L'utilisateur plie et déplie ensuite à sa guise : son choix tient tant que le statut ne change pas.
// Un panneau replié garde son contenu monté : une saisie en cours n'est pas perdue.
export const OPEN_BY_STATUS = {
  nouveau: ['description', 'alerte', 'qualification', 'affectation'],
  en_evaluation: ['description', 'alerte', 'preuves', 'suivi-client', 'commentaires', 'qualification', 'mitre', 'affectation'],
  en_reponse: ['description', 'preuves', 'actions', 'suivi-client', 'mesures', 'commentaires', 'qualification', 'mitre', 'isi', 'affectation', 'liens'],
  cloture: ['synthese', 'commentaires', 'isi', 'details'],
  faux_positif: ['description', 'commentaires', 'qualification', 'details'],
  retour_experience: ['synthese', 'actions', 'commentaires', 'details'],
}
// Portail client : peu de panneaux, l'essentiel est ouvert.
export const OPEN_FOR_CLIENT = ['description', 'suivi-client', 'mesures', 'preuves', 'commentaires']

export const PhaseContext = createContext({ status: '', open: null })

// `summary` : ce qu'il faut savoir du panneau sans l'ouvrir (compteur, verdict, assigné…), affiché après le titre.
// `tools` : boutons du panneau ; ils sont dans le corps, pas dans <summary> (un bouton dans un bouton de pliage ne
// serait ni cliquable proprement ni annoncé correctement).
// `onToggle(ouvert)` : prévient le panneau qu'il vient d'être déplié ou replié (chargement à la première ouverture).
// `filled` (panneaux de contenu : registres, commentaires, liens…) : ouvert s'il a du contenu, replié s'il est vide,
// quelle que soit la phase ; s'il se remplit pendant qu'on regarde la fiche, il s'ouvre. Absent : règle de la phase.
// `fixe` : panneau toujours ouvert, titre et boutons sur une ligne (vue générale de la fiche, ADR-0051) ;
// `titreMasque` : le contenu porte ses propres titres.
export default function Section({ id, title, summary, tools, children, className = '', onToggle, filled, fixe, titreMasque }) {
  const { status, open: openIds } = useContext(PhaseContext)
  const byDefault = filled !== undefined ? Boolean(filled) : (openIds ? openIds.includes(id) : true)
  const [open, setOpen] = useState(byDefault)
  const phase = useRef(status)
  const wasFilled = useRef(Boolean(filled))
  useEffect(() => {
    if (phase.current !== status) { phase.current = status; setOpen(byDefault) }
  }, [status, byDefault])
  useEffect(() => {
    if (filled && !wasFilled.current) setOpen(true)
    wasFilled.current = Boolean(filled)
  }, [filled])
  if (fixe) {
    return (
      <section className={`card section ${className}`.trim()} aria-label={title} data-section={id}>
        {!titreMasque && <header className="section-head"><h2>{title}</h2>{summary}{tools && <div className="section-liens">{tools}</div>}</header>}
        {children}
      </section>
    )
  }
  return (
    // `data-section` : identifiant stable du panneau, indépendant de la langue (le titre, lui, est traduit).
    <section className={`card section fold ${className}`.trim()} aria-label={title} data-section={id}>
      <details open={open} onToggle={(e) => { setOpen(e.currentTarget.open); onToggle?.(e.currentTarget.open) }}>
        <summary><h2>{title}</h2>{summary && <span className="fold-summary">{summary}</span>}</summary>
        <div className="section-body">
          {tools && <div className="section-tools">{tools}</div>}
          {children}
        </div>
      </details>
    </section>
  )
}
