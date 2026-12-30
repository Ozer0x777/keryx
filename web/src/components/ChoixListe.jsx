import { useRef, useState } from 'react'
import { t as tr } from '../i18n.js'

// Liste qui agit dès le choix. À la souris, le choix est un geste volontaire : il agit aussitôt. Au clavier, une flèche
// sur une liste fermée change déjà la valeur : le choix attend alors Entrée ou « Valider » (Échap l'abandonne).
export default function ChoixListe({ value, onChoose, disabled, children, ...reste }) {
  const [attente, setAttente] = useState(null)
  const clavier = useRef(false)
  const valider = () => {
    const v = attente
    setAttente(null)
    if (v !== null && v !== value) onChoose(v)
  }
  return (
    <>
      <select {...reste} value={attente ?? value} disabled={disabled}
        onPointerDown={() => { clavier.current = false }}
        onBlur={() => { clavier.current = false }}
        onKeyDown={(e) => {
          if (attente !== null && e.key === 'Enter') { e.preventDefault(); valider() }
          else if (attente !== null && e.key === 'Escape') { e.stopPropagation(); setAttente(null) }
          else if (e.key !== 'Tab') clavier.current = true
        }}
        onChange={(e) => { if (clavier.current) setAttente(e.target.value); else { setAttente(null); onChoose(e.target.value) } }}>
        {children}
      </select>
      {attente !== null && attente !== value && <button type="button" className="small-btn" disabled={disabled} onClick={valider}>{tr('Valider')}</button>}
    </>
  )
}
