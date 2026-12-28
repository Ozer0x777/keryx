import { useEffect, useRef, useState } from 'react'

// Bouton qui ouvre un panneau (choix, cases, petit formulaire). Se ferme avec Échap (le focus revient au bouton), au clic
// ou au focus en dehors. `children` reçoit la fonction de fermeture.
export default function Menu({ label, nom, className = '', aligne = 'gauche', children }) {
  const [ouvert, setOuvert] = useState(false)
  const racine = useRef(null)
  const bouton = useRef(null)
  useEffect(() => {
    if (!ouvert) return undefined
    const dehors = (e) => { if (!racine.current?.contains(e.target)) setOuvert(false) }
    const touche = (e) => { if (e.key === 'Escape') { setOuvert(false); bouton.current?.focus() } }
    document.addEventListener('pointerdown', dehors)
    document.addEventListener('focusin', dehors)
    document.addEventListener('keydown', touche)
    return () => {
      document.removeEventListener('pointerdown', dehors)
      document.removeEventListener('focusin', dehors)
      document.removeEventListener('keydown', touche)
    }
  }, [ouvert])
  return (
    <div className="deroulant" ref={racine}>
      <button type="button" ref={bouton} className={className} aria-expanded={ouvert} aria-label={nom} onClick={() => setOuvert((v) => !v)}>{label}</button>
      {ouvert && <div className={`deroulant-panneau ${aligne}`} role="group" aria-label={nom}>{children(() => setOuvert(false))}</div>}
    </div>
  )
}
