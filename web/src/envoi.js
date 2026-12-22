// Un seul envoi à la fois : tant qu'une action est en cours, un second déclenchement (double clic, Entrée répétée)
// est ignoré au lieu de partir vers le serveur. `onChange(enCours)` suit l'état pour griser le bouton.
export const ENVOI_IGNORE = Symbol('envoi ignoré')

export function unSeulEnvoi(onChange) {
  let enCours = false
  const envoyer = async (fn) => {
    if (enCours) return ENVOI_IGNORE
    enCours = true
    onChange?.(true)
    try { return await fn() } finally { enCours = false; onChange?.(false) }
  }
  envoyer.enCours = () => enCours
  return envoyer
}
