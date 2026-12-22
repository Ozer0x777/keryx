import { useCallback, useMemo, useState } from 'react'
import { utcClock } from '../dates.js'
import { ENVOI_IGNORE, unSeulEnvoi } from '../envoi.js'
import { t as tr } from '../i18n.js'

// Retour d'une action au plus près de son bouton : « Enregistré à 14:02 UTC » ou l'erreur (rouge, role=alert).
// La zone live de la page reste alimentée pour les lecteurs d'écran ; ce message-ci est celui que l'on voit.
export const savedAt = () => tr('Enregistré à {h}', { h: utcClock() })

//   const [status, track] = useActionStatus()
//   track(() => api(…))               → true (ou la valeur rendue) si réussi, false sinon ; l'état porte le message
//   <ActionStatus state={status} />   à côté du bouton
// Un seul envoi à la fois : pendant une action, un second appel de track (double clic) est ignoré et rend false.
// `busy` (4e valeur) sert à griser le bouton : disabled={busy} aria-busy={busy || undefined}.
export function useActionStatus() {
  const [state, setState] = useState(null)   // null | { ok: texte } | { error: texte }
  const [busy, setBusy] = useState(false)
  const envoyer = useMemo(() => unSeulEnvoi(setBusy), [])
  const track = useCallback(async (fn, okText) => {
    const r = await envoyer(async () => {
      setState(null)
      try {
        const out = await fn()
        setState({ ok: okText || savedAt() })
        return out ?? true
      } catch (e) {
        setState({ error: e.message })
        return false
      }
    })
    return r === ENVOI_IGNORE ? false : r
  }, [envoyer])
  return [state, track, setState, busy]
}

// `live` : à poser quand aucune zone live de page n'annonce déjà le succès (sinon il serait lu deux fois).
export function ActionStatus({ state, live = false }) {
  if (!state) return null
  if (state.error) return <p className="error action-status" role="alert">{state.error}</p>
  return <span className="action-status ok" role={live ? 'status' : undefined}>{state.ok}</span>
}
