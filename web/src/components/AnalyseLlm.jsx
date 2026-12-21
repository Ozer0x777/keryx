import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import { api } from '../api.js'
import { utcClock } from '../dates.js'
import { t as tr } from '../i18n.js'
import { formatUtc } from '../labels.js'
import { dureeS, enCours, libelleStatut, motifRelance, peutEvaluer, peutNoter, phraseDemande } from '../analyseLlm.js'
import { estOuvert, ordre } from '../fiche.js'
import { ActionStatus, useActionStatus } from './ActionStatus.jsx'
import { useConfirm } from './Confirm.jsx'
import Section from './Section.jsx'

// Analyse du ticket par le modèle de langage local (ADR-0039). Réservé à l'analyste et au manager (jamais pour le client
// ni l'Admin). `actifInstance` : indicateur `features.analyse_llm` de /me ; fonction coupée, le panneau n'apparaît que
// s'il reste un historique à consulter, et ses actions sont grisées. Le modèle propose un commentaire interne,
// l'analyste décide : rien ici ne modifie la gravité ni le statut du ticket. Les textes du modèle arrivent déjà
// assainis dans les commentaires ; ce panneau n'affiche que des libellés et des textes simples.
const POLL_MS = 5000

export default function AnalyseLlm({ t, enc, reload, actifInstance = true }) {
  const [data, setData] = useState(null)
  const [loadError, setLoadError] = useState('')
  const [status, track, , envoi] = useActionStatus()
  // Retour d'un avis : affiché dans la ligne de l'analyse évaluée, pas à côté de « Relancer l'analyse ».
  const [etatAvis, suivreAvis, , avisEnCours] = useActionStatus()
  const [avisId, setAvisId] = useState(null)
  const [ask, dialog] = useConfirm()
  const actives = useRef(false)
  const motifId = useId()

  // Relevés lancés de près (relevé périodique et relecture après un avis) : seule la réponse du dernier est appliquée.
  const lectures = useMemo(() => ordre(), [])
  const load = useCallback(async () => {
    const n = lectures.depart()
    try {
      const r = await api(`/tickets/${enc}/analyses`)
      if (lectures.aJour(n)) { setData(r); setLoadError('') }
    } catch (e) { if (lectures.aJour(n)) setLoadError(e.message) }
  }, [enc, lectures])
  useEffect(() => { load() }, [load])

  // Tant qu'une analyse est en file ou en cours, la fiche se met à jour seule ; à sa fin, le commentaire apparaît.
  const busy = enCours(data?.analyses)
  useEffect(() => {
    if (busy) { actives.current = true; const id = setTimeout(load, POLL_MS); return () => clearTimeout(id) }
    if (actives.current) { actives.current = false; reload() }
    return undefined
  }, [busy, data, load, reload])

  // Un relevé raté ne fait pas disparaître le panneau ni la saisie en cours : on réessaie seul toutes les 10 s.
  useEffect(() => {
    if (!loadError) return undefined
    const id = setTimeout(load, POLL_MS * 2)
    return () => clearTimeout(id)
  }, [loadError, load])

  if (loadError && !data) {
    if (!actifInstance) return null     // fonction coupée : pas de panneau d'erreur pour un historique qu'on ne peut pas lire
    return (
      <Section id="analyse-llm" title={tr('Analyse automatique')}>
        <p className="error" role="alert">{loadError} <button type="button" className="small-btn" onClick={load}>{tr('Réessayer')}</button></p>
      </Section>
    )
  }
  if (!data) return null
  if (!data.actif && data.analyses.length === 0) return null

  const relancer = () => track(async () => { await api(`/tickets/${enc}/analyses`, { method: 'POST' }); await load() },
    tr('Demandée à {h}', { h: utcClock() }))

  const ajouterLogs = async () => {
    const r = await ask({
      title: tr('Ajouter des logs au ticket {ref}', { ref: t.ref }),
      body: <p>{tr("Collez les logs utiles (période et équipement demandés par l'analyse). Ils seront lus par le modèle local à la prochaine analyse ; ils ne quittent pas Keryx. Pensez ensuite à relancer l'analyse.")}</p>,
      fields: [
        { name: 'nom', label: tr('Nom (fichier ou source)'), initial: 'logs', maxLength: 200 },
        { name: 'contenu', label: tr('Logs'), type: 'textarea', mono: true },
      ],
      confirm: tr('Ajouter les logs'),
      action: ({ nom, contenu }) => api(`/tickets/${enc}/logs`, { method: 'POST', json: { nom, contenu } }),
    })
    if (r) { await load(); await reload() }
  }

  // Ticket clos : le serveur refuse l'avis (409), les boutons restent affichés avec leur compte mais grisés.
  const ouvert = estOuvert(t.status)
  const evaluer = async (a, note) => {
    if (avisEnCours || !ouvert || !peutNoter(a, note)) return
    setAvisId(a.id)
    if (note > 0) {
      await suivreAvis(async () => { await api(`/analyses/${a.id}/evaluation`, { method: 'POST', json: { note: 1 } }); await load() },
        tr('Avis enregistré à {h}', { h: utcClock() }))
      return
    }
    const r = await ask({
      title: tr("Qu'est-ce qui ne va pas dans l'analyse n°{v} ?", { v: a.version }),
      body: <p>{tr("Votre explication sera publiée en commentaire interne : toute l'équipe SOC du client la verra, pas le client.")}</p>,
      fields: [{ name: 'commentaire', label: tr('Explication'), type: 'textarea', minLength: 5, maxLength: 5000 }],
      confirm: tr("Envoyer l'avis"),
      action: ({ commentaire }) => api(`/analyses/${a.id}/evaluation`, { method: 'POST', json: { note: -1, commentaire } }),
    })
    if (r) { suivreAvis(async () => {}, tr('Avis enregistré à {h}', { h: utcClock() })); await load(); await reload() }
  }

  const derniere = data.analyses[0]
  const motif = motifRelance(data, t.status)
  return (
    <Section id="analyse-llm" filled={data.analyses.length > 0} title={tr('Analyse automatique')}
      summary={derniere ? libelleStatut(derniere.statut) : null}>
      <p className="muted small">{tr("Brouillon produit par un modèle local, à valider par un analyste : il ne qualifie rien et ne modifie pas le ticket.")}</p>
      {loadError && <p className="error" role="alert">{tr('Mise à jour du panneau impossible : {e}', { e: loadError })} <button type="button" className="small-btn" onClick={load}>{tr('Réessayer')}</button></p>}
      {busy && <p className="muted" role="status">{tr("Analyse en cours : la fiche se met à jour toute seule.")}</p>}
      {derniere?.statut === 'attente_logs' && <p className="notice" role="status">{phraseDemande(derniere.demande_logs)}</p>}
      <div className="row gap">
        <button type="button" onClick={relancer} disabled={envoi || !!motif} aria-busy={envoi || undefined}
          aria-describedby={motif ? motifId : undefined}>{envoi ? tr('Envoi en cours…') : tr("Relancer l'analyse")}</button>
        {data.actif && !['faux_positif', 'cloture', 'retour_experience'].includes(t.status) &&
          <button type="button" onClick={ajouterLogs}>{tr('Ajouter des logs')}</button>}
        <ActionStatus state={status} />
      </div>
      {motif && <p className="field-hint" id={motifId}>{motif}</p>}
      {data.analyses.length === 0 && <p className="muted">{tr("Aucune analyse pour ce ticket.")}</p>}
      <ul className="analyses-llm">
        {data.analyses.map((a) => (
          <li key={a.id}>
            <div className="row gap between">
              <span><strong>{tr('Analyse n°{v}', { v: a.version })}</strong> · {libelleStatut(a.statut)}
                {a.modele ? ` · ${a.modele}` : ''}{a.duree_ms != null ? ` · ${dureeS(a.duree_ms)}` : ''} · {formatUtc(a.created_at)}</span>
              {peutEvaluer(a) && (
                <span className="row gap" role="group" aria-label={tr("Votre avis sur l'analyse n°{v}", { v: a.version })}>
                  {/* Avis déjà donné : le bouton reste marqué mais ne renvoie rien (un second avis défavorable publierait
                      un nouveau commentaire interne) ; l'avis contraire reste possible. */}
                  <button type="button" aria-pressed={a.ma_note === 1} className={a.ma_note === 1 ? 'primary' : undefined}
                    disabled={avisEnCours || !ouvert || !peutNoter(a, 1)} title={!ouvert ? tr("Ticket clos : l'avis ne peut plus être donné.") : a.ma_note === 1 ? tr('Votre avis est déjà enregistré.') : undefined}
                    onClick={() => evaluer(a, 1)}>{tr('Utile')} ({a.pouces.haut})</button>
                  <button type="button" aria-pressed={a.ma_note === -1} className={a.ma_note === -1 ? 'danger-solid' : undefined}
                    disabled={avisEnCours || !ouvert || !peutNoter(a, -1)} title={!ouvert ? tr("Ticket clos : l'avis ne peut plus être donné.") : a.ma_note === -1 ? tr('Votre avis est déjà enregistré.') : undefined}
                    onClick={() => evaluer(a, -1)}>{tr('À corriger')} ({a.pouces.bas})</button>
                </span>
              )}
            </div>
            {avisId === a.id && etatAvis && <div className="row end"><ActionStatus state={etatAvis} live /></div>}
            {a.erreur && <p className="error small">{a.erreur}</p>}
          </li>
        ))}
      </ul>
      {data.logs.length > 0 && (
        <>
          <h3>{tr('Logs ajoutés')}</h3>
          <ul className="small">
            {data.logs.map((l) => <li key={l.id}>{l.nom} · {l.octets} {tr('octets')} · {l.auteur} · {formatUtc(l.created_at)}</li>)}
          </ul>
        </>
      )}
      {dialog}
    </Section>
  )
}
