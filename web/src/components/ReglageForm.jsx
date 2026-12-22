import { useState } from 'react'
import { t as tr } from '../i18n.js'
import { APPLICATIONS, MOTIF_MIN, NIVEAUX, ORIGINES, TYPES } from '../reglages.jsx'

// Formulaire d'un réglage (création, modification d'un réglage « à examiner ») : conditions typées, contrôlées aussi
// par le serveur. `agentsConnus` : agents vus sur la règle (cases à cocher) ; `preuvesPossibles` : tickets proposés
// comme preuves à la création (les faux positifs sont cochés d'avance).
export default function ReglageForm({ initial = {}, agentsConnus = [], preuvesPossibles = null, submitLabel, onSubmit, busy }) {
  const d = initial.definition || {}
  const [type, setType] = useState(initial.type || 'exception')
  const [origine, setOrigine] = useState(initial.origine || 'faux_positifs')
  const [application, setApplication] = useState(initial.application || 'wazuh_manuel')
  const [motif, setMotif] = useState(initial.motif || '')
  const [agents, setAgents] = useState(new Set(d.agents || []))
  const [autresAgents, setAutresAgents] = useState((d.agents || []).filter((a) => !agentsConnus.includes(a)).join(', '))
  const [ips, setIps] = useState((d.ips || []).join('\n'))
  const [champs, setChamps] = useState((d.champs || []).map((c) => `${c.nom}=${c.valeur}`).join('\n'))
  const [niveau, setNiveau] = useState(d.niveau_cible || 'low')
  const [description, setDescription] = useState(d.description || '')
  const [preuves, setPreuves] = useState(new Set((preuvesPossibles || []).filter((p) => p.verdict === 'faux_positif').map((p) => p.ref)))
  const [erreur, setErreur] = useState('')
  const basculer = (set, setter, v) => { const n = new Set(set); if (n.has(v)) n.delete(v); else n.add(v); setter(n) }

  const envoyer = (e) => {
    e.preventDefault()
    setErreur('')
    const lignes = (s) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean)
    const definition = {}
    if (type === 'exception') {
      const tous = [...new Set([...agents, ...lignes(autresAgents)])]
      if (tous.length) definition.agents = tous
      if (lignes(ips).length) definition.ips = lignes(ips)
      const cs = champs.split('\n').map((l) => l.trim()).filter(Boolean)
      const mal = cs.find((l) => !/^[A-Za-z0-9_.]+=.+$/.test(l))
      if (mal) { setErreur(tr('Champ mal écrit : « {l} ». Format attendu : nom=valeur.', { l: mal })); return }
      if (cs.length) definition.champs = cs.map((l) => ({ nom: l.slice(0, l.indexOf('=')), valeur: l.slice(l.indexOf('=') + 1) }))
    }
    if (type === 'niveau') definition.niveau_cible = niveau
    if (type === 'nouvelle_regle' && description.trim()) definition.description = description.trim()
    onSubmit({ type, application: type === 'exception' ? application : 'wazuh_manuel', origine, motif: motif.trim(), definition, ...(preuvesPossibles ? { tickets: [...preuves] } : {}) }).catch((err) => setErreur(err.message))
  }

  return (
    <form className="form-grid reglage-form" onSubmit={envoyer}>
      <label>{tr('Type de réglage')}<select value={type} onChange={(e) => setType(e.target.value)}>
        {Object.keys(TYPES).map((k) => <option key={k} value={k}>{TYPES[k]}</option>)}</select></label>
      <label>{tr('Origine')}<select value={origine} onChange={(e) => setOrigine(e.target.value)}>
        {Object.keys(ORIGINES).filter((k) => k !== 'seuil' || origine === 'seuil').map((k) => <option key={k} value={k}>{ORIGINES[k]}</option>)}</select></label>
      {type === 'exception' && (
        <div className="wide">
          <label>{tr('Application')}<select value={application} onChange={(e) => setApplication(e.target.value)} aria-describedby="application-aide">
            {Object.keys(APPLICATIONS).map((k) => <option key={k} value={k}>{APPLICATIONS[k]}</option>)}</select></label>
          <span id="application-aide" className="muted small">{application === 'keryx'
            ? tr('Pansement en attendant le réglage dans Wazuh : les alertes visées ne créent plus de ticket mais sont gardées sur la fiche du réglage, jamais pour une criticité Élevée ou Critique, et pour {n} jours au plus.', { n: 90 })
            : tr('Keryx génère la règle Wazuh à déposer sur le manager.')}</span>
        </div>
      )}
      <div className="wide">
        <label>{tr('Motif')}<textarea rows={4} value={motif} maxLength={5000} onChange={(e) => setMotif(e.target.value)} aria-describedby="motif-aide" /></label>
        <span id="motif-aide" className="muted small">{tr('Ce qui a été constaté et pourquoi le réglage est sans risque pour la détection. Au moins {n} caractères pour proposer le réglage.', { n: MOTIF_MIN })}</span>
      </div>
      {type === 'exception' && (
        <fieldset className="wide">
          <legend>{tr("Ce que l'exception vise (au moins un critère)")}</legend>
          {agentsConnus.length > 0 && (
            <div className="row wrap gap">
              {agentsConnus.map((a) => <label key={a} className="check"><input type="checkbox" checked={agents.has(a)} onChange={() => basculer(agents, setAgents, a)} /> <span className="mono">{a}</span></label>)}
            </div>
          )}
          <label>{tr('Autres agents (noms séparés par des virgules)')}<input value={autresAgents} onChange={(e) => setAutresAgents(e.target.value)} /></label>
          <label>{tr('Adresses ou réseaux IP source (un par ligne)')}<textarea rows={2} className="mono" value={ips} onChange={(e) => setIps(e.target.value)} /></label>
          <label>{tr('Champs de l\'alerte (nom=valeur, un par ligne)')}<textarea rows={2} className="mono" value={champs} onChange={(e) => setChamps(e.target.value)} placeholder="data.srcuser=svc-backup" /></label>
        </fieldset>
      )}
      {type === 'niveau' && <label>{tr('Niveau visé')}<select value={niveau} onChange={(e) => setNiveau(e.target.value)}>
        {NIVEAUX.map((n) => <option key={n} value={n}>{n}</option>)}</select></label>}
      {type === 'nouvelle_regle' && <label className="wide">{tr('Comportement à détecter')}<textarea rows={3} maxLength={500} value={description} onChange={(e) => setDescription(e.target.value)} /></label>}
      {type === 'desactivation' && <p className="wide muted small">{tr("La désactivation retire la règle pour tout le manager : à réserver à un manager dédié au client.")}</p>}
      {preuvesPossibles && preuvesPossibles.length > 0 && (
        <fieldset className="wide">
          <legend>{tr('Tickets cités en preuve')}</legend>
          <div className="row wrap gap">
            {preuvesPossibles.map((p) => <label key={p.ref} className="check"><input type="checkbox" checked={preuves.has(p.ref)} onChange={() => basculer(preuves, setPreuves, p.ref)} /> <span className="mono">{p.ref}</span> <span className="muted small">{p.verdict === 'faux_positif' ? tr('Faux positif') : p.verdict ? tr('Vrai positif') : tr('non qualifié')}</span></label>)}
          </div>
        </fieldset>
      )}
      {erreur && <p className="error wide" role="alert">{erreur}</p>}
      <div className="wide row gap"><button type="submit" className="primary" disabled={busy}>{submitLabel}</button></div>
    </form>
  )
}
