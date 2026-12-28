import { useCallback, useEffect, useMemo, useState } from 'react'
import { Navigate, useLocation, useNavigate, useParams } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../App.jsx'
import { ActionStatus, useActionStatus } from '../components/ActionStatus.jsx'
import { useConfirm } from '../components/Confirm.jsx'
import Markdown from '../components/Markdown.jsx'
import { UnsavedBadge, useLeaveGuard } from '../components/Unsaved.jsx'
import { t as tr } from '../i18n.js'
import { formatUtc } from '../labels.js'

const TAILLE_MAX = 20000

// Contexte d'un client (ADR-0053) : saisie en Markdown, aperçu, versions. Interne au SOC.
export default function Contexte() {
  const { me } = useAuth()
  const { client } = useParams()
  const navigate = useNavigate()
  if (me.role !== 'analyst' && me.role !== 'manager') return <Navigate to="/" replace />
  return (
    <>
      <header className="page-head">
        <div>
          <h1>{tr('Contexte client')}</h1>
          <p className="muted">{tr("Consignes, périmètre et contacts, montrés à l'équipe sur chaque ticket du client. Interne au SOC : le client ne le voit jamais.")}</p>
        </div>
        {me.clients.length > 1 && <label>{tr('Client')}
          <select value={client} onChange={(e) => navigate(`/contexte/${encodeURIComponent(e.target.value)}`)}>
            {me.clients.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}
          </select></label>}
      </header>
      <Editeur key={client} client={client} />
    </>
  )
}

function Editeur({ client }) {
  const chemin = `/contexte/${encodeURIComponent(client)}`
  const { hash } = useLocation()
  const [c, setC] = useState(null)
  const [texte, setTexte] = useState('')
  const [versions, setVersions] = useState([])
  const [vue, setVue] = useState(null)            // ancienne version affichée
  const [erreur, setErreur] = useState('')
  const [status, track, , busy] = useActionStatus()
  const [ask, dialog] = useConfirm()
  const lireVersions = useCallback(() => api(`${chemin}/versions`).then((r) => setVersions(r.items)).catch((e) => setErreur(e.message)), [chemin])
  useEffect(() => {
    api(chemin).then((r) => { setC(r); setTexte(r.markdown) }).catch((e) => setErreur(e.message))
    lireVersions()
  }, [chemin, lireVersions])
  useEffect(() => { if (hash === '#historique' && c) document.getElementById('historique')?.scrollIntoView() }, [hash, c])
  const modifie = !!c && texte.trim() !== c.markdown
  const zones = useMemo(() => (modifie ? [tr('contexte client')] : []), [modifie])
  useLeaveGuard(zones, ask)
  if (erreur && !c) return <p className="error" role="alert">{erreur}</p>
  if (!c) return <p className="loading">{tr('Chargement…')}</p>
  const enregistrer = async (e) => {
    e.preventDefault()
    const r = await track(() => api(chemin, { method: 'PUT', json: { markdown: texte, version: c.version } }), tr('Contexte enregistré.'))
    if (r) { setC(r); setTexte(r.markdown); lireVersions() }
  }
  const reprendre = async () => {
    if (modifie && !await ask({ title: tr('Remplacer la saisie par la version {n} ?', { n: vue.version }), body: <p>{tr('Le texte saisi et non enregistré sera perdu.')}</p>, confirm: tr('Remplacer'), danger: true })) return
    setTexte(vue.markdown); setVue(null)
    document.getElementById('contexte-saisie')?.focus()
  }
  return (
    <>
      {dialog}
      {erreur && <p className="error" role="alert">{erreur}</p>}
      <form className="contexte-colonnes" onSubmit={enregistrer}>
        <section className="card section" aria-label={tr('Texte')}>
          <header className="section-head"><h2><label htmlFor="contexte-saisie">{tr('Texte (Markdown)')}</label></h2><UnsavedBadge show={modifie} /></header>
          <textarea id="contexte-saisie" className="mono" rows={22} maxLength={TAILLE_MAX} value={texte} onChange={(e) => setTexte(e.target.value)}
            aria-describedby="contexte-aide" placeholder={tr('## Consignes\n- Ne jamais isoler dc-01 sans accord du RSSI.\n\n## Périmètre\n\n## Contact')} />
          <p className="field-hint" id="contexte-aide">{tr('## Titre · - liste · - [ ] à faire · **gras** · *italique* · `code` · [lien](https://…) · | tableau |. Ne pas y écrire de mot de passe : toute l’équipe de ce client le lit et les versions sont conservées.')}</p>
          <div className="row gap end wrap"><ActionStatus state={status} />
            <button className="primary" disabled={busy || !modifie} aria-busy={busy || undefined}>{tr('Enregistrer')}</button></div>
        </section>
        <section className="card section" aria-label={tr('Aperçu')}>
          <header className="section-head"><h2>{tr('Aperçu')}</h2></header>
          {texte.trim() ? <Markdown texte={texte} /> : <p className="muted">{tr('Rien à afficher.')}</p>}
        </section>
      </form>
      <section className="card section" id="historique" aria-label={tr('Historique')}>
        <header className="section-head"><h2>{tr('Historique')}</h2></header>
        {versions.length === 0 ? <p className="muted">{tr('Aucune version enregistrée.')}</p> : (
          <ul className="contexte-versions">
            {versions.map((v) => (
              <li key={v.version}><span>{tr('Version {n}', { n: v.version })}{v.version === c.version && <span className="pill">{tr('en vigueur')}</span>}</span>
                <span className="muted small">{v.auteur} · {formatUtc(v.date)}</span>
                <button type="button" className="link" aria-expanded={vue?.version === v.version}
                  aria-label={vue?.version === v.version ? tr('Masquer la version {n}', { n: v.version }) : tr('Voir la version {n}', { n: v.version })}
                  onClick={() => (vue?.version === v.version ? setVue(null) : api(chemin, { params: { version: v.version } }).then(setVue).catch((e) => setErreur(e.message)))}>
                  {vue?.version === v.version ? tr('Masquer') : tr('Voir')}</button></li>
            ))}
          </ul>)}
        {vue && <div className="contexte-ancienne" role="region" aria-label={tr('Version {n}', { n: vue.version })}>
          {vue.markdown ? <Markdown texte={vue.markdown} /> : <p className="muted">{tr('Texte vide.')}</p>}
          <button type="button" onClick={reprendre}>{tr('Reprendre ce texte')}</button>
        </div>}
      </section>
    </>
  )
}
