import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../App.jsx'
import Board from '../components/Board.jsx'
import { useConfirm } from '../components/Confirm.jsx'
import { t as tr } from '../i18n.js'
import { COLONNES, demanderTransition, ORIGINES, STATUTS, TRANSITIONS, TYPES } from '../reglages.jsx'
import { ReglesOnglets } from './Regles.jsx'

// Kanban des réglages des règles de détection (ADR-0040) : une colonne par état, une requête par colonne.
const PAR_COLONNE = 50

export default function ReglagesKanban() {
  const { me } = useAuth()
  const [params, setParams] = useSearchParams()
  const client = params.get('client') || ''
  const [colonnes, setColonnes] = useState(COLONNES.map((s) => ({ statut: s, cards: [], total: null })))
  const [erreur, setErreur] = useState('')
  const [message, setMessage] = useState('')
  const [refus, setRefus] = useState(null)
  const [ask, dialog] = useConfirm()
  const request = useRef(0)

  const charger = useCallback(() => {
    const n = ++request.current
    return Promise.all(COLONNES.map((statut) => api('/reglages', { params: { statut, client: client || undefined, limit: PAR_COLONNE } })
      .then((r) => ({ statut, cards: r.items, total: r.total }))))
      .then((cols) => { if (n === request.current) setColonnes(cols) })
  }, [client])
  useEffect(() => { setErreur(''); charger().catch((e) => setErreur(e.message)) }, [charger])

  const deplacer = async (r, vers) => {
    if (r.statut === vers) return
    setMessage(''); setRefus(null)
    if (!TRANSITIONS[r.statut]?.includes(vers)) {
      setRefus({ key: r.ref, text: tr('Passage impossible : {a} → {b}.', { a: STATUTS[r.statut].label, b: STATUTS[vers].label }) })
      return
    }
    try {
      const fait = await demanderTransition(ask, api, r, vers)
      if (!fait) return
      setMessage(`${r.ref} : ${STATUTS[vers].label}.`)
      await charger()
    } catch (e) { setRefus({ key: r.ref, text: e.message }) }
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h1>{tr('Réglages des règles')}</h1>
          <p className="muted">{tr('Du bruit repéré au réglage vérifié. Un manager autre que l\'auteur valide ; le déploiement dans Wazuh est déclaré par l\'équipe.')}</p>
        </div>
        <ReglesOnglets actif="reglages" />
      </header>
      {me.clients.length > 1 && (
        <form className="filters" aria-label={tr('Filtres du Kanban')}>
          <label className="filter">{tr('Client')}<select value={client} onChange={(e) => { const p = new URLSearchParams(params); if (e.target.value) p.set('client', e.target.value); else p.delete('client'); setParams(p, { replace: true }) }}>
            <option value="">{tr('Tous')}</option>{me.clients.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}</select></label>
        </form>
      )}
      {erreur && <p className="error" role="alert">{erreur}</p>}
      <p className="live" role="status" aria-live="polite">{message}</p>
      {dialog}
      <Board
        columns={colonnes.map((c) => ({ key: c.statut, label: STATUTS[c.statut].label, color: STATUTS[c.statut].color, hint: STATUTS[c.statut].hint, cards: c.cards, total: c.total }))}
        cardKey={(r) => r.ref}
        cardLabel={(r) => r.ref}
        targets={(r) => TRANSITIONS[r.statut] || []}
        onMove={deplacer}
        refused={refus}
        renderCard={(r) => (
          <>
            <div className="kcard-top"><span className="mono ref">{r.ref}</span><span className="pill">{TYPES[r.type]}</span></div>
            <Link to={`/regles/reglages/${encodeURIComponent(r.ref)}`} className="kcard-title">
              {r.rule_id ? `${r.rule_id} · ${r.regle_description || ''}` : tr('Nouvelle règle')}
            </Link>
            <div className="kcard-meta"><span>{r.client}</span><span>{(r.propose_par || r.cree_par) === 'keryx' ? 'Keryx' : (r.propose_par || r.cree_par)}</span></div>
            <div className="kcard-tags">
              <span className="pill">{ORIGINES[r.origine]}</span>
              {r.preuves > 0 && <span className="pill">{tr('{n} preuve(s)', { n: r.preuves })}</span>}
              {r.application === 'keryx' && <span className="pill">{r.actif_keryx ? tr('Keryx · {n} écartée(s)', { n: r.ecartees }) : tr('Keryx · inactive')}</span>}
            </div>
          </>
        )}
        footer={(c) => c.total !== null && c.total > c.cards.length && <p className="muted small more">{tr('{n} autres réglages non affichés.', { n: c.total - c.cards.length })}</p>}
      />
    </>
  )
}
