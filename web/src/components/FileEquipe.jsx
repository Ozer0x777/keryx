import { Fragment, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  basculerColonne, COLONNES, fixerLargeur, garderColonnes, LARGEUR_MAX, LARGEUR_MIN, largeurDe, largeurMinimale, normaliser, poignee, visibles,
} from '../colonnes.js'
import { dureeLisible } from '../dates.js'
import { t as tr } from '../i18n.js'
import { formatUtc, STATUS } from '../labels.js'
import { basculer, filtreActif, grouper, GROUPES, resumeCriticite, SEVERITIES, titreSansMachine } from '../queue.js'
import { Severity, Tlp } from './Badges.jsx'
import Menu from './Menu.jsx'

// File de l'équipe (ADR-0050) : barre de filtres et tableau. L'état des filtres reste dans l'URL (pages/Tickets.jsx).
const DEFAULT_TLP = 'TLP:AMBER'          // marquage d'un client sans plancher
const PERIODES = [['', 'Tout'], ['1h', '1 h'], ['24h', '24 h'], ['7j', '7 j'], ['30j', '30 j']]

const ago = (iso) => (iso ? tr('il y a {d}', { d: dureeLisible((Date.now() - new Date(iso).getTime()) / 1000) }) : '-')

// Échéance la plus proche (qualification ou résolution) : temps restant ; l'infobulle dit laquelle et donne la date.
function Echeance({ t }) {
  const cands = [['Qualifier avant', t.due_qualification], ['Résoudre avant', t.due_resolution]].filter(([, d]) => d)
  if (!cands.length) return null
  const [quoi, due] = cands.reduce((a, b) => (a[1] <= b[1] ? a : b))
  const reste = (new Date(due).getTime() - Date.now()) / 1000
  const cls = reste < 0 ? 'late' : reste < 2 * 3600 ? 'warn' : 'ok'
  return <span className={`delai ${cls}`} title={`${tr(quoi)} ${formatUtc(due)}${reste < 0 ? ` · ${tr('dépassée de {d}', { d: dureeLisible(-reste) })}` : ''}`}>
    {reste < 0 ? tr('dépassée') : tr('dans {d}', { d: dureeLisible(reste) })}</span>
}

// Assigné en initiales (nom complet en infobulle et pour les lecteurs d'écran) ; cercle en pointillé si personne.
function Avatar({ name }) {
  if (!name) return <span className="av empty" title={tr('Non assigné')}><span aria-hidden="true">?</span><span className="sr-only">{tr('Non assigné')}</span></span>
  const ini = name.split(/\s+/).map((p) => p[0]).join('').slice(0, 2).toUpperCase()
  return <span className="av" title={name}><span aria-hidden="true">{ini}</span><span className="sr-only">{name}</span></span>
}

function Puce({ nom, valeur, retirer }) {
  return <span className="puce"><span className="muted">{nom}</span> <span className="puce-valeur">{valeur}</span>
    <button type="button" className="x" aria-label={tr('Retirer le filtre {nom}', { nom })} onClick={retirer}>×</button></span>
}

export function BarreFiltres({ filters, set, reset, clients, statuts, children }) {
  const [perso, setPerso] = useState(false)
  const multi = clients.length > 1
  const crit = resumeCriticite(filters.criticite)
  const nomsClients = filters.client.split(',').filter(Boolean).join(', ')
  return (
    <section className="file-barre" aria-label={tr('Filtres')}>
      <span className="muted small" id="file-periode">{tr('Période')}</span>
      <div className="periode" role="group" aria-labelledby="file-periode">
        {PERIODES.map(([k, l]) => (
          <button type="button" key={k} aria-pressed={filters.periode === k} className={filters.periode === k ? 'on' : ''}
            title={k ? tr('Dernière occurrence dans cette période') : undefined}
            onClick={() => { setPerso(false); set({ periode: k, du: '', au: '' }) }}>{tr(l)}</button>
        ))}
        <button type="button" aria-expanded={perso || filters.periode === 'perso'} className={filters.periode === 'perso' ? 'on' : ''} onClick={() => setPerso((v) => !v)}>{tr('Personnalisée…')}</button>
      </div>
      {(perso || filters.periode === 'perso') && (
        <form className="periode-perso" key={`${filters.du}|${filters.au}`} onSubmit={(e) => {
          e.preventDefault()
          const d = new FormData(e.currentTarget)
          set(d.get('du') || d.get('au') ? { periode: 'perso', du: d.get('du'), au: d.get('au') } : { periode: '', du: '', au: '' })
          setPerso(false)
        }}>
          <label>{tr('Du (UTC)')} <input type="datetime-local" name="du" defaultValue={filters.du} /></label>
          <label>{tr('Au (UTC)')} <input type="datetime-local" name="au" defaultValue={filters.au} /></label>
          <button type="submit" className="small-btn">{tr('Appliquer')}</button>
        </form>
      )}
      {filters.q && <Puce nom={tr('Recherche')} valeur={filters.q} retirer={() => set({ q: '' })} />}
      {filters.client && <Puce nom={tr('Client')} valeur={nomsClients} retirer={() => set({ client: '' })} />}
      {filters.criticite && <Puce nom={tr('Criticality')} valeur={crit.min ? `≥ ${tr(crit.min)}` : crit.valeurs.map((s) => tr(s)).join(', ')} retirer={() => set({ criticite: '' })} />}
      {filters.severity && <Puce nom={tr('Severity')} valeur={tr(filters.severity)} retirer={() => set({ severity: '' })} />}
      {filters.regle && <Puce nom={tr('Rule')} valeur={filters.regle} retirer={() => set({ regle: '' })} />}
      {filters.agent && <Puce nom={tr('Machine')} valeur={filters.agent} retirer={() => set({ agent: '' })} />}
      {filters.status && <Puce nom={tr('Statut')} valeur={statuts.find(([k]) => k === filters.status)?.[1] || filters.status} retirer={() => set({ status: '' })} />}
      {filters.approfondir && <Puce nom={tr('À approfondir')} valeur={filters.approfondir === 'oui' ? tr('Oui') : tr('Non')} retirer={() => set({ approfondir: '' })} />}
      <Menu label={tr('+ Filtre')} nom={tr('Ajouter un filtre')} className="puce-ajout">
        {(fermer) => (
          <form className="filtre-form" onSubmit={(e) => {
            e.preventDefault()
            const d = new FormData(e.currentTarget)
            set({ regle: d.get('regle').trim(), agent: d.get('agent').trim() })
            fermer()
          }}>
            <label>{tr('Statut')}
              <select value={filters.status} onChange={(e) => set({ status: e.target.value })}>
                {statuts.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
                {!statuts.some(([k]) => k === filters.status) && <option value={filters.status}>{filters.status}</option>}
              </select>
            </label>
            <fieldset><legend>{tr('Criticality')}</legend>
              {SEVERITIES.map((s) => <label className="check" key={s}><input type="checkbox" checked={filters.criticite.split(',').includes(s)} onChange={() => set({ criticite: basculer(filters.criticite, s) })} /> {tr(s)}</label>)}
            </fieldset>
            {multi && <fieldset><legend>{tr('Client')}</legend>
              {clients.map((c) => <label className="check" key={c.key}><input type="checkbox" checked={filters.client.split(',').includes(c.key)} onChange={() => set({ client: basculer(filters.client, c.key) })} /> {c.name}</label>)}
            </fieldset>}
            <label>{tr('Rule')} <input name="regle" defaultValue={filters.regle} maxLength={64} placeholder="5712" /></label>
            <label>{tr('Machine')} <input name="agent" defaultValue={filters.agent} maxLength={200} placeholder="srv-web-01" /></label>
            <button type="submit" className="primary">{tr('Appliquer')}</button>
          </form>
        )}
      </Menu>
      {filtreActif(filters) && <button type="button" className="link" onClick={reset}>{tr('Réinitialiser')}</button>}
      <span className="file-compte">{children}</span>
    </section>
  )
}

export function MenuGroupes({ filters, set }) {
  const choix = GROUPES[filters.groupe]
  const nom = choix ? tr('Regroupé par : {nom}', { nom: tr(choix) }) : tr('Regrouper par…')
  return (
    <Menu label={<>{nom} <span aria-hidden="true">▾</span></>} nom={nom} aligne="droite">
      {(fermer) => [['', 'Ne pas regrouper'], ...Object.entries(GROUPES)].map(([k, l]) => (
        <button type="button" key={k} aria-pressed={filters.groupe === k} onClick={() => { set({ groupe: k }); fermer() }}>{tr(l)}</button>
      ))}
    </Menu>
  )
}

export function MenuColonnes({ prefs, setPrefs }) {
  return (
    <Menu label={tr('Colonnes')} nom={tr('Colonnes affichées')} aligne="droite">
      {() => (<>
        {COLONNES.filter((c) => !c.fixe).map((c) => (
          <label className="check" key={c.id}><input type="checkbox" checked={!prefs.masquees.includes(c.id)} onChange={() => setPrefs(basculerColonne(prefs, c.id))} /> {tr(c.label)}</label>
        ))}
        <button type="button" onClick={() => setPrefs(normaliser(null))}>{tr('Colonnes par défaut')}</button>
      </>)}
    </Menu>
  )
}

// Bord droit d'un en-tête : glisser, ou flèches gauche et droite au clavier ; double clic : largeur d'origine.
function Poignee({ prefs, setPrefs, col }) {
  const depart = useRef(null)
  const p = poignee(prefs, col.id)
  if (!p) return null
  const { cible, sens } = p
  const largeur = largeurDe(prefs, cible)
  const poser = (n, garder) => { const q = fixerLargeur(prefs, cible.id, n); setPrefs(q, garder) }
  return (
    <span className="col-poignee" role="separator" tabIndex={0} aria-orientation="vertical" aria-label={tr('Largeur de la colonne {nom}', { nom: tr(cible.label) })}
      aria-valuenow={largeur} aria-valuemin={LARGEUR_MIN} aria-valuemax={LARGEUR_MAX}
      onPointerDown={(e) => { if (e.button) return; e.preventDefault(); e.currentTarget.setPointerCapture(e.pointerId); depart.current = { x: e.clientX, largeur } }}
      onPointerMove={(e) => { if (depart.current) poser(depart.current.largeur + sens * (e.clientX - depart.current.x), false) }}
      onPointerUp={() => { if (depart.current) { depart.current = null; garderColonnes(prefs) } }}
      onPointerCancel={() => { depart.current = null }}
      onDoubleClick={() => poser(cible.largeur, true)}
      onKeyDown={(e) => {
        const pas = { ArrowLeft: -10, ArrowRight: 10 }[e.key]
        if (pas) { e.preventDefault(); poser(largeur + sens * pas, true) }
      }} />
  )
}

// Valeur d'une cellule qui sert de filtre : un clic ne garde que les tickets qui la partagent, un second la retire.
function Filtre({ nom, valeur, cle, filters, set, children, className = '', titre }) {
  if (!valeur) return <span className="muted">-</span>
  const on = filters[cle] === valeur
  return <button type="button" className={`cellule-filtre ${className}`} aria-pressed={on} title={titre || valeur}
    aria-label={tr('Filtrer : {nom} {valeur}', { nom, valeur: titre || (cle === 'criticite' ? tr(valeur) : valeur) })}
    onClick={() => set({ [cle]: on ? '' : valeur })}>{children || valeur}</button>
}

const CELLULES = {
  ref: ({ t }) => <Link to={`/tickets/${encodeURIComponent(t.ref)}`}>{t.ref}</Link>,
  vu: ({ t }) => <span className="muted" title={formatUtc(t.last_seen_at)}>{ago(t.last_seen_at)}</span>,
  incident: ({ t }) => {
    const titre = titreSansMachine(t)
    return <div className="incident"><span className="incident-titre" title={titre}>{titre}</span>
      {t.occurrences > 1 && <span className="muted small nowrap" title={tr('{n} occurrences', { n: t.occurrences })}>×{t.occurrences}</span>}
      {t.crisis && <span className="pill danger">{tr('CRISE')}</span>}{t.a_approfondir && <span className="pill warn">{tr('À approfondir')}</span>}{t.rex_en_attente && <span className="pill warn">{tr('Post-mortem')}</span>}
      {t.tlp !== (t.tlp_plancher || DEFAULT_TLP) && <Tlp value={t.tlp} />}</div>
  },
  machine: ({ t, ...p }) => <Filtre {...p} nom={tr('Machine')} cle="agent" valeur={t.agent_name} titre={[t.agent_name, t.agent_ip].filter(Boolean).join(' · ')} />,
  regle: ({ t, ...p }) => <Filtre {...p} nom={tr('Rule')} cle="regle" valeur={t.rule_id} className="mono" />,
  client: ({ t, ...p }) => <Filtre {...p} nom={tr('Client')} cle="client" valeur={t.client_key} titre={t.client} />,
  criticite: ({ t, ...p }) => <Filtre {...p} nom={tr('Criticality')} cle="criticite" valeur={t.criticite_initiale}><Severity value={t.criticite_initiale} /></Filtre>,
  statut: ({ t }) => <span className={`status statut-${t.status}`}>{STATUS[t.status]?.label || t.status}</span>,
  echeance: ({ t }) => <Echeance t={t} />,
  assigne: ({ t }) => <Avatar name={t.assignee} />,
}
const CLASSES = { ref: 'mono', incident: 'title-cell' }

export function TableEquipe({ items, filters, set, reset, picked, toggle, toggleAll, compact, prefs, setPrefs }) {
  const cols = visibles(prefs)
  const tout = useRef(null)
  const n = (items || []).filter((t) => picked.has(t.ref)).length
  const tous = n > 0 && n === items.length
  useEffect(() => { if (tout.current) tout.current.indeterminate = n > 0 && !tous }, [n, tous])
  const vide = (contenu) => <tr><td colSpan={cols.length + 1} className="muted">{contenu}</td></tr>
  return (
    <table className={`grid queue${compact ? ' compact' : ''}`} style={{ '--file-min': `${largeurMinimale(prefs)}px` }}>
      <colgroup><col style={{ width: 34 }} />{cols.map((c) => <col key={c.id} style={c.largeur ? { width: largeurDe(prefs, c) } : undefined} />)}</colgroup>
      <thead><tr>
        <th scope="col" className="pick"><input ref={tout} type="checkbox" aria-label={tr('Sélectionner tous les tickets affichés')} checked={tous} disabled={!items?.length} onChange={toggleAll} /></th>
        {cols.map((c) => {
          const on = c.tri && filters.sort === c.tri
          const sens = filters.order === 'asc' ? 'ascending' : 'descending'
          return <th scope="col" key={c.id} aria-sort={c.tri ? (on ? sens : 'none') : undefined}>
            {c.tri
              ? <button type="button" className={`th-btn${on ? ' on' : ''}`} onClick={() => set({ sort: c.tri, order: on && filters.order === 'desc' ? 'asc' : 'desc' })}>
                {tr(c.label)}<span className="sort-mark" aria-hidden="true">{on ? (filters.order === 'asc' ? '▲' : '▼') : ''}</span></button>
              : <span className={c.id === 'assigne' ? 'sr-only' : ''}>{tr(c.label)}</span>}
            <Poignee prefs={prefs} setPrefs={setPrefs} col={c} />
          </th>
        })}
      </tr></thead>
      <tbody>
        {items === null && vide(tr('Chargement…'))}
        {items?.length === 0 && vide(<>{tr('Aucun ticket ne correspond.')} <button type="button" className="link" onClick={reset}>{tr('Retirer tous les filtres')}</button></>)}
        {grouper(items || [], filters.groupe).map((g) => <Fragment key={g.cle}>
        {filters.groupe && <tr className="file-groupe"><th scope="rowgroup" colSpan={cols.length + 1}>{g.nom} <span className="muted">{tr('{n} ticket(s)', { n: g.items.length })}</span></th></tr>}
        {g.items.map((t) => (
          <tr key={t.ref} className={t.overdue ? 'overdue' : ''}>
            <td className="pick"><input type="checkbox" aria-label={tr('Sélectionner {ref}', { ref: t.ref })} checked={picked.has(t.ref)} onChange={() => toggle(t.ref)} /></td>
            {cols.map((c) => { const C = CELLULES[c.id]; return <td key={c.id} className={`c-${c.id} ${CLASSES[c.id] || ''}`}><C t={t} filters={filters} set={set} /></td> })}
          </tr>
        ))}</Fragment>)}
      </tbody>
    </table>
  )
}
