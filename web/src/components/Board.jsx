import { useState } from 'react'
import { t as tr } from '../i18n.js'

// Tableau Kanban commun (tickets, réglages des règles : ADR-0040). Le composant gère l'affichage des colonnes, le
// glisser-déposer et son équivalent au clavier (liste « Déplacer… » sur chaque carte, RGAA), et le refus affiché sur
// la carte concernée. La page garde la logique : chargement, transitions permises, appel au serveur.
//   columns : [{ key, label, color, hint, cards, total }]
//   cardKey(card) -> clé unique ; cardLabel(card) -> nom lu par les lecteurs d'écran (« Changer le statut de … »)
//   renderCard(card) -> contenu de la carte ; targets(card) -> clés des colonnes où la carte peut aller
//   onMove(card, key) : appelé au dépôt ou au choix dans la liste ; refused : { key, text } affiché sous la carte
//   footer(col) -> pied de colonne facultatif (« Afficher plus »…)
export default function Board({ columns, cardKey, cardLabel, renderCard, targets, onMove, refused, footer }) {
  const [dragging, setDragging] = useState(null)
  const nom = (k) => columns.find((c) => c.key === k)?.label || k
  return (
    <div className="kanban" style={{ '--kanban-cols': columns.length }}>
      {columns.map((col) => (
        <section key={col.key} className={`column${dragging ? ' droppable' : ''}`} aria-label={col.label}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => { e.preventDefault(); if (dragging) onMove(dragging, col.key); setDragging(null) }}>
          <header className="column-head">
            <span className="dot" aria-hidden="true" style={{ background: col.color }} />
            <h2>{col.label}</h2>
            <span className="count">{col.total ?? '…'}</span>
          </header>
          {col.hint && <p className="muted small">{col.hint}</p>}
          <div className="column-cards">
            {col.cards.map((card) => {
              const k = cardKey(card)
              const id = `mv-${String(k).replace(/[^A-Za-z0-9_-]/g, '_')}`
              return (
                <article key={k} className="kcard" draggable onDragStart={() => setDragging(card)} onDragEnd={() => setDragging(null)}>
                  {renderCard(card)}
                  <label className="sr-only" htmlFor={id}>{tr('Changer le statut de {ref}', { ref: cardLabel(card) })}</label>
                  <select id={id} className="move" value="" onChange={(e) => onMove(card, e.target.value)}>
                    <option value="">{tr('Déplacer…')}</option>
                    {(targets(card) || []).map((s) => <option key={s} value={s}>{nom(s)}</option>)}
                  </select>
                  {refused?.key === k && <p className="error action-status" role="alert">{refused.text}</p>}
                </article>
              )
            })}
          </div>
          {footer?.(col)}
        </section>
      ))}
    </div>
  )
}
