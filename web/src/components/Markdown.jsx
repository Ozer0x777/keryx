import { Fragment, useMemo } from 'react'
import { Link } from 'react-router-dom'
import { t as tr } from '../i18n.js'
import { blocs } from '../markdown.js'

// Affiche un Markdown sans jamais passer par du HTML : chaque nœud devient un élément React, une balise reste du texte.
const EnLigne = ({ noeuds }) => noeuds.map((n, i) => {
  if (n.t === 'texte') return <Fragment key={i}>{n.v}</Fragment>
  if (n.t === 'code') return <code key={i}>{n.v}</code>
  if (n.t === 'gras') return <strong key={i}><EnLigne noeuds={n.enfants} /></strong>
  if (n.t === 'italique') return <em key={i}><EnLigne noeuds={n.enfants} /></em>
  if (n.url.startsWith('/')) return <Link key={i} to={n.url}><EnLigne noeuds={n.enfants} /></Link>
  return <a key={i} href={n.url} target="_blank" rel="noopener noreferrer"><EnLigne noeuds={n.enfants} /></a>
})

const Lignes = ({ lignes }) => lignes.map((l, i) => <Fragment key={i}>{i > 0 && <br />}<EnLigne noeuds={l} /></Fragment>)

// `base` : niveau du plus haut titre, pour s'insérer dans la hiérarchie de la page.
function Blocs({ liste, base }) {
  return liste.map((b, i) => {
    if (b.t === 'titre') { const H = `h${Math.min(6, base + b.niveau - 1)}`; return <H key={i}><EnLigne noeuds={b.enfants} /></H> }
    if (b.t === 'filet') return <hr key={i} />
    if (b.t === 'code') return <pre key={i} tabIndex={0}><code>{b.v}</code></pre>
    if (b.t === 'citation') return <blockquote key={i}><Blocs liste={b.blocs} base={base} /></blockquote>
    if (b.t === 'para') return <p key={i}><Lignes lignes={b.lignes} /></p>
    if (b.t === 'table') return (
      <div key={i} className="table-wrap"><table className="grid">
        <thead><tr>{b.tete.map((c, j) => <th key={j} scope="col"><EnLigne noeuds={c} /></th>)}</tr></thead>
        <tbody>{b.rangs.map((r, j) => <tr key={j}>{r.map((c, k) => <td key={k}><EnLigne noeuds={c} /></td>)}</tr>)}</tbody>
      </table></div>)
    const L = b.ordonnee ? 'ol' : 'ul'
    return <L key={i} start={b.ordonnee && b.debut !== 1 ? b.debut : undefined}>{b.items.map((x, j) => (
      <li key={j} className={x.coche === null ? undefined : 'coche'}>
        {x.coche !== null && <><span aria-hidden="true">{x.coche ? '☑' : '☐'} </span><span className="sr-only">{x.coche ? tr('fait :') : tr('à faire :')} </span></>}
        <EnLigne noeuds={x.enfants} /><Blocs liste={x.blocs} base={base} />
      </li>))}</L>
  })
}

export default function Markdown({ texte, base = 3 }) {
  const liste = useMemo(() => blocs(texte), [texte])
  return <div className="markdown"><Blocs liste={liste} base={base} /></div>
}
