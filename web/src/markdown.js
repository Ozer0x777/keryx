// Markdown du contexte client (ADR-0053), lu en arbre : jamais transformé en HTML. L'affichage (components/Markdown.jsx)
// crée des éléments React ; une balise saisie reste du texte. Sous-ensemble : titres, listes (à cocher, imbriquées),
// citations, tableaux, blocs de code, filets, gras, italique, code, liens. Fonctions pures, testées par npm test.

const PROFONDEUR = 6
export const lienSur = (u) => /^(https?:\/\/|mailto:)[^\s]+$/i.test(u) || /^\/(?![/\\])[^\s\\]*$/.test(u)

// Texte d'une ligne → [{ t: 'texte' | 'code' | 'gras' | 'italique' | 'lien', … }]
const EN_LIGNE = /`([^`]+)`|\*\*([^*]+)\*\*|\*([^*\s](?:[^*]*[^*\s])?)\*(?![\w.])|\[([^\][]+)\]\(([^()\s]+)\)|(https?:\/\/[^\s<>()"]+)/g
export function enLigne(texte, niveau = 0) {
  const out = []
  const brut = (s) => { if (s) out.push({ t: 'texte', v: s }) }
  let i = 0
  const lecteur = new RegExp(EN_LIGNE)
  for (let m; (m = lecteur.exec(texte));) {
    // « *.exe », « srv-* » : une étoile collée à un nom est un joker, pas de l'italique ; elle doit rester lisible.
    if (m[3] !== undefined && (m[3].startsWith('.') || /[\w.\-/\\]/.test(texte[m.index - 1] || ''))) { lecteur.lastIndex = m.index + 1; continue }
    brut(texte.slice(i, m.index))
    i = m.index + m[0].length
    const dedans = (s) => (niveau < 3 ? enLigne(s, niveau + 1) : [{ t: 'texte', v: s }])
    if (m[1] !== undefined) out.push({ t: 'code', v: m[1] })
    else if (m[2] !== undefined) out.push({ t: 'gras', enfants: dedans(m[2]) })
    else if (m[3] !== undefined) out.push({ t: 'italique', enfants: dedans(m[3]) })
    else if (m[4] !== undefined) { if (lienSur(m[5])) out.push({ t: 'lien', url: m[5], enfants: [{ t: 'texte', v: m[4] }] }); else brut(m[0]) }
    else {
      const url = m[6].replace(/[.,;:!?]+$/, '')          // la ponctuation qui suit une adresse n'en fait pas partie
      out.push({ t: 'lien', url, enfants: [{ t: 'texte', v: url }] })
      i = m.index + url.length
    }
  }
  brut(texte.slice(i))
  return out
}

const PUCE = /^( *)([-*+]|\d{1,9}[.)]) +(.*)$/
const cellules = (l) => l.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => enLigne(c.trim()))
const estSeparateur = (l) => l !== undefined && l.includes('|') && l.includes('-') && /^[\s|:-]+$/.test(l)

// Texte entier → blocs : { t: 'titre' | 'para' | 'liste' | 'citation' | 'code' | 'table' | 'filet', … }
export function blocs(texte, profondeur = 0) {
  const lignes = (Array.isArray(texte) ? texte : String(texte || '').replace(/\r\n?/g, '\n').replace(/\t/g, '    ').split('\n'))
  const out = []
  if (profondeur > PROFONDEUR) return [{ t: 'para', lignes: lignes.map((l) => [{ t: 'texte', v: l }]) }]
  let i = 0
  while (i < lignes.length) {
    const l = lignes[i]
    if (!l.trim()) { i++; continue }
    if (l.startsWith('```')) {
      const code = []
      for (i++; i < lignes.length && !lignes[i].startsWith('```'); i++) code.push(lignes[i])
      i++
      out.push({ t: 'code', v: code.join('\n') })
      continue
    }
    const titre = l.match(/^(#{1,6}) +(.+)$/)
    if (titre) { out.push({ t: 'titre', niveau: titre[1].length, enfants: enLigne(titre[2].trim()) }); i++; continue }
    if (/^ {0,3}(-{3,}|\*{3,}|_{3,}) *$/.test(l)) { out.push({ t: 'filet' }); i++; continue }
    if (l.startsWith('>')) {
      const dedans = []
      for (; i < lignes.length && lignes[i].startsWith('>'); i++) dedans.push(lignes[i].replace(/^> ?/, ''))
      out.push({ t: 'citation', blocs: blocs(dedans, profondeur + 1) })
      continue
    }
    if (l.includes('|') && estSeparateur(lignes[i + 1])) {
      const tete = cellules(l)
      const rangs = []
      for (i += 2; i < lignes.length && lignes[i].includes('|'); i++) rangs.push(cellules(lignes[i]))
      out.push({ t: 'table', tete, rangs })
      continue
    }
    const puce = l.match(PUCE)
    if (puce) {
      const retrait = puce[1].length
      const ordonnee = /\d/.test(puce[2])
      const debut = ordonnee ? parseInt(puce[2], 10) : 1
      const items = []
      while (i < lignes.length) {
        const m = lignes[i].match(PUCE)
        if (!m || m[1].length !== retrait || /\d/.test(m[2]) !== ordonnee) break
        const suite = []
        for (i++; i < lignes.length; i++) {
          // Suite de l'élément : lignes en retrait (sous-liste, texte) ; une ligne vide n'en fait partie que si la suite l'est.
          const s = lignes[i]
          if (!s.trim() ? !(lignes[i + 1] || '').startsWith(' '.repeat(retrait + 2)) : s.search(/\S/) < retrait + 2) break
          suite.push(s.slice(retrait + 2))
        }
        const coche = m[3].match(/^\[([ xX])\] +(.*)$/)
        items.push({ coche: coche ? coche[1] !== ' ' : null, enfants: enLigne(coche ? coche[2] : m[3]), blocs: suite.length ? blocs(suite, profondeur + 1) : [] })
      }
      out.push({ t: 'liste', ordonnee, debut, items })
      continue
    }
    const para = [enLigne(l.trim())]
    for (i++; i < lignes.length && lignes[i].trim() && !/^(#{1,6} |```|>)/.test(lignes[i]) && !PUCE.test(lignes[i]); i++) para.push(enLigne(lignes[i].trim()))
    out.push({ t: 'para', lignes: para })
  }
  return out
}
