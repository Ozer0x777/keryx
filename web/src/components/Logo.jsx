import logo from '../assets/logo-keryxops.svg'

// Logo KeryxOps : carré liseré de bleu, K bleu, KERYX en blanc et OPS en bleu clair. Conçu pour fond sombre
// (barre latérale, page de connexion). Servi avec l'interface (/assets), sans ressource externe.
export default function Logo({ height = 28 }) {
  return <img className="logo" src={logo} alt="KeryxOps" height={height} />
}
