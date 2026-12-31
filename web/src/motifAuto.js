import { t } from './i18n.js'

// Motif écrit par Keryx quand il ouvre un tuning au franchissement du seuil (keryx/reglages.py, examiner_seuil) : il est
// enregistré en français, avec ses chiffres. Affiché dans la langue de l'interface. Un motif repris ou complété par une
// personne ne correspond plus au texte entier : null, il se montre tel qu'il a été écrit.
const AUTO = /^Threshold franchi : (\S+) % de false positives \((\d+) sur (\d+) tickets qualifiés\) sur (\d+) jours, pour un threshold de (\d+) % sur au moins (\d+) tickets qualifiés\. Tuning ouvert par Keryx : décrire les conditions et compléter le motif avant de le proposer\.$/

export function motifAuto(motif) {
  const m = AUTO.exec(motif || '')
  if (!m) return null
  const [, taux, fp, n, jours, seuil, min] = m
  return t('Threshold franchi : {taux} % de false positives ({fp} sur {n} tickets qualifiés) sur {jours} jours, pour un threshold de {seuil} % sur au moins {min} tickets qualifiés. Tuning ouvert par Keryx : décrire les conditions et compléter le motif avant de le proposer.', { taux, fp, n, jours, seuil, min })
}
