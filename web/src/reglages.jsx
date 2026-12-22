import { t } from './i18n.js'

// Réglages des règles de détection (ADR-0040) : libellés et circuit, miroir de keryx/reglages.py (le serveur décide).
export const STATUTS = {
  a_examiner: { get label() { return t('À examiner') }, color: '#1F5FD1', get hint() { return t('Bruit repéré, réglage à préparer') } },
  propose: { get label() { return t('Proposé') }, color: '#B7791F', get hint() { return t('En attente de validation par un manager') } },
  valide: { get label() { return t('Validé') }, color: '#5B3FC4', get hint() { return t('À déployer dans Wazuh') } },
  deploye: { get label() { return t('Déployé') }, color: '#2F855A', get hint() { return t('En service, effet à vérifier') } },
  verifie: { get label() { return t('Vérifié') }, color: '#1E6B45', get hint() { return t("Effet constaté sur le bruit") } },
  abandonne: { get label() { return t('Abandonné') }, color: '#8D97A5', get hint() { return t('Clos sans déploiement') } },
}
export const COLONNES = ['a_examiner', 'propose', 'valide', 'deploye', 'verifie', 'abandonne']
export const TRANSITIONS = {
  a_examiner: ['propose', 'abandonne'],
  propose: ['valide', 'a_examiner', 'abandonne'],
  valide: ['deploye', 'abandonne'],
  deploye: ['verifie', 'valide'],
  verifie: ['valide'],
  abandonne: [],
}
export const TYPES = {
  get exception() { return t('Exception ciblée') }, get niveau() { return t('Changement de niveau') },
  get desactivation() { return t('Désactivation') }, get nouvelle_regle() { return t('Nouvelle règle') },
}
export const ORIGINES = {
  get faux_positifs() { return t('Faux positifs') }, get demande_client() { return t('Demande du client') },
  get veille() { return t('Veille') }, get seuil() { return t('Seuil de faux positifs') }, get autre() { return t('Autre') },
}
// Message du serveur (raison, avertissement) : modèle français et paramètres, traduits comme les textes de l'interface.
// Message du serveur traduisible : modèle et paramètres ; un paramètre texte (raison venue du serveur) est traduit aussi.
export const texteMessage = (m) => (m ? t(m.modele, Object.fromEntries(Object.entries(m.params || {}).map(([k, v]) => [k, typeof v === 'string' ? t(v) : v]))) : '')

export const APPLICATIONS = {
  get wazuh_manuel() { return t('Dans Wazuh, déployé à la main') }, get keryx() { return t('Par Keryx, à l’ingestion (temporaire)') },
}
export const FIN_MAX_J = 90

export const NIVEAUX = ['informational', 'low', 'medium', 'high', 'critical']
export const MOTIF_MIN = 20

// Libellé d'une transition, vu depuis l'état courant (« valide » depuis « déployé » est un retrait).
export function libelleTransition(de, vers, application) {
  if (vers === 'deploye' && application === 'keryx') return t('Mettre en service dans Keryx')
  if ((de === 'deploye' || de === 'verifie') && vers === 'valide') return t('Retirer (repasser en « Validé »)')
  if (de === 'propose' && vers === 'a_examiner') return t('Renvoyer pour reprise')
  return { propose: t('Proposer'), valide: t('Valider'), deploye: t('Déclarer déployé'), verifie: t('Déclarer vérifié'), abandonne: t('Abandonner') }[vers] || vers
}

// Dialogue d'une transition : champs demandés par le serveur (motif d'un renvoi, d'un retrait ou d'un abandon ;
// version du jeu de règles au déploiement). Rend true si le statut a changé.
export async function demanderTransition(ask, api, r, vers) {
  const retrait = (r.statut === 'deploye' || r.statut === 'verifie') && vers === 'valide'
  const fields = []
  if (vers === 'a_examiner' || vers === 'abandonne' || retrait) {
    fields.push({ name: 'motif', type: 'textarea', label: t('Motif'), minLength: 10, maxLength: 2000 })
  }
  if (vers === 'deploye' && r.application === 'keryx') {
    fields.push({ name: 'fin_jours', type: 'number', label: t('Durée de mise en service (jours, {n} au plus)', { n: FIN_MAX_J }), initial: '30',
      validate: (v) => (/^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= FIN_MAX_J ? '' : t('Entre 1 et {n} jours.', { n: FIN_MAX_J })),
      hint: t('Keryx écartera les alertes visées jusqu’à cette date, sauf celles de criticité Élevée ou Critique. Prolongeable par un manager.') })
  }
  if (vers === 'deploye' && r.application === 'wazuh_manuel') {
    // Version proposée : nom et empreinte du fichier de règles généré (lot 5), si Keryx peut le générer pour ce client.
    const versionSuggeree = await api(`/fichier-regles/${encodeURIComponent(r.client)}`).then((f) => f.version_suggeree).catch(() => '')
    fields.push({ name: 'version_regles', label: t('Version du jeu de règles déployée chez le client'), minLength: 1, maxLength: 120,
      initial: versionSuggeree || '',
      hint: versionSuggeree ? t('Proposée : nom et empreinte du fichier de règles généré par Keryx. Reportée sur chaque nouveau ticket du client (PDIS IV.2.1.w).')
        : t('Reportée sur chaque nouveau ticket du client (PDIS IV.2.1.w).') })
  }
  const out = await ask({
    title: t('{a} le réglage {ref} ?', { a: libelleTransition(r.statut, vers, r.application), ref: r.ref }),
    body: <p>{vers === 'deploye' && r.application === 'keryx' ? t('Les alertes visées ne créeront plus de ticket : elles seront gardées et listées sur la fiche du réglage.')
      : vers === 'deploye' ? t("Déclarez le déploiement une fois le réglage en service dans Wazuh : Keryx n'écrit rien dans Wazuh.")
      : vers === 'valide' && !retrait ? t('La validation est faite par un manager autre que celui qui a proposé le réglage.')
      : vers === 'verifie' ? t('La comparaison des 14 jours avant et après la mise en service, affichée sur la fiche, est gardée à l’historique du réglage.')
      : retrait ? t('Le réglage n’est plus en service ; il reste au registre des règles avec sa date de retrait et ce motif.')
        : t('Le changement est inscrit à l\'historique du réglage et au journal d\'audit.')}</p>,
    fields, confirm: libelleTransition(r.statut, vers, r.application), danger: vers === 'abandonne' || retrait,
    action: (values) => api(`/reglages/${encodeURIComponent(r.ref)}/statut`, { method: 'POST', json: { statut: vers, ...values, ...(values.fin_jours ? { fin_jours: Number(values.fin_jours) } : {}) } }),
  })
  return out ? out.result : null
}
