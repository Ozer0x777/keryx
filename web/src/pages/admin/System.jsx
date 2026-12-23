import { t as tr } from '../../i18n.js'
import { useEffect, useState } from 'react'
import { api } from '../../api.js'
import { ActionStatus, useActionStatus } from '../../components/ActionStatus.jsx'
import { useConfirm } from '../../components/Confirm.jsx'
import { utcClock } from '../../dates.js'
import { formatUtc } from '../../labels.js'
import { exportDetail, exportTone } from '../../exportAudit.js'

export default function System() {
  const [s, setS] = useState(null)
  const [error, setError] = useState('')
  const [ret, setRet] = useState(null)
  const [rs, setRs] = useState(null)        // réglage de rétention par défaut : { months, source, minimum, maximum }
  const [months, setMonths] = useState('')
  const [saved, trackSave] = useActionStatus()     // durée par défaut : retour à côté de « Enregistrer »
  const [purge, trackPurge] = useActionStatus()    // simulation / purge : retour à côté des deux boutons
  const [ask, dialog] = useConfirm()
  const load = () => api('/admin/system').then(setS).catch((e) => setError(e.message))
  const loadRs = () => api('/admin/settings/retention').then((r) => { setRs(r); setMonths(String(r.months)) }).catch((e) => setError(e.message))
  useEffect(() => { load(); loadRs() }, [])
  const saveRs = (value) => trackSave(async () => {
    const r = await api('/admin/settings/retention', { method: 'PUT', json: { months: value } })
    setRs(r); setMonths(String(r.months))
  })
  const retention = async (dry) => {
    const send = () => api('/admin/retention', { method: 'POST', json: { dry_run: dry } })
    if (dry) { const r = await trackPurge(send, tr('Simulation faite à {h}', { h: utcClock() })); if (r) setRet(r); return }
    const r = await ask({
      title: tr('Purger définitivement les alertes brutes arrivées en fin de rétention ?'),
      body: <p>{tr("Les alertes brutes des tickets clos, plus anciennes que la durée de rétention de leur client, sont supprimées sans retour possible. Les tickets, le registre des actions et les pièces sont conservés. La purge est tracée dans le journal d'audit.")}</p>,
      confirm: tr('Purger les alertes'), danger: true, action: send,
    })
    if (r) { setRet(r.result); trackPurge(async () => {}, tr('Purge effectuée à {h}', { h: utcClock() })) }
  }
  // Les valeurs d'état viennent du serveur, en français : on les compare telles quelles (traduites à l'affichage seulement).
  const tone = (v) => (['ok', 'disponible', 'configuré', 'adresse locale', 'adresse privée'].includes(v) ? 'ok'
    : ['non configuré', 'non activé'].includes(v) ? '' : ['adresse publique autorisée', 'adresse non résolue'].includes(v) ? 'warn' : 'danger')
  // Libellés sources (français) : traduits à l'affichage par tr(k).
  const rows = s ? [
    ['Base de données', s.database], ['Courriel (SMTP)', s.smtp], ['Antivirus (ClamAV)', s.clamav],
    ...(s.modele ? [['Serveur du modèle de langage', s.modele]] : []),
  ] : []
  // Export syslog du journal d'audit : curseur, retard et dernière erreur lus en base ; rouge en échec ou en retard.
  const ex = s ? exportDetail(s.audit_export) : null
  return (
    <section className="card section" aria-label={tr("État du système")}>
      <header className="section-head"><h2>{tr("État du système")}</h2><button type="button" onClick={load}>{tr("Actualiser")}</button></header>
      {error && <p className="error" role="alert">{error}</p>}
      {s && <>
        <p className="muted small">{tr('Relevé du {when}', { when: formatUtc(s.generated_at) })}</p>
        <dl className="status-list">
          {rows.map(([k, v]) => <div key={k}><dt>{tr(k)}</dt><dd><span className={`pill ${tone(v)}`}>{tr(v)}</span></dd></div>)}
          <div><dt>{tr("Export syslog")}</dt><dd><span className={`pill ${exportTone(s.syslog)}`}>{tr(s.syslog)}</span>{ex && ` · ${ex.fiable ? tr('{p}, rattrapage après panne', { p: ex.protocole }) : tr('{p}, livraison non garantie', { p: ex.protocole })}`}{ex && ex.retard > 0 && ` · ${tr('{n} entrée(s) en attente', { n: ex.retard })}`}</dd></div>
          <div><dt>{tr("Stockage des pièces")}</dt><dd><span className={`pill ${s.storage.includes('injoignable') ? 'danger' : 'ok'}`}>{tr(s.storage)}</span>{s.disk_free_mb != null && ` · ${tr('{free} Mo libres sur {total} Mo', { free: s.disk_free_mb, total: s.disk_total_mb })}`}</dd></div>
          <div><dt>{tr("Notifications en échec (24 h)")}</dt><dd><span className={`pill ${s.notifications_failed_24h ? 'danger' : 'ok'}`}>{s.notifications_failed_24h}</span></dd></div>
          <div><dt>{tr("Notifications en attente d'envoi depuis plus de 10 min")}</dt><dd><span className={`pill ${s.notifications_en_souffrance ? 'danger' : 'ok'}`}>{s.notifications_en_souffrance ?? 0}</span></dd></div>
          <div><dt>{tr("Sources Wazuh muettes")}</dt><dd><span className={`pill ${s.silent_sources ? 'warn' : 'ok'}`}>{s.silent_sources}</span></dd></div>
        </dl>
        {ex && (
          <p className="muted small">
            {tr("Export syslog du journal d'audit vers {dest} en {p} : la tâche d'export relit le journal après la dernière entrée envoyée. Après une panne du récepteur, les entrées en attente partent à son retour.", { dest: ex.destination, p: ex.protocole })}{' '}
            {!ex.fiable && <>{tr("UDP ne garantit ni la réception ni l'ordre et part en clair : préférer TLS.")}{' '}</>}
            {ex.fiable && !ex.chiffre && <>{tr('TCP part en clair : préférer TLS.')}{' '}</>}
            {tr("Entrées en attente d'export : {n}.", { n: ex.retard })}{' '}
            {ex.retardPortails > 0 && <>{tr('Dont journal des portails : {n}.', { n: ex.retardPortails })}{' '}</>}
            {ex.retardDepuis && <>{tr('Plus ancienne entrée en attente : {d}.', { d: formatUtc(ex.retardDepuis) })}{' '}</>}
            {ex.dernierSucces ? tr('Dernier envoi accepté : {d}.', { d: formatUtc(ex.dernierSucces) }) : tr('Aucun envoi accepté pour le moment.')}{' '}
            {tr("Essais d'envoi en échec : {n}.", { n: ex.echecs })}{' '}
            {ex.erreur && <>{tr('Dernière erreur ({d}) :', { d: formatUtc(ex.erreur.date) })} <span className="mono">{ex.erreur.texte}</span>{'. '}</>}
            {ex.details === 'masques' && <>{tr("Détails des entrées masqués : seule leur empreinte SHA-256 est envoyée.")}{' '}</>}
            {ex.details === 'complets' && <>{tr("Détails des entrées envoyés en entier (contenu de tickets compris).")}{' '}</>}
            {ex.tronquees > 0 && <>{tr('Entrées résumées car plus longues que {n} octets : {t}.', { n: ex.maxOctets, t: ex.tronquees })}{' '}</>}
            {!ex.tache && tr("Ce processus n'exporte pas lui-même (KERYX_SYSLOG_POLL_S=0) : un autre processus de l'API doit le faire.")}
          </p>
        )}
      </>}
      <h3>{tr("Rétention des alertes brutes")}</h3>
      <p className="muted small">{tr("Seules les alertes brutes des tickets clos, plus anciennes que la durée du client, sont supprimées. Les tickets, le registre des actions et les pièces sont conservés. La durée d'un client se règle dans sa fiche ; sans valeur propre, la durée par défaut ci-dessous s'applique.")}</p>
      {rs && (
        <form className="row gap wrap" onSubmit={(e) => { e.preventDefault(); saveRs(Number(months)) }}>
          <label>{tr("Durée de rétention par défaut, en mois")}
            <input type="number" min={rs.minimum} max={rs.maximum} value={months} onChange={(e) => setMonths(e.target.value)} required />
          </label>
          <button type="submit">{tr("Enregistrer")}</button>
          <button type="button" onClick={() => saveRs(null)}>{tr("Revenir au minimum")}</button>
          {saved?.ok && <ActionStatus state={saved} live />}
        </form>
      )}
      {rs && <p className="muted small">{tr("Minimum {min} mois (exigence PDIS), maximum {max}. Origine de la valeur actuelle : {source}.", { min: rs.minimum, max: rs.maximum, source: tr(rs.source === 'reglage' ? 'réglage de l\'administrateur' : rs.source === 'environnement' ? 'variable d\'environnement' : 'minimum par défaut') })}</p>}
      {saved?.error && <ActionStatus state={saved} />}
      <div className="row gap wrap retention-actions"><button type="button" onClick={() => retention(true)}>{tr("Simuler")}</button><button type="button" className="danger" onClick={() => retention(false)}>{tr("Purger")}</button><ActionStatus state={purge} live /></div>
      {dialog}
      {ret && (
        <div role="status">
          <p className="banner ok">{ret.dry_run ? tr('Simulation') : tr('Purge effectuée')} : {ret.total} {tr('alerte(s)')} {ret.dry_run ? tr('concernée(s)') : tr('supprimée(s)')}.</p>
          <ul className="small">{ret.items.map((r) => <li key={r.client}>{r.conserve
            ? tr('{client} : contexte conservé toute la prestation, aucune purge', { client: r.client })
            : tr('{client} : {n} alerte(s) antérieure(s) au {before} ({months} mois)', { client: r.client, n: r.alerts, before: r.before, months: r.months })}</li>)}</ul>
        </div>
      )}
    </section>
  )
}
