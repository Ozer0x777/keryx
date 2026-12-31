import { t as tr } from '../../i18n.js'
import { useEffect, useState } from 'react'
import { api } from '../../api.js'
import { ActionStatus, useActionStatus } from '../../components/ActionStatus.jsx'
import { useConfirm } from '../../components/Confirm.jsx'
import { utcClock } from '../../dates.js'
import { formatUtc } from '../../labels.js'
import { exportDetail, exportTone } from '../../exportAudit.js'
import { tacheTone, tachesVue } from '../../taches.js'
import { controleDetail, controleTone } from '../../controleAudit.js'
import { rattrapageVue } from '../../rattrapage.js'

const ECARTS = { cle: 'clé maîtresse', depot: 'stockage des pièces', version: 'version de Keryx', deploiement: 'fichier de déploiement',
  fichiers: 'certificats et autorités', controle: 'répertoire des points de contrôle' }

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
      title: tr('Purger définitivement les raw alerts arrivées en fin de rétention ?'),
      body: <p>{tr("Les raw alerts des tickets clos, plus anciennes que la durée de rétention de leur client, sont supprimées sans retour possible. Les tickets, le registre des actions et les pièces sont conservés. La purge est tracée dans l'audit log.")}</p>,
      confirm: tr('Purger les alertes'), danger: true, action: send,
    })
    if (r) { setRet(r.result); trackPurge(async () => {}, tr('Purge effectuée à {h}', { h: utcClock() })) }
  }
  // Les valeurs d'état viennent du serveur, en français : on les compare telles quelles (traduites à l'affichage seulement).
  const tone = (v) => (['ok', 'disponible', 'configuré', 'adresse locale', 'adresse privée'].includes(v) ? 'ok'
    : ['non configuré', 'non activé'].includes(v) ? '' : ['adresse publique autorisée', 'adresse non résolue'].includes(v) ? 'warn' : 'danger')
  // Libellés sources (français) : traduits à l'affichage par tr(k).
  const rows = s ? [
    ['Base de données', s.database], ['Mail (SMTP)', s.smtp], ['Antivirus (ClamAV)', s.clamav],
    ...(s.modele ? [['Serveur du modèle de langage', s.modele]] : []),
  ] : []
  // Export syslog du journal d'audit : curseur, retard et dernière erreur lus en base ; rouge en échec ou en retard.
  const ex = s ? exportDetail(s.audit_export) : null
  // Tâches de fond (ADR-0043) : bail, dernier passage, durée et dernière erreur de chacune, lus en base.
  const tf = s ? tachesVue(s.taches) : null
  // Contrôle automatique du journal d'audit : vérification, rupture, dernier point de contrôle.
  const ct = s ? controleDetail(s.audit_controle) : null
  // Rattrapage des alertes de Wazuh 4.x (ADR-0049) : alertes que l'envoi du manager n'avait pas apportées.
  const rw = s ? rattrapageVue(s.rattrapage_w4) : null
  // Processus de Keryx en marche ; ce qui doit être identique entre eux et ne l'est pas (ADR-0048, section 27).
  const ins = s?.instances ? s.instances.liste.filter((i) => i.en_marche) : []
  return (
    <section className="card section" aria-label={tr("État du système")}>
      <header className="section-head"><h2>{tr("État du système")}</h2><button type="button" onClick={load}>{tr("Actualiser")}</button></header>
      {error && <p className="error" role="alert">{error}</p>}
      {s && <>
        <p className="muted small">{tr('Relevé du {when}', { when: formatUtc(s.generated_at) })}</p>
        <dl className="status-list">
          {rows.map(([k, v]) => <div key={k}><dt>{tr(k)}</dt><dd><span className={`pill ${tone(v)}`}>{tr(v)}</span></dd></div>)}
          {s.horloge_ecart_ms != null && <div><dt>{tr("Horloge")}</dt><dd><span className={`pill ${Math.abs(s.horloge_ecart_ms) > 2000 ? 'danger' : 'ok'}`}>{Math.abs(s.horloge_ecart_ms) > 2000 ? tr("décalée") : tr("à l'heure")}</span>{` · ${tr('{n} ms d\'écart avec la base', { n: s.horloge_ecart_ms })}`}</dd></div>}
          {ins.length > 0 && <div><dt>{tr("Instances")}</dt><dd><span className={`pill ${s.instances.ecarts.length ? 'danger' : 'ok'}`} data-testid="instances">{tr('{n} en marche', { n: ins.length })}</span>{` · ${[...new Set(ins.map((i) => i.machine))].join(', ')}`}</dd></div>}
          <div><dt>{tr("Export syslog")}</dt><dd><span className={`pill ${exportTone(s.syslog)}`}>{tr(s.syslog)}</span>{ex && ` · ${ex.fiable ? tr('{p}, rattrapage après panne', { p: ex.protocole }) : tr('{p}, livraison non garantie', { p: ex.protocole })}`}{ex && ex.retard > 0 && ` · ${tr('{n} entrée(s) en attente', { n: ex.retard })}`}</dd></div>
          {ct && <div><dt>{tr("Contrôle de l'audit log")}</dt><dd><span className={`pill ${controleTone(ct.etat)}`} data-testid="controle-journal">{tr(ct.etat)}</span>{ct.rompu && ct.seqDefaut != null && ` · ${tr('première entrée en défaut : {seq}', { seq: ct.seqDefaut })}`}{!ct.rompu && ct.point && ` · ${tr('dernier point de contrôle : entrée {seq}', { seq: ct.point.seq })}`}</dd></div>}
          <div><dt>{tr("Stockage des pièces")}</dt><dd><span className={`pill ${s.storage.includes('injoignable') ? 'danger' : 'ok'}`}>{tr(s.storage)}</span>{s.disk_free_mb != null && ` · ${tr('{free} Mo libres sur {total} Mo', { free: s.disk_free_mb, total: s.disk_total_mb })}`}</dd></div>
          <div><dt>{tr("Notifications en échec (24 h)")}</dt><dd><span className={`pill ${s.notifications_failed_24h ? 'danger' : 'ok'}`}>{s.notifications_failed_24h}</span></dd></div>
          <div><dt>{tr("Notifications en attente d'envoi depuis plus de 10 min")}</dt><dd><span className={`pill ${s.notifications_en_souffrance ? 'danger' : 'ok'}`}>{s.notifications_en_souffrance ?? 0}</span></dd></div>
          <div><dt>{tr("Sources Wazuh muettes")}</dt><dd><span className={`pill ${s.silent_sources ? 'warn' : 'ok'}`}>{s.silent_sources}</span></dd></div>
          {rw && <div><dt>{tr("Alertes Wazuh 4 rattrapées (24 h)")}</dt><dd><span className={`pill ${rw.total || rw.coupes.length ? 'warn' : rw.enEchec.length ? 'danger' : 'ok'}`} data-testid="rattrapage-w4">{rw.total}</span>{rw.enEchec.length > 0 && ` · ${tr('relecture en échec : {c}', { c: rw.enEchec.join(', ') })}`}{rw.coupes.length > 0 && ` · ${tr('coupé : {c}', { c: rw.coupes.join(', ') })}`}</dd></div>}
        </dl>
        {s.instances?.ecarts.length > 0 && <p className="error" role="alert">{tr('Différent d\'une instance à l\'autre : {l}. À corriger : elles doivent partager les mêmes réglages.', { l: s.instances.ecarts.map((e) => `${tr(ECARTS[e.quoi])} (${e.machines.join(', ')})`).join(' ; ') })}</p>}
        {ex && (
          <p className="muted small">
            {tr("Export syslog de l'audit log vers {dest} en {p} : la tâche d'export relit le journal après la dernière entrée envoyée. Après une panne du récepteur, les entrées en attente partent à son retour.", { dest: ex.destination, p: ex.protocole })}{' '}
            {!ex.fiable && <>{tr("UDP ne garantit ni la réception ni l'ordre et part en clair : préférer TLS.")}{' '}</>}
            {ex.fiable && !ex.chiffre && <>{tr('TCP part en clair : préférer TLS.')}{' '}</>}
            {tr("Entrées en attente d'export : {n}.", { n: ex.retard })}{' '}
            {ex.retardPortails > 0 && <>{tr('Dont journal des portails : {n}.', { n: ex.retardPortails })}{' '}</>}
            {ex.retardDepuis && <>{tr('Plus ancienne entrée en attente : {d}.', { d: formatUtc(ex.retardDepuis) })}{' '}</>}
            {ex.dernierSucces ? tr('Dernier envoi accepté : {d}.', { d: formatUtc(ex.dernierSucces) }) : tr('Aucun envoi accepté pour le moment.')}{' '}
            {tr("Essais d'envoi en échec : {n}.", { n: ex.echecs })}{' '}
            {ex.erreur && <>{tr('Dernière erreur ({d}) :', { d: formatUtc(ex.erreur.date) })} <span className="mono">{ex.erreur.texte}</span>{'. '}</>}
            {ex.details === 'masques' && <>{tr("Détails des entrées masqués : seul leur hash SHA-256 est envoyé.")}{' '}</>}
            {ex.details === 'complets' && <>{tr("Détails des entrées envoyés en entier (contenu de tickets compris).")}{' '}</>}
            {ex.tronquees > 0 && <>{tr('Entrées résumées car plus longues que {n} octets : {t}.', { n: ex.maxOctets, t: ex.tronquees })}{' '}</>}
            {!ex.tache && tr("Ce processus n'exporte pas lui-même (KERYX_SYSLOG_POLL_S=0) : un autre processus de l'API doit le faire.")}
          </p>
        )}
        {rw && (
          <p className="muted small">
            {tr("Rattrapage des alertes de Wazuh 4 : Keryx relit dans l'indexer de chaque client les alertes de plus de {n} min et ingère celles que l'envoi du manager n'a pas apportées. Clients suivis : {c}.", { n: rw.delaiMin, c: rw.suivis })}{' '}
            {rw.coupeInstance && <>{tr("Coupé pour toute l'instance (KERYX_RATTRAPAGE_W4_POLL_S=0).")}{' '}</>}
            {rw.avecRattrapage.length > 0 && <>{tr("Alertes rattrapées depuis 24 h : {l}. La chaîne d'envoi de ces clients en a perdu ou retardé : vérifier le manager Wazuh et son script d'envoi.", { l: rw.avecRattrapage.map((c) => `${c.client} (${c.rattrapees})`).join(', ') })}{' '}</>}
            {rw.coupes.length > 0 && tr("Rattrapage coupé par un Admin : {c}. Une alerte perdue par l'envoi n'y ouvre pas de ticket.", { c: rw.coupes.join(', ') })}
          </p>
        )}
        {tf && <>
          <h3>{tr("Tâches de fond")}</h3>
          <p className="muted small">
            {tr("Tâches périodiques exécutées {lieu}. Chaque tâche tient un bail en base pendant son passage : elle ne tourne jamais deux fois en même temps, même avec plusieurs processus.", { lieu: tr(tf.lieu) })}{' '}
            {tf.mode === 'worker' && <>{tr("L'API n'en exécute aucune : si les tâches sont en retard, vérifier que le worker tourne.")}{' '}</>}
            {tf.coupees > 0 && tr('Tâches coupées par leur réglage ou sans objet dans ce déploiement : {n}.', { n: tf.coupees })}
          </p>
          {(tf.retards > 0 || tf.echecs > 0) && <p className="error" role="alert">{tr('Tâches en retard : {r}. Tâches dont le dernier passage a échoué : {e}.', { r: tf.retards, e: tf.echecs })}</p>}
          {tf.actives.length > 0 && (
            <div className="table-wrap" tabIndex={0} role="region" aria-label={tr('Tâches de fond')}><table className="grid">
              <thead><tr><th scope="col">{tr('Tâche')}</th><th scope="col">{tr('État')}</th><th scope="col">{tr('Dernier passage')}</th><th scope="col">{tr('Durée')}</th><th scope="col">{tr('Processus')}</th><th scope="col">{tr('Dernière erreur')}</th></tr></thead>
              <tbody>{tf.actives.map((t) => (
                <tr key={t.nom}>
                  <th scope="row">{tr(t.libelle)}<div className="muted small">{tr('toutes les {n} s', { n: t.intervalle })}</div></th>
                  <td><span className={`pill ${tacheTone(t.etat)}`}>{tr(t.etat)}</span></td>
                  <td>{t.dernier ? formatUtc(t.dernier) : tr('jamais')}</td>
                  <td>{t.duree}</td>
                  <td className="mono small">{t.processus}</td>
                  <td>{t.erreur && <><span className="mono">{t.erreur.texte}</span>{t.erreur.date && ` (${formatUtc(t.erreur.date)})`}</>}</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </>}
      </>}
      {ct && (
        <p className="muted small">
          {tr("Contrôle automatique de l'audit log : la chaîne et les sceaux sont revérifiés depuis le dernier point de contrôle vérifié, puis un point de contrôle est posé, conservé et exporté avec le journal.")}{' '}
          {ct.rompu && <><strong>{tr("Chaîne ROMPUE à l'entrée {seq} ({motif}), constatée le {d}. Prévenir le RSSI ; aucun point de contrôle n'est posé tant que la rupture n'est pas traitée.", { seq: ct.seqDefaut, motif: tr(ct.motif || ''), d: formatUtc(ct.rompuDepuis) })}</strong>{' '}</>}
          {ct.verifieAt ? tr('Dernière vérification : {d} ({p}).', { d: formatUtc(ct.verifieAt), p: tr(ct.portee || '') }) : tr('Aucune vérification automatique pour le moment.')}{' '}
          {ct.completeAt && <>{tr('Dernière vérification complète : {d}.', { d: formatUtc(ct.completeAt) })}{' '}</>}
          {ct.point && <>{tr('Dernier point de contrôle ({d}) :', { d: formatUtc(ct.point.date) })} <span className="mono">{ct.point.valeur}</span>{'. '}</>}
          {ct.point?.horodatage && <>{tr('Horodaté (RFC 3161) : {d}.', { d: formatUtc(ct.point.horodatage) })}{' '}</>}
          {ct.fichier && <>{tr('Fichier externe : {f}.', { f: ct.fichier })}{' '}</>}
          {ct.erreurFichier && <>{tr('Écriture du fichier externe en échec :')} <span className="mono">{ct.erreurFichier}</span>{'. '}</>}
          {ct.erreurHorodatage && <>{tr("Timestamp du dernier point en échec :")} <span className="mono">{ct.erreurHorodatage}</span>{'. '}</>}
          {ct.reprise && <>{tr("Reprise décidée le {d} après la rupture de l'entrée {seq} : ce qui précède n'est plus relu par la tâche.", { d: formatUtc(ct.reprise.date), seq: ct.reprise.seq })}{' '}</>}
          {ct.portailsRompus.length > 0 && <><strong>{tr('Journal de portail rompu : {c}.', { c: ct.portailsRompus.map((p) => tr('{c} (entrée {seq})', { c: p.client, seq: p.seq })).join(', ') })}</strong>{' '}</>}
          {ct.tache ? tr('Passage toutes les {h} h.', { h: ct.heures }) : tr("Ce processus ne lance pas le contrôle (KERYX_AUDIT_CONTROLE_S=0) : un autre processus doit le faire, ou la commande keryx controle-journal.")}
        </p>
      )}
      <h3>{tr("Rétention des raw alerts")}</h3>
      <p className="muted small">{tr("Seules les raw alerts des tickets clos, plus anciennes que la durée du client, sont supprimées. Les tickets, le registre des actions et les pièces sont conservés. La durée d'un client se règle dans sa fiche ; sans valeur propre, la durée par défaut ci-dessous s'applique.")}</p>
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
          <ul className="small">{ret.items.map((r) => <li key={r.client}>{r.months === null
            ? tr('Serveurs partagés : {n} alerte(s) écartée(s) arrivée(s) au bout de leur durée', { n: r.ecartees })
            : r.conserve
            ? tr('{client} : contexte conservé toute la prestation, aucune purge', { client: r.client })
            : tr('{client} : {n} alerte(s) antérieure(s) au {before} ({months} mois)', { client: r.client, n: r.alerts, before: r.before, months: r.months })}</li>)}</ul>
        </div>
      )}
    </section>
  )
}
