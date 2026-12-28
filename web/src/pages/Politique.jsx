import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useConfirm } from '../components/Confirm.jsx'
import { api, downloadBlob } from '../api.js'
import { ActionStatus, useActionStatus } from '../components/ActionStatus.jsx'
import { t as tr } from '../i18n.js'
import { TLPS, formatUtc } from '../labels.js'

// Politique des clients, réglée par le manager pour chacun de ses clients :
// - TLP plancher (ADR-0033) : les tickets et les pièces naissent à ce niveau ; un analyste ne peut pas descendre en
//   dessous. Relever le plancher relève les tickets ouverts qui sont en dessous ; le baisser ne baisse aucun ticket.
// - Astreinte (ADR-0032) : criticités qui préviennent le canal d'astreinte, délai avant escalade, canaux choisis parmi
//   ceux que l'Admin a déclarés ; délai d'acquittement dans le rapport remis au client.
const CRITICITES = ['Critique', 'Élevée', 'Moyenne', 'Faible']

function Client({ c, canaux, onSaved, onDirty }) {
  const [plancher, setPlancher] = useState(c.tlp_plancher || '')
  const [niveau, setNiveau] = useState(c.niveau_classification_defaut)
  const [versionRegles, setVersionRegles] = useState(c.version_regles || '')
  const [rapport, setRapport] = useState(Boolean(c.acquittement_rapport))
  const [vt, setVt] = useState(Boolean(c.virustotal_autorise))
  const [ast, setAst] = useState(c.astreinte)
  const [secours, setSecours] = useState(c.notif_secours.canal_id || '')
  const [essai, setEssai] = useState(c.notif_secours)
  const [essaiStatus, trackEssai, setEssaiStatus] = useActionStatus()
  const [bat, setBat] = useState({ active: c.battement.active, periode_min: c.battement.periode_min, delai_min: c.battement.delai_min })
  const [seuil, setSeuil] = useState(c.seuil_reglage)
  const [dedie, setDedie] = useState(Boolean(c.wazuh_manager_dedie))
  const [versionWazuh, setVersionWazuh] = useState(c.wazuh_version_forcee || '')
  const [status, track, setStatus] = useActionStatus()
  const changed = plancher !== (c.tlp_plancher || '') || rapport !== Boolean(c.acquittement_rapport)
    || niveau !== c.niveau_classification_defaut || versionRegles !== (c.version_regles || '')
    || secours !== (c.notif_secours.canal_id || '') || vt !== Boolean(c.virustotal_autorise)
    || JSON.stringify(ast) !== JSON.stringify(c.astreinte)
    || bat.active !== c.battement.active || bat.periode_min !== c.battement.periode_min || bat.delai_min !== c.battement.delai_min
    || JSON.stringify(seuil) !== JSON.stringify(c.seuil_reglage) || dedie !== Boolean(c.wazuh_manager_dedie)
    || versionWazuh !== (c.wazuh_version_forcee || '')
  useEffect(() => { onDirty?.(changed) }, [changed, onDirty])
  const set = (patch) => setAst((a) => ({ ...a, ...patch }))
  const crit = (x, on) => set({ criticites: CRITICITES.filter((k) => (k === x ? on : ast.criticites.includes(k))) })
  const save = async () => {
    const json = {
      tlp_plancher: plancher || null, acquittement_rapport: rapport,
      niveau_classification_defaut: niveau, version_regles: versionRegles,
      notif_secours_canal_id: secours || null, virustotal_autorise: vt,
      astreinte_active: ast.active, astreinte_criticites: ast.criticites, astreinte_delais: ast.delais,
      astreinte_canal_id: ast.canal_id || null, escalade_canal_id: ast.escalade_canal_id || null,
      battement_active: bat.active, battement_periode_min: bat.periode_min, battement_delai_min: bat.delai_min,
      seuil_reglage: seuil, wazuh_manager_dedie: dedie, wazuh_version_forcee: versionWazuh || null,
    }
    const r = await track(() => api(`/politique/${encodeURIComponent(c.key)}`, { method: 'PUT', json }))
    if (!r) return
    onSaved(r)
    setAst(r.astreinte)
    setEssai(r.notif_secours)
    setBat({ active: r.battement.active, periode_min: r.battement.periode_min, delai_min: r.battement.delai_min })
    setSeuil(r.seuil_reglage)
    setDedie(Boolean(r.wazuh_manager_dedie))
    setVersionWazuh(r.wazuh_version_forcee || '')
    const msgs = []
    if (r.tickets_releves.length) msgs.push(tr('{n} ticket(s) ouvert(s) relevé(s) au plancher.', { n: r.tickets_releves.length }))
    if (r.reglages_ouverts?.length) msgs.push(tr('{n} réglage(s) de règle ouvert(s) par le seuil : {refs}.', { n: r.reglages_ouverts.length, refs: r.reglages_ouverts.join(', ') }))
    setStatus({ ok: msgs.length ? `${tr('Enregistré.')} ${msgs.join(' ')}` : tr('Enregistré.') })
  }
  const id = (x) => `${x}-${c.key}`
  return (
    <section className="card section" aria-label={c.name}>
      <header className="section-head"><h2><span className="mono">{c.key}</span> · {c.name}</h2><div className="section-liens"><Link to={`/contexte/${encodeURIComponent(c.key)}`} aria-label={tr('Contexte client de {c}', { c: c.name })}>{tr('Contexte client')}</Link></div></header>
      <div className="section-body stack">
        <h3>{tr('Marquage')}</h3>
        <label>{tr('TLP plancher')}
          <select value={plancher} aria-describedby={id('plancher')} onChange={(e) => setPlancher(e.target.value)}>
            <option value="">{tr('Aucun (tickets en TLP:AMBER, sans plancher)')}</option>
            {TLPS.map((x) => <option key={x} value={x}>{x}</option>)}
          </select>
        </label>
        <p className="field-hint" id={id('plancher')}>{tr("Les nouveaux tickets et pièces de ce client naissent à ce niveau. Un analyste peut monter, jamais descendre en dessous ; un manager peut descendre un ticket en dessous avec un motif. Relever le plancher relève les tickets ouverts qui sont en dessous ; le baisser ne baisse aucun ticket.")}</p>

        <div className="grid2">
          <label>{tr('Niveau de classification par défaut des incidents')}
            <select value={niveau} onChange={(e) => setNiveau(e.target.value)}>
              {['Non protégé', 'Diffusion Restreinte'].map((x) => <option key={x} value={x}>{tr(x)}</option>)}
            </select></label>
          <label>{tr('Version du jeu de règles de détection en service')}
            <input value={versionRegles} maxLength={120} placeholder={tr('ex. wazuh-4.9.1 + règles locales 2026-11-20')} onChange={(e) => setVersionRegles(e.target.value)} /></label>
        </div>
        <p className="field-hint">{tr("Reportés sur chaque nouveau ticket (PDIS IV.2.1.w). Seul un manager abaisse ensuite le niveau d'un ticket.")}</p>

        <h3>{tr('Notification du client')}</h3>
        <label>{tr('Moyen secondaire de notification (si le courriel échoue)')}
          <select value={secours} onChange={(e) => setSecours(e.target.value)} disabled={canaux.length === 0}>
            <option value="">{tr('Aucun')}</option>
            {canaux.map((k) => <option key={k.id} value={k.id}>{k.name}</option>)}
          </select></label>
        <p className={essai.essai_en_retard ? 'banner warn' : 'field-hint'}>
          {essai.canal_id
            ? (essai.teste_le ? tr('Dernier essai réussi : {d}.', { d: formatUtc(essai.teste_le) }) : tr('Jamais essayé.')) + ' ' + tr('Le référentiel demande un essai au moins tous les six mois (PDIS IV.2.3.b).')
            : tr('Le référentiel demande deux moyens de notification (PDIS IV.2.3.b) : choisir un canal déclaré par l\u2019Admin, par exemple un webhook vers un service de SMS.')}
        </p>
        {essai.canal_id && secours === essai.canal_id && (
          <div><button type="button" onClick={async () => {
            const r = await trackEssai(() => api(`/politique/${encodeURIComponent(c.key)}/essai-secours`, { method: 'POST' }))
            if (!r) return
            setEssai(r.notif_secours)
            setEssaiStatus(r.statut === 'envoye' ? { ok: tr('Essai envoyé.') } : { error: tr('Échec de l\u2019essai ({e}{code}).', { e: r.erreur, code: r.code ? `, ${r.code}` : '' }) })
          }}>{tr('Essayer le moyen secondaire')}</button><ActionStatus state={essaiStatus} /></div>
        )}

        <h3>{tr('Astreinte')}</h3>
        {canaux.length === 0
          ? <p className="muted small">{tr("Aucun canal d'astreinte n'est déclaré : l'Admin les ajoute dans Administration > Canaux d'astreinte.")}</p>
          : <>
            <label className="check"><input type="checkbox" checked={ast.active} onChange={(e) => set({ active: e.target.checked })} />{' '}
              {tr("Prévenir l'astreinte à l'ouverture d'un ticket de ce client")}</label>
            <div className="grid2">
              <label>{tr("Canal d'astreinte")}
                <select value={ast.canal_id || ''} onChange={(e) => set({ canal_id: e.target.value || null })}>
                  <option value="">{tr('Aucun')}</option>
                  {canaux.map((k) => <option key={k.id} value={k.id}>{k.name}</option>)}
                </select></label>
              <label>{tr("Canal d'escalade")}
                <select value={ast.escalade_canal_id || ''} onChange={(e) => set({ escalade_canal_id: e.target.value || null })}>
                  <option value="">{tr('Aucun (pas d’escalade)')}</option>
                  {canaux.map((k) => <option key={k.id} value={k.id}>{k.name}</option>)}
                </select></label>
            </div>
            <fieldset>
              <legend>{tr("Criticités qui préviennent l'astreinte, et délai avant escalade sans prise en charge")}</legend>
              <div className="table-wrap" tabIndex={0} role="region" aria-label={tr('Délais d’escalade de {c}', { c: c.name })}><table className="grid">
                <thead><tr><th scope="col">{tr('Criticité')}</th><th scope="col">{tr('Prévient')}</th><th scope="col">{tr('Escalade après (minutes)')}</th></tr></thead>
                <tbody>{CRITICITES.map((k) => (
                  <tr key={k}>
                    <th scope="row">{tr(k)}</th>
                    <td><input type="checkbox" aria-label={tr('{k} : prévenir l’astreinte', { k: tr(k) })} checked={ast.criticites.includes(k)} onChange={(e) => crit(k, e.target.checked)} /></td>
                    <td><input type="number" min={1} max={1440} aria-label={tr('{k} : escalade après (minutes)', { k: tr(k) })} value={ast.delais[k]}
                      onChange={(e) => set({ delais: { ...ast.delais, [k]: Number(e.target.value) || 1 } })} /></td>
                  </tr>
                ))}</tbody>
              </table></div>
            </fieldset>
            <p className="field-hint">{tr("Sans prise en charge, affectation, changement de statut ou qualification dans ce délai, Keryx prévient une fois le canal d'escalade, puis s'arrête. Le message ne contient que la référence, le client, la criticité et le lien, sauf si le canal prévoit le titre.")}</p>
          </>}
        <h3>{tr('Battement de cœur de la chaîne Wazuh')}</h3>
        <label className="check"><input type="checkbox" checked={bat.active} onChange={(e) => setBat({ ...bat, active: e.target.checked })} />{' '}
          {tr("Surveiller le battement de cœur de ce client")}</label>
        <div className="grid2">
          <label>{tr('Période de la tâche planifiée (minutes)')}
            <input type="number" min={1} max={60} value={bat.periode_min} onChange={(e) => setBat({ ...bat, periode_min: Number(e.target.value) || 1 })} /></label>
          <label>{tr("Alerte sans battement après (minutes)")}
            <input type="number" min={2} max={1440} value={bat.delai_min} aria-describedby={id('battement')} onChange={(e) => setBat({ ...bat, delai_min: Number(e.target.value) || 2 })} /></label>
        </div>
        <p className="field-hint" id={id('battement')}>{tr("Une ligne de test part du manager Wazuh à chaque période et traverse toute la chaîne (integrations/wazuh, section 7). Sans elle au-delà du délai (au moins deux périodes), l'équipe voit un bandeau et le canal d'astreinte est prévenu : des alertes peuvent ne plus arriver.")}</p>
        {c.battement.active && (
          <p className={c.battement.manquant_depuis ? 'banner danger' : 'muted small'} role={c.battement.manquant_depuis ? 'alert' : undefined}>
            {c.battement.manquant_depuis
              ? tr('Chaîne muette : aucun battement depuis {d}.', { d: formatUtc(c.battement.dernier || c.battement.manquant_depuis) })
              : c.battement.dernier ? tr('Dernier battement : {d} ({s}).', { d: formatUtc(c.battement.dernier), s: c.battement.source || '?' }) : tr('Aucun battement reçu pour l’instant.')}
          </p>
        )}

        <h3>{tr('Version de Wazuh')}</h3>
        <label>{tr('Version de Wazuh de ce client')}
          <select value={versionWazuh} aria-describedby={id('version-wazuh')} onChange={(e) => setVersionWazuh(e.target.value)}>
            <option value="">{tr('Automatique (actuellement : Wazuh {v})', { v: c.wazuh_version_forcee ? '?' : c.wazuh_version })}</option>
            <option value="4">{tr('Wazuh 4')}</option>
            <option value="5">{tr('Wazuh 5')}</option>
          </select>
        </label>
        <p className="field-hint" id={id('version-wazuh')}>{tr("Automatique : la version lue sur le manager du client ({m}), sinon le format des dernières alertes reçues. Elle décide du générateur de règles, des index lus pour le parc et du contrôle des réglages. Chaque alerte reste lue dans son propre format, quelle que soit la version choisie.", { m: c.wazuh_manager_version || tr('non relevée') })}</p>
        {c.wazuh5?.active && (
          <p className={c.wazuh5.erreur ? 'banner danger' : 'muted small'} role={c.wazuh5.erreur ? 'alert' : undefined}>
            {c.wazuh5.erreur
              ? tr('Lecture des alertes de Wazuh 5 en échec : {e}', { e: c.wazuh5.erreur })
              : c.wazuh5.lu_le ? tr('Alertes de Wazuh 5 lues dans l’indexeur du client. Dernière lecture : {d}.', { d: formatUtc(c.wazuh5.lu_le) }) : tr('Alertes de Wazuh 5 : première lecture en attente.')}
          </p>
        )}

        {c.rattrapage?.concerne && (c.rattrapage.erreur || !c.rattrapage.active || c.rattrapage.rattrapees_24h > 0) && (
          <p className={c.rattrapage.active && c.rattrapage.erreur ? 'banner danger' : 'banner warn'} role="alert" data-testid="rattrapage-politique">
            {!c.rattrapage.active
              ? tr("Rattrapage des alertes de Wazuh 4 coupé par un Admin : une alerte que l'envoi du manager n'apporte pas n'ouvre pas de ticket.")
              : c.rattrapage.erreur
                ? tr('Rattrapage des alertes de Wazuh 4 en échec : {e}', { e: c.rattrapage.erreur })
                : tr("Alertes de Wazuh 4 rattrapées dans l'indexeur depuis 24 h : {n}. L'envoi par le manager ne les avait pas apportées : vérifier la chaîne d'envoi de ce client.", { n: c.rattrapage.rattrapees_24h })}
          </p>
        )}

        <h3>{tr('Réglage des règles de détection')}</h3>
        <label className="check"><input type="checkbox" checked={seuil.actif} onChange={(e) => setSeuil({ ...seuil, actif: e.target.checked })} />{' '}
          {tr('Ouvrir seul un réglage « à examiner » quand une règle devient trop bruyante')}</label>
        <div className="grid3">
          <label>{tr('Taux de faux positifs (%)')}
            <input type="number" min={1} max={100} value={seuil.taux_fp} disabled={!seuil.actif} aria-describedby={id('seuil')} onChange={(e) => setSeuil({ ...seuil, taux_fp: Math.min(100, Math.max(1, Number(e.target.value) || 1)) })} /></label>
          <label>{tr('Tickets qualifiés, au moins')}
            <input type="number" min={1} max={1000} value={seuil.min_qualifies} disabled={!seuil.actif} aria-describedby={id('seuil')} onChange={(e) => setSeuil({ ...seuil, min_qualifies: Math.min(1000, Math.max(1, Number(e.target.value) || 1)) })} /></label>
          <label>{tr('Sur les derniers (jours)')}
            <input type="number" min={1} max={366} value={seuil.fenetre_j} disabled={!seuil.actif} aria-describedby={id('seuil')} onChange={(e) => setSeuil({ ...seuil, fenetre_j: Math.min(366, Math.max(1, Number(e.target.value) || 1)) })} /></label>
        </div>
        <p className="field-hint" id={id('seuil')}>{tr("Taux calculé sur les tickets qualifiés de la règle. Le réglage ouvert reste à décrire et à faire valider par un manager : rien n'est appliqué d'office. Pas de second réglage tant qu'un autre est en cours sur la même règle, ni pendant la fenêtre qui suit un réglage clos. Choix du projet : 50 % sur au moins 10 tickets en 30 jours.")}</p>
        <label className="check"><input type="checkbox" checked={dedie} aria-describedby={id('dedie')} onChange={(e) => setDedie(e.target.checked)} />{' '}
          {tr('Manager Wazuh dédié à ce client')}</label>
        <p className="field-hint" id={id('dedie')}>{tr('Non coché, le manager est tenu pour partagé : les règles générées par Keryx sont limitées aux agents connus du client et aucune règle n’est désactivée. À cocher seulement si le manager ne sert que ce client.')}</p>
        {dedie && c.wazuh_manager_dedie && c.wazuh_manager_partage && <p className="banner" role="status">{tr('Tenu pour partagé malgré la déclaration : {r}', { r: tr(c.wazuh_manager_partage) })}</p>}

        <h3>{tr('Accords du client')}</h3>
        <label className="check"><input type="checkbox" checked={vt} onChange={(e) => setVt(e.target.checked)} />{' '}
          {tr("Le client autorise la recherche de ses empreintes chez VirusTotal (une empreinte part chez ce tiers, PDIS IV.1.g)")}</label>

        <h3>{tr('Rapport')}</h3>
        <label className="check"><input type="checkbox" checked={rapport} onChange={(e) => setRapport(e.target.checked)} />{' '}
          {tr("Inclure le délai d'acquittement dans le rapport périodique remis au client")}</label>
        {/* Barre d'enregistrement collante (A06) : visible tant que la politique a des modifications non enregistrées. */}
        <div className={`save-bar${changed ? ' dirty' : ''}`}>
          {changed && <span className="small">{tr('Modifications non enregistrées')}</span>}
          <button type="button" className="primary" onClick={save} disabled={!changed}>{tr('Enregistrer')}</button>
          <ActionStatus state={status} />
        </div>

        <h3>{tr('Réversibilité')}</h3>
        <p className="field-hint">{tr("Toutes les données du client dans une archive ZIP (tickets et leur contexte, pièces, notifications, parc, journal d'audit), avec l'empreinte de chaque fichier (PDIS IV.5.2.b). La destruction en fin de prestation se fait ensuite sur le serveur : keryx destroy-client.")}</p>
        <div><button type="button" onClick={() => track(async () => { downloadBlob(await api(`/politique/${encodeURIComponent(c.key)}/export`), `keryx-${c.key}.zip`); return true }, tr('Export téléchargé.'))}>{tr('Exporter toutes les données du client (ZIP)')}</button></div>
      </div>
    </section>
  )
}

// Criticité initiale imposée par règle Wazuh, pour un, plusieurs ou tous les clients du manager. Aucune règle en dur :
// chacun règle les siennes ; le niveau Wazuh reste le seuil d'entrée.
function CriticiteRegles({ items, onChange }) {
  const [regle, setRegle] = useState('')
  const [crit, setCrit] = useState('Élevée')
  const [choix, setChoix] = useState([])
  const [status, track] = useActionStatus()
  const tous = choix.length === 0
  const regles = {}
  items.forEach((c) => Object.entries(c.criticite_regles || {}).forEach(([r, v]) => { (regles[r] ||= []).push(`${c.key} : ${tr(v)}`) }))
  const appliquer = (json, ok) => track(async () => { await api('/politique/criticite-regles', { method: 'PUT', json }); await onChange(); return true }, ok)
  return (
    <section className="card section" aria-label={tr('Criticité par règle Wazuh')}>
      <header className="section-head"><h2>{tr('Criticité par règle Wazuh')}</h2></header>
      <div className="section-body stack">
        <p className="field-hint">{tr("Impose la criticité initiale des tickets d'une règle Wazuh, pour un, plusieurs ou tous vos clients. Le niveau Wazuh reste le seuil d'entrée ; l'origine de la criticité est inscrite au registre du ticket.")}</p>
        <div className="row wrap gap">
          <label>{tr('Identifiant de la règle')}<input value={regle} maxLength={32} placeholder="60148" onChange={(e) => setRegle(e.target.value.trim())} /></label>
          <label>{tr('Criticité initiale')}<select value={crit} onChange={(e) => setCrit(e.target.value)}>
            {['Critique', 'Élevée', 'Moyenne', 'Faible'].map((k) => <option key={k} value={k}>{tr(k)}</option>)}</select></label>
        </div>
        <fieldset>
          <legend>{tr('Clients concernés')}</legend>
          <label className="check"><input type="checkbox" checked={tous} onChange={() => setChoix([])} />{' '}{tr('Tous mes clients')}</label>
          {items.map((c) => (
            <label key={c.key} className="check"><input type="checkbox" checked={choix.includes(c.key)}
              onChange={(e) => setChoix(e.target.checked ? [...choix, c.key] : choix.filter((x) => x !== c.key))} />{' '}{c.name}</label>
          ))}
        </fieldset>
        <div className="row wrap gap">
          <button type="button" className="primary" disabled={!/^[A-Za-z0-9_.-]{1,32}$/.test(regle)}
            onClick={() => appliquer({ regle, criticite: crit, ...(tous ? {} : { clients: choix }) }, tr('Criticité appliquée.'))}>{tr('Appliquer')}</button>
          <button type="button" disabled={!/^[A-Za-z0-9_.-]{1,32}$/.test(regle)}
            onClick={() => appliquer({ regle, criticite: null, ...(tous ? {} : { clients: choix }) }, tr('Règle retirée.'))}>{tr('Retirer cette règle')}</button>
        </div>
        <ActionStatus state={status} />
        {Object.keys(regles).length === 0 ? <p className="muted">{tr('Aucune criticité imposée : elle se calcule depuis le niveau Wazuh.')}</p> : (
          <div className="table-wrap" tabIndex={0} role="region" aria-label={tr('Criticités imposées par règle')}><table className="grid">
            <thead><tr><th scope="col">{tr('Règle')}</th><th scope="col">{tr('Clients et criticité')}</th></tr></thead>
            <tbody>{Object.entries(regles).sort().map(([r, v]) => <tr key={r}><th scope="row" className="mono">{r}</th><td>{v.join(' · ')}</td></tr>)}</tbody>
          </table></div>
        )}
      </div>
    </section>
  )
}

export default function Politique() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  // Un client à la fois (A06), choisi dans l'URL (?client=) ; changer de client avec des modifications non
  // enregistrées demande confirmation.
  const [params, setParams] = useSearchParams()
  const [dirty, setDirty] = useState(false)
  const [ask, dialog] = useConfirm()
  const onDirty = useCallback((v) => setDirty(v), [])
  const courant = data?.items.find((x) => x.key === params.get('client')) || data?.items[0]
  const choisir = async (key) => {
    if (key === courant?.key) return
    if (dirty && !(await ask({ title: tr('Quitter sans enregistrer ?'), body: tr('Les modifications de la politique de {c} seront perdues.', { c: courant.name }), confirm: tr('Quitter sans enregistrer'), danger: true }))) return
    setDirty(false)
    const p = new URLSearchParams(params); p.set('client', key); setParams(p, { replace: true })
  }
  useEffect(() => { api('/politique').then(setData).catch((e) => setError(e.message)) }, [])
  const saved = (r) => setData((d) => ({ ...d, items: d.items.map((x) => (x.key === r.key ? { ...x, ...r } : x)) }))
  return (
    <>
      <header className="page-head"><div>
        <h1>{tr('Politique des clients')}</h1>
        <p className="muted">{tr('Règles appliquées aux tickets de chacun de vos clients. Chaque modification est inscrite au journal d’audit.')}</p>
      </div></header>
      {error && <p className="error" role="alert">{error}</p>}
      {data === null && !error && <p className="loading">{tr('Chargement…')}</p>}
      {data && <CriticiteRegles items={data.items} onChange={() => api('/politique').then(setData)} />}
      {dialog}
      {data?.items.length > 1 && (
        <div className="row wrap gap client-picker" role="group" aria-label={tr('Client affiché')}>
          {data.items.map((c) => <button type="button" key={c.key} className={`vchip${c.key === courant.key ? ' on' : ''}`} aria-pressed={c.key === courant.key} onClick={() => choisir(c.key)}>{c.name}</button>)}
        </div>
      )}
      {courant && <Client key={courant.key} c={courant} canaux={data.canaux} onSaved={saved} onDirty={onDirty} />}
    </>
  )
}
