import { t as tr } from '../../i18n.js'
import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api.js'
import { ActionStatus, useActionStatus } from '../../components/ActionStatus.jsx'
import { DOMMAGES, IMPORTANCES, formatUtc } from '../../labels.js'
import { rattrapageEtat } from '../../rattrapage.js'

const SEVS = ['Faible', 'Moyenne', 'Élevée', 'Critique']
const DEFAULT_GRID = {
  limites: { standard: 'Faible', sensible: 'Moyenne', vital: 'Élevée' },
  significatifs: { standard: 'Moyenne', sensible: 'Élevée', vital: 'Critique' },
  graves: { standard: 'Élevée', sensible: 'Critique', vital: 'Critique' },
}

// Contexte Wazuh d'un client (ADR-0021) : lien vers l'alerte dans le tableau de bord et lecture de l'indexeur.
// Tout est vide par défaut : la fonction n'apparaît alors nulle part. Le compte de lecture n'est jamais réaffiché
// (l'API ne renvoie qu'un indicateur) : un champ laissé vide le conserve.
function WazuhSettings({ client, v, set }) {
  const id = `wz-${client.key}`
  const state = client.wazuh_context_enabled
    ? tr("lecture de l'indexer active")
    : client.wazuh_link_enabled ? tr("lien vers l'alerte actif") : tr("désactivé : rien n'est réglé")
  return (
    <>
      <h3>{tr("Contexte Wazuh")} <span className="muted small">({state})</span></h3>
      <p className="muted small">{tr("Réservé aux analystes et aux managers de ce client : jamais montré au client. Laisser vide pour ne pas activer.")}</p>
      <label>{tr("Modèle d'URL de l'alerte dans le dashboard Wazuh (HTTPS)")}
        <input className="mono" value={v.dashboard} maxLength={500} spellCheck={false} aria-describedby={`${id}-vars`}
          placeholder="https://wazuh.exemple/app/…{alert_id}…" onChange={(e) => set({ dashboard: e.target.value })} />
      </label>
      <p className="field-hint wz-hint">{tr("Pour l'obtenir : dans le dashboard Wazuh, rechercher une alerte par son identifiant (id:…) sur une courte période, copier l'adresse de la page, puis y remplacer l'identifiant par {alert_id} et les deux dates par {from} et {to}.")}</p>
      <p className="field-hint wz-hint" id={`${id}-vars`}>{tr("Variables remplacées par Keryx : {alert_id} (identifiant Wazuh de l'alerte), {agent_id}, {agent_name}, {rule_id}, {timestamp}, {from} et {to} (cinq minutes avant et après l'alerte, UTC), {index_pattern}. L'index réel et l'identifiant interne du document ne sont pas connus de Keryx.")}</p>
      <label>{tr("Modèle d'URL d'une recherche dans le dashboard Wazuh (HTTPS)")}
        <input className="mono" value={v.recherche} maxLength={500} spellCheck={false} aria-describedby={`${id}-recherche`}
          placeholder="https://wazuh.exemple/app/…{valeur}…" onChange={(e) => set({ recherche: e.target.value })} />
      </label>
      <p className="field-hint wz-hint" id={`${id}-recherche`}>{tr("Pour « Chercher cette IP dans Wazuh » de la palette Ctrl+K : rechercher une adresse dans le dashboard, copier l'adresse de la page, puis y remplacer la valeur cherchée par {valeur}.")}</p>
      <div className="grid2">
        <label>{tr("Adresse de l'indexer Wazuh (HTTPS)")}
          <input className="mono" value={v.indexer} maxLength={300} spellCheck={false} placeholder="https://indexeur.exemple:9200"
            aria-describedby={`${id}-url`} onChange={(e) => set({ indexer: e.target.value })} />
        </label>
        <label>{tr("Motif d'index (vide = wazuh-alerts-*)")}
          <input className="mono" value={v.pattern} maxLength={128} spellCheck={false} placeholder="wazuh-alerts-*" onChange={(e) => set({ pattern: e.target.value })} />
        </label>
      </div>
      <p className="field-hint wz-hint" id={`${id}-url`}>{tr("Adresses refusées : boucle locale, lien local, services de métadonnées. Changer l'adresse efface le compte enregistré : il faut le ressaisir.")}</p>
      <div className="grid2">
        <label>{tr("Source Wazuh dans l'indexer : type")}
          <select value={v.sourceKind} aria-describedby={`${id}-source`} onChange={(e) => set({ sourceKind: e.target.value })}>
            <option value="manager">{tr("Manager (champ manager.name)")}</option>
            <option value="cluster">{tr("Cluster (champ cluster.name)")}</option>
            <option value="groupe">{tr("Groupe d'agents (Wazuh 5, champ wazuh.agent.groups)")}</option>
          </select>
        </label>
        <label>{tr("Source Wazuh : nom du manager ou du cluster de ce client")}
          <input className="mono" value={v.sourceName} maxLength={128} spellCheck={false} placeholder="wazuh-manager-acme"
            aria-describedby={`${id}-source`} onChange={(e) => set({ sourceName: e.target.value })} />
        </label>
      </div>
      <p className="field-hint wz-hint" id={`${id}-source`}>{tr("Obligatoire dès qu'un autre client lit un indexer Wazuh avec un motif d'index qui peut recouvrir celui-ci : seuls les événements dont le champ choisi porte ce nom sont lus. Ces clients doivent utiliser le même type de source, avec des noms différents. Deux clusters laissés à leur nom par défaut, « wazuh », ne se distinguent pas : renommer l'un d'eux dans Wazuh, ou donner à chaque client un motif d'index distinct.")}</p>
      <p className="field-hint wz-hint">{tr("Wazuh 5 : la source est le cluster (wazuh.cluster.name) ou un groupe d'agents ; une source de type manager ne borne rien. Un agent qui porte aussi le groupe d'un autre client n'est rattaché à aucun des deux.")}</p>
      <div className="grid2">
        <label>{tr("Compte en lecture seule : identifiant")}
          <input value={v.user} maxLength={128} autoComplete="off" spellCheck={false} disabled={v.dropCredentials}
            aria-describedby={`${id}-cred`} onChange={(e) => set({ user: e.target.value })} />
        </label>
        <label>{tr("Compte en lecture seule : password")}
          <input type="password" value={v.password} maxLength={256} autoComplete="new-password" disabled={v.dropCredentials}
            aria-describedby={`${id}-cred`} onChange={(e) => set({ password: e.target.value })} />
        </label>
      </div>
      <p className="field-hint wz-hint" id={`${id}-cred`}>{client.wazuh_credentials_set
        ? tr("Un compte est enregistré (chiffré) ; il n'est jamais réaffiché. Laisser ces champs vides pour le conserver.")
        : tr("Aucun compte enregistré. Utiliser un compte de l'indexer limité à la lecture des index de ce client.")}</p>
      {client.wazuh_credentials_set && (
        <label className="check"><input type="checkbox" checked={v.dropCredentials} onChange={(e) => set({ dropCredentials: e.target.checked })} /> {tr("Effacer le compte enregistré")}</label>
      )}
      <label className="check"><input type="checkbox" checked={v.verify} aria-describedby={`${id}-tls`} onChange={(e) => set({ verify: e.target.checked })} /> {tr("Contrôler le certificat TLS de l'indexer (recommandé)")}</label>
      <p className="field-hint wz-hint" id={`${id}-tls`}>{v.verify
        ? tr("Le certificat doit être émis par l'autorité ci-dessous ou, à défaut, par une autorité connue du système.")
        : tr("Sans contrôle, le compte de lecture peut être intercepté sur le réseau : à réserver à un essai.")}</p>
      <label>{tr("Autorité de certification de l'indexer (certificat PEM, facultatif)")}
        <textarea className="mono" rows={4} value={v.ca} maxLength={20000} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => set({ ca: e.target.value })} />
      </label>
      <h3>{tr('Alertes de Wazuh 5')} <span className="muted small">({client.wazuh5?.active ? (client.wazuh5.erreur ? tr('lecture en échec') : client.wazuh5.lu_le ? tr('lecture active') : tr('en attente de la première lecture')) : tr('lecture coupée')})</span></h3>
      <label className="check"><input type="checkbox" checked={v.wazuh5} aria-describedby={`${id}-w5`} onChange={(e) => set({ wazuh5: e.target.checked })} />{' '}
        {tr("Lire les alertes de Wazuh 5 (findings) de ce client dans son indexer")}</label>
      <p className="field-hint wz-hint" id={`${id}-w5`}>{tr("Wazuh 5 n'envoie plus ses alertes : Keryx les lit dans wazuh-findings-v5-* avec le compte de lecture ci-dessus, qui doit pouvoir lire wazuh-findings-v5-* et wazuh-events-v5-*. La lecture commence à l'activation. Sur un indexer partagé, elle est refusée tant que chaque client n'a pas sa source (cluster ou groupe d'agents). Les alertes de Wazuh 4.x continuent d'arriver par la clé d'API du client.")}</p>
      {client.wazuh5?.active && client.wazuh5.erreur && <p className="banner danger" role="alert">{client.wazuh5.erreur}</p>}
      {client.wazuh5?.active && !client.wazuh5.erreur && client.wazuh5.lu_le && <p className="muted small">{tr('Dernière lecture : {d}.', { d: formatUtc(client.wazuh5.lu_le) })}{client.wazuh5.en_reprise ? ` ${tr('Rattrapage en cours.')}` : ''}</p>}
      {client.rattrapage && <>
        <h3>{tr('Rattrapage des alertes de Wazuh 4')} <span className="muted small" data-testid="rattrapage-etat">({tr(rattrapageEtat(client.rattrapage))})</span></h3>
        <label className="check"><input type="checkbox" checked={v.rattrapage} aria-describedby={`${id}-w4`} onChange={(e) => set({ rattrapage: e.target.checked })} />{' '}
          {tr("Relire dans l'indexer les alertes de Wazuh 4.x que l'envoi n'a pas apportées")}</label>
        <p className="field-hint wz-hint" id={`${id}-w4`}>{tr("En Wazuh 4, le manager envoie chaque alerte à Keryx ; cet envoi peut en perdre (redémarrage du manager pendant un burst, panne longue de Keryx). Keryx relit donc aussi les alertes dans l'indexer du client, avec le compte de lecture ci-dessus (droit de lecture sur wazuh-alerts-*), après un délai de grâce de {n} min, sans duplicate. Rien d'antérieur au premier passage n'est relu. Sur un indexer partagé, la relecture est refusée tant que chaque client n'a pas sa source.", { n: Math.round((client.rattrapage.delai_s || 0) / 60) })}</p>
        {!v.rattrapage && <p className="banner warn" role="alert">{tr("Rattrapage coupé : une alerte que l'envoi du manager n'apporte pas à Keryx n'ouvrira pas de ticket. La coupure est inscrite à l'audit log.")}</p>}
        {client.rattrapage.active && client.rattrapage.erreur && <p className="banner danger" role="alert">{client.rattrapage.erreur}</p>}
        {client.rattrapage.active && client.rattrapage.concerne && !client.rattrapage.erreur && client.rattrapage.lu_le && <p className="muted small">{tr('Dernier passage : {d}.', { d: formatUtc(client.rattrapage.lu_le) })}{' '}{tr('Alertes rattrapées depuis 24 h : {n}.', { n: client.rattrapage.rattrapees_24h })}{client.rattrapage.rattrapees_24h > 0 ? ` ${tr("Vérifier la chaîne d'envoi du manager Wazuh de ce client.")}` : ''}{client.rattrapage.en_reprise ? ` ${tr('Rattrapage en cours.')}` : ''}</p>}
      </>}
    </>
  )
}

// Parc d'agents Wazuh d'un client (ADR-0030) : API du manager, lue en lecture seule. Même autorité et même contrôle TLS
// que l'indexeur ci-dessus. Le groupe Wazuh est obligatoire quand un manager sert plusieurs clients.
function WazuhApiSettings({ client, v, set }) {
  const id = `wzapi-${client.key}`
  const state = client.wazuh_api_credentials_set && client.wazuh_api_url
    ? (client.wazuh_agents_error ? tr('relevé en échec') : client.wazuh_agents_polled_at ? tr('relevé actif') : tr('en attente du premier relevé'))
    : tr("désactivé : rien n'est réglé")
  return (
    <>
      <h3>{tr("Endpoints")} <span className="muted small">({state})</span></h3>
      <p className="muted small">{tr("État, version et disponibilité des agents de ce client, lus dans l'API du manager Wazuh. Keryx n'agit jamais sur Wazuh. Le client voit ses endpoints sur son portail.")}</p>
      {client.wazuh_agents_error && <p className="error small" role="alert">{tr(client.wazuh_agents_error)}</p>}
      {client.wazuh_api_conflit && <p className="error small">{tr('Autre client sur ce manager : {client}.', { client: client.wazuh_api_conflit })}</p>}
      <div className="grid2">
        <label>{tr("Adresse de l'API du manager Wazuh (HTTPS)")}
          <input className="mono" value={v.apiUrl} maxLength={300} spellCheck={false} placeholder="https://manager.exemple:55000"
            onChange={(e) => set({ apiUrl: e.target.value })} />
        </label>
        <label>{tr("Groupe Wazuh des agents du client")}
          <input className="mono" value={v.apiGroup} maxLength={128} spellCheck={false} placeholder="acme" aria-describedby={`${id}-grp`}
            onChange={(e) => set({ apiGroup: e.target.value })} />
        </label>
      </div>
      <p className="field-hint wz-hint" id={`${id}-grp`}>{tr("Obligatoire si ce manager sert plusieurs clients : seuls les agents de ce groupe sont lus, et Keryx écarte tout agent hors du groupe même si le manager le renvoie.")}</p>
      <div className="grid2">
        <label>{tr("Compte de lecture de l'API : identifiant")}
          <input value={v.apiUser} maxLength={128} autoComplete="off" spellCheck={false} disabled={v.apiDrop}
            aria-describedby={`${id}-cred`} onChange={(e) => set({ apiUser: e.target.value })} />
        </label>
        <label>{tr("Compte de lecture de l'API : password")}
          <input type="password" value={v.apiPassword} maxLength={256} autoComplete="new-password" disabled={v.apiDrop}
            aria-describedby={`${id}-cred`} onChange={(e) => set({ apiPassword: e.target.value })} />
        </label>
      </div>
      <p className="field-hint wz-hint" id={`${id}-cred`}>{client.wazuh_api_credentials_set
        ? tr("Un compte est enregistré (chiffré) ; il n'est jamais réaffiché. Laisser ces champs vides pour le conserver.")
        : tr("Aucun compte enregistré. Utiliser un compte de l'API Wazuh limité à la lecture des agents (permission agent:read).")}</p>
      {client.wazuh_api_credentials_set && (
        <label className="check"><input type="checkbox" checked={v.apiDrop} onChange={(e) => set({ apiDrop: e.target.checked })} /> {tr("Effacer le compte enregistré")}</label>
      )}
    </>
  )
}

// Envoi des règles par Keryx (ADR-0040, lot 8) : second compte de l'API du manager, réservé à l'écriture du fichier
// keryx_<CLE>.xml, ouvert avec l'accord écrit du client. Utilisé seulement si le manager est déclaré dédié au client.
function WazuhReglesSettings({ client, v, set }) {
  const id = `wzreg-${client.key}`
  return (
    <>
      <h3>{tr('Envoi des rules par Keryx')} <span className="muted small">({client.wazuh_regles_credentials_set ? tr('compte enregistré') : tr("désactivé : rien n'est réglé")})</span></h3>
      <p className="muted small">{tr("Keryx dépose le fichier keryx_{cle}.xml du client sur son manager, le teste puis, sur décision d'un manager, recharge les rules. Seulement sur un manager déclaré dédié à ce client dans la Politique.", { cle: client.key })}</p>
      <label>{tr("Référence de l'accord écrit du client")}
        <input value={v.accord} maxLength={300} aria-describedby={`${id}-acc`} placeholder={tr('Accord du 20/12/2026, réf. …')}
          onChange={(e) => set({ accord: e.target.value })} />
      </label>
      <p className="field-hint wz-hint" id={`${id}-acc`}>{tr('Obligatoire : sans accord écrit du client, Keryx n’écrit rien dans son manager. Effacer la référence efface le compte.')}</p>
      <div className="grid2">
        <label>{tr("Compte d'écriture des rules : identifiant")}
          <input value={v.regUser} maxLength={128} autoComplete="off" spellCheck={false} disabled={v.regDrop}
            aria-describedby={`${id}-cred`} onChange={(e) => set({ regUser: e.target.value })} />
        </label>
        <label>{tr("Compte d'écriture des rules : password")}
          <input type="password" value={v.regPassword} maxLength={256} autoComplete="new-password" disabled={v.regDrop}
            aria-describedby={`${id}-cred`} onChange={(e) => set({ regPassword: e.target.value })} />
        </label>
      </div>
      <p className="field-hint wz-hint" id={`${id}-cred`}>{client.wazuh_regles_credentials_set
        ? tr("Un compte est enregistré (chiffré) ; il n'est jamais réaffiché. Laisser ces champs vides pour le conserver.")
        : tr('Compte distinct du compte de lecture. Droits : rules:read et rules:delete limités à rule:file:keryx_{cle}.xml, rules:update et logtest:run ; manager:read et manager:restart pour recharger depuis Keryx (sinon, rechargement à la main).', { cle: client.key })}</p>
      <p className="field-hint wz-hint">{tr('Client en Wazuh 5 : ce compte est présenté à l’indexer (API Content Manager) et Keryx modifie les rules personnalisées du client. Droits : plugin:content_manager/rule/update, promote et logtest/detection, avec les droits d’index décrits dans docs/regles-wazuh5.md.')}</p>
      {client.wazuh_regles_credentials_set && (
        <label className="check"><input type="checkbox" checked={v.regDrop} onChange={(e) => set({ regDrop: e.target.checked })} /> {tr("Effacer le compte enregistré")}</label>
      )}
    </>
  )
}

function ClientEditor({ client, onSaved }) {
  const [emails, setEmails] = useState((client.contact_emails || []).join(', '))
  const [seuils, setSeuils] = useState(client.contacts_criticite || {})
  const listeContacts = emails.split(/[,\s;]+/).filter((e) => e.includes('@'))
  const sansSeuil = listeContacts.filter((e) => !seuils[e] || seuils[e] === 'Faible')
  const [retention, setRetention] = useState(client.retention_months ?? '')
  const [conserver, setConserver] = useState(client.conserver_contexte !== false)
  const [maxMb, setMaxMb] = useState(client.max_attachment_mb ?? '')
  const [quota, setQuota] = useState(client.pieces_max_mo ?? '')
  const [debit, setDebit] = useState(client.ingestion_limite ?? '')
  const [grid, setGrid] = useState(client.severity_grid || null)
  const [sla, setSla] = useState(client.sla || {})
  const [wz, setWz] = useState({
    dashboard: client.wazuh_dashboard_url || '', recherche: client.wazuh_recherche_url || '', indexer: client.wazuh_indexer_url || '', pattern: client.wazuh_index_pattern || '',
    sourceKind: (client.wazuh_indexer_source || 'manager:').split(':')[0],
    sourceName: (client.wazuh_indexer_source || '').replace(/^(manager|cluster|groupe):/, ''),
    wazuh5: Boolean(client.wazuh5?.active),
    rattrapage: client.rattrapage ? Boolean(client.rattrapage.active) : true,
    user: '', password: '', dropCredentials: false, verify: client.wazuh_tls_verify !== false, ca: client.wazuh_ca_pem || '',
    apiUrl: client.wazuh_api_url || '', apiGroup: client.wazuh_api_group || '', apiUser: '', apiPassword: '', apiDrop: false,
    accord: client.wazuh_regles_accord || '', regUser: '', regPassword: '', regDrop: false,
  })
  const [status, track] = useActionStatus()
  const g = grid || DEFAULT_GRID
  const save = async (e) => {
    e.preventDefault()
    const cleanSla = Object.fromEntries(Object.entries(sla).filter(([, v]) => v.qualification || v.resolution)
      .map(([k, v]) => [k, Object.fromEntries(Object.entries(v).filter(([, h]) => h).map(([a, h]) => [a, Number(h)]))]))
    // Compte de lecture : envoyé seulement s'il est saisi (un champ vide le conserve) ou si son effacement est demandé.
    const credentials = wz.dropCredentials
      ? { wazuh_indexer_user: null, wazuh_indexer_password: null }
      : { ...(wz.user ? { wazuh_indexer_user: wz.user } : {}), ...(wz.password ? { wazuh_indexer_password: wz.password } : {}) }
    const apiCredentials = wz.apiDrop
      ? { wazuh_api_user: null, wazuh_api_password: null }
      : { ...(wz.apiUser ? { wazuh_api_user: wz.apiUser } : {}), ...(wz.apiPassword ? { wazuh_api_password: wz.apiPassword } : {}) }
    const regCredentials = wz.regDrop
      ? { wazuh_regles_user: null, wazuh_regles_password: null }
      : { ...(wz.regUser ? { wazuh_regles_user: wz.regUser } : {}), ...(wz.regPassword ? { wazuh_regles_password: wz.regPassword } : {}) }
    const ok = await track(() => api(`/admin/clients/${client.key}`, { method: 'PATCH', json: {
      contact_emails: emails.split(/[,\s;]+/).filter(Boolean),
      contacts_criticite: Object.fromEntries(listeContacts.filter((e) => seuils[e] && seuils[e] !== 'Faible').map((e) => [e, seuils[e]])),
      retention_months: retention === '' ? null : Number(retention),
      conserver_contexte: conserver,
      max_attachment_mb: maxMb === '' ? null : Number(maxMb),
      pieces_max_mo: quota === '' ? null : Number(quota),
      ingestion_limite: debit === '' ? null : Number(debit),
      severity_grid: grid, sla: Object.keys(cleanSla).length ? cleanSla : null,
      wazuh_dashboard_url: wz.dashboard.trim() || null, wazuh_recherche_url: wz.recherche.trim() || null, wazuh_indexer_url: wz.indexer.trim() || null,
      wazuh_index_pattern: wz.pattern.trim() || null, wazuh_indexer_source: wz.sourceName.trim() ? `${wz.sourceKind}:${wz.sourceName.trim()}` : null, wazuh_tls_verify: wz.verify, wazuh_ca_pem: wz.ca.trim() || null,
      wazuh_api_url: wz.apiUrl.trim() || null, wazuh_api_group: wz.apiGroup.trim() || null,
      wazuh_regles_accord: wz.accord.trim() || null,
      ...(wz.wazuh5 !== Boolean(client.wazuh5?.active) ? { wazuh5_ingestion: wz.wazuh5 } : {}),
      ...(client.rattrapage && wz.rattrapage !== Boolean(client.rattrapage.active) ? { rattrapage_wazuh4: wz.rattrapage } : {}),
      ...credentials, ...apiCredentials, ...regCredentials } }))
    if (!ok) return
    setWz((x) => ({ ...x, user: '', password: '', dropCredentials: false, apiUser: '', apiPassword: '', apiDrop: false, regUser: '', regPassword: '', regDrop: false }))   // un secret saisi ne reste pas dans le formulaire
    onSaved()
  }
  return (
    <form className="subform" onSubmit={save}>
      <label>{tr("Contacts de notification (séparés par des virgules)")}<input value={emails} onChange={(e) => setEmails(e.target.value)} /></label>
      {listeContacts.length > 0 && (
        <fieldset>
          <legend>{tr('Personnes à notifier selon la criticality du ticket (PDIS IV.2.3.d)')}</legend>
          {listeContacts.map((e) => (
            <label key={e}>{tr('{c} : à partir de', { c: e })}
              <select value={seuils[e] || 'Faible'} onChange={(x) => setSeuils({ ...seuils, [e]: x.target.value })}>
                {['Faible', 'Moyenne', 'Élevée', 'Critique'].map((k) => <option key={k} value={k}>{tr(k)}</option>)}
              </select></label>
          ))}
          {sansSeuil.length > 0 && <p className="field-hint warn-text" data-testid="contacts-sans-seuil">{tr("Sans threshold, un contact reçoit un mail pour chaque ticket, même Low : {c}. En cas de burst, autant de mails que de tickets.", { c: sansSeuil.join(', ') })}</p>}
        </fieldset>
      )}
      <label className="check"><input type="checkbox" checked={conserver} onChange={(e) => setConserver(e.target.checked)} />{' '}
        {tr("Conserver le contexte des incidents (raw alerts) pendant toute la prestation (PDIS IV.5.3.6)")}</label>
      <label>{tr("Rétention des raw alerts, en mois (6 minimum, vide = durée par défaut de l'instance)")}<input type="number" min="6" max="120" value={retention} disabled={conserver} onChange={(e) => setRetention(e.target.value)} /></label>
      {conserver && <p className="field-hint">{tr("Aucune purge pour ce client tant que cette case est cochée. Décocher seulement pour une prestation hors référentiel ; la fin de prestation passe par l'export puis la destruction des données du client.")}</p>}
      <label>{tr("Taille maximale d'une pièce, en Mo (1 à 20, vide = 20 : plafond fixé par le plan)")}<input type="number" min="1" max="20" value={maxMb} onChange={(e) => setMaxMb(e.target.value)} /></label>
      <label>{client.pieces_max_mo_defaut ? tr("Volume total des pièces, en Mo (vide = {d})", { d: client.pieces_max_mo_defaut }) : tr("Volume total des pièces, en Mo (vide = sans quota)")}<input type="number" min="1" value={quota} aria-describedby={`quota-${client.key}`} onChange={(e) => setQuota(e.target.value)} /></label>
      <p className="field-hint" id={`quota-${client.key}`}>{tr("Utilisé : {n} Mo. Quota atteint, un nouveau fichier est refusé ; une preuve externe reste possible.", { n: client.pieces_mo ?? '-' })}</p>
      <label>{tr("Alertes reçues par minute, au plus (60 à {max}, vide = {d})", { max: client.ingestion_limite_max, d: client.ingestion_limite_defaut })}<input type="number" min="60" max={client.ingestion_limite_max} value={debit} aria-describedby={`debit-${client.key}`} onChange={(e) => setDebit(e.target.value)} /></label>
      <p className="field-hint" id={`debit-${client.key}`}>{tr("Toutes les clés d'API du client confondues. Au-delà, les alertes sont refusées, sauf une part réservée aux alertes High et Critical et au heartbeat. L'équipe est prévenue si cela dure cinq minutes.")}</p>
      <h3>{tr("Grille de severity")} {grid ? tr('(propre au client)') : tr('(grille par défaut)')}</h3>
      <div className="table-wrap"><table className="grid">
        <thead><tr><th scope="col">{tr("Dommages \\ Importance")}</th>{Object.entries(IMPORTANCES).map(([k, v]) => <th key={k} scope="col">{v}</th>)}</tr></thead>
        <tbody>{Object.entries(DOMMAGES).map(([d, dl]) => (
          <tr key={d}><th scope="row">{dl}</th>{Object.keys(IMPORTANCES).map((i) => (
            <td key={i}><select aria-label={`${dl}, ${IMPORTANCES[i]}`} value={g[d][i]}
              onChange={(e) => setGrid({ ...g, [d]: { ...g[d], [i]: e.target.value } })}>
              {SEVS.map((s) => <option key={s} value={s}>{tr(s)}</option>)}</select></td>))}</tr>))}
        </tbody></table></div>
      {grid && <button type="button" className="link" onClick={() => setGrid(null)}>{tr("Revenir à la grille par défaut")}</button>}
      <h3>{tr("Délais cibles (heures)")}</h3>
      <div className="table-wrap"><table className="grid">
        <thead><tr><th scope="col">{tr("Severity")}</th><th scope="col">{tr("Qualification")}</th><th scope="col">{tr("Résolution")}</th></tr></thead>
        <tbody>{SEVS.map((s) => (
          <tr key={s}><th scope="row">{tr(s)}</th>{['qualification', 'resolution'].map((k) => (
            <td key={k}><input type="number" min="0" step="0.5" aria-label={`${tr(s)}, ${k === 'qualification' ? tr('Qualification') : tr('Résolution')}`} value={sla[s]?.[k] ?? ''}
              onChange={(e) => setSla({ ...sla, [s]: { ...sla[s], [k]: e.target.value } })} /></td>))}</tr>))}
        </tbody></table></div>
      <WazuhSettings client={client} v={wz} set={(patch) => setWz((x) => ({ ...x, ...patch }))} />
      <WazuhApiSettings client={client} v={wz} set={(patch) => setWz((x) => ({ ...x, ...patch }))} />
      <WazuhReglesSettings client={client} v={wz} set={(patch) => setWz((x) => ({ ...x, ...patch }))} />
      <div className="row gap end wrap"><ActionStatus state={status} /><button className="primary">{tr("Enregistrer")}</button></div>
    </form>
  )
}

export default function Clients() {
  const [items, setItems] = useState(null)
  const [open, setOpen] = useState(null)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')
  const load = useCallback(() => api('/admin/clients').then((r) => setItems(r.items)).catch((e) => setError(e.message)), [])
  useEffect(() => { load() }, [load])
  const create = async (e) => {
    e.preventDefault()
    const fd = new FormData(e.target)
    setError('')
    try { await api('/admin/clients', { method: 'POST', json: { key: fd.get('key'), name: fd.get('name') } }); e.target.reset(); setMsg(tr('Client créé.')); load() } catch (err) { setError(err.message) }
  }
  return (
    <section className="card section" aria-label={tr("Clients")}>
      <header className="section-head"><h2>{tr("Clients")}</h2></header>
      {error && <p className="error" role="alert">{error}</p>}
      <p className="live" role="status">{msg}</p>
      <form className="row gap wrap" onSubmit={create}>
        <label>{tr("Clé (ex. ACME)")}<input name="key" required pattern="[A-Za-z0-9]{1,16}" /></label>
        <label className="grow">{tr("Nom")}<input name="name" required /></label>
        <button className="primary">{tr("Ajouter")}</button>
      </form>
      {items?.map((c) => (
        <div key={c.key} className="client-block">
          <div className="row between wrap">
            <div><span className="mono strong">{c.key}</span> - {c.name} <span className="muted small">({c.tickets} ticket{c.tickets > 1 ? 's' : ''})</span></div>
            <button type="button" className="small-btn" aria-expanded={open === c.key} onClick={() => setOpen(open === c.key ? null : c.key)}>{open === c.key ? tr('Fermer') : tr('Paramétrer')}</button>
          </div>
          {open === c.key && <ClientEditor client={c} onSaved={() => { setMsg(tr('Client enregistré.')); load() }} />}
        </div>
      ))}
    </section>
  )
}
