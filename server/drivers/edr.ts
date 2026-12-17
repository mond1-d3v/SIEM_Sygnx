// Pilotes à collecte par API — Protection des postes (EDR) : Microsoft Defender, CrowdStrike, SentinelOne.
import { getJson, form, o, a, s, t, iso, since, maxTs, host, base, ev, oauth, MS_FIELDS, graphList, sevLevel, type Driver } from './common.ts';

export const defender: Driver = {
  id: 'k35', mode: 'pull', what: 'Alertes Microsoft Defender XDR (Endpoint, Office 365, Identity, Cloud Apps) avec gravité, machine et utilisateur concernés.',
  fields: MS_FIELDS,
  steps: ['Entra › Inscriptions d\'applications › Nouvelle inscription.', 'Autorisations d\'API › Microsoft Graph › Autorisations d\'application : SecurityAlert.Read.All, puis consentement administrateur.', 'Créez un secret client et renseignez les trois valeurs.'],
  docs: 'https://learn.microsoft.com/graph/api/security-list-alerts_v2',
  async pull(cfg, cursor) {
    const list = await graphList(cfg, `/security/alerts_v2?$filter=createdDateTime gt ${iso(since(cursor) + 1)}&$top=100`);
    const events = list.map(x => { const e = o(x); const dev = a(e.evidence).map(o).find(v => s(v.deviceDnsName)); const lv = sevLevel(e.severity);
      return ev({ ts: t(e.createdDateTime), host: s(dev?.deviceDnsName) || 'defender', source: 'defender-xdr', msg: `${s(e.title)} (${s(e.serviceSource)}) — ${s(e.description, 400)}`, level: lv, rule: `SX-MDE-${s(e.severity) || 'x'}`, mitre: s(a(e.mitreTechniques)[0]) || undefined,
        fields: { severity: s(e.severity), status: s(e.status), category: s(e.category), alert_id: s(e.id), url: s(e.alertWebUrl, 400) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const crowdstrike: Driver = {
  id: 'k33', mode: 'pull', what: 'Alertes CrowdStrike Falcon (détections EDR) : machine, utilisateur, tactique et technique MITRE, gravité.',
  fields: [{ k: 'cloud', label: 'Cloud Falcon', type: 'select', required: true, options: [['api.eu-1.crowdstrike.com', 'EU-1'], ['api.crowdstrike.com', 'US-1'], ['api.us-2.crowdstrike.com', 'US-2'], ['api.laggar.gcw.crowdstrike.com', 'US-GOV-1']] }, { k: 'clientId', label: 'Client ID', type: 'text', required: true }, { k: 'clientSecret', label: 'Secret', type: 'secret', required: true }],
  steps: ['Falcon › Support and resources › API clients and keys › Add new API client.', 'Portée : Alerts (Read).', 'Copiez le Client ID et le secret ; choisissez votre cloud (visible dans l\'adresse de la console).'],
  docs: 'https://falcon.crowdstrike.com/documentation/page/d3c84a1b/falcon-alerts-api',
  async pull(cfg, cursor) {
    const b = `https://${host(cfg.cloud)}`;
    const tok = await oauth(`cs:${cfg.clientId}`, `${b}/oauth2/token`, form({ client_id: cfg.clientId, client_secret: cfg.clientSecret }));
    const h = { authorization: `Bearer ${tok}` };
    const ids = a(o(await getJson(`${b}/alerts/queries/alerts/v2?limit=100&sort=created_timestamp.asc&filter=${encodeURIComponent(`created_timestamp:>'${iso(since(cursor) + 1)}'`)}`, { headers: h })).resources).map(x => s(x, 200));
    if (!ids.length) return { events: [], cursor };
    const list = a(o(await getJson(`${b}/alerts/entities/alerts/v2`, { method: 'POST', headers: { ...h, 'content-type': 'application/json' }, body: JSON.stringify({ composite_ids: ids }) })).resources);
    const events = list.map(o).map(e => { const sev = Number(e.severity) || 0; const lv = sev >= 70 ? 12 : sev >= 50 ? 10 : sev >= 30 ? 7 : 5;
      return ev({ ts: t(e.created_timestamp), host: s(o(e.device).hostname) || 'falcon', source: 'crowdstrike', msg: `${s(e.display_name) || s(e.name)} — ${s(e.description, 400)}`, level: lv, rule: `SX-CS-${lv}`, mitre: s(e.technique_id) || undefined, fields: { user: s(e.user_name), tactic: s(e.tactic), technique: s(e.technique), severity: s(e.severity_name), url: s(e.falcon_host_link, 400) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const sentinelone: Driver = {
  id: 'k34', mode: 'pull', what: 'Menaces SentinelOne : nom, machine, niveau de confiance (malveillant / suspect), état de la remédiation.',
  fields: [{ k: 'url', label: 'Console SentinelOne', type: 'text', required: true, placeholder: 'https://euce1-xxx.sentinelone.net' }, { k: 'token', label: 'Jeton d\'API', type: 'secret', required: true, help: 'Compte de service avec le rôle « Viewer ».' }],
  steps: ['Console › Settings › Users › Service Users › New service user (rôle Viewer).', 'Générez le jeton d\'API et copiez l\'adresse de la console.'],
  docs: 'https://usea1-partners.sentinelone.net/api-doc/',
  async pull(cfg, cursor) {
    const j = o(await getJson(`${base(cfg.url)}/web/api/v2.1/threats?createdAt__gt=${encodeURIComponent(iso(since(cursor) + 1))}&limit=100&sortBy=createdAt&sortOrder=asc`, { headers: { authorization: `ApiToken ${cfg.token}` } }));
    const events = a(j.data).map(o).map(e => { const ti = o(e.threatInfo); const ag = o(e.agentRealtimeInfo); const mal = s(ti.confidenceLevel) === 'malicious';
      return ev({ ts: t(ti.createdAt), host: s(ag.agentComputerName) || 'sentinelone', source: 'sentinelone', msg: `Menace ${mal ? 'malveillante' : 'suspecte'} : ${s(ti.threatName)} (${s(ti.mitigationStatus) || 'non traitée'})`, level: mal ? 13 : 9, rule: mal ? 'SX-S1-MAL' : 'SX-S1-SUS', mitre: 'T1204', fields: { file: s(ti.filePath, 300), sha1: s(ti.sha1), status: s(ti.incidentStatus) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};
