// Pilotes à collecte par API — Cloud public : Azure, AWS, Google Cloud, DigitalOcean, Oracle Cloud, Scaleway, Cloudflare.
import { MS_FIELDS, getJson, form, o, a, s, t, iso, since, maxTs, host, ev, oauth, msToken, sigv4, googleJwt, ociHeaders, type Driver } from './common.ts';

export const azure: Driver = {
  id: 'k5', mode: 'pull', what: 'Journal d\'activité Azure : créations, suppressions et modifications de ressources, attributions de rôles, échecs.',
  fields: [...MS_FIELDS, { k: 'subscription', label: 'ID de l\'abonnement', type: 'text', required: true }],
  steps: ['Créez une inscription d\'application dans Entra et un secret client.', 'Abonnement › Contrôle d\'accès (IAM) › Ajouter une attribution de rôle : « Lecteur » pour l\'application.', 'Renseignez le locataire, l\'application, le secret et l\'ID d\'abonnement.'],
  docs: 'https://learn.microsoft.com/rest/api/monitor/activity-logs/list',
  async pull(cfg, cursor) {
    const tok = await msToken(cfg, 'https://management.azure.com/.default');
    const filter = encodeURIComponent(`eventTimestamp ge '${iso(since(cursor) + 1)}'`);
    let url: string | null = `https://management.azure.com/subscriptions/${encodeURIComponent(cfg.subscription)}/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter=${filter}`;
    const list: unknown[] = [];
    for (let i = 0; url && i < 5; i++) { const j = o(await getJson(url, { headers: { authorization: `Bearer ${tok}` } })); list.push(...a(j.value)); url = s(j.nextLink, 4000) || null; }
    const events = list.map(x => { const e = o(x); const op = s(o(e.operationName).localizedValue) || s(o(e.operationName).value); const status = s(o(e.status).value);
      const lv = /roleAssignments\/write|policyAssignments\/delete|diagnosticSettings\/delete/i.test(s(o(e.operationName).value)) ? 10 : s(e.level) === 'Critical' ? 12 : s(e.level) === 'Error' || status === 'Failed' ? 6 : /delete/i.test(op) ? 5 : 3;
      return ev({ ts: t(e.eventTimestamp), host: s(e.resourceGroupName) || 'azure', source: 'azure-activity', msg: `${op} · ${status} · ${s(e.caller)}`, level: lv, rule: `SX-AZ-${lv}`, mitre: lv === 10 ? 'T1098' : undefined, fields: { user: s(e.caller), resource: s(e.resourceId, 300), src_ip: s(o(o(e.httpRequest)).clientIpAddress) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

const AWS_HIGH = /^(StopLogging|DeleteTrail|UpdateTrail|DeleteFlowLogs|PutBucketPolicy|PutBucketAcl|DeleteBucketPolicy|DisableKey|ScheduleKeyDeletion|DeleteDetector|DisableSecurityHub)$/;
const AWS_IAM = /^(CreateUser|CreateAccessKey|AttachUserPolicy|AttachRolePolicy|PutUserPolicy|PutRolePolicy|CreateLoginProfile|UpdateLoginProfile|AddUserToGroup|CreateRole|UpdateAssumeRolePolicy)$/;
export const aws: Driver = {
  id: 'k4', mode: 'pull', what: 'AWS CloudTrail : connexions console, actions IAM (utilisateurs, clés, politiques), désactivation de la journalisation, accès refusés.',
  fields: [{ k: 'accessKeyId', label: 'Access key ID', type: 'text', required: true }, { k: 'secretAccessKey', label: 'Secret access key', type: 'secret', required: true }, { k: 'region', label: 'Région', type: 'text', required: true, placeholder: 'eu-west-3' }],
  steps: ['IAM › Utilisateurs › Créer un utilisateur « sygnx-readonly » (sans accès console).', 'Politique : AWSCloudTrail_ReadOnlyAccess (ou cloudtrail:LookupEvents seul).', 'Identifiants de sécurité › Créer une clé d\'accès (« Application exécutée en dehors d\'AWS »).', 'Un connecteur par région à surveiller (les événements IAM et de connexion sont en us-east-1).'],
  docs: 'https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html',
  async pull(cfg, cursor) {
    const from = since(cursor); const list: unknown[] = []; let next = '';
    for (let i = 0; i < 6; i++) {
      const payload = JSON.stringify({ StartTime: Math.floor(from / 1000) + 1, MaxResults: 50, ...(next ? { NextToken: next } : {}) });
      const sg = sigv4(cfg, 'cloudtrail', 'com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents', payload);
      const j = o(await getJson(sg.url, { method: 'POST', headers: sg.headers, body: payload }));
      list.push(...a(j.Events)); next = s(j.NextToken, 4000); if (!next) break;
    }
    const events = list.map(o).map(e => { const name = s(e.EventName); let d: Record<string, unknown> = {}; try { d = o(JSON.parse(s(e.CloudTrailEvent, 100_000))); } catch { /* détail absent */ }
      const err = s(d.errorCode); const login = name === 'ConsoleLogin'; const loginFail = login && s(o(d.responseElements).ConsoleLogin) === 'Failure';
      const root = s(o(d.userIdentity).type) === 'Root';
      const lv = AWS_HIGH.test(name) ? 13 : AWS_IAM.test(name) ? 9 : loginFail ? 5 : root ? 8 : err ? 4 : 2;
      return ev({ ts: t(e.EventTime), host: s(d.sourceIPAddress) || 'aws', source: 'aws-cloudtrail', msg: `${name}${err ? ` refusé (${err})` : ''} — ${s(e.Username) || s(o(d.userIdentity).arn)}${root ? ' (compte root)' : ''}`, level: lv, rule: `SX-AWS-${lv}`, mitre: lv === 13 ? 'T1562' : lv === 9 ? 'T1098' : loginFail ? 'T1110' : undefined,
        fields: { user: s(e.Username), src_ip: s(d.sourceIPAddress), region: s(d.awsRegion), service: s(e.EventSource) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const gcp: Driver = {
  id: 'k6', mode: 'pull', what: 'Journaux d\'audit Google Cloud (Cloud Audit Logs) : activité d\'administration, IAM, accès refusés.',
  fields: [{ k: 'serviceAccount', label: 'Clé JSON du compte de service', type: 'textarea', required: true, help: 'Fichier téléchargé depuis IAM › Comptes de service › Clés. Chiffré en base.' }, { k: 'project', label: 'ID du projet', type: 'text', required: true }],
  steps: ['IAM et administration › Comptes de service › Créer « sygnx-logs ».', 'Rôle : Lecteur de journaux (roles/logging.viewer) sur le projet.', 'Onglet Clés › Ajouter une clé › JSON : collez le contenu du fichier.'],
  docs: 'https://cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list',
  async pull(cfg, cursor) {
    let sa: Record<string, unknown>; try { sa = o(JSON.parse(cfg.serviceAccount)); } catch { throw new Error('clé JSON illisible'); }
    const tok = await oauth(`gcp:${s(sa.client_email)}`, 'https://oauth2.googleapis.com/token', form({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: googleJwt(sa, 'https://www.googleapis.com/auth/logging.read') }));
    const j = o(await getJson('https://logging.googleapis.com/v2/entries:list', { method: 'POST', headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' },
      body: JSON.stringify({ resourceNames: [`projects/${cfg.project}`], filter: `logName:"cloudaudit.googleapis.com" AND timestamp>"${iso(since(cursor))}"`, orderBy: 'timestamp asc', pageSize: 500 }) }));
    const events = a(j.entries).map(o).map(e => { const p = o(e.protoPayload); const m = s(p.methodName); const code = Number(o(p.status).code) || 0;
      const lv = /SetIamPolicy|CreateServiceAccountKey|DeleteSink|UpdateSink|DeleteLog/i.test(m) ? 10 : code === 7 ? 5 : s(e.severity) === 'ERROR' ? 5 : 3;
      return ev({ ts: t(e.timestamp), host: s(o(p.requestMetadata).callerIp) || cfg.project, source: 'gcp-audit', msg: `${m} — ${s(o(p.authenticationInfo).principalEmail)}${code ? ` (refusé, code ${code})` : ''}`, level: lv, rule: `SX-GCP-${lv}`, mitre: lv === 10 ? 'T1098' : undefined, fields: { user: s(o(p.authenticationInfo).principalEmail), src_ip: s(o(p.requestMetadata).callerIp), service: s(p.serviceName), resource: s(p.resourceName, 300) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const digitalocean: Driver = {
  id: 'k21', mode: 'pull', what: 'Historique des actions du compte DigitalOcean : créations, suppressions, redimensionnements, mises hors tension des Droplets et volumes.',
  fields: [{ k: 'token', label: 'Jeton d\'API (lecture)', type: 'secret', required: true }],
  steps: ['DigitalOcean › API › Tokens › Generate New Token, portée « Read ».', 'Pour surveiller l\'intérieur des Droplets, installez aussi l\'agent Sygnx (Agents & actifs).'],
  docs: 'https://docs.digitalocean.com/reference/api/digitalocean/#tag/Actions',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const j = o(await getJson('https://api.digitalocean.com/v2/actions?page=1&per_page=100', { headers: { authorization: `Bearer ${cfg.token}` } }));
    const events = a(j.actions).map(o).filter(e => t(e.started_at) > from).map(e => { const type = s(e.type); const lv = s(e.status) === 'errored' ? 5 : /destroy|delete|power_off|rebuild|restore|password_reset/.test(type) ? 6 : 2;
      return ev({ ts: t(e.started_at), host: `${s(e.resource_type)}-${s(e.resource_id)}`, source: 'digitalocean', msg: `Action ${type} sur ${s(e.resource_type)} ${s(e.resource_id)} : ${s(e.status)}`, level: lv, rule: `SX-DO-${lv}`, fields: { region: s(e.region_slug) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const oracle: Driver = {
  id: 'k22', mode: 'pull', what: 'OCI Audit : connexions à la console, politiques IAM, utilisateurs, clés d\'API, actions sur les ressources.',
  fields: [{ k: 'tenancy', label: 'OCID du tenancy', type: 'text', required: true }, { k: 'user', label: 'OCID de l\'utilisateur', type: 'text', required: true }, { k: 'fingerprint', label: 'Empreinte de la clé d\'API', type: 'text', required: true }, { k: 'privateKey', label: 'Clé privée (PEM)', type: 'textarea', required: true }, { k: 'region', label: 'Région', type: 'text', required: true, placeholder: 'eu-paris-1' }],
  steps: ['Identity › Users : créez « sygnx-audit » et un groupe avec la politique « Allow group SygnxAudit to read audit-events in tenancy ».', 'Profil de l\'utilisateur › API Keys › Add API Key › Générer : téléchargez la clé privée, copiez l\'empreinte.'],
  docs: 'https://docs.oracle.com/iaas/api/#/en/audit/20190901/AuditEvent/ListEvents',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const url = new URL(`https://audit.${host(cfg.region)}.oraclecloud.com/20190901/auditEvents`);
    url.searchParams.set('compartmentId', cfg.tenancy); url.searchParams.set('startTime', iso(from + 1)); url.searchParams.set('endTime', iso(Date.now()));
    const list = a(await getJson(url.toString(), { headers: ociHeaders(cfg, url) }));
    const events = list.map(o).map(e => { const d = o(e.data); const id = o(d.identity); const name = s(d.eventName); const status = s(o(d.response).status);
      const lv = /Policy|ApiKey|User|Group/i.test(name) && !/^(Get|List)/.test(name) ? 9 : /^4\d\d$/.test(status) ? 4 : 2;
      return ev({ ts: t(e.eventTime), host: s(id.ipAddress) || 'oci', source: 'oci-audit', msg: `${name} — ${s(id.principalName)}${/^4\d\d$/.test(status) ? ` (refusé ${status})` : ''}`, level: lv, rule: `SX-OCI-${lv}`, mitre: lv === 9 ? 'T1098' : undefined, fields: { user: s(id.principalName), src_ip: s(id.ipAddress), resource: s(d.resourceName) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const scaleway: Driver = {
  id: 'k19', mode: 'pull', what: 'Audit Trail Scaleway : actions sur les ressources et l\'IAM de l\'organisation, adresse d\'origine, résultat.',
  fields: [{ k: 'secretKey', label: 'Clé secrète API', type: 'secret', required: true }, { k: 'organization', label: 'ID de l\'organisation', type: 'text', required: true }, { k: 'region', label: 'Région', type: 'select', required: true, options: [['fr-par', 'Paris'], ['nl-ams', 'Amsterdam'], ['pl-waw', 'Varsovie']] }],
  steps: ['Console Scaleway › IAM › Applications : créez « sygnx » avec la politique AuditTrailReadOnly.', 'Générez une clé d\'API pour cette application.'],
  docs: 'https://www.scaleway.com/en/developers/api/audit-trail/',
  async pull(cfg, cursor) {
    const j = o(await getJson(`https://api.scaleway.com/audit-trail/v1alpha1/regions/${encodeURIComponent(cfg.region || 'fr-par')}/events?organization_id=${encodeURIComponent(cfg.organization)}&recorded_after=${encodeURIComponent(iso(since(cursor) + 1))}&order_by=recorded_at_asc&page_size=100`, { headers: { 'x-auth-token': cfg.secretKey } }));
    const events = a(j.events).map(o).map(e => { const code = Number(e.status_code) || 0; const m = s(e.method_name);
      const lv = /iam|policy|api_key|apikey/i.test(`${s(e.product_name)} ${m}`) && !/^(Get|List)/i.test(m) ? 8 : code >= 400 ? 4 : 2;
      return ev({ ts: t(e.recorded_at), host: s(e.source_ip) || 'scaleway', source: 'scaleway', msg: `${s(e.product_name)} · ${m}${code >= 400 ? ` (refusé ${code})` : ''}`, level: lv, rule: `SX-SCW-${lv}`, fields: { src_ip: s(e.source_ip), principal: s(o(e.principal).id) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

export const cloudflare: Driver = {
  id: 'k23', mode: 'pull', what: 'Journal d\'audit Cloudflare : connexions au tableau de bord, modifications DNS, WAF, règles de pare-feu, jetons d\'API.',
  fields: [{ k: 'account', label: 'ID du compte', type: 'text', required: true }, { k: 'token', label: 'Jeton d\'API', type: 'secret', required: true, help: 'Autorisation « Account › Account Settings › Read » (journal d\'audit).' }],
  steps: ['Cloudflare › Mon profil › Jetons d\'API › Créer un jeton personnalisé : Account Settings (Read).', 'L\'ID du compte figure sur la page d\'accueil du compte (colonne de droite).'],
  docs: 'https://developers.cloudflare.com/api/resources/audit_logs/',
  async pull(cfg, cursor) {
    const j = o(await getJson(`https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(cfg.account)}/audit_logs?since=${encodeURIComponent(iso(since(cursor) + 1))}&per_page=100&direction=asc`, { headers: { authorization: `Bearer ${cfg.token}` } }));
    const events = a(j.result).map(o).map(e => { const act = o(e.action); const actor = o(e.actor); const res = o(e.resource);
      const lv = act.result === false ? 6 : /token|member|firewall|waf|ssl|dns.*delete|delete/i.test(`${s(act.type)} ${s(res.type)}`) ? 7 : 3;
      return ev({ ts: t(e.when), host: s(o(e.metadata).zone_name) || 'cloudflare', source: 'cloudflare', msg: `${s(act.type)} ${s(res.type)} — ${s(actor.email)}${act.result === false ? ' (refusé)' : ''}`, level: lv, rule: `SX-CF-${lv}`, fields: { user: s(actor.email), src_ip: s(actor.ip), resource: s(res.id) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};
