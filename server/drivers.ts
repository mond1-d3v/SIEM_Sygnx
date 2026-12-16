// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Pilotes des connecteurs : chaque pilote décrit ses champs de configuration, la façon de l'activer chez l'éditeur,
// et implémente soit une collecte par API (pull), soit la lecture de webhooks entrants (push), soit la création
// de tickets / d'incidents (action). Les appels suivent la documentation publique de chaque éditeur.
// Aucune dépendance : HTTP(S) de Node, signatures (SigV4 AWS, JWT Google, signature HTTP Oracle) avec node:crypto.
import { request as httpsRequest } from 'node:https';
import { createHash, createHmac, createSign } from 'node:crypto';
import type { TLSSocket } from 'node:tls';

// ---------------------------------------------------------------- Types communs
export interface FieldSpec { k: string; label: string; type: 'text' | 'secret' | 'select' | 'textarea'; required?: boolean; placeholder?: string; help?: string; options?: [string, string][] }
/** Événement normalisé, inséré dans le SIEM puis classé par les règles (le niveau proposé reste surchargeable). */
export interface NormEvent { ts: number; host: string; source: string; msg: string; level: number; rule?: string; mitre?: string; fields?: Record<string, string> }
export interface PullResult { events: NormEvent[]; cursor: string | null }
export interface Alert { level: number; rule: string; host: string; source: string; msg: string; at: number; mitre: string | null }
export interface Driver {
  id: string; mode: 'pull' | 'push' | 'action' | 'syslog' | 'agent';
  /** Ce que le connecteur apporte au SIEM, en une phrase. */
  what: string;
  fields: FieldSpec[];
  steps: string[];
  docs?: string;
  pull?: (cfg: Cfg, cursor: string | null) => Promise<PullResult>;
  push?: (headers: Record<string, string | string[] | undefined>, body: unknown) => NormEvent[];
  action?: { send: (cfg: Cfg, a: Alert, console: string) => Promise<string>; test: (cfg: Cfg) => Promise<string> };
}
export type Cfg = Record<string, string>;

// ---------------------------------------------------------------- HTTP (HTTPS obligatoire, empreinte de certificat facultative)
export interface HttpRes { status: number; headers: Record<string, string | string[] | undefined>; text: string }
export interface HttpOpts { method?: string; headers?: Record<string, string>; body?: string; pin?: string; timeoutMs?: number }
function realRequest(url: string, o: HttpOpts = {}): Promise<HttpRes> {
  let u: URL; try { u = new URL(url); } catch { return Promise.reject(new Error('adresse invalide')); }
  if (u.protocol !== 'https:') return Promise.reject(new Error('HTTPS obligatoire'));
  const pin = o.pin?.replace(/[^0-9a-f]/gi, '').toLowerCase();
  return new Promise((resolve, reject) => {
    const req = httpsRequest(u, {
      method: o.method ?? 'GET', timeout: o.timeoutMs ?? 20_000,
      headers: { 'user-agent': 'Sygnx-Connector/1.0', accept: 'application/json', ...(o.body ? { 'content-length': String(Buffer.byteLength(o.body)) } : {}), ...o.headers },
      // Certificat auto-signé (Proxmox, Nutanix…) : accepté uniquement si son empreinte SHA-256 correspond exactement.
      ...(pin ? { rejectUnauthorized: false } : {}),
    }, res => {
      if (pin) {
        const fp = ((res.socket as TLSSocket).getPeerCertificate?.()?.fingerprint256 ?? '').replace(/:/g, '').toLowerCase();
        if (fp !== pin) { res.destroy(); reject(new Error('empreinte du certificat différente de celle enregistrée')); return; }
      }
      const chunks: Buffer[] = []; let size = 0;
      res.on('data', (d: Buffer) => { size += d.length; if (size > 16 * 1024 * 1024) { res.destroy(); reject(new Error('réponse trop volumineuse')); } else chunks.push(d); });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('délai dépassé')));
    req.on('error', e => reject(new Error((e as NodeJS.ErrnoException).code ?? e.message)));
    if (o.body) req.write(o.body);
    req.end();
  });
}
/** Point d'injection pour les tests automatisés (remplacé en mémoire, jamais exposé par l'API). */
export const transport = { request: realRequest };

const ERR: Record<number, string> = { 400: 'requête refusée (400)', 401: 'identifiants refusés (401)', 403: 'droits insuffisants (403)', 404: 'introuvable (404) : vérifiez l\'adresse, l\'organisation ou l\'abonnement', 429: 'trop de requêtes (429), nouvel essai au prochain cycle' };
async function call(url: string, o: HttpOpts = {}): Promise<HttpRes> {
  const r = await transport.request(url, o);
  if (r.status < 200 || r.status >= 300) {
    let detail = ''; try { const j = JSON.parse(r.text) as Record<string, unknown>; detail = String(j.message ?? j.error_description ?? j.errorSummary ?? (j.error as Record<string, unknown> | undefined)?.message ?? j.error ?? '').slice(0, 160); } catch { /* corps non JSON */ }
    throw new Error(`${ERR[r.status] ?? `HTTP ${r.status}`}${detail ? ` — ${detail}` : ''}`);
  }
  return r;
}
async function getJson(url: string, o: HttpOpts = {}): Promise<unknown> {
  const r = await call(url, o);
  try { return JSON.parse(r.text) as unknown; } catch { throw new Error('réponse JSON invalide'); }
}
const form = (p: Record<string, string>) => new URLSearchParams(p).toString();
const basic = (u: string, p: string) => 'Basic ' + Buffer.from(`${u}:${p}`).toString('base64');

// Lecture défensive du JSON renvoyé par les API.
export const o = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {});
export const a = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
export const s = (v: unknown, n = 300): string => (typeof v === 'string' ? v.slice(0, n) : typeof v === 'number' || typeof v === 'boolean' ? String(v) : '');
const t = (v: unknown): number => { const x = typeof v === 'number' ? (v > 1e12 ? v : v * 1000) : Date.parse(s(v)); return Number.isFinite(x) ? x : Date.now(); };
const iso = (ms: number) => new Date(ms).toISOString();
const since = (cursor: string | null, hours = 24) => { const c = Number(cursor); return Number.isFinite(c) && c > 0 ? c : Date.now() - hours * 3_600_000; };
const maxTs = (ev: NormEvent[], cur: string | null) => String(Math.max(Number(cur) || 0, ...ev.map(e => e.ts)));
const host = (v: string) => { const h = v.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, ''); if (!/^[a-z0-9.-]+(:\d{1,5})?$/i.test(h)) throw new Error('nom d\'hôte invalide'); return h; };
const base = (v: string) => { const u = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`); if (u.protocol !== 'https:') throw new Error('HTTPS obligatoire'); return u.origin + u.pathname.replace(/\/+$/, ''); };
const ev = (e: Omit<NormEvent, 'fields'> & { fields?: Record<string, string | undefined> }): NormEvent =>
  ({ ...e, msg: e.msg.slice(0, 2000), host: (e.host || e.source).slice(0, 120), fields: Object.fromEntries(Object.entries(e.fields ?? {}).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v).slice(0, 300)])) });

// ---------------------------------------------------------------- Jetons OAuth (mis en cache jusqu'à expiration)
const tokens = new Map<string, { v: string; exp: number }>();
async function oauth(key: string, url: string, body: string, headers: Record<string, string> = {}): Promise<string> {
  const c = tokens.get(key); if (c && c.exp > Date.now() + 60_000) return c.v;
  const j = o(await getJson(url, { method: 'POST', body, headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers } }));
  const v = s(j.access_token, 8000); if (!v) throw new Error('aucun jeton renvoyé');
  tokens.set(key, { v, exp: Date.now() + (Number(j.expires_in) || 1800) * 1000 });
  return v;
}
const msToken = (cfg: Cfg, scope: string) => oauth(`ms:${cfg.tenant}:${cfg.clientId}:${scope}`, `https://login.microsoftonline.com/${encodeURIComponent(cfg.tenant)}/oauth2/v2.0/token`,
  form({ grant_type: 'client_credentials', client_id: cfg.clientId, client_secret: cfg.clientSecret, scope }));
const MS_FIELDS: FieldSpec[] = [
  { k: 'tenant', label: 'ID du locataire (tenant)', type: 'text', required: true, placeholder: '00000000-0000-0000-0000-000000000000' },
  { k: 'clientId', label: 'ID de l\'application (client)', type: 'text', required: true },
  { k: 'clientSecret', label: 'Secret client', type: 'secret', required: true },
];
async function graphList(cfg: Cfg, path: string): Promise<unknown[]> {
  const tok = await msToken(cfg, 'https://graph.microsoft.com/.default');
  let url: string | null = `https://graph.microsoft.com/v1.0${path}`; const out: unknown[] = [];
  for (let i = 0; url && i < 5; i++) { const j = o(await getJson(url, { headers: { authorization: `Bearer ${tok}` } })); out.push(...a(j.value)); url = s(j['@odata.nextLink'], 4000) || null; }
  return out;
}

// ---------------------------------------------------------------- Signatures
function sigv4(cfg: Cfg, service: string, target: string, payload: string) {
  const region = cfg.region || 'eu-west-3'; const hostName = `${service}.${region}.amazonaws.com`;
  const now = new Date(); const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, ''); const day = amzDate.slice(0, 8);
  const h = (x: string) => createHash('sha256').update(x).digest('hex');
  const hmac = (k: Buffer | string, x: string) => createHmac('sha256', k).update(x).digest();
  const headers: Record<string, string> = { 'content-type': 'application/x-amz-json-1.1', host: hostName, 'x-amz-date': amzDate, 'x-amz-target': target };
  const signed = Object.keys(headers).sort();
  const canonical = ['POST', '/', '', ...signed.map(k => `${k}:${headers[k]}`), '', signed.join(';'), h(payload)].join('\n');
  const scope = `${day}/${region}/${service}/aws4_request`;
  const sts = ['AWS4-HMAC-SHA256', amzDate, scope, h(canonical)].join('\n');
  const kSig = hmac(hmac(hmac(hmac('AWS4' + cfg.secretAccessKey, day), region), service), 'aws4_request');
  headers.authorization = `AWS4-HMAC-SHA256 Credential=${cfg.accessKeyId}/${scope}, SignedHeaders=${signed.join(';')}, Signature=${createHmac('sha256', kSig).update(sts).digest('hex')}`;
  return { url: `https://${hostName}/`, headers };
}
const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64url');
function googleJwt(sa: Record<string, unknown>, scope: string) {
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({ iss: s(sa.client_email), scope, aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }));
  const sig = createSign('RSA-SHA256').update(`${head}.${claims}`).sign(s(sa.private_key, 8000));
  return `${head}.${claims}.${b64url(sig)}`;
}
function ociHeaders(cfg: Cfg, url: URL) {
  const date = new Date().toUTCString();
  const signing = `date: ${date}\n(request-target): get ${url.pathname}${url.search}\nhost: ${url.host}`;
  const sig = createSign('RSA-SHA256').update(signing).sign(cfg.privateKey).toString('base64');
  return { date, authorization: `Signature version="1",keyId="${cfg.tenancy}/${cfg.user}/${cfg.fingerprint}",algorithm="rsa-sha256",headers="date (request-target) host",signature="${sig}"` };
}

// ---------------------------------------------------------------- Niveaux communs
const SEVS: Record<string, number> = { critical: 12, high: 10, medium: 7, moderate: 7, low: 4, informational: 3, info: 3, unknown: 3 };
const sevLevel = (v: unknown, def = 5) => SEVS[s(v).toLowerCase()] ?? def;

// ================================================================= Pilotes à collecte par API
const okta: Driver = {
  id: 'k8', mode: 'pull', what: 'Journal système Okta : connexions réussies et échouées, MFA, verrouillages, changements de droits, menaces détectées.',
  fields: [{ k: 'domain', label: 'Domaine Okta', type: 'text', required: true, placeholder: 'votre-org.okta.com' }, { k: 'token', label: 'Jeton d\'API (lecture seule)', type: 'secret', required: true }],
  steps: ['Okta Admin › Security › API › Tokens › Create Token (compte administrateur en lecture seule recommandé : « Read-only Administrator »).', 'Copiez le jeton et le domaine de votre organisation.', 'Sygnx lit /api/v1/logs toutes les 5 minutes.'],
  docs: 'https://developer.okta.com/docs/reference/api/system-log/',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const j = a(await getJson(`https://${host(cfg.domain)}/api/v1/logs?since=${encodeURIComponent(iso(from + 1))}&sortOrder=ASCENDING&limit=500`, { headers: { authorization: `SSWS ${cfg.token}` } }));
    const events = j.map(x => {
      const e = o(x); const type = s(e.eventType); const fail = s(o(e.outcome).result) === 'FAILURE' || s(o(e.outcome).result) === 'DENY';
      const lv = /user\.account\.lock/.test(type) ? 9 : /security\.threat\.detected|attack_protection/.test(type) ? 12 : /privilege\.grant|group\.user_membership\.add.*admin/i.test(type) ? 12 : /api_token\.create|policy\..*\.(update|delete)/.test(type) ? 8 : fail ? 5 : 3;
      return ev({ ts: t(e.published), host: s(o(e.client).ipAddress) || 'okta', source: 'okta', msg: `${s(e.displayMessage)} — ${s(o(e.actor).alternateId)}${fail ? ` (${s(o(e.outcome).reason) || 'échec'})` : ''}`, level: lv, rule: `SX-OKTA-${lv}`, mitre: lv === 5 ? 'T1110' : lv === 12 ? 'T1098' : undefined,
        fields: { user: s(o(e.actor).alternateId), src_ip: s(o(e.client).ipAddress), event: type, outcome: s(o(e.outcome).result), country: s(o(o(o(e.client).geographicalContext)).country) } });
    });
    return { events, cursor: maxTs(events, cursor) };
  },
};

const m365: Driver = {
  id: 'k13', mode: 'pull', what: 'Microsoft Entra ID / Microsoft 365 : connexions (échecs, risque), journaux d\'audit de l\'annuaire (rôles, comptes, applications).',
  fields: MS_FIELDS,
  steps: ['Entra › Inscriptions d\'applications › Nouvelle inscription (« Sygnx »).', 'Autorisations d\'API › Microsoft Graph › Autorisations d\'application : AuditLog.Read.All et Directory.Read.All, puis « Accorder le consentement administrateur ».', 'Certificats & secrets › Nouveau secret client. Copiez l\'ID du locataire, l\'ID de l\'application et le secret.', 'Les journaux de connexion exigent une licence Entra ID P1 ou P2.'],
  docs: 'https://learn.microsoft.com/graph/api/signin-list',
  async pull(cfg, cursor) {
    const from = iso(since(cursor) + 1);
    const [signins, audits] = await Promise.all([
      graphList(cfg, `/auditLogs/signIns?$filter=createdDateTime gt ${from}&$top=200`),
      graphList(cfg, `/auditLogs/directoryAudits?$filter=activityDateTime gt ${from}&$top=200`),
    ]);
    const events = [
      ...signins.map(x => { const e = o(x); const code = Number(o(e.status).errorCode) || 0; const risk = s(e.riskLevelAggregated);
        const lv = risk === 'high' ? 12 : risk === 'medium' ? 9 : code ? 5 : 3;
        return ev({ ts: t(e.createdDateTime), host: s(e.ipAddress) || 'entra', source: 'entra', msg: `Connexion ${code ? 'échouée' : 'réussie'} : ${s(e.userPrincipalName)} → ${s(e.appDisplayName)}${code ? ` (${s(o(e.status).failureReason)})` : ''}${risk && risk !== 'none' ? ` · risque ${risk}` : ''}`, level: lv, rule: `SX-ENTRA-SIGNIN-${lv}`, mitre: code ? 'T1110' : risk === 'high' ? 'T1078' : undefined,
          fields: { user: s(e.userPrincipalName), src_ip: s(e.ipAddress), app: s(e.appDisplayName), country: s(o(e.location).countryOrRegion), error: code ? String(code) : undefined } }); }),
      ...audits.map(x => { const e = o(x); const act = s(e.activityDisplayName); const by = s(o(o(e.initiatedBy).user).userPrincipalName) || s(o(o(e.initiatedBy).app).displayName);
        const lv = /role|admin|consent|credential|password reset|add owner/i.test(act) ? 10 : s(e.result) === 'failure' ? 6 : 3;
        return ev({ ts: t(e.activityDateTime), host: 'entra', source: 'entra-audit', msg: `${act} par ${by || 'système'}${a(e.targetResources).length ? ` sur ${s(o(a(e.targetResources)[0]).displayName) || s(o(a(e.targetResources)[0]).userPrincipalName)}` : ''}`, level: lv, rule: `SX-ENTRA-AUDIT-${lv}`, mitre: lv === 10 ? 'T1098' : undefined, fields: { user: by, category: s(e.category), result: s(e.result) } }); }),
    ];
    return { events, cursor: maxTs(events, cursor) };
  },
};

const defender: Driver = {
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

const azure: Driver = {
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

const github: Driver = {
  id: 'k11', mode: 'pull', what: 'Alertes de sécurité GitHub de l\'organisation (secrets exposés, dépendances vulnérables critiques) ; webhooks pour les événements en temps réel.',
  fields: [{ k: 'org', label: 'Organisation', type: 'text', required: true, placeholder: 'mon-entreprise' }, { k: 'token', label: 'Jeton (fine-grained, lecture)', type: 'secret', required: true, help: 'Droits d\'organisation : « Secret scanning alerts » et « Dependabot alerts » en lecture.' }, { k: 'api', label: 'API (GitHub Enterprise Server)', type: 'text', placeholder: 'https://api.github.com' }],
  steps: ['GitHub › Settings › Developer settings › Fine-grained tokens › Generate (propriétaire : l\'organisation).', 'Accès en lecture : Secret scanning alerts, Dependabot alerts.', 'Facultatif : Organisation › Settings › Webhooks › URL du webhook Sygnx (affichée après enregistrement) pour recevoir les événements en direct.'],
  docs: 'https://docs.github.com/rest/secret-scanning/secret-scanning',
  async pull(cfg, cursor) {
    const api = cfg.api ? base(cfg.api) : 'https://api.github.com'; const from = since(cursor, 24 * 30);
    const h = { authorization: `Bearer ${cfg.token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
    const org = encodeURIComponent(cfg.org);
    const [sec, dep] = await Promise.all([
      getJson(`${api}/orgs/${org}/secret-scanning/alerts?state=open&sort=created&direction=desc&per_page=100`, { headers: h }),
      getJson(`${api}/orgs/${org}/dependabot/alerts?state=open&severity=critical,high&sort=created&direction=desc&per_page=100`, { headers: h }),
    ]);
    const events = [
      ...a(sec).map(o).filter(e => t(e.created_at) > from).map(e => ev({ ts: t(e.created_at), host: s(o(e.repository).full_name) || cfg.org, source: 'github', msg: `Secret exposé (${s(e.secret_type_display_name) || s(e.secret_type)}) dans ${s(o(e.repository).full_name)}`, level: 12, rule: 'SX-GH-SECRET', mitre: 'T1552', fields: { repo: s(o(e.repository).full_name), url: s(e.html_url, 400) } })),
      ...a(dep).map(o).filter(e => t(e.created_at) > from).map(e => { const adv = o(e.security_advisory); return ev({ ts: t(e.created_at), host: s(o(e.repository).full_name) || cfg.org, source: 'github', msg: `Dépendance vulnérable ${s(o(o(e.dependency).package).name)} : ${s(adv.summary)} (${s(adv.cve_id) || s(adv.ghsa_id)})`, level: s(adv.severity) === 'critical' ? 10 : 8, rule: 'SX-GH-DEP', fields: { repo: s(o(e.repository).full_name), cve: s(adv.cve_id), url: s(e.html_url, 400) } }); }),
    ];
    return { events, cursor: maxTs(events, cursor) };
  },
  push(headers, body) {
    const e = o(body); const kind = s(headers['x-github-event']); const act = s(e.action); const repo = s(o(e.repository).full_name) || s(o(e.organization).login); const who = s(o(e.sender).login);
    const LV: Record<string, number> = { 'secret_scanning_alert:created': 12, 'repository:publicized': 10, 'branch_protection_rule:deleted': 10, 'deploy_key:created': 8, 'member:added': 6, 'organization:member_added': 6, 'repository:deleted': 8, 'code_scanning_alert:created': 8, 'dependabot_alert:created': 7, 'push:': o(e).forced ? 6 : 2 };
    if (kind === 'ping') return [ev({ ts: Date.now(), host: repo || 'github', source: 'github', msg: 'Webhook GitHub connecté (ping)', level: 2 })];
    const lv = LV[`${kind}:${act}`] ?? 3;
    return [ev({ ts: Date.now(), host: repo || 'github', source: 'github', msg: `GitHub ${kind}${act ? ` ${act}` : ''}${repo ? ` · ${repo}` : ''}${who ? ` · par ${who}` : ''}${kind === 'push' && e.forced ? ' (push forcé)' : ''}`, level: lv, rule: `SX-GH-${kind}`.slice(0, 40), fields: { user: who, repo, ref: s(e.ref) } })];
  },
};

const gitlab: Driver = {
  id: 'k10', mode: 'pull', what: 'Événements d\'audit GitLab (connexions, droits, jetons, projets) ; webhooks et system hooks en temps réel.',
  fields: [{ k: 'url', label: 'Adresse GitLab', type: 'text', required: true, placeholder: 'https://gitlab.com ou https://gitlab.votre-domaine.fr' }, { k: 'token', label: 'Jeton d\'accès (read_api)', type: 'secret', required: true, help: 'Compte administrateur de l\'instance (événements d\'audit : offres Premium / Ultimate).' }],
  steps: ['GitLab › Préférences › Jetons d\'accès › portée read_api (compte administrateur pour l\'audit de l\'instance).', 'Facultatif : Admin › System Hooks (ou Projet › Webhooks) › URL et jeton secret affichés par Sygnx.'],
  docs: 'https://docs.gitlab.com/api/audit_events/',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const list = a(await getJson(`${base(cfg.url)}/api/v4/audit_events?created_after=${encodeURIComponent(iso(from + 1))}&per_page=100`, { headers: { 'private-token': cfg.token } }));
    const events = list.map(o).map(e => { const d = o(e.details); const what = s(d.custom_message) || s(d.change) || s(d.event_name) || 'événement d\'audit';
      const lv = /fail|block|token|admin|permission|access level|2fa|two.factor/i.test(what) ? 7 : 3;
      return ev({ ts: t(e.created_at), host: s(d.entity_path) || 'gitlab', source: 'gitlab', msg: `${what} — ${s(d.author_name)}`, level: lv, rule: `SX-GL-${lv}`, fields: { user: s(d.author_name), src_ip: s(d.ip_address), entity: s(e.entity_type) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
  push(headers, body) {
    const e = o(body); const kind = s(headers['x-gitlab-event']) || s(e.event_name) || s(e.object_kind);
    const lv = /user_add_to|member|access/i.test(s(e.event_name)) ? 6 : /pipeline/i.test(kind) && s(o(e.object_attributes).status) === 'failed' ? 4 : 3;
    const proj = s(o(e.project).path_with_namespace) || s(e.path_with_namespace);
    return [ev({ ts: Date.now(), host: proj || 'gitlab', source: 'gitlab', msg: `GitLab ${kind}${proj ? ` · ${proj}` : ''}${s(e.user_name) ? ` · ${s(e.user_name)}` : ''}`, level: lv, rule: `SX-GL-HOOK-${lv}`, fields: { user: s(e.user_username) || s(e.user_name), project: proj } })];
  },
};

const cloudflare: Driver = {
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

const crowdstrike: Driver = {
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

const sentinelone: Driver = {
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

const BW_EVENTS: Record<number, [string, number]> = {
  1000: ['Connexion', 3], 1001: ['Mot de passe maître modifié', 5], 1002: ['2FA activée', 3], 1003: ['2FA désactivée', 9], 1004: ['Récupération 2FA utilisée', 8],
  1005: ['Échec de connexion (mot de passe)', 5], 1006: ['Échec de connexion (2FA)', 6], 1007: ['Export du coffre', 9], 1100: ['Élément créé', 2], 1102: ['Élément supprimé', 3],
  1107: ['Mot de passe d\'un élément consulté', 3], 1114: ['Élément exporté', 6], 1500: ['Membre invité', 4], 1503: ['Membre supprimé', 5], 1504: ['Rôle d\'un membre modifié', 8],
  1600: ['Paramètres de l\'organisation modifiés', 6], 1601: ['Coffre de l\'organisation exporté', 10], 1700: ['Politique modifiée', 7],
};
const bitwarden: Driver = {
  id: 'k17', mode: 'pull', what: 'Journal d\'événements Bitwarden (organisation) : échecs de connexion, 2FA désactivée, exports du coffre, changements de rôles et de politiques.',
  fields: [{ k: 'region', label: 'Région', type: 'select', required: true, options: [['eu', 'Europe (bitwarden.eu)'], ['us', 'États-Unis (bitwarden.com)']] }, { k: 'clientId', label: 'client_id (organization.…)', type: 'text', required: true }, { k: 'clientSecret', label: 'client_secret', type: 'secret', required: true }],
  steps: ['Bitwarden › Console d\'administration › Paramètres › Informations de l\'organisation › Afficher la clé d\'API.', 'Copiez client_id et client_secret (offre Teams ou Enterprise).'],
  docs: 'https://bitwarden.com/help/public-api/',
  async pull(cfg, cursor) {
    const d = cfg.region === 'us' ? 'bitwarden.com' : 'bitwarden.eu';
    const tok = await oauth(`bw:${cfg.clientId}`, `https://identity.${d}/connect/token`, form({ grant_type: 'client_credentials', scope: 'api.organization', client_id: cfg.clientId, client_secret: cfg.clientSecret }));
    let url = `https://api.${d}/public/events?start=${encodeURIComponent(iso(since(cursor) + 1))}&end=${encodeURIComponent(iso(Date.now()))}`; const list: unknown[] = [];
    for (let i = 0; i < 5; i++) { const j = o(await getJson(url, { headers: { authorization: `Bearer ${tok}` } })); list.push(...a(j.data)); const ct = s(j.continuationToken, 2000); if (!ct) break; url += `&continuationToken=${encodeURIComponent(ct)}`; }
    const events = list.map(o).map(e => { const [label, lv] = BW_EVENTS[Number(e.type)] ?? [`Événement ${s(e.type)}`, 3];
      return ev({ ts: t(e.date), host: s(e.ipAddress) || 'bitwarden', source: 'bitwarden', msg: `${label}${s(e.actingUserId) ? ` (utilisateur ${s(e.actingUserId).slice(0, 8)})` : ''}`, level: lv, rule: `SX-BW-${s(e.type)}`, mitre: lv >= 9 ? 'T1555' : undefined, fields: { src_ip: s(e.ipAddress), member: s(e.memberId), user_id: s(e.actingUserId) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

const AUTH0: Record<string, [string, number]> = { f: ['Échec de connexion', 5], fp: ['Mauvais mot de passe', 5], fu: ['Utilisateur inconnu', 5], limit_wc: ['IP bloquée (trop d\'échecs)', 9], limit_mu: ['IP bloquée (plusieurs comptes)', 9], pwd_leak: ['Mot de passe divulgué détecté', 12], signup_pwd_leak: ['Inscription avec mot de passe divulgué', 8], fco: ['Origine non autorisée', 6], gd_auth_failed: ['Échec MFA', 6], s: ['Connexion réussie', 2], sapi: ['Opération d\'API de gestion', 4], fapi: ['Échec d\'API de gestion', 6] };
const auth0: Driver = {
  id: 'k15', mode: 'pull', what: 'Journaux Auth0 : échecs de connexion, IP bloquées, mots de passe divulgués, échecs MFA, opérations d\'administration.',
  fields: [{ k: 'domain', label: 'Domaine du locataire', type: 'text', required: true, placeholder: 'votre-tenant.eu.auth0.com' }, { k: 'clientId', label: 'Client ID (Machine to Machine)', type: 'text', required: true }, { k: 'clientSecret', label: 'Client secret', type: 'secret', required: true }],
  steps: ['Auth0 › Applications › Create Application › Machine to Machine, autorisée sur « Auth0 Management API » avec la portée read:logs.', 'Copiez le domaine, le Client ID et le secret.'],
  docs: 'https://auth0.com/docs/api/management/v2/logs/get-logs',
  async pull(cfg, cursor) {
    const d = host(cfg.domain);
    const tok = await oauth(`a0:${d}:${cfg.clientId}`, `https://${d}/oauth/token`, form({ grant_type: 'client_credentials', client_id: cfg.clientId, client_secret: cfg.clientSecret, audience: `https://${d}/api/v2/` }));
    const url = cursor && !/^\d+$/.test(cursor) ? `https://${d}/api/v2/logs?from=${encodeURIComponent(cursor)}&take=100` : `https://${d}/api/v2/logs?per_page=100&sort=date:-1`;
    const list = a(await getJson(url, { headers: { authorization: `Bearer ${tok}` } })).map(o);
    const events = list.map(e => { const [label, lv] = AUTH0[s(e.type)] ?? [s(e.description) || `Événement ${s(e.type)}`, 3];
      return ev({ ts: t(e.date), host: s(e.ip) || 'auth0', source: 'auth0', msg: `${label} — ${s(e.user_name) || s(e.client_name)}${s(e.description) && s(e.description) !== label ? ` (${s(e.description)})` : ''}`, level: lv, rule: `SX-A0-${s(e.type)}`, mitre: lv >= 5 && lv < 9 ? 'T1110' : undefined, fields: { user: s(e.user_name), src_ip: s(e.ip), app: s(e.client_name) } }); });
    const ids = list.map(e => s(e.log_id, 100)).filter(Boolean).sort();
    return { events, cursor: ids.length ? ids[ids.length - 1] : cursor };
  },
};

const keycloak: Driver = {
  id: 'k14', mode: 'pull', what: 'Événements Keycloak d\'un royaume : connexions, échecs, réinitialisations, et événements d\'administration.',
  fields: [{ k: 'url', label: 'Adresse Keycloak', type: 'text', required: true, placeholder: 'https://sso.votre-domaine.fr' }, { k: 'realm', label: 'Royaume (realm)', type: 'text', required: true }, { k: 'clientId', label: 'Client ID', type: 'text', required: true }, { k: 'clientSecret', label: 'Secret client', type: 'secret', required: true }, { k: 'pin', label: 'Empreinte SHA-256 du certificat (si auto-signé)', type: 'text', help: 'Laisser vide si le certificat est délivré par une autorité reconnue.' }],
  steps: ['Royaume › Realm settings › Events : activez « Save events » et « Save admin events ».', 'Clients › Create client « sygnx » : Client authentication ON, Service accounts roles ON.', 'Onglet Service account roles : ajoutez realm-management › view-events.', 'Copiez le secret (onglet Credentials).'],
  docs: 'https://www.keycloak.org/docs-api/latest/rest-api/index.html#_realms_admin',
  async pull(cfg, cursor) {
    const b = base(cfg.url); const realm = encodeURIComponent(cfg.realm); const from = since(cursor);
    const tok = await oauth(`kc:${b}:${realm}:${cfg.clientId}`, `${b}/realms/${realm}/protocol/openid-connect/token`, form({ grant_type: 'client_credentials', client_id: cfg.clientId, client_secret: cfg.clientSecret }));
    const h = { headers: { authorization: `Bearer ${tok}` }, pin: cfg.pin };
    const day = iso(from).slice(0, 10);
    const [user, admin] = await Promise.all([getJson(`${b}/admin/realms/${realm}/events?dateFrom=${day}&max=500`, h), getJson(`${b}/admin/realms/${realm}/admin-events?dateFrom=${day}&max=200`, h)]);
    const events = [
      ...a(user).map(o).filter(e => Number(e.time) > from).map(e => { const type = s(e.type); const lv = /ERROR/.test(type) ? 5 : /RESET_PASSWORD|UPDATE_TOTP|REMOVE_TOTP/.test(type) ? 6 : 2;
        return ev({ ts: Number(e.time), host: s(e.ipAddress) || 'keycloak', source: 'keycloak', msg: `${type}${s(e.error) ? ` (${s(e.error)})` : ''} — ${s(o(e.details).username) || s(e.userId)}`, level: lv, rule: `SX-KC-${type}`.slice(0, 40), mitre: lv === 5 ? 'T1110' : undefined, fields: { user: s(o(e.details).username), src_ip: s(e.ipAddress), client: s(e.clientId) } }); }),
      ...a(admin).map(o).filter(e => Number(e.time) > from).map(e => { const res = s(e.resourceType); const lv = /ROLE|CLIENT_SCOPE|REALM|USER/.test(res) && s(e.operationType) !== 'ACTION' ? 7 : 4;
        return ev({ ts: Number(e.time), host: 'keycloak', source: 'keycloak-admin', msg: `Administration : ${s(e.operationType)} ${res} ${s(e.resourcePath)}`, level: lv, rule: `SX-KC-ADMIN-${lv}`, fields: { src_ip: s(o(e.authDetails).ipAddress), user_id: s(o(e.authDetails).userId) } }); }),
    ];
    return { events, cursor: maxTs(events, cursor) };
  },
};

const jumpcloud: Driver = {
  id: 'k16', mode: 'pull', what: 'Directory Insights JumpCloud : connexions (annuaire, SSO, LDAP, RADIUS, postes), échecs, changements d\'administration.',
  fields: [{ k: 'apiKey', label: 'Clé d\'API', type: 'secret', required: true }],
  steps: ['JumpCloud › menu du compte (en haut à droite) › My API Key (administrateur en lecture seule recommandé).'],
  docs: 'https://docs.jumpcloud.com/api/insights/directory/1.0/index.html',
  async pull(cfg, cursor) {
    const j = a(await getJson('https://api.jumpcloud.com/insights/directory/v1/events', { method: 'POST', headers: { 'x-api-key': cfg.apiKey, 'content-type': 'application/json' }, body: JSON.stringify({ service: ['all'], start_time: iso(since(cursor) + 1), limit: 1000, sort: 'ASC' }) }));
    const events = j.map(o).map(e => { const ok = e.success !== false; const type = s(e.event_type); const lv = !ok ? 5 : /admin|delete|password_change|mfa/i.test(type) ? 6 : 2;
      const who = s(o(e.initiated_by).email) || s(e.username);
      return ev({ ts: t(e.timestamp), host: s(e.client_ip) || 'jumpcloud', source: 'jumpcloud', msg: `${type} ${ok ? 'réussi' : 'échoué'} — ${who}`, level: lv, rule: `SX-JC-${lv}`, mitre: !ok ? 'T1110' : undefined, fields: { user: who, src_ip: s(e.client_ip), service: s(e.service) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

const AWS_HIGH = /^(StopLogging|DeleteTrail|UpdateTrail|DeleteFlowLogs|PutBucketPolicy|PutBucketAcl|DeleteBucketPolicy|DisableKey|ScheduleKeyDeletion|DeleteDetector|DisableSecurityHub)$/;
const AWS_IAM = /^(CreateUser|CreateAccessKey|AttachUserPolicy|AttachRolePolicy|PutUserPolicy|PutRolePolicy|CreateLoginProfile|UpdateLoginProfile|AddUserToGroup|CreateRole|UpdateAssumeRolePolicy)$/;
const aws: Driver = {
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

const gcp: Driver = {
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

const proxmox: Driver = {
  id: 'k2', mode: 'pull', what: 'Tâches du cluster Proxmox VE : sauvegardes (vzdump) en échec, suppressions et migrations de VM, actions des administrateurs.',
  fields: [{ k: 'url', label: 'Adresse Proxmox', type: 'text', required: true, placeholder: 'https://pve.local:8006' }, { k: 'tokenId', label: 'ID du jeton', type: 'text', required: true, placeholder: 'sygnx@pve!lecture' }, { k: 'secret', label: 'Secret du jeton', type: 'secret', required: true }, { k: 'pin', label: 'Empreinte SHA-256 du certificat (si auto-signé)', type: 'text', help: 'Datacenter › nœud › Système › Certificats › pve-ssl.pem › Empreinte.' }],
  steps: ['Datacenter › Permissions › Utilisateurs : créez « sygnx@pve ».', 'Datacenter › Permissions › Jetons d\'API : ajoutez un jeton, décochez « Séparation des privilèges ».', 'Permissions › Ajouter › Permission utilisateur : chemin « / », rôle PVEAuditor.', 'Certificat auto-signé : copiez son empreinte SHA-256 pour que Sygnx l\'accepte, et uniquement lui.'],
  docs: 'https://pve.proxmox.com/pve-docs/api-viewer/#/cluster/tasks',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const j = o(await getJson(`${base(cfg.url)}/api2/json/cluster/tasks`, { headers: { authorization: `PVEAPIToken=${cfg.tokenId}=${cfg.secret}` }, pin: cfg.pin }));
    const events = a(j.data).map(o).filter(e => Number(e.starttime) * 1000 > from && e.endtime).map(e => { const type = s(e.type); const ok = s(e.status) === 'OK';
      const lv = !ok && type === 'vzdump' ? 9 : !ok ? 5 : /qmdestroy|vzdestroy/.test(type) ? 7 : 2;
      return ev({ ts: Number(e.starttime) * 1000, host: s(e.node) || 'proxmox', source: 'proxmox', msg: `Tâche ${type}${s(e.id) ? ` (${s(e.id)})` : ''} par ${s(e.user)} : ${ok ? 'terminée' : `échec — ${s(e.status)}`}`, level: lv, rule: `SX-PVE-${lv}`, fields: { user: s(e.user), task: type, vmid: s(e.id) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

const nutanix: Driver = {
  id: 'k26', mode: 'pull', what: 'Alertes Nutanix Prism : pannes matérielles, disques, réplication, protection des données.',
  fields: [{ k: 'url', label: 'Adresse Prism', type: 'text', required: true, placeholder: 'https://prism.local:9440' }, { k: 'user', label: 'Utilisateur (lecture seule)', type: 'text', required: true }, { k: 'password', label: 'Mot de passe', type: 'secret', required: true }, { k: 'pin', label: 'Empreinte SHA-256 du certificat (si auto-signé)', type: 'text' }],
  steps: ['Prism › Settings › Local User Management : créez un utilisateur avec le rôle « Viewer ».', 'Renseignez l\'adresse du cluster (port 9440).'],
  docs: 'https://www.nutanix.dev/api_references/prism-v2-0/',
  async pull(cfg, cursor) {
    const from = since(cursor);
    const j = o(await getJson(`${base(cfg.url)}/PrismGateway/services/rest/v2.0/alerts/?start_time_in_usecs=${(from + 1) * 1000}&count=200`, { headers: { authorization: basic(cfg.user, cfg.password) }, pin: cfg.pin }));
    const events = a(j.entities).map(o).map(e => { const sev = s(e.severity); const lv = sev === 'kCritical' ? 12 : sev === 'kWarning' ? 7 : 3;
      return ev({ ts: Number(e.created_time_stamp_in_usecs) / 1000, host: s(o(a(e.affected_entities)[0]).entity_name) || 'nutanix', source: 'nutanix', msg: s(e.alert_title) || s(e.message), level: lv, rule: `SX-NTNX-${lv}`, fields: { alert_type: s(e.alert_type_uuid) } }); });
    return { events, cursor: maxTs(events, cursor) };
  },
};

const tenable: Driver = {
  id: 'k36', mode: 'pull', what: 'Vulnérabilités critiques et élevées détectées par Tenable Vulnerability Management (nouvelles vulnérabilités sur le parc).',
  fields: [{ k: 'accessKey', label: 'Access key', type: 'text', required: true }, { k: 'secretKey', label: 'Secret key', type: 'secret', required: true }],
  steps: ['Tenable › Settings › My Account › API Keys › Generate (compte de service en lecture recommandé).'],
  docs: 'https://developer.tenable.com/reference/workbenches-vulnerabilities',
  async pull(cfg, cursor) {
    const seen = new Set((cursor ?? '').split(',').filter(Boolean));
    const j = o(await getJson('https://cloud.tenable.com/workbenches/vulnerabilities?date_range=30&filter.0.filter=severity&filter.0.quality=gte&filter.0.value=High', { headers: { 'x-apikeys': `accessKey=${cfg.accessKey};secretKey=${cfg.secretKey}` } }));
    const fresh = a(j.vulnerabilities).map(o).filter(v => !seen.has(s(v.plugin_id)));
    const events = fresh.map(v => { const sev = Number(v.severity); return ev({ ts: Date.now(), host: 'tenable', source: 'tenable', msg: `${s(v.plugin_name)} — ${s(v.count)} actif(s) concerné(s)`, level: sev >= 4 ? 11 : 8, rule: `SX-TEN-${sev >= 4 ? 'CRIT' : 'HIGH'}`, fields: { plugin: s(v.plugin_id), family: s(v.plugin_family), vpr: s(v.vpr_score) } }); });
    for (const v of fresh) seen.add(s(v.plugin_id));
    return { events, cursor: [...seen].slice(-5000).join(',') };
  },
};

const qualys: Driver = {
  id: 'k37', mode: 'pull', what: 'Détections Qualys VMDR de gravité 4 et 5 (nouvelles ou réouvertes) par machine.',
  fields: [{ k: 'platform', label: 'Plateforme API', type: 'text', required: true, placeholder: 'qualysapi.qualys.eu' }, { k: 'user', label: 'Utilisateur API', type: 'text', required: true }, { k: 'password', label: 'Mot de passe', type: 'secret', required: true }],
  steps: ['Qualys › Users › New User : rôle « Reader » avec l\'accès API activé.', 'L\'adresse de votre plateforme API figure dans Help › About (ex. qualysapi.qualys.eu).'],
  docs: 'https://docs.qualys.com/en/vm/api/assets/host_lists/host_list_detection.htm',
  async pull(cfg, cursor) {
    const r = await call(`https://${host(cfg.platform)}/api/2.0/fo/asset/host/vm/detection/?action=list&status=New,Re-Opened&severities=4-5&show_results=0&truncation_limit=200&detection_updated_since=${encodeURIComponent(iso(since(cursor)).replace(/\.\d{3}Z$/, 'Z'))}`, { headers: { authorization: basic(cfg.user, cfg.password), 'x-requested-with': 'Sygnx' } });
    const tag = (x: string, n: string) => (new RegExp(`<${n}>(?:<!\\[CDATA\\[)?([\\s\\S]*?)(?:\\]\\]>)?</${n}>`).exec(x)?.[1] ?? '').trim();
    const events: NormEvent[] = [];
    for (const h of r.text.match(/<HOST>[\s\S]*?<\/HOST>/g) ?? []) {
      const ip = tag(h, 'IP'); const dns = tag(h, 'DNS');
      for (const d of h.match(/<DETECTION>[\s\S]*?<\/DETECTION>/g) ?? []) {
        const sev = Number(tag(d, 'SEVERITY'));
        events.push(ev({ ts: t(tag(d, 'LAST_FOUND_DATETIME')), host: dns || ip || 'qualys', source: 'qualys', msg: `Vulnérabilité QID ${tag(d, 'QID')} (gravité ${sev}) — ${tag(d, 'STATUS')}`, level: sev >= 5 ? 11 : 8, rule: `SX-QLS-${sev}`, fields: { qid: tag(d, 'QID'), ip, port: tag(d, 'PORT') } }));
      }
    }
    return { events, cursor: maxTs(events, cursor) };
  },
};

const digitalocean: Driver = {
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

const oracle: Driver = {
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

const scaleway: Driver = {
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

// ================================================================= Webhooks entrants uniquement
const generic = (id: string, _source: string, what: string, steps: string[], map: (h: Record<string, string | string[] | undefined>, e: Record<string, unknown>) => NormEvent[], docs?: string): Driver =>
  ({ id, mode: 'push', what, fields: [], steps, docs, push: (h, b) => map(h, o(b)) });

const PUSH: Driver[] = [
  generic('k7', 'kubernetes', 'Journal d\'audit de l\'API Kubernetes : exec dans les pods, accès aux secrets, création de rôles, suppressions, accès refusés.', [
    'Créez une politique d\'audit (audit-policy.yaml), par exemple niveau Metadata pour secrets, pods/exec et rbac.',
    'Créez un kubeconfig pointant vers l\'URL du webhook Sygnx, avec le jeton affiché après l\'enregistrement (user.token).',
    'kube-apiserver : --audit-policy-file=… --audit-webhook-config-file=… (fichier kubeconfig ci-dessus).',
    'Kubernetes managé : utilisez l\'export d\'audit de votre fournisseur (GKE, AKS, EKS) vers un webhook si disponible.'], (_h, e) =>
    a(e.items).map(o).filter(x => /create|update|patch|delete/.test(s(x.verb)) || o(x.objectRef).resource === 'secrets' || Number(o(x.responseStatus).code) >= 401).slice(0, 2000).map(x => {
      const ref = o(x.objectRef); const res = s(ref.resource); const sub = s(ref.subresource); const verb = s(x.verb); const code = Number(o(x.responseStatus).code) || 0; const user = s(o(x.user).username);
      const lv = sub === 'exec' || sub === 'attach' ? 9 : /clusterrolebindings|rolebindings/.test(res) && verb === 'create' ? 10 : res === 'secrets' && !/^system:/.test(user) ? 6 : code === 401 || code === 403 ? 5 : verb === 'delete' ? 4 : 2;
      return ev({ ts: t(x.requestReceivedTimestamp), host: s(ref.namespace) || 'cluster', source: 'kubernetes-audit', msg: `${verb} ${res}${sub ? '/' + sub : ''} ${s(ref.name)} par ${user}${code >= 400 ? ` (refusé ${code})` : ''}`, level: lv, rule: `SX-K8S-${lv}`, mitre: lv === 9 ? 'T1609' : lv === 10 ? 'T1098' : undefined, fields: { user, src_ip: s(a(x.sourceIPs)[0]), namespace: s(ref.namespace) } });
    }), 'https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/#webhook-backend'),
  generic('k55', 'bitbucket', 'Événements Bitbucket : push, modifications des dépôts, droits, pull requests.', ['Dépôt (ou espace de travail) › Repository settings › Webhooks › Add webhook.', 'URL : celle affichée par Sygnx ; Secret : le jeton affiché ; déclencheurs au choix.'], (h, e) => {
    const k = s(h['x-event-key']); const repo = s(o(e.repository).full_name); const who = s(o(e.actor).display_name);
    return [ev({ ts: Date.now(), host: repo || 'bitbucket', source: 'bitbucket', msg: `Bitbucket ${k}${repo ? ` · ${repo}` : ''}${who ? ` · ${who}` : ''}`, level: /permission|repo:deleted|transfer/.test(k) ? 7 : 3, rule: 'SX-BB', fields: { user: who, repo } })];
  }, 'https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/'),
  generic('k56', 'jenkins', 'Résultats des builds Jenkins (échecs, instabilités) envoyés par le plugin Notification.', ['Installez le plugin « Notification » dans Jenkins.', 'Job › Configure › Job Notifications › Add Endpoint : Format JSON, Protocole HTTP, URL Sygnx (jeton inclus dans l\'URL).'], (_h, e) => {
    const b = o(e.build); const st = s(b.status); const done = s(b.phase) === 'COMPLETED' || s(b.phase) === 'FINALIZED';
    return done || st ? [ev({ ts: Date.now(), host: s(e.name) || 'jenkins', source: 'jenkins', msg: `Build ${s(e.name)} #${s(b.number)} : ${st || s(b.phase)}`, level: st === 'FAILURE' ? 4 : 2, rule: 'SX-JNK', fields: { url: s(b.full_url, 400) } })] : [];
  }, 'https://plugins.jenkins.io/notification/'),
  generic('k57', 'terraform', 'Notifications Terraform Cloud / HCP Terraform : exécutions en erreur, en attente de validation, appliquées.', ['Workspace › Settings › Notifications › Create a notification › Webhook.', 'URL : celle affichée par Sygnx ; Token : le jeton affiché (signature HMAC).'], (_h, e) =>
    a(e.notifications).map(o).map(n => ev({ ts: t(n.run_updated_at), host: s(e.workspace_name) || 'terraform', source: 'terraform', msg: `${s(n.message)} (${s(n.trigger)}) — ${s(e.run_message)}`, level: /errored/.test(s(n.trigger)) ? 5 : /needs_attention/.test(s(n.trigger)) ? 4 : /applying|completed/.test(s(n.trigger)) ? 3 : 2, rule: 'SX-TFC', fields: { user: s(n.run_updated_by), url: s(e.run_url, 400) } })), 'https://developer.hashicorp.com/terraform/cloud-docs/workspaces/settings/notifications'),
  generic('k58', 'awx', 'Notifications Ansible AWX / Automation Controller : jobs en échec ou réussis, inventaires concernés.', ['AWX › Administration › Notifications › Add : type Webhook, URL Sygnx, en-tête Authorization: Bearer <jeton>.', 'Associez la notification aux modèles de job (onglet Notifications).'], (_h, e) =>
    [ev({ ts: Date.now(), host: s(e.inventory) || 'awx', source: 'awx', msg: `Job ${s(e.name)} #${s(e.id)} : ${s(e.status)} (lancé par ${s(e.created_by)})`, level: s(e.status) === 'failed' || s(e.status) === 'error' ? 5 : 2, rule: 'SX-AWX', fields: { user: s(e.created_by), url: s(e.url, 400), playbook: s(e.playbook) } })], 'https://docs.ansible.com/automation-controller/latest/html/userguide/notifications.html'),
  generic('k59', 'dockerhub', 'Webhooks Docker Hub : publication de nouvelles images (qui, quel dépôt, quelle étiquette).', ['Docker Hub › dépôt › Webhooks › nom « Sygnx », URL Sygnx (jeton inclus dans l\'URL).'], (_h, e) =>
    [ev({ ts: Date.now(), host: s(o(e.repository).repo_name) || 'dockerhub', source: 'dockerhub', msg: `Image publiée : ${s(o(e.repository).repo_name)}:${s(o(e.push_data).tag)} par ${s(o(e.push_data).pusher)}`, level: 3, rule: 'SX-DH', fields: { user: s(o(e.push_data).pusher) } })], 'https://docs.docker.com/docker-hub/repos/manage/webhooks/'),
  generic('k44', 'backblaze', 'Notifications d\'événements Backblaze B2 : suppressions et écrasements d\'objets (indice de rançongiciel), versions masquées.', ['B2 › Buckets › Event Notifications › Create Rule : types b2:ObjectDeleted:* et b2:HideMarkerCreated:*.', 'URL : celle affichée par Sygnx ; Signing secret : le jeton affiché (signature HMAC-SHA256).'], (_h, e) => {
    const list = a(e.events).map(o);
    const del = list.filter(x => /Deleted|HideMarker/.test(s(x.eventType)));
    if (del.length >= 50) return [ev({ ts: Date.now(), host: s(del[0].bucketName) || 'b2', source: 'backblaze', msg: `${del.length} objets supprimés ou masqués d'un coup dans ${s(del[0].bucketName)} (possible rançongiciel)`, level: 12, rule: 'SX-B2-MASS', mitre: 'T1485' })];
    return list.slice(0, 500).map(x => ev({ ts: t(x.eventTimestamp), host: s(x.bucketName) || 'b2', source: 'backblaze', msg: `${s(x.eventType)} : ${s(x.objectName, 300)}`, level: /Deleted|HideMarker/.test(s(x.eventType)) ? 5 : 2, rule: 'SX-B2' }));
  }, 'https://www.backblaze.com/docs/cloud-storage-event-notifications'),
];

// ================================================================= Actions : tickets et astreinte
const SEV_PD = (l: number) => (l >= 12 ? 'critical' : l >= 9 ? 'error' : l >= 6 ? 'warning' : 'info');
const summary = (x: Alert) => `[Sygnx N${x.level}] ${x.msg.slice(0, 180)} — ${x.host}`;
const details = (x: Alert, c: string) => `Machine : ${x.host}\nSource : ${x.source}\nRègle : ${x.rule}${x.mitre ? ` · MITRE ${x.mitre}` : ''}\nNiveau : ${x.level}/15\nDate : ${new Date(x.at).toLocaleString('fr-FR', { timeZone: 'Europe/Paris' })}\n\n${x.msg}\n\nConsole : ${c}`;
const MIN: FieldSpec = { k: 'minLevel', label: 'Niveau minimal transmis', type: 'select', required: true, options: [['12', 'Critique (12 et plus)'], ['10', 'Élevé (10 et plus)'], ['7', 'Moyen (7 et plus)']] };
const ACTIONS: Driver[] = [
  { id: 'k45', mode: 'action', what: 'Crée un ticket Jira pour chaque nouvelle alerte au-dessus du seuil (regroupement : une seule fois par règle et par machine sur 1 h).',
    fields: [{ k: 'url', label: 'Adresse Jira', type: 'text', required: true, placeholder: 'https://votre-site.atlassian.net' }, { k: 'email', label: 'E-mail du compte', type: 'text', required: true }, { k: 'token', label: 'Jeton d\'API', type: 'secret', required: true }, { k: 'project', label: 'Clé du projet', type: 'text', required: true, placeholder: 'SEC' }, { k: 'issueType', label: 'Type de ticket', type: 'text', placeholder: 'Task' }, MIN],
    steps: ['id.atlassian.com › Sécurité › Jetons d\'API › Créer un jeton.', 'Le compte doit pouvoir créer des tickets dans le projet choisi.'], docs: 'https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-post',
    action: {
      async test(cfg) { const j = o(await getJson(`${base(cfg.url)}/rest/api/3/myself`, { headers: { authorization: basic(cfg.email, cfg.token) } })); return `Connecté en tant que ${s(j.displayName) || s(j.emailAddress)}`; },
      async send(cfg, x, c) {
        const body = { fields: { project: { key: cfg.project }, summary: summary(x).slice(0, 250), issuetype: { name: cfg.issueType || 'Task' }, labels: ['sygnx', `niveau-${x.level}`], description: { type: 'doc', version: 1, content: details(x, c).split('\n').map(l => ({ type: 'paragraph', content: l ? [{ type: 'text', text: l }] : [] })) } } };
        const j = o(await getJson(`${base(cfg.url)}/rest/api/3/issue`, { method: 'POST', headers: { authorization: basic(cfg.email, cfg.token), 'content-type': 'application/json' }, body: JSON.stringify(body) }));
        return s(j.key);
      },
    } },
  { id: 'k46', mode: 'action', what: 'Ouvre un incident ServiceNow (table incident) pour chaque nouvelle alerte au-dessus du seuil, avec urgence et impact calculés.',
    fields: [{ k: 'url', label: 'Instance', type: 'text', required: true, placeholder: 'https://votre-instance.service-now.com' }, { k: 'user', label: 'Utilisateur d\'intégration', type: 'text', required: true }, { k: 'password', label: 'Mot de passe', type: 'secret', required: true }, MIN],
    steps: ['ServiceNow › Utilisateurs : créez « sygnx.integration » (Web service access only) avec le rôle itil.', 'Renseignez l\'adresse de l\'instance et ses identifiants.'], docs: 'https://www.servicenow.com/docs/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/c_TableAPI.html',
    action: {
      async test(cfg) { await getJson(`${base(cfg.url)}/api/now/table/incident?sysparm_limit=1&sysparm_fields=number`, { headers: { authorization: basic(cfg.user, cfg.password) } }); return 'Accès à la table incident vérifié'; },
      async send(cfg, x, c) {
        const u = x.level >= 12 ? '1' : x.level >= 9 ? '2' : '3';
        const j = o(await getJson(`${base(cfg.url)}/api/now/table/incident`, { method: 'POST', headers: { authorization: basic(cfg.user, cfg.password), 'content-type': 'application/json' }, body: JSON.stringify({ short_description: summary(x).slice(0, 160), description: details(x, c), urgency: u, impact: u, category: 'security' }) }));
        return s(o(j.result).number);
      },
    } },
  { id: 'k47', mode: 'action', what: 'Crée un ticket Zendesk pour chaque nouvelle alerte au-dessus du seuil (priorité selon le niveau, étiquette « sygnx »).',
    fields: [{ k: 'subdomain', label: 'Sous-domaine', type: 'text', required: true, placeholder: 'votre-societe' }, { k: 'email', label: 'E-mail de l\'agent', type: 'text', required: true }, { k: 'token', label: 'Jeton d\'API', type: 'secret', required: true }, MIN],
    steps: ['Zendesk › Centre d\'administration › Applications et intégrations › API Zendesk : activez l\'accès par jeton et ajoutez un jeton.'], docs: 'https://developer.zendesk.com/api-reference/ticketing/tickets/tickets/#create-ticket',
    action: {
      async test(cfg) { const j = o(await getJson(`https://${host(cfg.subdomain.includes('.') ? cfg.subdomain : `${cfg.subdomain}.zendesk.com`)}/api/v2/users/me.json`, { headers: { authorization: basic(`${cfg.email}/token`, cfg.token) } })); return `Connecté en tant que ${s(o(j.user).name)}`; },
      async send(cfg, x, c) {
        const d = host(cfg.subdomain.includes('.') ? cfg.subdomain : `${cfg.subdomain}.zendesk.com`);
        const j = o(await getJson(`https://${d}/api/v2/tickets.json`, { method: 'POST', headers: { authorization: basic(`${cfg.email}/token`, cfg.token), 'content-type': 'application/json' }, body: JSON.stringify({ ticket: { subject: summary(x).slice(0, 250), comment: { body: details(x, c) }, priority: x.level >= 12 ? 'urgent' : x.level >= 9 ? 'high' : 'normal', tags: ['sygnx', 'securite'] } }) }));
        return `#${s(o(j.ticket).id)}`;
      },
    } },
  { id: 'k48', mode: 'action', what: 'Déclenche un incident PagerDuty (Events API v2) pour réveiller l\'astreinte ; une même alerte sur une même machine est regroupée.',
    fields: [{ k: 'routingKey', label: 'Clé d\'intégration (Events API v2)', type: 'secret', required: true }, MIN],
    steps: ['PagerDuty › Services › votre service › Integrations › Add integration › Events API V2.', 'Copiez la « Integration Key ».'], docs: 'https://developer.pagerduty.com/docs/events-api-v2/trigger-events/',
    action: {
      async test(cfg) {
        const dedup = `sygnx-test-${Date.now()}`;
        await call('https://events.pagerduty.com/v2/enqueue', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ routing_key: cfg.routingKey, event_action: 'trigger', dedup_key: dedup, payload: { summary: 'Sygnx — message de test (résolu automatiquement)', source: 'sygnx', severity: 'info' } }) });
        await call('https://events.pagerduty.com/v2/enqueue', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ routing_key: cfg.routingKey, event_action: 'resolve', dedup_key: dedup }) });
        return 'Incident de test créé puis résolu';
      },
      async send(cfg, x, c) {
        const j = o(await getJson('https://events.pagerduty.com/v2/enqueue', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ routing_key: cfg.routingKey, event_action: 'trigger', dedup_key: `sygnx-${x.rule}-${x.host}`.slice(0, 255), client: 'Sygnx', client_url: c, payload: { summary: summary(x).slice(0, 1000), source: x.host, severity: SEV_PD(x.level), timestamp: iso(x.at), component: x.source, class: x.rule, custom_details: { niveau: x.level, mitre: x.mitre, message: x.msg } } }) }));
        return s(j.dedup_key);
      },
    } },
  { id: 'k49', mode: 'action', what: 'Crée une alerte Opsgenie (priorité P1 à P4 selon le niveau) ; une même alerte sur une même machine est regroupée par alias.',
    fields: [{ k: 'apiKey', label: 'Clé d\'API de l\'intégration', type: 'secret', required: true }, { k: 'region', label: 'Région', type: 'select', required: true, options: [['eu', 'Europe (api.eu.opsgenie.com)'], ['us', 'États-Unis (api.opsgenie.com)']] }, MIN],
    steps: ['Opsgenie › Teams › votre équipe › Integrations › Add integration › API.', 'Copiez la clé d\'API de l\'intégration.'], docs: 'https://docs.opsgenie.com/docs/alert-api',
    action: {
      async test(cfg) {
        const b = cfg.region === 'us' ? 'https://api.opsgenie.com' : 'https://api.eu.opsgenie.com'; const alias = `sygnx-test-${Date.now()}`;
        const h = { authorization: `GenieKey ${cfg.apiKey}`, 'content-type': 'application/json' };
        await call(`${b}/v2/alerts`, { method: 'POST', headers: h, body: JSON.stringify({ message: 'Sygnx — message de test (fermé automatiquement)', alias, priority: 'P5', source: 'Sygnx' }) });
        await new Promise(r => setTimeout(r, 1500));
        await call(`${b}/v2/alerts/${alias}/close?identifierType=alias`, { method: 'POST', headers: h, body: JSON.stringify({ source: 'Sygnx' }) }).catch(() => undefined);
        return 'Alerte de test créée puis fermée';
      },
      async send(cfg, x, c) {
        const b = cfg.region === 'us' ? 'https://api.opsgenie.com' : 'https://api.eu.opsgenie.com';
        const j = o(await getJson(`${b}/v2/alerts`, { method: 'POST', headers: { authorization: `GenieKey ${cfg.apiKey}`, 'content-type': 'application/json' }, body: JSON.stringify({ message: summary(x).slice(0, 130), alias: `sygnx-${x.rule}-${x.host}`.slice(0, 512), description: details(x, c).slice(0, 15000), priority: x.level >= 12 ? 'P1' : x.level >= 10 ? 'P2' : x.level >= 7 ? 'P3' : 'P4', source: 'Sygnx', tags: ['sygnx', x.source], entity: x.host }) }));
        return s(j.requestId);
      },
    } },
];

// ================================================================= Collecte par syslog ou par l'agent (pas d'API à interroger)
const viaSyslog = (id: string, what: string, steps: string[]): Driver => ({ id, mode: 'syslog', what, fields: [], steps });
const viaAgent = (id: string, what: string, steps: string[]): Driver => ({ id, mode: 'agent', what, fields: [], steps });
const OTHER: Driver[] = [
  viaSyslog('k9', 'Journaux du pare-feu pfSense / OPNsense (règles bloquées, VPN, authentifications).', ['Plateforme › Sources de journaux › Ajouter une source syslog (adresse du pare-feu).', 'Status › System Logs › Settings › Remote Logging : adresse de Sygnx, port 5514.']),
  viaSyslog('k28', 'Journaux FortiGate (trafic refusé, IPS, VPN, administration).', ['Sources de journaux › Ajouter (type FortiGate).', 'CLI : config log syslogd setting › set status enable › set server <Sygnx> › set port 5514.']),
  viaSyslog('k29', 'Journaux Cisco IOS / ASA / Meraki (connexions, ACL, VPN).', ['Sources de journaux › Ajouter (type Cisco).', 'logging host <Sygnx> transport udp port 5514 (Meraki : Network-wide › General › Syslog servers).']),
  viaSyslog('k30', 'Journaux UniFi (contrôleur et passerelles).', ['Sources de journaux › Ajouter (type UniFi).', 'UniFi › Settings › System › Remote Syslog Server : adresse de Sygnx, port 5514.']),
  viaSyslog('k31', 'Journaux MikroTik RouterOS (connexions, pare-feu, VPN).', ['Sources de journaux › Ajouter (type MikroTik).', '/system logging action add name=sygnx target=remote remote=<Sygnx> remote-port=5514.']),
  viaSyslog('k3', 'Journaux VMware ESXi (connexions, shell, modifications de configuration).', ['Sources de journaux › Ajouter (type ESXi).', 'Host › Manage › System › Advanced settings › Syslog.global.logHost = udp://<Sygnx>:5514.']),
  viaSyslog('k42', 'Journaux Synology DSM (connexions, partages, sauvegardes).', ['Sources de journaux › Ajouter (type NAS).', 'Centre de journaux › Envoyer les journaux › serveur Sygnx, port 5514, format BSD.']),
  viaSyslog('k43', 'Journaux TrueNAS (connexions, pools, réplication).', ['Sources de journaux › Ajouter (type NAS).', 'System › Advanced › Syslog Server : <Sygnx>:5514.']),
  viaSyslog('k27', 'Journaux Citrix NetScaler (ADC / Gateway) : connexions VPN, échecs d\'authentification, administration.', ['Sources de journaux › Ajouter (type Autre).', 'NetScaler › System › Auditing › Syslog › Servers : adresse de Sygnx, port 5514, puis lier la politique globalement.']),
  viaSyslog('k32', 'Journaux F5 BIG-IP (ASM/WAF, APM, administration).', ['Sources de journaux › Ajouter (type Autre).', 'System › Logs › Configuration › Remote Logging : adresse de Sygnx, port 5514.']),
  viaSyslog('k41', 'Événements Veeam Backup & Replication 12 : sauvegardes en échec, restaurations, suppressions de points de restauration.', ['Sources de journaux › Ajouter (type Autre) avec l\'adresse du serveur Veeam.', 'Veeam › Options générales › Event Forwarding › Syslog servers : <Sygnx>, port 5514, UDP.']),
  viaSyslog('k24', 'Journaux des services OpenStack (Keystone, Nova, Neutron) : authentifications, actions d\'administration.', ['Sources de journaux › Ajouter (type Linux) avec l\'adresse des contrôleurs.', 'Dans chaque service : use_syslog = true, puis rsyslog *.* @@<Sygnx>:5514.']),
  viaAgent('k1', 'Audit Active Directory (comptes à privilèges, mots de passe, délégations, GPO) par l\'agent Windows installé sur un contrôleur de domaine.', ['Agents & actifs › Déployer un agent › Windows, sur un contrôleur de domaine.', 'L\'audit apparaît automatiquement dans Sécurité › Active Directory.']),
  viaAgent('k25', 'Hyper-V : événements des journaux Hyper-V (VMMS, Worker) collectés par l\'agent Windows installé sur l\'hôte.', ['Agents & actifs › Déployer un agent › Windows, sur chaque hôte Hyper-V.']),
  viaAgent('k18', 'Serveurs OVHcloud (VPS, dédiés, Public Cloud) surveillés de l\'intérieur par l\'agent Sygnx.', ['Agents & actifs › Déployer un agent › Linux ou Windows, sur chaque serveur.']),
  viaAgent('k20', 'Serveurs Hetzner Cloud surveillés de l\'intérieur par l\'agent Sygnx.', ['Agents & actifs › Déployer un agent › Linux, sur chaque serveur (ou cloud-init).']),
];

export const DRIVERS: Record<string, Driver> = Object.fromEntries(
  [okta, m365, defender, azure, github, gitlab, cloudflare, crowdstrike, sentinelone, bitwarden, auth0, keycloak, jumpcloud, aws, gcp, proxmox, nutanix, tenable, qualys, digitalocean, oracle, scaleway, ...PUSH, ...ACTIONS, ...OTHER].map(d => [d.id, d]));
