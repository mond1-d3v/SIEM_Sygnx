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
export function realRequest(url: string, o: HttpOpts = {}): Promise<HttpRes> {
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

export const ERR: Record<number, string> = { 400: 'requête refusée (400)', 401: 'identifiants refusés (401)', 403: 'droits insuffisants (403)', 404: 'introuvable (404) : vérifiez l\'adresse, l\'organisation ou l\'abonnement', 429: 'trop de requêtes (429), nouvel essai au prochain cycle' };
export async function call(url: string, o: HttpOpts = {}): Promise<HttpRes> {
  const r = await transport.request(url, o);
  if (r.status < 200 || r.status >= 300) {
    let detail = ''; try { const j = JSON.parse(r.text) as Record<string, unknown>; detail = String(j.message ?? j.error_description ?? j.errorSummary ?? (j.error as Record<string, unknown> | undefined)?.message ?? j.error ?? '').slice(0, 160); } catch { /* corps non JSON */ }
    throw new Error(`${ERR[r.status] ?? `HTTP ${r.status}`}${detail ? ` — ${detail}` : ''}`);
  }
  return r;
}
export async function getJson(url: string, o: HttpOpts = {}): Promise<unknown> {
  const r = await call(url, o);
  try { return JSON.parse(r.text) as unknown; } catch { throw new Error('réponse JSON invalide'); }
}
export const form = (p: Record<string, string>) => new URLSearchParams(p).toString();
export const basic = (u: string, p: string) => 'Basic ' + Buffer.from(`${u}:${p}`).toString('base64');

// Lecture défensive du JSON renvoyé par les API.
export const o = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {});
export const a = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
export const s = (v: unknown, n = 300): string => (typeof v === 'string' ? v.slice(0, n) : typeof v === 'number' || typeof v === 'boolean' ? String(v) : '');
export const t = (v: unknown): number => { const x = typeof v === 'number' ? (v > 1e12 ? v : v * 1000) : Date.parse(s(v)); return Number.isFinite(x) ? x : Date.now(); };
export const iso = (ms: number) => new Date(ms).toISOString();
export const since = (cursor: string | null, hours = 24) => { const c = Number(cursor); return Number.isFinite(c) && c > 0 ? c : Date.now() - hours * 3_600_000; };
export const maxTs = (ev: NormEvent[], cur: string | null) => String(Math.max(Number(cur) || 0, ...ev.map(e => e.ts)));
export const host = (v: string) => { const h = v.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, ''); if (!/^[a-z0-9.-]+(:\d{1,5})?$/i.test(h)) throw new Error('nom d\'hôte invalide'); return h; };
export const base = (v: string) => { const u = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`); if (u.protocol !== 'https:') throw new Error('HTTPS obligatoire'); return u.origin + u.pathname.replace(/\/+$/, ''); };
export const ev = (e: Omit<NormEvent, 'fields'> & { fields?: Record<string, string | undefined> }): NormEvent =>
  ({ ...e, msg: e.msg.slice(0, 2000), host: (e.host || e.source).slice(0, 120), fields: Object.fromEntries(Object.entries(e.fields ?? {}).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v).slice(0, 300)])) });

// ---------------------------------------------------------------- Jetons OAuth (mis en cache jusqu'à expiration)
export const tokens = new Map<string, { v: string; exp: number }>();
export async function oauth(key: string, url: string, body: string, headers: Record<string, string> = {}): Promise<string> {
  const c = tokens.get(key); if (c && c.exp > Date.now() + 60_000) return c.v;
  const j = o(await getJson(url, { method: 'POST', body, headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers } }));
  const v = s(j.access_token, 8000); if (!v) throw new Error('aucun jeton renvoyé');
  tokens.set(key, { v, exp: Date.now() + (Number(j.expires_in) || 1800) * 1000 });
  return v;
}
export const msToken = (cfg: Cfg, scope: string) => oauth(`ms:${cfg.tenant}:${cfg.clientId}:${scope}`, `https://login.microsoftonline.com/${encodeURIComponent(cfg.tenant)}/oauth2/v2.0/token`,
  form({ grant_type: 'client_credentials', client_id: cfg.clientId, client_secret: cfg.clientSecret, scope }));
export const MS_FIELDS: FieldSpec[] = [
  { k: 'tenant', label: 'ID du locataire (tenant)', type: 'text', required: true, placeholder: '00000000-0000-0000-0000-000000000000' },
  { k: 'clientId', label: 'ID de l\'application (client)', type: 'text', required: true },
  { k: 'clientSecret', label: 'Secret client', type: 'secret', required: true },
];
export async function graphList(cfg: Cfg, path: string): Promise<unknown[]> {
  const tok = await msToken(cfg, 'https://graph.microsoft.com/.default');
  let url: string | null = `https://graph.microsoft.com/v1.0${path}`; const out: unknown[] = [];
  for (let i = 0; url && i < 5; i++) { const j = o(await getJson(url, { headers: { authorization: `Bearer ${tok}` } })); out.push(...a(j.value)); url = s(j['@odata.nextLink'], 4000) || null; }
  return out;
}

// ---------------------------------------------------------------- Signatures
export function sigv4(cfg: Cfg, service: string, target: string, payload: string) {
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
export const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64url');
export function googleJwt(sa: Record<string, unknown>, scope: string) {
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({ iss: s(sa.client_email), scope, aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }));
  const sig = createSign('RSA-SHA256').update(`${head}.${claims}`).sign(s(sa.private_key, 8000));
  return `${head}.${claims}.${b64url(sig)}`;
}
export function ociHeaders(cfg: Cfg, url: URL) {
  const date = new Date().toUTCString();
  const signing = `date: ${date}\n(request-target): get ${url.pathname}${url.search}\nhost: ${url.host}`;
  const sig = createSign('RSA-SHA256').update(signing).sign(cfg.privateKey).toString('base64');
  return { date, authorization: `Signature version="1",keyId="${cfg.tenancy}/${cfg.user}/${cfg.fingerprint}",algorithm="rsa-sha256",headers="date (request-target) host",signature="${sig}"` };
}

// ---------------------------------------------------------------- Niveaux communs
export const SEVS: Record<string, number> = { critical: 12, high: 10, medium: 7, moderate: 7, low: 4, informational: 3, info: 3, unknown: 3 };
export const sevLevel = (v: unknown, def = 5) => SEVS[s(v).toLowerCase()] ?? def;
