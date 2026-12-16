// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Supervision d'API et de sites web : disponibilité, latence, certificat TLS et en-têtes de sécurité.
// Les sondes partent du serveur Sygnx (toutes les 5 minutes, ou à la demande). Seules des requêtes GET/HEAD
// sans corps ni identifiants sont émises : aucune donnée de la console n'est envoyée à la cible.
import { connect as tlsConnect, type PeerCertificate } from 'node:tls';
import { db } from './db.ts';
import { HttpError, readJson, route, str } from './http.ts';
import { token } from './security.ts';
import { audit } from './audit.ts';
import { requireUser } from './auth.ts';

db.exec(`
CREATE TABLE IF NOT EXISTS api_targets (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, method TEXT NOT NULL,
  created_at INTEGER NOT NULL, created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_probes (
  target_id TEXT NOT NULL REFERENCES api_targets(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL, ok INTEGER NOT NULL, status INTEGER, ms INTEGER,
  tls TEXT, cert_days INTEGER, grade TEXT NOT NULL, checks TEXT NOT NULL, issues TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS api_probes_t ON api_probes (target_id, ts);
`);

const MAX_TARGETS = 100, TIMEOUT = 10_000, EVERY = 5 * 60_000, KEEP_DAYS = 30;
type Verdict = 'ok' | 'warn' | 'ko';
interface Probe { ok: boolean; status: number | null; ms: number | null; tls: string; certDays: number | null; grade: string; checks: [string, Verdict, string][]; issues: string[] }

function tlsInfo(host: string, port: number): Promise<{ protocol: string; authorized: boolean; error?: string; days: number | null; issuer?: string }> {
  return new Promise(resolve => {
    const sock = tlsConnect({ host, port, servername: /^[\d.]+$|:/.test(host) ? undefined : host, rejectUnauthorized: false, timeout: TIMEOUT });
    const done = (v: Awaited<ReturnType<typeof tlsInfo>>) => { sock.destroy(); resolve(v); };
    sock.once('secureConnect', () => {
      const cert = sock.getPeerCertificate() as PeerCertificate | undefined;
      const days = cert?.valid_to ? Math.floor((Date.parse(cert.valid_to) - Date.now()) / 86_400_000) : null;
      done({ protocol: sock.getProtocol() ?? '?', authorized: sock.authorized, error: sock.authorizationError ? String(sock.authorizationError) : undefined, days, issuer: [cert?.issuer?.O ?? cert?.issuer?.CN].flat()[0] });
    });
    sock.once('timeout', () => done({ protocol: '', authorized: false, error: 'délai dépassé', days: null }));
    sock.once('error', e => done({ protocol: '', authorized: false, error: e.message, days: null }));
  });
}

export async function probe(url: string, method: string): Promise<Probe> {
  const u = new URL(url);
  const checks: Probe['checks'] = [];
  const issues: string[] = [];
  let status: number | null = null, ms: number | null = null, headers: Headers | null = null, err = '';
  const t0 = performance.now();
  try {
    const r = await fetch(u, { method, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT), headers: { 'user-agent': 'Sygnx-Probe/1.0', accept: '*/*' } });
    ms = Math.round(performance.now() - t0); status = r.status; headers = r.headers;
    await r.body?.cancel().catch(() => undefined);
  } catch (e) { err = (e as Error).name === 'TimeoutError' ? `aucune réponse en ${TIMEOUT / 1000} s` : ((e as { cause?: { code?: string } }).cause?.code ?? (e as Error).message); }

  const up = status !== null && status < 500;
  checks.push(['Disponibilité', up ? 'ok' : 'ko', status !== null ? `HTTP ${status} en ${ms} ms` : `Injoignable : ${err}`]);
  if (!up) issues.push(status !== null ? `Erreur serveur HTTP ${status}` : `Service injoignable (${err})`);
  if (ms !== null) { checks.push(['Temps de réponse', ms > 1000 ? 'ko' : ms > 300 ? 'warn' : 'ok', `${ms} ms (objectif < 300 ms)`]); if (ms > 1000) issues.push('Latence supérieure à 1 s'); }

  let tls = 'Aucun (HTTP)', certDays: number | null = null;
  if (u.protocol === 'https:') {
    const t = await tlsInfo(u.hostname, Number(u.port) || 443);
    tls = t.protocol ? t.protocol.replace('TLSv', 'TLS ') : 'Échec TLS';
    certDays = t.days;
    checks.push(['Version TLS', t.protocol === 'TLSv1.3' ? 'ok' : t.protocol === 'TLSv1.2' ? 'warn' : 'ko', tls]);
    if (t.protocol && t.protocol !== 'TLSv1.3' && t.protocol !== 'TLSv1.2') issues.push(`Protocole obsolète (${tls})`);
    checks.push(['Certificat', !t.authorized ? 'ko' : (t.days ?? 0) < 14 ? 'warn' : 'ok', !t.authorized ? `Non valide : ${t.error ?? 'inconnu'}` : `Valide encore ${t.days} jour(s)${t.issuer ? ` · ${t.issuer}` : ''}`]);
    if (!t.authorized) issues.push('Certificat TLS non valide');
    else if ((t.days ?? 0) < 14) issues.push(`Certificat expirant dans ${t.days} jour(s)`);
  } else {
    checks.push(['Chiffrement', 'ko', 'Trafic non chiffré (HTTP)']);
    issues.push('Trafic non chiffré');
  }

  if (headers) {
    const h = (k: string) => headers!.get(k);
    if (u.protocol === 'https:') { checks.push(['HSTS', h('strict-transport-security') ? 'ok' : 'warn', h('strict-transport-security') ?? 'En-tête absent']); if (!h('strict-transport-security')) issues.push('HSTS absent'); }
    checks.push(['X-Content-Type-Options', h('x-content-type-options')?.toLowerCase() === 'nosniff' ? 'ok' : 'warn', h('x-content-type-options') ?? 'En-tête absent']);
    const ctype = h('content-type') ?? '';
    if (ctype.includes('html')) { checks.push(['Content-Security-Policy', h('content-security-policy') ? 'ok' : 'warn', h('content-security-policy') ? 'Présente' : 'Absente']); if (!h('content-security-policy')) issues.push('CSP absente'); }
    const acao = h('access-control-allow-origin');
    checks.push(['CORS', acao === '*' ? 'ko' : 'ok', acao ? `Access-Control-Allow-Origin: ${acao}` : 'Aucune origine externe autorisée']);
    if (acao === '*') issues.push('CORS trop permissif (*)');
    const leak = [h('server'), h('x-powered-by')].filter(v => v && /\d/.test(v)).join(', ');
    checks.push(['Divulgation de version', leak ? 'warn' : 'ok', leak || 'Aucune version exposée']);
    if (leak) issues.push(`Version logicielle exposée (${leak})`);
  }

  const ko = checks.filter(c => c[1] === 'ko').length, warn = checks.filter(c => c[1] === 'warn').length;
  const grade = !up ? 'F' : ko >= 2 ? 'D' : ko === 1 ? 'C' : warn >= 3 ? 'B' : warn ? 'A-' : 'A+';
  return { ok: up, status, ms, tls, certDays, grade, checks, issues };
}

const insertProbe = db.prepare('INSERT INTO api_probes (target_id, ts, ok, status, ms, tls, cert_days, grade, checks, issues) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
const running = new Set<string>();
async function run(t: { id: string; url: string; method: string }) {
  if (running.has(t.id)) return null;
  running.add(t.id);
  try {
    const p = await probe(t.url, t.method);
    insertProbe.run(t.id, Date.now(), p.ok ? 1 : 0, p.status, p.ms, p.tls, p.certDays, p.grade, JSON.stringify(p.checks), JSON.stringify(p.issues));
    return p;
  } finally { running.delete(t.id); }
}

const pct = (arr: number[], q: number) => { if (!arr.length) return 0; const s = [...arr].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(q * s.length))]; };

/** Liste au format attendu par la console (forme `Api` du front, plus le détail du dernier test). */
export function listApis() {
  const now = Date.now();
  const targets = db.prepare('SELECT * FROM api_targets ORDER BY created_at').all() as { id: string; name: string; url: string; method: string }[];
  return targets.map(t => {
    const last = db.prepare('SELECT * FROM api_probes WHERE target_id = ? ORDER BY ts DESC LIMIT 1').get(t.id) as { ts: number; ok: number; ms: number | null; tls: string; grade: string; checks: string; issues: string } | undefined;
    const day = (db.prepare('SELECT ms FROM api_probes WHERE target_id = ? AND ts > ? AND ok = 1 AND ms IS NOT NULL').all(t.id, now - 86_400_000) as { ms: number }[]).map(r => r.ms);
    const month = db.prepare('SELECT COUNT(*) AS n, SUM(ok) AS up FROM api_probes WHERE target_id = ? AND ts > ?').get(t.id, now - 30 * 86_400_000) as { n: number; up: number | null };
    const series = (db.prepare('SELECT ms, ok FROM api_probes WHERE target_id = ? ORDER BY ts DESC LIMIT 40').all(t.id) as { ms: number | null; ok: number }[]).reverse().map(r => (r.ok ? r.ms ?? 0 : 0));
    const issues = last ? (JSON.parse(last.issues) as string[]) : [];
    const status = !last ? 'degraded' : !last.ok ? 'down' : issues.length > 2 || (last.ms ?? 0) > 1000 ? 'degraded' : 'up';
    return {
      id: t.id, name: t.name, url: t.url, method: t.method, status,
      p50: pct(day, 0.5), p95: pct(day, 0.95), uptime: month.n ? Math.round(((month.up ?? 0) / month.n) * 10000) / 100 : 0,
      tls: last?.tls ?? '—', grade: last?.grade ?? '—', issues, series,
      lastAt: last?.ts ?? null, checks: last ? (JSON.parse(last.checks) as [string, Verdict, string][]) : [],
    };
  });
}

function checkUrl(raw: string) {
  let u: URL;
  try { u = new URL(raw); } catch { throw new HttpError(400, 'url_invalide'); }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new HttpError(400, 'url_invalide');
  if (u.username || u.password) throw new HttpError(400, 'url_avec_identifiants'); // jamais d'identifiants stockés dans une URL
  return u.toString();
}

export function registerProbeRoutes() {
  route('GET', '/api/apis', c => { requireUser(c); return listApis(); });

  route('POST', '/api/apis', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 4096);
    const name = str(b.name, 'name', 1, 80), url = checkUrl(str(b.url, 'url', 8, 500));
    const method = b.method === 'HEAD' ? 'HEAD' : 'GET';
    const n = (db.prepare('SELECT COUNT(*) AS n FROM api_targets').get() as { n: number }).n;
    if (n >= MAX_TARGETS) throw new HttpError(400, 'trop_de_cibles');
    const id = 'ap_' + token(9);
    db.prepare('INSERT INTO api_targets (id, name, url, method, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?)').run(id, name, url, method, Date.now(), s.user.login);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Ajout de l'API supervisée « ${name} »`, target: url, result: 'success' });
    await run({ id, url, method });
    return listApis().find(a => a.id === id);
  });

  route('POST', '/api/apis/:id/test', async c => {
    const s = requireUser(c);
    const t = db.prepare('SELECT id, name, url, method FROM api_targets WHERE id = ?').get(c.params.id) as { id: string; name: string; url: string; method: string } | undefined;
    if (!t) throw new HttpError(404, 'introuvable');
    await run(t);
    audit({ login: s.user.login, ip: c.ip, category: 'scan', action: `Test de l'API « ${t.name} »`, target: t.url, result: 'info' });
    return listApis().find(a => a.id === t.id);
  });

  route('POST', '/api/apis/:id/delete', c => {
    const s = requireUser(c, 'admin');
    const t = db.prepare('SELECT name, url FROM api_targets WHERE id = ?').get(c.params.id) as { name: string; url: string } | undefined;
    if (!t) throw new HttpError(404, 'introuvable');
    db.prepare('DELETE FROM api_targets WHERE id = ?').run(c.params.id);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Suppression de l'API supervisée « ${t.name} »`, target: t.url, result: 'success' });
    return { ok: true };
  });
}

/** Sondes périodiques, espacées pour ne pas tout lancer au même instant. */
export function startProbes() {
  const tick = () => {
    const targets = db.prepare('SELECT id, url, method FROM api_targets').all() as { id: string; url: string; method: string }[];
    targets.forEach((t, i) => setTimeout(() => void run(t).catch(() => undefined), i * 2000).unref());
    db.prepare('DELETE FROM api_probes WHERE ts < ?').run(Date.now() - KEEP_DAYS * 86_400_000);
  };
  setTimeout(tick, 15_000).unref();
  setInterval(tick, EVERY).unref();
}
