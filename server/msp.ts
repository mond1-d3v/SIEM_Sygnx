// Multi-organisation pour les prestataires (MSP, MSSP, ESN) : chaque client garde SA propre instance Sygnx (données,
// clés et comptes séparés : aucune fuite possible d'un client à l'autre par un défaut de cloisonnement logiciel).
// La vue prestataire agrège ces instances par leur résumé (GET /api/summary), lu avec une clé API en lecture seule :
// score, incidents ouverts, couverture, agents, échéances NIS2. Aucune donnée brute (événement, nom de compte) ne
// quitte l'instance du client.
import { db, getSetting } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { allow, seal, unseal } from './security.ts';
import { audit } from './audit.ts';
import { confirmOtp, requireUser } from './auth.ts';
import { VERSION } from './config.ts';
import { machineScores } from './agents.ts';
import { coverage } from './coverage.ts';
import { nis2State } from './nis2.ts';

db.exec(`CREATE TABLE IF NOT EXISTS msp_orgs (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL UNIQUE, key TEXT NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  last_try INTEGER, last_ok INTEGER, last_error TEXT, summary TEXT
)`);

const MAX_ORGS = 200;
const NAME_RE = /^[\p{L}\p{N} ._'&()-]{2,80}$/u;
const KEY_RE = /^sgx_[A-Za-z0-9_-]{40,64}$/;
const STALE_MS = 15 * 60_000;

// ---------------------------------------------------------------- Côté client : résumé de l'instance
export function summary(keyId: number | null, now = Date.now()) {
  const scores = [...machineScores().values()];
  const ag = db.prepare('SELECT COUNT(*) AS total, SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS live FROM agents WHERE revoked = 0').get(now - STALE_MS) as { total: number; live: number | null };
  const inc = db.prepare("SELECT COUNT(*) AS open, SUM(CASE WHEN level >= 12 THEN 1 ELSE 0 END) AS critical, SUM(CASE WHEN level >= 7 AND level < 12 THEN 1 ELSE 0 END) AS high, MIN(created_at) AS oldest FROM incidents WHERE status IN ('new', 'in_progress')").get() as { open: number; critical: number | null; high: number | null; oldest: number | null };
  const cov = coverage(now);
  let next: { incidentId: number; stage: string; dueAt: number } | null = null, overdue = 0;
  for (const r of db.prepare('SELECT incident_id FROM nis2_declarations WHERE closed_at IS NULL').all() as { incident_id: number }[]) {
    const st = nis2State(r.incident_id);
    const pending = st?.stages.find(s => !s.sent);
    if (!pending) continue;
    if (pending.overdue) overdue++;
    if (!next || pending.dueAt < next.dueAt) next = { incidentId: r.incident_id, stage: pending.label, dueAt: pending.dueAt };
  }
  const k = keyId ? db.prepare('SELECT scope, expires_at FROM api_keys WHERE id = ?').get(keyId) as { scope: string; expires_at: number } | undefined : undefined;
  return {
    format: 'sygnx-summary/1', org: getSetting('org.name') || 'Organisation sans nom', version: VERSION, at: now,
    score: scores.length ? Math.round(scores.reduce((a, x) => a + x, 0) / scores.length) : null,
    agents: { total: ag.total, live: ag.live ?? 0 },
    incidents: { open: inc.open, critical: inc.critical ?? 0, high: inc.high ?? 0, oldest: inc.oldest },
    coverage: { score: cov.score, gaps: cov.gaps.slice(0, 3).map(g => g.label) },
    nis2: { open: (db.prepare('SELECT COUNT(*) AS n FROM nis2_declarations WHERE closed_at IS NULL').get() as { n: number }).n, overdue, next },
    key: k ? { scope: k.scope, expiresAt: k.expires_at } : null,
  };
}
export type Summary = ReturnType<typeof summary>;

// ---------------------------------------------------------------- Côté prestataire : collecte
function checkUrl(raw: unknown): string {
  let u: URL;
  try { u = new URL(String(raw ?? '').trim()); } catch { throw new HttpError(400, 'champ_invalide', 'Adresse de la console du client.'); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local && process.env.SYGNX_MSP_ALLOW_HTTP === '1')) throw new HttpError(400, 'https_obligatoire', 'La console du client doit être en HTTPS (la clé API circule dans la requête).');
  if (u.username || u.password || u.search || u.hash) throw new HttpError(400, 'champ_invalide', 'Adresse sans identifiants, paramètres ni ancre.');
  return u.origin + u.pathname.replace(/\/+$/, '');
}

const num = (v: unknown, max = 1e9) => (typeof v === 'number' && Number.isFinite(v) ? Math.floor(Math.min(max, Math.max(0, v))) : 0);
const txt = (v: unknown, max: number) => (typeof v === 'string' ? [...v].map(ch => { const n = ch.charCodeAt(0); return n < 32 || n === 127 ? ' ' : ch; }).join('').slice(0, max) : ''); // caractères de contrôle neutralisés
/** Le résumé vient d'une autre instance : tout est revalidé et borné avant stockage et affichage. */
export function cleanSummary(raw: unknown): Summary {
  const o = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  if (o.format !== 'sygnx-summary/1') throw new Error('réponse inattendue (est-ce bien une console Sygnx ?)');
  const ob = (v: unknown) => (v && typeof v === 'object' ? v : {}) as Record<string, unknown>;
  const a = ob(o.agents), i = ob(o.incidents), c = ob(o.coverage), n = ob(o.nis2), nx = n.next ? ob(n.next) : null, k = o.key ? ob(o.key) : null;
  return {
    format: 'sygnx-summary/1', org: txt(o.org, 80), version: txt(o.version, 20), at: num(o.at, 1e14),
    score: o.score === null ? null : Math.min(100, num(o.score, 100)),
    agents: { total: num(a.total, 1e6), live: num(a.live, 1e6) },
    incidents: { open: num(i.open, 1e7), critical: num(i.critical, 1e7), high: num(i.high, 1e7), oldest: i.oldest ? num(i.oldest, 1e14) : null },
    coverage: { score: Math.min(100, num(c.score, 100)), gaps: (Array.isArray(c.gaps) ? c.gaps : []).slice(0, 3).map(g => txt(g, 60)) },
    nis2: { open: num(n.open, 1e5), overdue: num(n.overdue, 1e5), next: nx ? { incidentId: num(nx.incidentId, 1e12), stage: txt(nx.stage, 40), dueAt: num(nx.dueAt, 1e14) } : null },
    key: k ? { scope: k.scope === 'write' ? 'write' : 'read', expiresAt: num(k.expiresAt, 1e14) } : null,
  };
}

async function fetchSummary(url: string, key: string): Promise<Summary> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 10_000);
  try {
    const r = await fetch(`${url}/api/summary`, { headers: { authorization: `Bearer ${key}`, accept: 'application/json' }, redirect: 'manual', signal: ac.signal });
    if (r.status === 401) throw new Error('clé API refusée (inconnue, expirée ou révoquée)');
    if (r.status === 403) throw new Error('clé API sans accès au résumé (console à mettre à jour en 1.4.0 ou plus)');
    if (r.status >= 300 && r.status < 400) throw new Error('redirection refusée : indiquez l\'adresse exacte de la console');
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const reader = r.body?.getReader();
    let size = 0; const parts: Uint8Array[] = [];
    while (reader) { const { done, value } = await reader.read(); if (done) break; size += value.length; if (size > 64 * 1024) { void reader.cancel(); throw new Error('réponse trop volumineuse'); } parts.push(value); }
    let json: unknown;
    try { json = JSON.parse(Buffer.concat(parts).toString('utf8')); } catch { throw new Error('réponse illisible (est-ce bien une console Sygnx ?)'); }
    return cleanSummary(json);
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw new Error('délai dépassé (10 s)');
    const m = (e as Error).message;
    throw new Error(m === 'fetch failed' ? 'console injoignable (adresse, pare-feu ou certificat)' : m);
  } finally { clearTimeout(t); }
}

interface OrgRow { id: number; name: string; url: string; key: string; created_by: string; created_at: number; last_try: number | null; last_ok: number | null; last_error: string | null; summary: string | null }
const view = (r: OrgRow) => ({ id: r.id, name: r.name, url: r.url, createdBy: r.created_by, createdAt: r.created_at, lastTry: r.last_try, lastOk: r.last_ok, lastError: r.last_error, summary: r.summary ? JSON.parse(r.summary) as Summary : null });

async function refreshOrg(r: OrgRow, now = Date.now()) {
  try {
    const s = await fetchSummary(r.url, unseal(r.key));
    db.prepare('UPDATE msp_orgs SET last_try = ?, last_ok = ?, last_error = NULL, summary = ? WHERE id = ?').run(now, now, JSON.stringify(s), r.id);
  } catch (e) {
    db.prepare('UPDATE msp_orgs SET last_try = ?, last_error = ? WHERE id = ?').run(now, (e as Error).message.slice(0, 200), r.id);
  }
}
let refreshing: Promise<void> | null = null;
export function refreshAll(): Promise<void> {
  if (refreshing) return refreshing;
  refreshing = (async () => {
    const rows = db.prepare('SELECT * FROM msp_orgs ORDER BY id').all() as unknown as OrgRow[];
    for (let i = 0; i < rows.length; i += 8) await Promise.all(rows.slice(i, i + 8).map(r => refreshOrg(r))); // 8 en parallèle au plus
  })().finally(() => { refreshing = null; });
  return refreshing;
}

export function registerMspRoutes() {
  route('GET', '/api/summary', c => {
    const s = requireUser(c);
    return summary(s.api ? -s.user.id : null);
  });

  route('GET', '/api/msp', c => {
    requireUser(c, 'admin');
    return { orgs: (db.prepare('SELECT * FROM msp_orgs ORDER BY name COLLATE NOCASE').all() as unknown as OrgRow[]).map(view) };
  });

  route('POST', '/api/msp/orgs', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 4096);
    const name = typeof b.name === 'string' ? b.name.trim() : '';
    if (!NAME_RE.test(name)) throw new HttpError(400, 'champ_invalide', 'Nom de l\'organisation (2 à 80 caractères).');
    const url = checkUrl(b.url);
    const key = typeof b.key === 'string' ? b.key.trim() : '';
    if (!KEY_RE.test(key)) throw new HttpError(400, 'champ_invalide', 'Clé API du client (sgx_…).');
    if (db.prepare('SELECT 1 FROM msp_orgs WHERE url = ?').get(url)) throw new HttpError(409, 'deja_presente', 'Cette console est déjà dans la liste.');
    if ((db.prepare('SELECT COUNT(*) AS n FROM msp_orgs').get() as { n: number }).n >= MAX_ORGS) throw new HttpError(409, 'plafond', `${MAX_ORGS} organisations au plus.`);
    confirmOtp(c, s, b.otp, 'ajout d\'une organisation cliente');
    if (!allow(`msp-add:${s.user.login}`, 20, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    let sum: Summary;
    try { sum = await fetchSummary(url, key); }
    catch (e) {
      audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Organisation cliente refusée : ${name}`, target: url, changes: [(e as Error).message], result: 'failed' });
      throw new HttpError(422, 'console_cliente_injoignable', (e as Error).message);
    }
    const now = Date.now();
    const r = db.prepare('INSERT INTO msp_orgs (name, url, key, created_by, created_at, last_try, last_ok, summary) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(name, url, seal(key), s.user.login, now, now, now, JSON.stringify(sum));
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Organisation cliente ajoutée : ${name}`, target: url, changes: [`Console ${sum.org} (v${sum.version})`, `Clé ${sum.key?.scope === 'write' ? 'en écriture (une clé en lecture seule suffit)' : 'en lecture seule'}`], result: 'success' });
    return { org: view(db.prepare('SELECT * FROM msp_orgs WHERE id = ?').get(r.lastInsertRowid) as unknown as OrgRow) };
  });

  route('POST', '/api/msp/orgs/:id/delete', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 1024);
    const r = db.prepare('SELECT * FROM msp_orgs WHERE id = ?').get(Number(c.params.id)) as unknown as OrgRow | undefined;
    if (!r) throw new HttpError(404, 'introuvable');
    confirmOtp(c, s, b.otp, 'retrait d\'une organisation cliente');
    db.prepare('DELETE FROM msp_orgs WHERE id = ?').run(r.id);
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Organisation cliente retirée : ${r.name}`, target: r.url, changes: ['Clé API effacée de cette console : pensez à la révoquer chez le client'], result: 'success' });
    return { ok: true };
  });

  route('POST', '/api/msp/refresh', async c => {
    requireUser(c, 'admin');
    if (!allow('msp-refresh', 6, 60_000)) throw new HttpError(429, 'trop_de_requetes');
    await refreshAll();
    return { orgs: (db.prepare('SELECT * FROM msp_orgs ORDER BY name COLLATE NOCASE').all() as unknown as OrgRow[]).map(view) };
  });
}

export function startMsp() {
  setInterval(() => { if ((db.prepare('SELECT 1 FROM msp_orgs LIMIT 1').get())) void refreshAll(); }, 5 * 60_000).unref();
}
