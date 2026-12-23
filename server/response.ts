// Réponse active encadrée : blocage d'une adresse IP par CrowdSec, décidé par un humain.
// Sygnx est déclaré comme « machine » auprès de l'API locale (LAPI) de CrowdSec et y dépose une alerte portant une
// décision « ban », exactement comme `cscli decisions add` ; les bouncers (pare-feu, nginx, Traefik…) l'appliquent.
// Garde-fous : une seule action (ban d'une IP), durées sur liste blanche, adresses protégées jamais bloquables,
// confirmation TOTP, plafond horaire, levée en un clic, et tout est tracé (journal d'audit + chronologie de l'incident).
import { BlockList, isIP } from 'node:net';
import { db, getSetting, setSetting } from './db.ts';
import { config, VERSION } from './config.ts';
import { HttpError, readJson, route } from './http.ts';
import { allow, seal, unseal } from './security.ts';
import { audit } from './audit.ts';
import { requireUser, confirmOtp, roleOf } from './auth.ts';
import { hasPerm } from './roles.ts';

db.exec(`CREATE TABLE IF NOT EXISTS responses (
  id INTEGER PRIMARY KEY, ip TEXT NOT NULL, duration TEXT NOT NULL, reason TEXT NOT NULL, incident_id INTEGER,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  alert_id TEXT, decision_ids TEXT, status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'failed')),
  revoked_by TEXT, revoked_at INTEGER, error TEXT)`);

export class LapiError extends Error {}
const SETTING = 'response.crowdsec';
export const DURATIONS: Record<string, number> = { '1h': 3_600_000, '4h': 4 * 3_600_000, '24h': 24 * 3_600_000, '168h': 7 * 24 * 3_600_000 };
const MAX_PER_HOUR = 20;

interface Cfg { url: string; machineId: string; password: string; protected: string[]; allowPrivate: boolean }
export function responseConfig(): Cfg | null {
  try { const c = JSON.parse(getSetting(SETTING) ?? 'null') as Cfg | null; return c?.url && c.machineId ? c : null; } catch { return null; }
}

// ---------------------------------------------------------------- Garde-fous
const RESERVED: [string, number, 'ipv4' | 'ipv6'][] = [
  ['0.0.0.0', 8, 'ipv4'], ['127.0.0.0', 8, 'ipv4'], ['169.254.0.0', 16, 'ipv4'], ['224.0.0.0', 4, 'ipv4'], ['240.0.0.0', 4, 'ipv4'],
  ['::', 128, 'ipv6'], ['::1', 128, 'ipv6'], ['fe80::', 10, 'ipv6'], ['ff00::', 8, 'ipv6'],
];
const PRIVATE: [string, number, 'ipv4' | 'ipv6'][] = [
  ['10.0.0.0', 8, 'ipv4'], ['172.16.0.0', 12, 'ipv4'], ['192.168.0.0', 16, 'ipv4'], ['100.64.0.0', 10, 'ipv4'], ['fc00::', 7, 'ipv6'],
];
const listOf = (nets: [string, number, 'ipv4' | 'ipv6'][]) => { const b = new BlockList(); for (const [a, p, f] of nets) b.addSubnet(a, p, f); return b; };
const reserved = listOf(RESERVED), privateNets = listOf(PRIVATE);

/** Normalise une adresse (IPv4 mappée, casse IPv6) ou null si ce n'est pas une adresse unique. */
export function normIp(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let ip = raw.trim().toLowerCase();
  if (ip.startsWith('::ffff:') && isIP(ip.slice(7)) === 4) ip = ip.slice(7);
  if (isIP(ip) === 4) return /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(ip) ? ip : null; // pas de zéros de tête
  if (isIP(ip) === 6 && !ip.includes('%')) return ip;
  return null;
}

/** Adresses que Sygnx ne bloquera jamais : la console elle-même, l'administrateur qui agit, les agents, la liste protégée. */
function protectedReason(ip: string, actorIp: string, cfg: Cfg): string | null {
  const fam = isIP(ip) === 6 ? 'ipv6' : 'ipv4';
  if (reserved.check(ip, fam)) return 'adresse réservée (boucle locale, multidiffusion…)';
  if (!cfg.allowPrivate && privateNets.check(ip, fam)) return 'adresse du réseau interne : autorisez explicitement les adresses privées dans le réglage';
  if (normIp(actorIp) === ip) return 'c\'est votre propre adresse : vous perdriez l\'accès à la console';
  try { const h = config.publicUrl ? new URL(config.publicUrl).hostname.replace(/^\[|\]$/g, '') : ''; if (h && normIp(h) === ip) return 'adresse de la console Sygnx'; } catch { /* URL publique invalide : ignorée */ }
  try { if (normIp(new URL(cfg.url).hostname.replace(/^\[|\]$/g, '')) === ip) return 'adresse du serveur CrowdSec'; } catch { /* ignoré */ }
  const agent = db.prepare('SELECT hostname FROM agents WHERE ip = ? LIMIT 1').get(ip) as { hostname: string } | undefined;
  if (agent) return `machine supervisée (${agent.hostname}) : isolez-la plutôt sur place`;
  const custom = new BlockList();
  for (const p of cfg.protected) {
    const [a, bits] = p.split('/'); const f = isIP(a) === 6 ? 'ipv6' : 'ipv4';
    try { if (bits !== undefined) custom.addSubnet(a, Number(bits), f); else custom.addAddress(a, f); } catch { /* validé à l'enregistrement */ }
  }
  if (custom.check(ip, fam)) return 'adresse de la liste protégée (partenaires, fournisseurs, sauvegarde…)';
  return null;
}

// ---------------------------------------------------------------- Client LAPI (rôle « machine »)
let jwt: { key: string; token: string; until: number } | null = null;

function lapiUrl(u: unknown): URL {
  let url: URL;
  try { url = new URL(String(u)); } catch { throw new LapiError('adresse de l\'API CrowdSec invalide'); }
  if (url.username || url.password || url.search || url.hash || (url.protocol !== 'https:' && url.protocol !== 'http:')) throw new LapiError('adresse de l\'API CrowdSec invalide');
  const h = url.hostname.replace(/^\[|\]$/g, ''), ip = normIp(h);
  // Le mot de passe de la machine circule : HTTP seulement vers une adresse locale ou interne.
  const local = h === 'localhost' || (ip !== null && (reserved.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4') || privateNets.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4')));
  if (url.protocol === 'http:' && !local) throw new LapiError('HTTPS obligatoire hors du réseau interne');
  return url;
}

async function call(cfg: Cfg, method: string, path: string, body?: unknown, auth = true): Promise<unknown> {
  const base = lapiUrl(cfg.url).href.replace(/\/$/, '');
  const headers: Record<string, string> = { accept: 'application/json', 'user-agent': `Sygnx/${VERSION}` };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (auth) headers.authorization = `Bearer ${await login(cfg)}`;
  let r: Response;
  try { r = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(10_000) }); }
  catch { throw new LapiError('API CrowdSec injoignable'); }
  const buf = Buffer.from(await r.arrayBuffer());
  if (buf.length > 1_000_000) throw new LapiError('réponse trop volumineuse');
  let j: unknown = null;
  try { j = buf.length ? JSON.parse(buf.toString('utf8')) : null; } catch { /* plus bas */ }
  if (r.status === 401 || r.status === 403) { jwt = null; throw new LapiError(auth ? 'accès refusé par CrowdSec (machine non validée ? `cscli machines validate`)' : 'identifiants de machine refusés'); }
  if (!r.ok) throw new LapiError(`CrowdSec a répondu HTTP ${r.status}${j && typeof (j as { message?: unknown }).message === 'string' ? ` : ${(j as { message: string }).message.slice(0, 120)}` : ''}`);
  return j;
}

async function login(cfg: Cfg): Promise<string> {
  const key = `${cfg.url}|${cfg.machineId}|${cfg.password}`;
  if (jwt && jwt.key === key && jwt.until > Date.now()) return jwt.token;
  const j = await call(cfg, 'POST', '/v1/watchers/login', { machine_id: cfg.machineId, password: unseal(cfg.password), scenarios: [] }, false) as { token?: unknown; expire?: unknown } | null;
  if (!j || typeof j.token !== 'string' || !j.token) throw new LapiError('réponse de connexion inattendue');
  const exp = typeof j.expire === 'string' ? Date.parse(j.expire) : NaN;
  jwt = { key, token: j.token, until: Math.min(Number.isFinite(exp) ? exp - 60_000 : Infinity, Date.now() + 30 * 60_000) };
  return jwt.token;
}

/** Alerte au format de `cscli decisions add` (une décision « ban » sur une IP). */
export function banAlert(ip: string, duration: string, reason: string, by: string, now = new Date()) {
  const msg = `manual 'ban' from 'sygnx' (${by}) : ${reason}`.slice(0, 400);
  const at = now.toISOString();
  return [{
    capacity: 0, leakspeed: '0', simulated: false, remediation: true, events: [], events_count: 1,
    message: msg, scenario: msg, scenario_hash: '', scenario_version: '', start_at: at, stop_at: at, created_at: at,
    source: { scope: 'Ip', value: ip, ip },
    decisions: [{ duration, origin: 'cscli', scenario: msg, scope: 'Ip', type: 'ban', value: ip }],
  }];
}

async function ban(cfg: Cfg, ip: string, duration: string, reason: string, by: string) {
  const ids = await call(cfg, 'POST', '/v1/alerts', banAlert(ip, duration, reason, by));
  const alertId = Array.isArray(ids) && ids.length ? String(ids[0]) : '';
  if (!/^\d{1,20}$/.test(alertId)) throw new LapiError('CrowdSec n\'a pas renvoyé d\'identifiant d\'alerte');
  // Identifiants des décisions créées : la levée ne supprime que celles-ci (jamais d'autres décisions sur la même IP).
  const a = await call(cfg, 'GET', `/v1/alerts/${alertId}`) as { decisions?: { id?: unknown; value?: unknown }[] } | null;
  const decisionIds = (a?.decisions ?? []).filter(d => d.value === ip).map(d => Number(d.id)).filter(n => Number.isSafeInteger(n) && n > 0);
  return { alertId, decisionIds };
}

async function unban(cfg: Cfg, decisionIds: number[]) {
  for (const id of decisionIds) await call(cfg, 'DELETE', `/v1/decisions/${id}`);
}

// ---------------------------------------------------------------- Routes
const row = (r: Record<string, unknown>) => {
  const expired = r.status === 'active' && Number(r.expires_at) <= Date.now();
  return { id: r.id, ip: r.ip, duration: r.duration, reason: r.reason, incidentId: r.incident_id, createdBy: r.created_by, createdAt: r.created_at, expiresAt: r.expires_at, status: expired ? 'expired' : r.status, revokedBy: r.revoked_by, revokedAt: r.revoked_at, error: r.error };
};
const incidentNote = (id: number | null, login: string, text: string) => {
  if (id && db.prepare('SELECT 1 FROM incidents WHERE id = ?').get(id)) db.prepare("INSERT INTO incident_notes (incident_id, ts, login, kind, text) VALUES (?, ?, ?, 'status', ?)").run(id, Date.now(), login, text);
};

export function registerResponseRoutes() {
  route('GET', '/api/response', c => {
    const s = requireUser(c);
    const cfg = responseConfig();
    const blocks = (db.prepare('SELECT * FROM responses ORDER BY id DESC LIMIT 200').all() as Record<string, unknown>[]).map(row);
    return { configured: Boolean(cfg), canAct: hasPerm(roleOf(s.user), 'security.manage') && !s.api, durations: Object.keys(DURATIONS), settings: cfg && s.user.role === 'admin' ? { url: cfg.url, machineId: cfg.machineId, protected: cfg.protected, allowPrivate: cfg.allowPrivate } : null, blocks };
  });

  /** Vérification préalable (sans rien bloquer) : l'interface explique un refus avant de demander le code. */
  route('POST', '/api/response/check', async c => {
    requireUser(c, 'security.manage');
    const b = await readJson(c, 1024);
    const cfg = responseConfig();
    if (!cfg) return { ok: false, reason: 'réponse active non configurée' };
    const ip = normIp(b.ip);
    if (!ip) return { ok: false, reason: 'adresse IP invalide' };
    const why = protectedReason(ip, c.ip, cfg);
    const active = db.prepare("SELECT id FROM responses WHERE ip = ? AND status = 'active' AND expires_at > ?").get(ip, Date.now());
    return why ? { ok: false, reason: why } : active ? { ok: false, reason: 'déjà bloquée' } : { ok: true, ip };
  });

  route('POST', '/api/response/settings', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 8192);
    const before = responseConfig();
    if (b.disable === true) {
      confirmOtp(c, s, b.otp, 'désactivation de la réponse active');
      db.prepare('DELETE FROM settings WHERE k = ?').run(SETTING); jwt = null;
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Réponse active CrowdSec désactivée', result: 'success' });
      return { ok: true };
    }
    const url = typeof b.url === 'string' ? b.url.trim().replace(/\/+$/, '') : '';
    try { lapiUrl(url); } catch (e) { throw new HttpError(400, 'champ_invalide', (e as Error).message); }
    const machineId = typeof b.machineId === 'string' ? b.machineId.trim() : '';
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(machineId)) throw new HttpError(400, 'champ_invalide', 'Identifiant de machine invalide.');
    const pwd = typeof b.password === 'string' ? b.password : '';
    if (pwd.length > 512) throw new HttpError(400, 'champ_invalide', 'password');
    const keep = !pwd && before && before.url === url && before.machineId === machineId;
    if (!pwd && !keep) throw new HttpError(400, 'champ_invalide', 'Mot de passe de la machine requis.');
    const prot = (Array.isArray(b.protected) ? b.protected : []).map(x => String(x).trim()).filter(Boolean).slice(0, 200);
    for (const p of prot) {
      const [a, bits] = p.split('/'); const n = normIp(a);
      const max = n && isIP(n) === 6 ? 128 : 32;
      if (!n || (bits !== undefined && !(/^\d{1,3}$/.test(bits) && Number(bits) <= max))) throw new HttpError(400, 'champ_invalide', `Entrée protégée invalide : ${p.slice(0, 60)}`);
    }
    const cfg: Cfg = { url, machineId, password: keep ? before.password : seal(pwd), protected: prot, allowPrivate: b.allowPrivate === true };
    confirmOtp(c, s, b.otp, 'réglage de la réponse active');
    jwt = null;
    try { await login(cfg); } catch (e) { throw new HttpError(422, 'crowdsec_injoignable', (e as Error).message); }
    setSetting(SETTING, JSON.stringify(cfg));
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Réponse active CrowdSec configurée', result: 'success',
      changes: [`API : ${before?.url ?? '—'} → ${url}`, `Machine : ${machineId}`, `Mot de passe : ${pwd ? 'modifié' : 'conservé'}`, `Adresses protégées : ${prot.length}`, `Adresses privées bloquables : ${cfg.allowPrivate ? 'oui' : 'non'}`] });
    return { ok: true };
  });

  route('POST', '/api/response/block', async c => {
    const s = requireUser(c, 'security.manage');
    const b = await readJson(c, 4096);
    const cfg = responseConfig();
    if (!cfg) throw new HttpError(409, 'reponse_non_configuree');
    const ip = normIp(b.ip);
    if (!ip) throw new HttpError(400, 'champ_invalide', 'Adresse IP invalide.');
    const duration = typeof b.duration === 'string' && DURATIONS[b.duration] ? b.duration : null;
    if (!duration) throw new HttpError(400, 'champ_invalide', 'Durée hors liste (1 h, 4 h, 24 h, 7 jours).');
    const reason = typeof b.reason === 'string' ? b.reason.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 200) : '';
    if (reason.length < 5) throw new HttpError(400, 'champ_invalide', 'Motif obligatoire (5 caractères au moins).');
    const incidentId = Number.isSafeInteger(b.incidentId) && Number(b.incidentId) > 0 ? Number(b.incidentId) : null;
    const why = protectedReason(ip, c.ip, cfg);
    if (why) {
      audit({ login: s.user.login, ip: c.ip, category: 'response', action: `Blocage refusé par les garde-fous : ${ip}`, changes: [why], result: 'failed' });
      throw new HttpError(422, 'adresse_protegee', why);
    }
    if (db.prepare("SELECT 1 FROM responses WHERE ip = ? AND status = 'active' AND expires_at > ?").get(ip, Date.now())) throw new HttpError(409, 'deja_bloquee');
    if ((db.prepare("SELECT COUNT(*) AS n FROM responses WHERE created_at > ? AND status != 'failed'").get(Date.now() - 3_600_000) as { n: number }).n >= MAX_PER_HOUR) throw new HttpError(429, 'plafond_blocages', `Au plus ${MAX_PER_HOUR} blocages par heure : au-delà, traitez à la source.`);
    confirmOtp(c, s, b.otp, `blocage de ${ip}`);
    if (!allow(`block:${s.user.login}`, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const now = Date.now();
    const id = Number(db.prepare("INSERT INTO responses (ip, duration, reason, incident_id, created_by, created_at, expires_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'failed')")
      .run(ip, duration, reason, incidentId, s.user.login, now, now + DURATIONS[duration]).lastInsertRowid);
    try {
      const r = await ban(cfg, ip, duration, reason, s.user.login);
      db.prepare("UPDATE responses SET status = 'active', alert_id = ?, decision_ids = ? WHERE id = ?").run(r.alertId, JSON.stringify(r.decisionIds), id);
    } catch (e) {
      const msg = e instanceof LapiError ? e.message : 'erreur inattendue';
      db.prepare('UPDATE responses SET error = ? WHERE id = ?').run(msg, id);
      audit({ login: s.user.login, ip: c.ip, category: 'response', action: `Échec du blocage CrowdSec de ${ip}`, changes: [msg], result: 'failed' });
      throw new HttpError(502, 'crowdsec_echec', msg);
    }
    const label = duration === '168h' ? '7 jours' : duration.replace('h', ' h');
    audit({ login: s.user.login, ip: c.ip, category: 'response', action: `Adresse ${ip} bloquée par CrowdSec (${label})`, target: incidentId ? `incident #${incidentId}` : undefined, changes: [`Motif : ${reason}`], result: 'success' });
    incidentNote(incidentId, s.user.login, `Réponse active : ${ip} bloquée ${label} par CrowdSec (${reason})`);
    return row(db.prepare('SELECT * FROM responses WHERE id = ?').get(id) as Record<string, unknown>);
  });

  route('POST', '/api/response/:id/revoke', async c => {
    const s = requireUser(c, 'security.manage');
    const b = await readJson(c, 1024);
    const cfg = responseConfig();
    if (!cfg) throw new HttpError(409, 'reponse_non_configuree');
    const r = db.prepare('SELECT * FROM responses WHERE id = ?').get(Number(c.params.id)) as Record<string, unknown> | undefined;
    if (!r) throw new HttpError(404, 'introuvable');
    if (r.status !== 'active' || Number(r.expires_at) <= Date.now()) throw new HttpError(409, 'deja_leve');
    confirmOtp(c, s, b.otp, `levée du blocage de ${String(r.ip)}`);
    const ids = (JSON.parse(String(r.decision_ids ?? '[]')) as number[]).filter(n => Number.isSafeInteger(n));
    try { await unban(cfg, ids); }
    catch (e) { throw new HttpError(502, 'crowdsec_echec', e instanceof LapiError ? e.message : 'erreur inattendue'); }
    db.prepare("UPDATE responses SET status = 'revoked', revoked_by = ?, revoked_at = ? WHERE id = ?").run(s.user.login, Date.now(), Number(r.id));
    audit({ login: s.user.login, ip: c.ip, category: 'response', action: `Blocage de ${String(r.ip)} levé`, target: r.incident_id ? `incident #${String(r.incident_id)}` : undefined, result: 'success' });
    incidentNote(r.incident_id ? Number(r.incident_id) : null, s.user.login, `Réponse active : blocage de ${String(r.ip)} levé`);
    return { ok: true };
  });
}

/** Tests : oublie le jeton de session LAPI. */
export const resetLapi = () => { jwt = null; };
/** Tests : expose les garde-fous. */
export const guard = (ip: string, actorIp: string, cfg: Partial<Cfg> = {}) => protectedReason(ip, actorIp, { url: 'http://127.0.0.1:8080', machineId: 'x', password: '', protected: [], allowPrivate: false, ...cfg });
