// Moteur des connecteurs (page Connecteurs) :
//  - pull   : interrogation périodique de l'API de l'éditeur (curseur conservé : rien n'est lu deux fois) ;
//  - push   : webhooks entrants sur /api/hooks/<connecteur>, authentifiés par jeton ou signature HMAC ;
//  - action : création de tickets / d'incidents (Jira, ServiceNow, Zendesk, PagerDuty, Opsgenie) pour les nouvelles alertes.
// Les identifiants sont chiffrés en base (seal) et jamais renvoyés à la console. Configuration réservée aux administrateurs, tracée.
import { createHmac, randomBytes } from 'node:crypto';
import { db } from './db.ts';
import { config } from './config.ts';
import { HttpError, readJson, route, send, type Ctx } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { allow, safeEqual, seal, sha256, unseal } from './security.ts';
import { type Level } from './rules.ts';
import { insertEvents } from './events.ts';
import { DRIVERS, type Cfg, type Driver, type NormEvent } from './drivers/index.ts';

db.exec(`CREATE TABLE IF NOT EXISTS connectors (
  id TEXT PRIMARY KEY, config TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, interval_min INTEGER NOT NULL DEFAULT 5,
  cursor TEXT, hook_hash TEXT, hook_secret TEXT, last_run INTEGER, last_ok INTEGER, last_error TEXT, last_count INTEGER NOT NULL DEFAULT 0,
  total INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER
)`);
interface Row { id: string; config: string; enabled: number; interval_min: number; cursor: string | null; hook_hash: string | null; hook_secret: string | null; last_run: number | null; last_ok: number | null; last_error: string | null; last_count: number; total: number; created_by: string; created_at: number; updated_at: number | null }

const get = (id: string) => db.prepare('SELECT * FROM connectors WHERE id = ?').get(id) as unknown as Row | undefined;
const cfgOf = (r: Row): Cfg => { try { return JSON.parse(unseal(r.config)) as Cfg; } catch { return {}; } };
const consoleUrl = () => config.publicUrl || 'console Sygnx';

// ---------------------------------------------------------------- Insertion des événements dans le SIEM
const lvlName = (n: number): Level => (n >= 12 ? 'critical' : n >= 7 ? 'error' : n >= 5 ? 'warning' : 'info');
export function store(events: NormEvent[]): number {
  if (!events.length) return 0;
  const now = Date.now();
  return insertEvents(events.slice(0, 20_000).map(e => {
    const ts = Number.isFinite(e.ts) && e.ts > now - 400 * 86_400_000 && e.ts < now + 300_000 ? Math.round(e.ts) : now;
    // Niveau et règle proposés par la source : retenus par classify() si aucune règle Sygnx ne fait mieux.
    const fields: Record<string, string> = { ...(e.fields ?? {}), sygnx_level: String(Math.max(0, Math.min(15, Math.round(e.level)))), ...(e.rule ? { sygnx_rule: e.rule } : {}), ...(e.mitre ? { sygnx_mitre: e.mitre } : {}) };
    return { host: e.host, ts, source: e.source, level: lvlName(e.level), msg: e.msg, fields };
  }));
}

// ---------------------------------------------------------------- Collecte périodique
const running = new Set<string>();
async function runPull(r: Row, manual = false): Promise<number> {
  const d = DRIVERS[r.id];
  if (!d?.pull || running.has(r.id)) return 0;
  running.add(r.id);
  const now = Date.now();
  try {
    const res = await d.pull(cfgOf(r), r.cursor);
    const n = store(res.events);
    db.prepare('UPDATE connectors SET cursor = ?, last_run = ?, last_ok = ?, last_error = NULL, last_count = ?, total = total + ? WHERE id = ?').run(res.cursor, now, now, n, n, r.id);
    if (r.last_error) audit({ login: 'connecteurs', category: 'integration', action: `Connecteur rétabli : ${r.id}`, target: r.id, result: 'success' });
    return n;
  } catch (e) {
    const msg = (e as Error).message.slice(0, 300);
    db.prepare('UPDATE connectors SET last_run = ?, last_error = ? WHERE id = ?').run(now, msg, r.id);
    if (!r.last_error || manual) audit({ login: 'connecteurs', category: 'integration', action: `Collecte en échec : ${r.id} — ${msg}`, target: r.id, result: 'failed' });
    if (manual) throw new HttpError(502, 'collecte_refusee', msg);
    return 0;
  } finally { running.delete(r.id); }
}
function tick() {
  const now = Date.now();
  for (const r of db.prepare('SELECT * FROM connectors WHERE enabled = 1').all() as unknown as Row[]) {
    if (DRIVERS[r.id]?.pull && (!r.last_run || now - r.last_run >= r.interval_min * 60_000)) void runPull(r);
  }
  void dispatchActions().catch(e => console.error('connecteurs (actions) :', (e as Error).message));
}

// ---------------------------------------------------------------- Actions sur les nouvelles alertes
const recent = new Map<string, number>();
async function dispatchActions() {
  const rows = (db.prepare('SELECT * FROM connectors WHERE enabled = 1').all() as unknown as Row[]).filter(r => DRIVERS[r.id]?.action);
  const max = (db.prepare('SELECT MAX(id) AS m FROM events').get() as { m: number | null }).m ?? 0;
  for (const r of rows) {
    const d = DRIVERS[r.id]; const cfg = cfgOf(r); const min = Number(cfg.minLevel) || 12;
    const last = Number(r.cursor ?? -1);
    if (last < 0) { db.prepare('UPDATE connectors SET cursor = ? WHERE id = ?').run(String(max), r.id); continue; } // jamais d'historique au démarrage
    if (max <= last) continue;
    const evs = db.prepare('SELECT id, host, ts, source, msg, rule, rlevel, mitre FROM events WHERE id > ? AND id <= ? AND rlevel >= ? ORDER BY id LIMIT 200').all(last, max, min) as { id: number; host: string; ts: number; source: string; msg: string; rule: string; rlevel: number; mitre: string | null }[];
    db.prepare('UPDATE connectors SET cursor = ? WHERE id = ?').run(String(max), r.id);
    const now = Date.now(); let sent = 0; let err = '';
    for (const e of evs) {
      const k = `${r.id}|${e.rule}|${e.host}`;
      if ((recent.get(k) ?? 0) > now - 3_600_000 || sent >= 10) continue; // pas de tempête de tickets
      recent.set(k, now);
      try { const ref = await d.action!.send(cfg, { level: e.rlevel, rule: e.rule, host: e.host, source: e.source, msg: e.msg, at: e.ts, mitre: e.mitre }, consoleUrl()); sent++;
        audit({ login: 'connecteurs', category: 'integration', action: `Ticket créé (${r.id}) : ${ref}`, target: `${e.host} · ${e.rule}`, result: 'success' }); }
      catch (x) { err = (x as Error).message.slice(0, 300); }
    }
    db.prepare('UPDATE connectors SET last_run = ?, last_ok = CASE WHEN ? = \'\' THEN ? ELSE last_ok END, last_error = NULLIF(?, \'\'), last_count = ?, total = total + ? WHERE id = ?').run(now, err, now, err, sent, sent, r.id);
    if (recent.size > 5000) for (const [k, v] of recent) if (v < now - 3_600_000) recent.delete(k);
  }
}

// ---------------------------------------------------------------- Webhooks entrants
function hookAuth(c: Ctx, r: Row, raw: Buffer): boolean {
  const secret = r.hook_secret ? unseal(r.hook_secret) : '';
  if (!secret || !r.hook_hash) return false;
  const h = c.req.headers;
  const bearer = /^Bearer (.+)$/i.exec(String(h.authorization ?? ''))?.[1] ?? '';
  const candidates = [bearer, String(h['x-sygnx-token'] ?? ''), String(h['x-gitlab-token'] ?? ''), c.query.get('token') ?? ''].filter(Boolean);
  if (candidates.some(x => safeEqual(sha256(x), r.hook_hash!))) return true;
  // Signatures HMAC-SHA256 du corps : GitHub / Bitbucket (X-Hub-Signature-256 / X-Hub-Signature), Terraform (X-TFE-Notification-Signature, SHA-512), Backblaze.
  const mac = (alg: 'sha256' | 'sha512') => createHmac(alg, secret).update(raw).digest('hex');
  const gh = String(h['x-hub-signature-256'] ?? h['x-hub-signature'] ?? '');
  if (gh.startsWith('sha256=') && safeEqual(gh.slice(7), mac('sha256'))) return true;
  const tfe = String(h['x-tfe-notification-signature'] ?? '');
  if (tfe && safeEqual(tfe, mac('sha512'))) return true;
  const b2 = /v1=([0-9a-f]{64})/.exec(String(h['x-bz-event-notification-signature'] ?? ''))?.[1];
  if (b2 && safeEqual(b2, mac('sha256'))) return true;
  return false;
}
async function hook(c: Ctx) {
  const r = get(c.params.id); const d = DRIVERS[c.params.id];
  if (!r || !d?.push) throw new HttpError(404, 'introuvable');
  if (!allow('hook:' + r.id, 600, 60_000)) throw new HttpError(429, 'trop_de_requetes');
  // Avant de lire le moindre octet : adresse déjà en échec répété, ou requête sans aucun jeton ni signature → refus immédiat.
  if (!allow('hook-try:' + c.ip, 120, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
  const h = c.req.headers;
  const hasAuth = !!(h.authorization || h['x-sygnx-token'] || h['x-gitlab-token'] || c.query.get('token') || h['x-hub-signature-256'] || h['x-hub-signature'] || h['x-tfe-notification-signature'] || h['x-bz-event-notification-signature']);
  if (!hasAuth) throw new HttpError(401, 'signature_invalide');
  if (Number(h['content-length'] ?? 0) > 8 * 1024 * 1024) throw new HttpError(413, 'trop_volumineux');
  const chunks: Buffer[] = []; let size = 0;
  for await (const ch of c.req) { size += (ch as Buffer).length; if (size > 8 * 1024 * 1024) throw new HttpError(413, 'trop_volumineux'); chunks.push(ch as Buffer); }
  const raw = Buffer.concat(chunks);
  if (!hookAuth(c, r, raw)) {
    if (!allow('hook-fail:' + c.ip, 30, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    throw new HttpError(401, 'signature_invalide');
  }
  if (!r.enabled) throw new HttpError(403, 'connecteur_suspendu');
  let body: unknown; try { body = raw.length ? JSON.parse(raw.toString('utf8')) : {}; } catch { throw new HttpError(400, 'json_invalide'); }
  const events = d.push(c.req.headers, body);
  const n = store(events);
  const now = Date.now();
  db.prepare('UPDATE connectors SET last_run = ?, last_ok = ?, last_error = NULL, last_count = ?, total = total + ? WHERE id = ?').run(now, now, n, n, r.id);
  send(c.res, 202, { accepted: n });
}

// ---------------------------------------------------------------- Validation de la configuration
function validCfg(d: Driver, input: Record<string, unknown>, before: Cfg): Cfg {
  const out: Cfg = {};
  for (const f of d.fields) {
    let v = typeof input[f.k] === 'string' ? (input[f.k] as string).trim() : '';
    if (f.type === 'secret' && !v && before[f.k]) v = before[f.k]; // secret laissé vide : on garde l'ancien
    if (!v && f.required) throw new HttpError(400, 'champ_requis', f.label);
    if (v.length > (f.type === 'textarea' ? 16_000 : 2000)) throw new HttpError(400, 'champ_invalide', f.label);
    if (f.options && v && !f.options.some(([k]) => k === v)) throw new HttpError(400, 'champ_invalide', f.label);
    if (/[\r\n]/.test(v) && f.type !== 'textarea') throw new HttpError(400, 'champ_invalide', f.label);
    if (v) out[f.k] = v;
  }
  return out;
}
const hookUrl = (c: Ctx, id: string) => `${config.publicUrl || c.origin}/api/hooks/${id}`;
function out(c: Ctx, id: string) {
  const d = DRIVERS[id]; const r = get(id);
  const cfg = r ? cfgOf(r) : {};
  return {
    id, mode: d.mode, what: d.what, steps: d.steps, docs: d.docs ?? null, push: !!d.push,
    fields: d.fields.map(f => ({ ...f, value: f.type === 'secret' ? undefined : cfg[f.k] ?? '', set: !!cfg[f.k] })),
    configured: !!r, enabled: !!r?.enabled, intervalMin: r?.interval_min ?? 5, lastRun: r?.last_run ?? null, lastOk: r?.last_ok ?? null, lastError: r?.last_error ?? null,
    lastCount: r?.last_count ?? 0, total: r?.total ?? 0, createdBy: r?.created_by ?? null, hookUrl: r && d.push ? hookUrl(c, id) : null, hasHookToken: !!r?.hook_hash,
  };
}

export function registerConnectorRoutes() {
  route('POST', '/api/hooks/:id', hook);
  route('GET', '/api/connectors', c => { requireUser(c); return Object.keys(DRIVERS).map(id => out(c, id)); });

  // Essai sans enregistrement : lecture des dernières 24 h (pull) ou appel de vérification (action).
  route('POST', '/api/connectors/:id/test', async c => {
    const s = requireUser(c, 'admin');
    const d = DRIVERS[c.params.id]; if (!d) throw new HttpError(404, 'introuvable');
    if (!allow('conn-test:' + s.user.login, 20, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const r = get(d.id);
    const cfg = validCfg(d, (await readJson(c, 64 * 1024)).config as Record<string, unknown> ?? {}, r ? cfgOf(r) : {});
    try {
      if (d.pull) { const res = await d.pull(cfg, String(Date.now() - 24 * 3_600_000)); return { ok: true, message: `Connexion réussie : ${res.events.length} événement(s) sur les dernières 24 h.`, sample: res.events.slice(0, 5).map(e => ({ at: e.ts, host: e.host, level: e.level, msg: e.msg.slice(0, 200) })) }; }
      if (d.action) return { ok: true, message: await d.action.test(cfg) };
      return { ok: true, message: 'Aucun appel à tester pour ce connecteur.' };
    } catch (e) { return { ok: false, message: (e as Error).message.slice(0, 300) }; }
  });

  route('POST', '/api/connectors/:id', async c => {
    const s = requireUser(c, 'admin');
    const d = DRIVERS[c.params.id]; if (!d || !['pull', 'push', 'action'].includes(d.mode)) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 64 * 1024);
    const r = get(d.id);
    const before = r ? cfgOf(r) : {};
    const cfg = validCfg(d, (b.config ?? {}) as Record<string, unknown>, before);
    const interval = Number(b.intervalMin ?? r?.interval_min ?? 5);
    if (![1, 5, 15, 60].includes(interval)) throw new HttpError(400, 'champ_invalide', 'intervalle');
    const now = Date.now();
    let token: string | null = null;
    if (!r) {
      if (d.push) token = randomBytes(24).toString('base64url');
      db.prepare('INSERT INTO connectors (id, config, interval_min, hook_hash, hook_secret, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(d.id, seal(JSON.stringify(cfg)), interval, token ? sha256(token) : null, token ? seal(token) : null, s.user.login, now);
    } else {
      if (d.push && b.rotateToken === true) { token = randomBytes(24).toString('base64url'); db.prepare('UPDATE connectors SET hook_hash = ?, hook_secret = ? WHERE id = ?').run(sha256(token), seal(token), d.id); }
      db.prepare('UPDATE connectors SET config = ?, interval_min = ?, updated_at = ? WHERE id = ?').run(seal(JSON.stringify(cfg)), interval, now, d.id);
    }
    const changed = [...new Set([...Object.keys(cfg), ...Object.keys(before)])].filter(k => cfg[k] !== before[k]).map(k => { const f = d.fields.find(x => x.k === k); return f?.type === 'secret' ? `${f.label} : modifié` : `${f?.label ?? k} : ${before[k] ?? '—'} → ${cfg[k] ?? '—'}`; });
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Connecteur ${r ? 'modifié' : 'configuré'} : ${d.id}`, target: d.id, changes: [...changed, ...(d.pull ? [`Collecte toutes les ${interval} min`] : []), ...(token ? ['Jeton du webhook généré (affiché une seule fois)'] : [])], result: 'success' });
    if (d.pull && !r) void runPull(get(d.id)!).catch(() => undefined);
    return { ...out(c, d.id), token };
  });

  route('POST', '/api/connectors/:id/sync', async c => {
    const s = requireUser(c, 'admin');
    const r = get(c.params.id); if (!r || !DRIVERS[r.id]?.pull) throw new HttpError(404, 'introuvable');
    if (!allow('conn-sync:' + r.id, 6, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const n = await runPull(r, true);
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Synchronisation manuelle : ${r.id} (${n} événement(s))`, target: r.id, result: 'success' });
    return out(c, r.id);
  });

  route('POST', '/api/connectors/:id/toggle', c => {
    const s = requireUser(c, 'admin');
    const r = get(c.params.id); if (!r) throw new HttpError(404, 'introuvable');
    db.prepare('UPDATE connectors SET enabled = ? WHERE id = ?').run(r.enabled ? 0 : 1, r.id);
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Connecteur ${r.enabled ? 'suspendu' : 'réactivé'} : ${r.id}`, target: r.id, result: 'success' });
    return out(c, r.id);
  });

  route('POST', '/api/connectors/:id/delete', c => {
    const s = requireUser(c, 'admin');
    const r = get(c.params.id); if (!r) throw new HttpError(404, 'introuvable');
    db.prepare('DELETE FROM connectors WHERE id = ?').run(r.id);
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Connecteur supprimé : ${r.id} (identifiants effacés)`, target: r.id, changes: [`${r.total} événement(s) reçus au total`], result: 'success' });
    return { ok: true };
  });
}

export function startConnectors() {
  setInterval(tick, 60_000).unref();
  setTimeout(tick, 15_000).unref();
}
