// Agents : jetons d'enrôlement, enrôlement, réception des remontées, tâches, et API de lecture pour la console.
import { db, tx } from './db.ts';
import { config, VERSION } from './config.ts';
import { HttpError, num, optStr, readJson, route, str, type Ctx } from './http.ts';
import { allow, safeEqual, sha256, token } from './security.ts';
import { audit } from './audit.ts';
import { confirmOtp, requireUser } from './auth.ts';
import { CHECKS, IMPACT, portChecks, type Level } from './rules.ts';
import { insertEvents, type NewEvent } from './events.ts';
import { agentHashes } from './agentfiles.ts';
import { milestone } from './coverage.ts';

const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
/** « 1.3.0 » ≥ « 1.2.9 » ; une version absente ou illisible est considérée comme ancienne. */
export function versionAtLeast(v: string | null, min: string): boolean {
  const p = (x: string) => x.split('.').map(n => Number.parseInt(n, 10));
  if (!v || !/^\d+\.\d+\.\d+/.test(v)) return false;
  const a = p(v), b = p(min);
  for (let i = 0; i < 3; i++) { if (a[i] !== b[i]) return a[i] > b[i]; }
  return true;
}
const LEVELS = new Set<Level>(['critical', 'error', 'warning', 'info', 'debug']);
export const JOB_ACTIONS: Record<string, string> = {
  refresh: 'Rafraîchir l\'inventaire et les contrôles',
  'updates-check': 'Rechercher les mises à jour disponibles',
  'logs-flush': 'Envoyer immédiatement les journaux en attente',
};

/** URL que les agents doivent joindre : SYGNX_PUBLIC_URL, sinon l'origine de la requête de l'administrateur. */
export const serverUrl = (c: Ctx) => config.publicUrl || c.origin;

// ---------------------------------------------------------------- Authentification d'un agent
/** Seuils de température (°C) : alerte, puis alerte critique. */
export const TEMP_WARN = 85, TEMP_CRIT = 95;

interface AgentRow { id: string; secret_hash: string; revoked: number; hostname: string }
function agentAuth(c: Ctx): AgentRow {
  const h = c.req.headers.authorization ?? '';
  const m = /^Bearer (ag_[A-Za-z0-9_-]{8,40})\.([A-Za-z0-9_-]{20,100})$/.exec(h);
  if (!m) throw new HttpError(401, 'agent_non_authentifie');
  const a = db.prepare('SELECT id, secret_hash, revoked, hostname FROM agents WHERE id = ?').get(m[1]) as AgentRow | undefined;
  if (!a || !safeEqual(sha256(m[2]), a.secret_hash)) throw new HttpError(401, 'agent_non_authentifie');
  if (a.revoked) throw new HttpError(410, 'agent_revoque'); // 410 : l'agent s'arrête et se désinstalle proprement
  return a;
}
export function requireTransport(c: Ctx) {
  const local = c.ip === '127.0.0.1' || c.ip === '::1';
  if (!c.https && !local && !config.allowHttpAgents) throw new HttpError(403, 'https_obligatoire');
}

// ---------------------------------------------------------------- Normalisation de l'inventaire
/** Caractères de contrôle (0x00-0x1F, 0x7F), construits sans séquence littérale. */
const CTRL = new RegExp(`[${String.fromCharCode(0)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]`, 'g');
const S = (v: unknown, max = 200) => (typeof v === 'string' ? v.replace(CTRL, ' ').trim().slice(0, max) : undefined);
/** Température plausible (1–149 °C) ; toute autre valeur (capteur absent, aberrant) est ignorée, jamais bornée. */
const tempOf = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v > 1 && v < 150 ? v : undefined);
const N = (v: unknown, min = 0, max = 1e12) => (typeof v === 'number' && Number.isFinite(v) ? Math.min(max, Math.max(min, v)) : typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v)) ? Math.min(max, Math.max(min, Number(v))) : undefined);
/** Audit Active Directory remonté par un agent Windows installé sur un contrôleur de domaine : champs connus uniquement. */
function adFacts(v: unknown) {
  const o = obj(v); if (!Object.keys(o).length) return null;
  const names = (x: unknown) => (Array.isArray(x) ? x : x === undefined || x === null ? [] : [x]).slice(0, 20).map(n => S(n, 120)).filter((n): n is string => !!n);
  const n = (x: unknown, max = 1e7) => N(x, 0, max) ?? null;
  return {
    collectedAt: S(o.collectedAt, 40) ?? new Date().toISOString(), error: S(o.error, 300) ?? null,
    domain: S(o.domain, 253) ?? null, forest: S(o.forest, 253) ?? null, netbios: S(o.netbios, 64) ?? null, dcs: names(o.dcs),
    users: n(o.users), krbtgtAgeDays: n(o.krbtgtAgeDays, 1e5), domainAdmins: names(o.domainAdmins), domainAdminsCount: n(o.domainAdminsCount, 1e5),
    kerberoastableAdmins: names(o.kerberoastableAdmins), kerberoastable: n(o.kerberoastable), asrep: names(o.asrep),
    inactive180: n(o.inactive180), neverExpires: n(o.neverExpires), unconstrained: names(o.unconstrained),
    laps: typeof o.laps === 'boolean' ? o.laps : null, spoolerOnDc: typeof o.spoolerOnDc === 'boolean' ? o.spoolerOnDc : null,
    lmCompat: n(o.lmCompat, 5), gppPasswords: names(o.gppPasswords),
  };
}

/** Détail des mises à jour de sécurité (KB/CVE Windows, paquets Debian/Ubuntu, CVE RHEL) : champs connus, tailles bornées. */
function updItems(v: unknown) {
  return (Array.isArray(v) ? v : []).slice(0, 300).map(x => {
    const o = obj(x);
    const cves = (Array.isArray(o.cves) ? o.cves : []).slice(0, 30).map(c => S(c, 20)).filter((c): c is string => !!c && /^CVE-\d{4}-\d{4,7}$/.test(c));
    return { kb: S(o.kb, 80), title: S(o.title, 300), severity: S(o.severity, 40), cves, cve: S(o.cve, 20), pkg: S(o.pkg, 200), from: S(o.from, 80), to: S(o.to, 80) };
  });
}

const obj = (v: unknown): Record<string, unknown> => (typeof v === 'object' && v !== null && !Array.isArray(v) ? v as Record<string, unknown> : {});

function hostInfo(h: Record<string, unknown>) {
  const hostname = S(h.hostname, 253) ?? '';
  if (!HOST_RE.test(hostname)) throw new HttpError(400, 'champ_invalide', 'hostname');
  const platform = h.platform === 'windows' ? 'windows' : 'linux';
  const kind = ['server', 'vm', 'workstation', 'container', 'hypervisor', 'nas', 'firewall'].includes(String(h.kind)) ? String(h.kind) : 'server';
  return {
    hostname, platform, kind, os_id: S(h.osId, 40), os_name: S(h.osName, 120), os_version: S(h.osVersion, 60), kernel: S(h.kernel, 120), arch: S(h.arch, 20),
    ip: S(h.ip, 64), cores: N(h.cores, 0, 4096), ram_mb: N(h.ramMb, 0, 1e8), gpu: S(h.gpu, 120), uptime_sec: N(h.uptimeSec, 0, 1e10),
  };
}

// ---------------------------------------------------------------- Routes agents
export function registerAgentRoutes() {
  route('POST', '/api/agent/enroll', async c => {
    requireTransport(c);
    if (!allow(`enroll:${c.ip}`, 20, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const b = await readJson(c, 32 * 1024);
    const raw = String(b.token ?? '');
    const t = /^sgx_[A-Za-z0-9_-]{20,80}$/.test(raw)
      ? db.prepare('SELECT id, label, site, expires_at, max_uses, uses, revoked FROM enroll_tokens WHERE hash = ?').get(sha256(raw)) as
        { id: string; label: string; site: string; expires_at: number; max_uses: number; uses: number; revoked: number } | undefined
      : undefined;
    const h = hostInfo(obj(b.host));
    if (!t || t.revoked || t.expires_at < Date.now() || t.uses >= t.max_uses) {
      audit({ login: 'agent', ip: c.ip, category: 'inventory', action: `Enrôlement refusé (jeton invalide ou expiré) : ${h.hostname}`, target: h.hostname, result: 'failed' });
      throw new HttpError(401, 'jeton_invalide');
    }
    const id = 'ag_' + token(12), secret = token(32);
    tx(() => {
      db.prepare('UPDATE enroll_tokens SET uses = uses + 1 WHERE id = ?').run(t.id);
      // Une machine réinstallée remplace son ancien enregistrement (même nom d'hôte, même plateforme).
      db.prepare('UPDATE agents SET revoked = 1 WHERE hostname = ? AND platform = ? AND revoked = 0').run(h.hostname, h.platform);
      db.prepare(`INSERT INTO agents (id, secret_hash, token_id, hostname, platform, os_id, os_name, os_version, kernel, arch, kind, ip, cores, ram_mb, gpu, site, agent_version, enrolled_at, uptime_sec)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(id, sha256(secret), t.id, h.hostname, h.platform, h.os_id ?? null, h.os_name ?? null, h.os_version ?? null,
        h.kernel ?? null, h.arch ?? null, h.kind, h.ip ?? null, h.cores ?? null, h.ram_mb ?? null, h.gpu ?? null, t.site, S(obj(b.agent).version, 20) ?? null, Date.now(), h.uptime_sec ?? null);
    });
    audit({ login: 'agent', ip: c.ip, category: 'inventory', action: `Agent enrôlé : ${h.hostname} (${h.os_name ?? h.platform})`, target: h.hostname, result: 'success', command: `sygnx-agent enroll --token-id ${t.id}` });
    return { agentId: id, secret, interval: config.agentInterval, serverVersion: VERSION };
  });

  route('POST', '/api/agent/report', async c => {
    requireTransport(c);
    const a = agentAuth(c);
    if (!allow(`report:${a.id}`, 30, 60_000)) throw new HttpError(429, 'trop_de_remontees');
    const b = await readJson(c, 4 * 1024 * 1024);
    const now = Date.now();
    const h = obj(b.host), m = obj(b.metrics), u = obj(b.updates);
    const metrics = { cpu: N(m.cpu, 0, 100), ram: N(m.ram, 0, 100), disk: N(m.disk, 0, 100), net_in: N(m.netIn, 0, 1e9), net_out: N(m.netOut, 0, 1e9), temp: tempOf(m.temp) };
    const ports = (Array.isArray(b.ports) ? b.ports : []).slice(0, 500).map(p => ({ port: N(obj(p).port, 1, 65535) ?? 0, addr: S(obj(p).addr, 64) ?? '', proc: S(obj(p).proc, 64) ?? '' })).filter(p => p.port);
    const checks = (Array.isArray(b.checks) ? b.checks : []).slice(0, 100).map(x => ({ id: S(obj(x).id, 40) ?? '', status: obj(x).status === 'fail' ? 'fail' : obj(x).status === 'pass' ? 'pass' : 'na', detail: S(obj(x).detail, 300) ?? '' }))
      .filter(x => x.id in CHECKS);
    if (b.ports !== undefined) checks.push(...portChecks(ports));

    tx(() => {
      // Température : un événement quand la machine franchit un seuil à la hausse (pas un par remontée).
      if (metrics.temp !== undefined) {
        const prev = (db.prepare('SELECT temp FROM agents WHERE id = ?').get(a.id) as { temp: number | null } | undefined)?.temp ?? 0;
        const crossed = metrics.temp >= TEMP_CRIT && prev < TEMP_CRIT ? 'critical' : metrics.temp >= TEMP_WARN && prev < TEMP_WARN ? 'warning' : null;
        if (crossed) insertEvents([{ agentId: a.id, host: a.hostname, ts: now, source: 'sygnx-health', level: crossed,
          msg: `Température élevée : ${Math.round(metrics.temp)} °C (seuil ${crossed === 'critical' ? TEMP_CRIT : TEMP_WARN} °C)`,
          fields: { check: 'temperature', temp_c: String(Math.round(metrics.temp)), threshold_c: String(crossed === 'critical' ? TEMP_CRIT : TEMP_WARN) } }]);
      }
      const info = Object.keys(h).length ? hostInfo({ ...h, hostname: h.hostname ?? a.hostname }) : null;
      if (info && info.hostname !== a.hostname) {
        db.prepare('UPDATE agents SET hostname = ? WHERE id = ?').run(info.hostname, a.id);
        audit({ login: 'agent', ip: c.ip, category: 'inventory', action: `Nom de machine changé : ${a.hostname} → ${info.hostname}`, target: info.hostname, result: 'success' });
      }
      db.prepare(`UPDATE agents SET last_seen = ?, cpu = ?, ram = ?, disk = ?, net_in = ?, net_out = ?, temp = ?,
          agent_version = COALESCE(?, agent_version), uptime_sec = COALESCE(?, uptime_sec), ip = COALESCE(?, ip),
          os_name = COALESCE(?, os_name), os_version = COALESCE(?, os_version), kernel = COALESCE(?, kernel), cores = COALESCE(?, cores), ram_mb = COALESCE(?, ram_mb),
          ports = CASE WHEN ? IS NULL THEN ports ELSE ? END, updates = CASE WHEN ? IS NULL THEN updates ELSE ? END, packages = COALESCE(?, packages)
        WHERE id = ?`).run(now, metrics.cpu ?? null, metrics.ram ?? null, metrics.disk ?? null, metrics.net_in ?? null, metrics.net_out ?? null, metrics.temp ?? null,
        S(obj(b.agent).version, 20) ?? null, info?.uptime_sec ?? null, info?.ip ?? null, info?.os_name ?? null, info?.os_version ?? null, info?.kernel ?? null, info?.cores ?? null, info?.ram_mb ?? null,
        b.ports === undefined ? null : 1, JSON.stringify(ports), b.updates === undefined ? null : 1, JSON.stringify({ pending: N(u.pending, 0, 1e5) ?? 0, security: N(u.security, 0, 1e5) ?? 0, items: updItems(u.items) }),
        N(b.packages, 0, 1e6) ?? null, a.id);
      if (metrics.cpu !== undefined) db.prepare('INSERT OR REPLACE INTO metrics (agent_id, ts, cpu, ram, disk, net_in, net_out, temp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        .run(a.id, now, metrics.cpu ?? null, metrics.ram ?? null, metrics.disk ?? null, metrics.net_in ?? null, metrics.net_out ?? null, metrics.temp ?? null);
      const up = db.prepare('INSERT INTO checks (agent_id, check_id, status, detail, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(agent_id, check_id) DO UPDATE SET status = excluded.status, detail = excluded.detail, updated_at = excluded.updated_at');
      for (const x of checks) up.run(a.id, x.id, x.status, x.detail, now);
      const ad = adFacts(b.ad);
      if (ad) db.prepare('UPDATE agents SET ad = ?, ad_at = ? WHERE id = ?').run(JSON.stringify(ad), now, a.id);
      ingestEvents(a, b, now);
      // Résultats des tâches exécutées depuis la dernière remontée.
      for (const r of (Array.isArray(b.jobResults) ? b.jobResults : []).slice(0, 20)) {
        const jr = obj(r);
        db.prepare("UPDATE jobs SET status = ?, exit_code = ?, output = ?, finished_at = ? WHERE id = ? AND agent_id = ? AND status = 'sent'")
          .run(N(jr.exitCode, -1e6, 1e6) === 0 ? 'done' : 'failed', N(jr.exitCode, -1e6, 1e6) ?? -1, S(jr.output, 20_000) ?? '', now, S(jr.id, 40) ?? '', a.id);
      }
    });
    milestone('report', now);
    if (checks.length) milestone('findings', now);
    const queued = db.prepare("SELECT id, action, dry_run AS dry FROM jobs WHERE agent_id = ? AND status = 'queued' ORDER BY created_at LIMIT 5").all(a.id) as { id: string; action: string; dry: number }[];
    // Changements d'identité un par un : le suivant part quand l'agent a rendu compte du précédent.
    let identityBusy = !!db.prepare("SELECT 1 FROM jobs WHERE agent_id = ? AND status = 'sent' AND action LIKE 'set-%'").get(a.id);
    const jobs = queued.filter(j => { if (!j.action.startsWith('set-')) return true; if (identityBusy) return false; identityBusy = true; return true; });
    for (const j of jobs) db.prepare("UPDATE jobs SET status = 'sent', started_at = ? WHERE id = ?").run(now, j.id);
    return { interval: config.agentInterval, jobs };
  });
}

function ingestEvents(a: AgentRow, b: Record<string, unknown>, now: number) {
  const batch: NewEvent[] = [];
  const add = (ts: number, source: string, level: Level, msg: string, fields: Record<string, string>) => { batch.push({ agentId: a.id, host: a.hostname, ts, source, level, msg, fields }); };
  const clampTs = (t: number | undefined) => (t && t > now - 30 * 86_400_000 && t < now + 300_000 ? t : now);
  // Linux : objets journald bruts (journalctl -o json), déjà échappés par journald.
  for (const raw of (Array.isArray(b.journal) ? b.journal : []).slice(0, 2000)) {
    const j = obj(raw);
    const msg = typeof j.MESSAGE === 'string' ? j.MESSAGE : Array.isArray(j.MESSAGE) ? Buffer.from(j.MESSAGE as number[]).toString('utf8') : '';
    if (!msg) continue;
    const pri = N(j.PRIORITY, 0, 7) ?? 6;
    const level: Level = pri <= 2 ? 'critical' : pri === 3 ? 'error' : pri === 4 ? 'warning' : pri === 7 ? 'debug' : 'info';
    const src = (S(j.SYSLOG_IDENTIFIER, 40) ?? S(j._COMM, 40) ?? 'journal').replace(/\[.*$/, '');
    const fields: Record<string, string> = {};
    if (typeof j._PID === 'string') fields.pid = j._PID.slice(0, 10);
    if (typeof j._SYSTEMD_UNIT === 'string') fields.unit = j._SYSTEMD_UNIT.slice(0, 80);
    add(clampTs(Math.floor((N(j.__REALTIME_TIMESTAMP, 0, 1e20) ?? now * 1000) / 1000)), src, level, msg.slice(0, 2000), fields);
  }
  // Windows (et tout agent tiers) : événements déjà normalisés.
  for (const raw of (Array.isArray(b.events) ? b.events : []).slice(0, 2000)) {
    const e = obj(raw);
    const msg = S(e.msg, 2000); if (!msg) continue;
    const level = LEVELS.has(e.level as Level) ? e.level as Level : 'info';
    const fields = Object.fromEntries(Object.entries(obj(e.fields)).slice(0, 30).map(([k, v]) => [k.slice(0, 40), String(v).slice(0, 300)]));
    const ts = typeof e.ts === 'number' ? e.ts : typeof e.ts === 'string' ? Date.parse(e.ts) : now;
    add(clampTs(ts), S(e.source, 40) ?? 'windows', level, msg, fields);
  }
  insertEvents(batch);
}

// ---------------------------------------------------------------- Routes console : jetons, agents, tâches
export function registerConsoleAgentRoutes() {
  route('GET', '/api/enroll-tokens', c => {
    requireUser(c, 'agents.manage');
    return db.prepare('SELECT id, label, site, created_by AS createdBy, created_at AS createdAt, expires_at AS expiresAt, max_uses AS maxUses, uses, revoked FROM enroll_tokens ORDER BY created_at DESC LIMIT 100').all();
  });

  route('POST', '/api/enroll-tokens', async c => {
    const s = requireUser(c, 'agents.manage');
    const b = await readJson(c, 4096);
    const label = str(b.label, 'label', 2, 80);
    const site = optStr(b.site, 'site', 80) ?? '';
    const hours = num(b.hours, 'hours', 1, 24 * 30);
    const maxUses = num(b.maxUses, 'maxUses', 1, 10_000);
    const id = 'tk_' + token(6), plain = 'sgx_' + token(32), now = Date.now();
    db.prepare('INSERT INTO enroll_tokens (id, hash, label, created_by, created_at, expires_at, max_uses, site) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, sha256(plain), label, s.user.login, now, now + hours * 3_600_000, Math.floor(maxUses), site);
    audit({ login: s.user.login, ip: c.ip, category: 'inventory', action: `Jeton d'enrôlement créé : ${label} (${Math.floor(maxUses)} machine(s), ${hours} h)`, target: id, result: 'success', command: `sygnx token create --label "${label}" --max-uses ${Math.floor(maxUses)} --ttl ${hours}h` });
    // Le jeton en clair n'est renvoyé qu'une seule fois : seule son empreinte est conservée.
    return { id, token: plain, expiresAt: now + hours * 3_600_000, server: serverUrl(c), interval: config.agentInterval, publicUrlSet: Boolean(config.publicUrl), sha256: agentHashes(), httpAgents: config.allowHttpAgents };
  });

  route('POST', '/api/enroll-tokens/:id/revoke', c => {
    const s = requireUser(c, 'agents.manage');
    const r = db.prepare('UPDATE enroll_tokens SET revoked = 1 WHERE id = ?').run(c.params.id);
    if (!r.changes) throw new HttpError(404, 'introuvable');
    audit({ login: s.user.login, ip: c.ip, category: 'inventory', action: 'Jeton d\'enrôlement révoqué', target: c.params.id, result: 'success' });
    return { ok: true };
  });

  route('POST', '/api/agents/:id/revoke', c => {
    const s = requireUser(c, 'agents.manage');
    const a = db.prepare('SELECT hostname FROM agents WHERE id = ?').get(c.params.id) as { hostname: string } | undefined;
    if (!a) throw new HttpError(404, 'introuvable');
    db.prepare('UPDATE agents SET revoked = 1 WHERE id = ?').run(c.params.id);
    audit({ login: s.user.login, ip: c.ip, category: 'inventory', action: `Agent révoqué : ${a.hostname}`, target: a.hostname, result: 'success', command: `sygnx agent revoke ${c.params.id}` });
    return { ok: true };
  });

  route('POST', '/api/agents/:id', async c => {
    const s = requireUser(c, 'agents.manage');
    const b = await readJson(c, 4096);
    const a = db.prepare('SELECT hostname, site, role FROM agents WHERE id = ?').get(c.params.id) as { hostname: string; site: string; role: string } | undefined;
    if (!a) throw new HttpError(404, 'introuvable');
    const site = optStr(b.site, 'site', 80) ?? a.site, role = optStr(b.role, 'role', 80) ?? a.role;
    const tags = Array.isArray(b.tags) ? b.tags.filter((t): t is string => typeof t === 'string').map(t => t.trim().slice(0, 30)).filter(Boolean).slice(0, 20) : undefined;
    db.prepare('UPDATE agents SET site = ?, role = ?, tags = COALESCE(?, tags) WHERE id = ?').run(site, role, tags ? JSON.stringify(tags) : null, c.params.id);
    const changes = [a.site !== site && `Site : ${a.site || '—'} → ${site}`, a.role !== role && `Rôle : ${a.role || '—'} → ${role}`].filter((x): x is string => Boolean(x));
    audit({ login: s.user.login, ip: c.ip, category: 'inventory', action: `Fiche machine modifiée : ${a.hostname}`, target: a.hostname, changes, result: 'success' });
    return { ok: true };
  });

  route('POST', '/api/agents/:id/jobs', async c => {
    const s = requireUser(c, 'agents.manage');
    const b = await readJson(c, 2048);
    const action = String(b.action ?? '');
    if (!(action in JOB_ACTIONS)) throw new HttpError(400, 'action_inconnue'); // liste blanche : jamais de commande arbitraire
    const a = db.prepare('SELECT hostname, revoked FROM agents WHERE id = ?').get(c.params.id) as { hostname: string; revoked: number } | undefined;
    if (!a || a.revoked) throw new HttpError(404, 'introuvable');
    const id = 'jb_' + token(9);
    db.prepare("INSERT INTO jobs (id, agent_id, action, dry_run, status, created_by, created_at) VALUES (?, ?, ?, ?, 'queued', ?, ?)").run(id, c.params.id, action, b.dryRun === false ? 0 : 1, s.user.login, Date.now());
    audit({ login: s.user.login, ip: c.ip, category: 'remediation', action: `Tâche envoyée : ${JOB_ACTIONS[action]}`, target: a.hostname, result: 'success', command: `sygnx-agent job ${action} --host ${a.hostname}` });
    return { id };
  });

  // Nom et adresse IP de la machine, appliqués par l'agent (service root sous Linux, SYSTEM sous Windows),
  // avec retour automatique si la machine ne joint plus Sygnx. Action sensible : code TOTP exigé.
  route('POST', '/api/agents/:id/identity', async c => {
    const s = requireUser(c, 'agents.manage');
    const b = await readJson(c, 2048);
    const a = db.prepare('SELECT hostname, ip, platform, revoked, agent_version AS v FROM agents WHERE id = ?').get(c.params.id) as { hostname: string; ip: string | null; platform: string; revoked: number; v: string | null } | undefined;
    if (!a || a.revoked) throw new HttpError(404, 'introuvable');
    const hostname = b.hostname === undefined ? undefined : String(b.hostname).trim().toLowerCase();
    const ip = b.ip === undefined ? undefined : String(b.ip).trim();
    const hostRe = a.platform === 'windows' ? /^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$/ : /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
    if (hostname !== undefined && !hostRe.test(hostname)) throw new HttpError(400, 'nom_invalide', a.platform === 'windows' ? '15 caractères au plus : lettres minuscules, chiffres et tirets' : '63 caractères au plus : lettres minuscules, chiffres et tirets');
    if (ip !== undefined && !IPV4_RE.test(ip)) throw new HttpError(400, 'ip_invalide');
    const wantName = hostname !== undefined && hostname !== a.hostname.toLowerCase(), wantIp = ip !== undefined && ip !== a.ip;
    if (!wantName && !wantIp) throw new HttpError(400, 'rien_a_changer');
    if (!versionAtLeast(a.v, '1.3.0')) throw new HttpError(409, 'agent_obsolete', `version ${a.v ?? '?'} : 1.3.0 requise`);
    if (wantIp && db.prepare('SELECT 1 FROM agents WHERE revoked = 0 AND ip = ? AND id != ?').get(ip, c.params.id)) throw new HttpError(409, 'ip_utilisee');
    if (db.prepare("SELECT 1 FROM jobs WHERE agent_id = ? AND (action LIKE 'set-%') AND status IN ('queued', 'sent')").get(c.params.id)) throw new HttpError(409, 'changement_en_cours');
    confirmOtp(c, s, b.otp, `changement d'identité de ${a.hostname}`);
    const now = Date.now(), out: { id: string; action: string }[] = [];
    const ins = db.prepare("INSERT INTO jobs (id, agent_id, action, dry_run, status, created_by, created_at) VALUES (?, ?, ?, 0, 'queued', ?, ?)");
    // Le nom d'abord : un changement d'adresse peut couper la machine quelques secondes.
    if (wantName) { const id = 'jb_' + token(9); ins.run(id, c.params.id, `set-hostname:${hostname}`, s.user.login, now); out.push({ id, action: 'hostname' }); }
    if (wantIp) { const id = 'jb_' + token(9); ins.run(id, c.params.id, `set-ip:${ip}`, s.user.login, now + 1); out.push({ id, action: 'ip' }); }
    audit({ login: s.user.login, ip: c.ip, category: 'inventory', action: `Changement d'identité demandé : ${a.hostname}`, target: a.hostname, result: 'info',
      changes: [wantName && `Nom : ${a.hostname} → ${hostname}`, wantIp && `Adresse IP : ${a.ip ?? '—'} → ${ip}`].filter((x): x is string => Boolean(x)),
      command: [wantName && `sygnx-agent set-hostname ${hostname}`, wantIp && `sygnx-agent set-ip ${ip}`].filter(Boolean).join(' && ') });
    return { jobs: out };
  });

  route('GET', '/api/jobs/:id', c => {
    requireUser(c, 'agents.manage');
    const j = db.prepare(`SELECT j.id, j.action, j.status, j.created_at AS createdAt, j.started_at AS startedAt, j.finished_at AS finishedAt, j.exit_code AS exitCode, j.output,
      a.hostname, a.ip, a.last_seen AS lastSeen FROM jobs j JOIN agents a ON a.id = j.agent_id WHERE j.id = ?`).get(c.params.id);
    if (!j) throw new HttpError(404, 'introuvable');
    return j;
  });

  route('GET', '/api/jobs', c => {
    requireUser(c);
    return db.prepare(`SELECT j.id, j.action, j.status, j.created_by AS createdBy, j.created_at AS createdAt, j.finished_at AS finishedAt, j.exit_code AS exitCode, j.output, a.hostname
      FROM jobs j JOIN agents a ON a.id = j.agent_id ORDER BY j.created_at DESC LIMIT 100`).all();
  });

  route('GET', '/api/agents/:id/metrics', c => {
    requireUser(c);
    const minutes = Math.min(Math.max(Number(c.query.get('minutes')) || 60, 5), 7 * 24 * 60);
    return db.prepare('SELECT ts, cpu, ram, disk, net_in AS netIn, net_out AS netOut, temp FROM metrics WHERE agent_id = ? AND ts > ? ORDER BY ts').all(c.params.id, Date.now() - minutes * 60_000);
  });
}

// ---------------------------------------------------------------- Calcul des constats et du score
export interface CheckFail { agent_id: string; check_id: string; detail: string; hostname: string }
export function machineScores(): Map<string, number> {
  const out = new Map<string, number>();
  const rows = db.prepare("SELECT c.agent_id, c.check_id FROM checks c JOIN agents a ON a.id = c.agent_id WHERE a.revoked = 0 AND c.status = 'fail'").all() as { agent_id: string; check_id: string }[];
  for (const a of db.prepare('SELECT id FROM agents WHERE revoked = 0').all() as { id: string }[]) out.set(a.id, 100);
  for (const r of rows) { const d = CHECKS[r.check_id]; if (d) out.set(r.agent_id, Math.max(0, (out.get(r.agent_id) ?? 100) - IMPACT[d.sev])); }
  return out;
}

export function findings() {
  const rows = db.prepare(`SELECT c.agent_id, c.check_id, c.detail, a.hostname FROM checks c JOIN agents a ON a.id = c.agent_id
    WHERE a.revoked = 0 AND c.status = 'fail' ORDER BY c.check_id, a.hostname`).all() as unknown as CheckFail[];
  const by = new Map<string, CheckFail[]>();
  for (const r of rows) by.set(r.check_id, [...(by.get(r.check_id) ?? []), r]);
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  return [...by.entries()].filter(([id]) => CHECKS[id]).map(([id, list]) => {
    const d = CHECKS[id];
    const details = list.filter(x => x.detail).slice(0, 3).map(x => `${x.hostname} : ${x.detail}`);
    return {
      id, title: d.title, sev: d.sev, impact: Math.max(1, Math.round(IMPACT[d.sev] * list.length / Math.max(1, list.length) / 2)), category: d.category,
      detail: details.length ? details.join(' · ') : `${list.length} machine(s) concernée(s).`,
      assets: list.map(x => x.hostname), fix: d.fix, command: d.command, needsRoot: d.needsRoot, auto: false,
    };
  }).sort((a, b) => order[a.sev] - order[b.sev] || b.assets.length - a.assets.length);
}
