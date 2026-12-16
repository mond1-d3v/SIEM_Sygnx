// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// API de lecture de la console : instantané (machines, constats, journaux, statistiques), recherche d'événements, journal d'activité.
import { vulns, feedsInfo, refreshFeeds, kevCatalog, lookup, CVE_RE, nvdKey, nvdKeySource, NVD_KEY_RE, testNvdKey, saveNvdKey } from './vulns.ts';
import { allow } from './security.ts';
import { db, getSetting } from './db.ts';
import { alertLevel } from './settings.ts';
import { config } from './config.ts';
import { HttpError, readJson, route } from './http.ts';
import { requireUser } from './auth.ts';
import { audit, listAudit, verifyAudit } from './audit.ts';
import { findings, machineScores } from './agents.ts';
import { MITRE_NAMES, sevOfLevel } from './rules.ts';

interface AgentFull {
  id: string; hostname: string; platform: string; os_id: string | null; os_name: string | null; os_version: string | null; kernel: string | null; kind: string;
  ip: string | null; cores: number | null; ram_mb: number | null; gpu: string | null; site: string; role: string; tags: string; agent_version: string | null;
  enrolled_at: number; last_seen: number | null; uptime_sec: number | null; cpu: number | null; ram: number | null; disk: number | null;
  net_in: number | null; net_out: number | null; temp: number | null; ports: string; updates: string; packages: number | null;
}

function osOf(a: AgentFull): string {
  const id = (a.os_id ?? '').toLowerCase(), k = (a.kernel ?? '').toLowerCase();
  if (a.platform === 'windows') return 'windows';
  if (k.includes('-pve')) return 'proxmox';
  if (id.includes('truenas')) return 'truenas';
  if (id === 'ubuntu' || id === 'debian') return id;
  if (id === 'rhel' || id === 'fedora') return 'redhat';
  if (['rocky', 'almalinux', 'centos', 'ol'].includes(id)) return 'rocky';
  return 'linux';
}
const uptime = (s: number | null) => (s == null ? '—' : s >= 86_400 ? `${Math.floor(s / 86_400)} j` : s >= 3600 ? `${Math.floor(s / 3600)} h` : `${Math.floor(s / 60)} min`);
const r1 = (v: number | null) => (v == null ? 0 : Math.round(v * 10) / 10);

function machines(scores: Map<string, number>) {
  const now = Date.now(), staleMs = config.agentInterval * 3 * 1000;
  const rows = db.prepare('SELECT * FROM agents WHERE revoked = 0 ORDER BY hostname').all() as unknown as AgentFull[];
  return rows.map(a => {
    const online = a.last_seen != null && now - a.last_seen < staleMs;
    const hot = (a.cpu ?? 0) > 90 || (a.ram ?? 0) > 92 || (a.disk ?? 0) > 90;
    let tags: string[] = []; try { tags = JSON.parse(a.tags) as string[]; } catch { /* valeur par défaut */ }
    return {
      id: a.id, name: a.hostname, ip: a.ip ?? '—', os: osOf(a), osLabel: [a.os_name, a.os_version && !a.os_name?.includes(a.os_version) ? a.os_version : ''].filter(Boolean).join(' ') || a.platform,
      kind: a.kind, site: a.site || 'Non classé', role: a.role || (a.platform === 'windows' ? 'Poste / serveur Windows' : 'Serveur Linux'),
      cores: a.cores ?? 0, ramGb: Math.round((a.ram_mb ?? 0) / 1024), gpu: a.gpu ?? undefined,
      status: !online ? 'offline' : hot ? 'warning' : 'online', uptime: online ? uptime(a.uptime_sec) : '—', score: scores.get(a.id) ?? 100,
      base: { cpu: r1(a.cpu), ram: r1(a.ram), gpu: 0, disk: r1(a.disk), net: r1((a.net_in ?? 0) + (a.net_out ?? 0)), temp: r1(a.temp) },
      tags, agent: { id: a.id, version: a.agent_version ?? '?', lastSeen: a.last_seen, enrolledAt: a.enrolled_at, platform: a.platform, kernel: a.kernel ?? '' },
      ports: JSON.parse(a.ports) as unknown[], updates: (({ pending, security }: { pending?: number; security?: number }) => ({ pending: pending ?? 0, security: security ?? 0 }))(JSON.parse(a.updates || '{}') as { pending?: number; security?: number }), packages: a.packages ?? undefined,
    };
  });
}

/** Historique récent des métriques (60 derniers points par machine) pour les courbes temps réel. */
function history(ids: string[]) {
  const out: Record<string, { ts: number[]; cpu: number[]; ram: number[]; disk: number[]; netIn: number[]; netOut: number[] }> = {};
  const q = db.prepare('SELECT ts, cpu, ram, disk, net_in, net_out FROM metrics WHERE agent_id = ? ORDER BY ts DESC LIMIT 60');
  for (const id of ids) {
    const rows = (q.all(id) as { ts: number; cpu: number; ram: number; disk: number; net_in: number; net_out: number }[]).reverse();
    out[id] = { ts: rows.map(r => r.ts), cpu: rows.map(r => r1(r.cpu)), ram: rows.map(r => r1(r.ram)), disk: rows.map(r => r1(r.disk)), netIn: rows.map(r => r1(r.net_in)), netOut: rows.map(r => r1(r.net_out)) };
  }
  return out;
}

type EventRow = { id: number; host: string; ts: number; source: string; level: string; msg: string; fields: string; rule: string; rlevel: number; mitre: string | null };
const eventOut = (e: EventRow) => ({ id: e.id, at: e.ts, host: e.host, source: e.source, level: e.level, msg: e.msg, fields: JSON.parse(e.fields) as Record<string, string>, rule: e.rule, rlevel: e.rlevel, mitre: e.mitre ?? undefined });

function stats() {
  const now = Date.now(), from = now - 24 * 3_600_000;
  const hourStart = Math.floor(now / 3_600_000) * 3_600_000;
  const buckets = Array.from({ length: 24 }, (_, i) => ({ start: hourStart - (23 - i) * 3_600_000, h: new Date(hourStart - (23 - i) * 3_600_000).getHours(), info: 0, warning: 0, critical: 0 }));
  const rows = db.prepare('SELECT ts, level, rlevel FROM events WHERE ts > ?').all(from) as { ts: number; level: string; rlevel: number }[];
  const levels = { critical: 0, high: 0, medium: 0, low: 0 };
  const mitre = new Map<string, number>();
  for (const r of rows) {
    const b = buckets[Math.min(23, Math.max(0, Math.floor((r.ts - buckets[0].start) / 3_600_000)))];
    if (r.level === 'critical' || r.rlevel >= 12) b.critical++; else if (r.level === 'warning' || r.level === 'error') b.warning++; else b.info++;
    levels[sevOfLevel(r.rlevel) as keyof typeof levels]++;
  }
  for (const r of db.prepare('SELECT mitre, COUNT(*) AS n FROM events WHERE ts > ? AND mitre IS NOT NULL GROUP BY mitre ORDER BY n DESC LIMIT 6').all(from) as { mitre: string; n: number }[]) mitre.set(r.mitre, r.n);
  return {
    events24h: buckets.map(({ h, info, warning, critical }) => ({ h, info, warning, critical })),
    alertLevels24h: levels,
    mitreTop: [...mitre].map(([id, n]) => ({ id, name: MITRE_NAMES[id] ?? id, tactic: '', n })),
  };
}

function scoreHistory(current: number | null) {
  const day = new Date().toISOString().slice(0, 10);
  if (current != null) db.prepare('INSERT INTO score_days (day, score) VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET score = excluded.score').run(day, current);
  return (db.prepare('SELECT score FROM score_days ORDER BY day DESC LIMIT 14').all() as { score: number }[]).map(r => r.score).reverse();
}

export function registerConsoleRoutes() {
  route('GET', '/api/console/snapshot', c => {
    const s = requireUser(c);
    const scores = machineScores();
    const ms = machines(scores);
    const fleet = ms.length ? Math.round(ms.reduce((a, m) => a + m.score, 0) / ms.length) : null;
    const logs = (db.prepare('SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT 300').all() as unknown as EventRow[]).map(eventOut);
    const alerts = (db.prepare('SELECT * FROM events WHERE rlevel >= ? ORDER BY ts DESC LIMIT 8').all(alertLevel()) as unknown as EventRow[]).map(eventOut);
    const tokens = db.prepare('SELECT COUNT(*) AS n FROM enroll_tokens WHERE revoked = 0 AND expires_at > ? AND uses < max_uses').get(Date.now()) as { n: number };
    const orgName = getSetting('org.name') || 'Mon organisation';
    return {
      serverTime: Date.now(), interval: config.agentInterval, publicUrl: config.publicUrl,
      me: { login: s.user.login, name: s.user.name, role: s.user.role },
      org: { name: orgName, short: orgName.split(/\s+/).map(w => w[0]).join('').slice(0, 2).toUpperCase(), env: 'Production', sites: new Set(ms.map(m => m.site)).size },
      machines: ms, hist: history(ms.map(m => m.id)), findings: findings(), logs, alerts, ...stats(),
      agentStats: { active: ms.filter(m => m.status === 'online').length, degraded: ms.filter(m => m.status === 'warning').length, disconnected: ms.filter(m => m.status === 'offline').length, pending: tokens.n },
      scoreHistory: scoreHistory(fleet),
      cves: vulns(), feeds: feedsInfo(),
      // Dernier diagnostic d'exposition externe (faits bruts ; le rapport est construit par la console).
      expo: (() => { const r = db.prepare('SELECT facts FROM expo_scans ORDER BY id DESC LIMIT 1').get() as { facts: string } | undefined; return r ? JSON.parse(r.facts) as object : null; })(),
      // Audit Active Directory le plus récent (agent installé sur un contrôleur de domaine).
      ad: (() => { const r = db.prepare('SELECT hostname, ad, ad_at FROM agents WHERE revoked = 0 AND ad IS NOT NULL ORDER BY ad_at DESC LIMIT 1').get() as { hostname: string; ad: string; ad_at: number } | undefined;
        return r ? { ...(JSON.parse(r.ad) as object), host: r.hostname, receivedAt: r.ad_at } : null; })(),
      // Dernières connexions (réussies ou non) : toutes pour un administrateur, les siennes pour un utilisateur.
      logins: (db.prepare(`SELECT ts, login, ip, action, result FROM audit WHERE category = 'auth' AND action NOT LIKE 'Déconnexion%' ${s.user.role === 'admin' ? '' : 'AND login = ?'} ORDER BY seq DESC LIMIT 5`)
        .all(...(s.user.role === 'admin' ? [] : [s.user.login])) as { ts: string; login: string; ip: string | null; action: string; result: string }[]),
      users: (db.prepare('SELECT login, name, role, last_login AS lastLogin, disabled FROM users ORDER BY login').all() as { login: string; name: string; role: string; lastLogin: number | null; disabled: number }[]),
    };
  });

  route('GET', '/api/events', c => {
    requireUser(c);
    const limit = Math.min(Math.max(Number(c.query.get('limit')) || 500, 1), 5000);
    const before = Number(c.query.get('before')) || Number.MAX_SAFE_INTEGER;
    const host = c.query.get('host');
    const rows = host
      ? db.prepare('SELECT * FROM events WHERE host = ? AND id < ? ORDER BY id DESC LIMIT ?').all(host, before, limit)
      : db.prepare('SELECT * FROM events WHERE id < ? ORDER BY id DESC LIMIT ?').all(before, limit);
    return (rows as unknown as EventRow[]).map(eventOut);
  });

  // Journal d'activité : la console y verse les actions de l'utilisateur ; le serveur pose compte, IP et heure.
  route('POST', '/api/audit', async c => {
    const s = requireUser(c);
    const b = await readJson(c, 16 * 1024);
    const cat = String(b.category ?? '');
    if (!/^[a-z]{2,20}$/.test(cat) || cat === 'auth') throw new HttpError(400, 'categorie_invalide'); // l'authentification n'est journalisée que par le serveur
    const result = b.result === 'failed' ? 'failed' : b.result === 'success' ? 'success' : 'info';
    const changes = Array.isArray(b.changes) ? b.changes.filter((x): x is string => typeof x === 'string') : undefined;
    const S = (v: unknown) => (typeof v === 'string' ? v : undefined);
    const row = audit({ login: s.user.login, ip: c.ip, category: cat, action: S(b.action) ?? '(sans libellé)', target: S(b.target), changes, command: S(b.command), result, route: S(b.route), client: S(b.client) });
    return { seq: row.seq };
  });

  route('GET', '/api/audit', c => {
    const s = requireUser(c);
    const login = s.user.role === 'admin' ? c.query.get('login') ?? undefined : s.user.login; // un utilisateur ne voit que ses propres actions
    return listAudit({ login, limit: Number(c.query.get('limit')) || 500, before: Number(c.query.get('before')) || undefined });
  });

  route('POST', '/api/vulns/refresh', async c => { const s = requireUser(c, 'admin'); await refreshFeeds(true); audit({ login: s.user.login, ip: c.ip, category: 'integration', action: 'Synchronisation des flux CISA KEV / FIRST EPSS / NVD', result: 'success' }); return feedsInfo(); });

  // Clé API NVD (facultative) : accélère ~10× la récupération des scores CVSS. Testée avant enregistrement, chiffrée, jamais renvoyée.
  route('GET', '/api/vulns/nvd-key', c => {
    requireUser(c);
    const k = nvdKey();
    return { set: !!k, source: nvdKeySource(), hint: k ? `••••${k.slice(-4)}` : '' };
  });
  route('POST', '/api/vulns/nvd-key', async c => {
    const s = requireUser(c, 'admin');
    if (!allow(`nvdkey:${s.user.login}`, 6, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    if (nvdKeySource() === 'env') throw new HttpError(409, 'cle_nvd_env');
    const b = await readJson(c, 2048);
    const key = typeof b.key === 'string' ? b.key.trim() : '';
    if (!NVD_KEY_RE.test(key)) throw new HttpError(400, 'cle_nvd_format');
    const t = await testNvdKey(key);
    if (t !== 'ok') {
      audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Clé API NVD refusée (${t === 'refusee' ? 'clé invalide' : 'NVD injoignable'})`, result: 'failed' });
      throw new HttpError(t === 'refusee' ? 400 : 502, t === 'refusee' ? 'cle_nvd_refusee' : 'nvd_injoignable');
    }
    saveNvdKey(key);
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: 'Clé API NVD enregistrée (vérifiée auprès de la NVD)', target: `••••${key.slice(-4)}`, result: 'success' });
    return { set: true, source: 'console', hint: `••••${key.slice(-4)}` };
  });
  route('POST', '/api/vulns/nvd-key/delete', c => {
    const s = requireUser(c, 'admin');
    if (nvdKeySource() === 'env') throw new HttpError(409, 'cle_nvd_env');
    saveNvdKey(null);
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: 'Clé API NVD supprimée', result: 'success' });
    return { set: false, source: null, hint: '' };
  });

  // Catalogue CISA KEV complet (filtrable), enrichi des scores CVSS (NVD) et EPSS (FIRST).
  route('GET', '/api/vulns/kev', c => {
    requireUser(c);
    return { ...kevCatalog({ q: c.query.get('q') ?? '', ransomware: c.query.get('ransomware') === '1', offset: Number(c.query.get('offset')) || 0, limit: Number(c.query.get('limit')) || 50, sort: c.query.get('sort') ?? 'added' }), feeds: feedsInfo() };
  });

  // Fiche d'une CVE quelconque : CVSS officiel, EPSS, KEV, machines du parc concernées.
  route('GET', '/api/vulns/cve/:id', async c => {
    const s = requireUser(c);
    const id = c.params.id.toUpperCase();
    if (!CVE_RE.test(id)) throw new HttpError(400, 'cve_invalide');
    if (!allow('cve-lookup:' + s.user.login, 30, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    return lookup(id);
  });

  route('GET', '/api/audit/verify', c => { requireUser(c, 'admin'); return verifyAudit(); });
}
