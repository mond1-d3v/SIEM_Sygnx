// Réglages de la plateforme réellement appliqués par le serveur (Paramètres › Règles & alertes, Rétention, Scans, Pentest) :
//  - règles : seuil d'alerte, déduplication des notifications, règles intégrées désactivables / niveau ajustable, règles de l'organisation ;
//  - rétention : purge horaire des événements, métriques, tâches et résultats de scans ; gel légal ; le journal d'audit n'est jamais purgé ;
//  - scans : créneaux autorisés, planification des diagnostics d'exposition et des tests web, exclusions ;
//  - pentest : créneau de lancement, débit, nombre de requêtes, sondes actives, chemins exclus.
// Écriture réservée aux administrateurs, validée champ par champ et tracée (avant → après) dans le journal d'audit.
import { statSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { db, getSetting, setSetting } from './db.ts';
import { config } from './config.ts';
import { HttpError, readJson, route, str } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { BUILTIN_RULES as SINGLE_RULES, MITRE_NAMES, matchCustom, setRuleConfig, takeHits, type CustomRule } from './rules.ts';
import { CORRELATION_RULES } from './correlation.ts';
import { purgeStats, setCorrelationConfig } from './events.ts';

/** Règles intégrées : sur un événement, puis de corrélation (seuils, séquences). */
const BUILTIN_RULES = [...SINGLE_RULES, ...CORRELATION_RULES];

// ---------------------------------------------------------------- Schéma des réglages
type Kind = { t: 'int'; min: number; max: number; label: string } | { t: 'bool'; label: string } | { t: 'enum'; opts: string[]; label: string }
  | { t: 'time'; label: string } | { t: 'days'; label: string } | { t: 'list'; max: number; re: RegExp; label: string };
const HOST_RE = /^(\*\.)?[a-z0-9.-]{1,253}$|^[0-9a-f:.]+(\/\d{1,3})?$/i;
const SCHEMA = {
  rules: {
    alertLevel: { t: 'int', min: 1, max: 15, label: 'Niveau minimal affiché comme alerte' },
    dedupMinutes: { t: 'int', min: 0, max: 1440, label: 'Déduplication des notifications (min)' },
  },
  retention: {
    alertsDays: { t: 'int', min: 30, max: 3650, label: 'Alertes (niveau ≥ 7)' },
    eventsDays: { t: 'int', min: 7, max: 3650, label: 'Autres événements' },
    metricsDays: { t: 'int', min: 1, max: 400, label: 'Métriques des machines' },
    jobsDays: { t: 'int', min: 7, max: 3650, label: 'Historique des tâches' },
    scansDays: { t: 'int', min: 30, max: 3650, label: 'Résultats des scans' },
    legalHold: { t: 'bool', label: 'Gel légal' },
    pseudoDays: { t: 'int', min: 0, max: 3650, label: 'Pseudonymisation des données personnelles (jours, 0 = désactivée)' },
    pseudoIps: { t: 'bool', label: 'Pseudonymiser aussi les adresses IP' },
  },
  scans: {
    window: { t: 'enum', opts: ['always', 'offhours'], label: 'Exécution des scans planifiés' },
    days: { t: 'days', label: 'Jours ouvrés' },
    from: { t: 'time', label: 'Début des heures de bureau' },
    to: { t: 'time', label: 'Fin des heures de bureau' },
    exposureEvery: { t: 'enum', opts: ['off', 'daily', 'weekly'], label: 'Diagnostic d\'exposition automatique' },
    webEvery: { t: 'enum', opts: ['off', 'weekly', 'monthly'], label: 'Test web OWASP automatique' },
    exclusions: { t: 'list', max: 100, re: HOST_RE, label: 'Exclusions' },
  },
  pentest: {
    window: { t: 'enum', opts: ['any', 'offhours', 'nights'], label: 'Lancement autorisé' },
    maxRequests: { t: 'int', min: 20, max: 200, label: 'Requêtes maximales par test' },
    delayMs: { t: 'int', min: 50, max: 5000, label: 'Pause entre deux requêtes (ms)' },
    timeoutS: { t: 'int', min: 3, max: 60, label: 'Délai d\'attente par requête (s)' },
    activeProbes: { t: 'bool', label: 'Sondes d\'injection (XSS, SQL)' },
    excludedPaths: { t: 'list', max: 50, re: /^\/[\x21-\x7e]{0,200}$/, label: 'Chemins exclus' },
  },
} satisfies Record<string, Record<string, Kind>>;
type Section = keyof typeof SCHEMA;
type Val = number | boolean | string | string[] | number[];

const DEFAULTS: Record<Section, Record<string, Val>> = {
  rules: { alertLevel: 10, dedupMinutes: 0 },
  retention: { alertsDays: Math.max(365, config.eventsDays), eventsDays: config.eventsDays, metricsDays: config.metricsDays, jobsDays: 30, scansDays: 365, legalHold: false, pseudoDays: 0, pseudoIps: false },
  scans: { window: 'offhours', days: [1, 2, 3, 4, 5], from: '08:00', to: '19:00', exposureEvery: 'off', webEvery: 'off', exclusions: [] },
  pentest: { window: 'any', maxRequests: 70, delayMs: 150, timeoutS: 10, activeProbes: true, excludedPaths: [] },
};

function validate(sec: Section, input: Record<string, unknown>): Record<string, Val> {
  const out: Record<string, Val> = { ...current(sec) };
  for (const [k, raw] of Object.entries(input)) {
    const f = (SCHEMA[sec] as Record<string, Kind>)[k];
    if (!f) continue;
    const bad = () => new HttpError(400, 'champ_invalide', f.label);
    if (f.t === 'int') { const n = Number(raw); if (!Number.isInteger(n) || n < f.min || n > f.max) throw bad(); out[k] = n; }
    else if (f.t === 'bool') { if (typeof raw !== 'boolean') throw bad(); out[k] = raw; }
    else if (f.t === 'enum') { if (typeof raw !== 'string' || !f.opts.includes(raw)) throw bad(); out[k] = raw; }
    else if (f.t === 'time') { if (typeof raw !== 'string' || !/^([01]\d|2[0-3]):[0-5]\d$/.test(raw)) throw bad(); out[k] = raw; }
    else if (f.t === 'days') { if (!Array.isArray(raw) || raw.length > 7 || !raw.every(d => Number.isInteger(d) && d >= 0 && d <= 6)) throw bad(); out[k] = [...new Set(raw as number[])].sort(); }
    else {
      const list = (Array.isArray(raw) ? raw : String(raw ?? '').split(/[\n,]+/)).map(x => String(x).replace(/#.*/, '').trim()).filter(Boolean);
      if (list.length > f.max || !list.every(x => f.re.test(x))) throw bad();
      out[k] = [...new Set(list)];
    }
  }
  return out;
}
export function current<S extends Section>(sec: S): Record<string, Val> {
  let saved: Record<string, unknown> = {};
  try { saved = JSON.parse(getSetting('platform.' + sec) ?? '{}') as Record<string, unknown>; } catch { /* réglages illisibles : valeurs par défaut */ }
  return { ...DEFAULTS[sec], ...Object.fromEntries(Object.entries(saved).filter(([k]) => k in DEFAULTS[sec])) } as Record<string, Val>;
}
const fmt = (v: Val | undefined) => (Array.isArray(v) ? (v.length ? v.join(', ') : '—') : typeof v === 'boolean' ? (v ? 'oui' : 'non') : String(v ?? '—'));

// Accès typés pour les autres modules.
export const alertLevel = () => current('rules').alertLevel as number;
export const dedupMinutes = () => current('rules').dedupMinutes as number;
export const pentestCfg = () => current('pentest') as { window: string; maxRequests: number; delayMs: number; timeoutS: number; activeProbes: boolean; excludedPaths: string[] };
export function excluded(host: string): boolean {
  const h = host.toLowerCase();
  return (current('scans').exclusions as string[]).some(x => { const e = x.toLowerCase().replace(/^\*\./, ''); return h === e || h.endsWith('.' + e); });
}

// ---------------------------------------------------------------- Créneaux horaires
const minutes = (t: string) => { const [h, m] = t.split(':').map(Number); return h * 60 + m; };
function localNow(d = new Date()) {
  // Heure de Paris (le serveur peut tourner en UTC dans un conteneur).
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Paris', weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(d).map(x => [x.type, x.value]));
  return { day: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(p.weekday), min: Number(p.hour) * 60 + Number(p.minute) };
}
/** Sommes-nous en dehors des heures de bureau définies dans Paramètres › Scans ? */
export function offHours(d = new Date()): boolean {
  const s = current('scans'); const { day, min } = localNow(d);
  if (!(s.days as number[]).includes(day)) return true;
  return min < minutes(s.from as string) || min >= minutes(s.to as string);
}
/** Le lancement d'un test d'intrusion est-il autorisé maintenant ? Renvoie la raison du refus sinon. */
export function pentestWindowProblem(d = new Date()): string | null {
  const w = pentestCfg().window;
  if (w === 'any') return null;
  if (w === 'offhours') return offHours(d) ? null : 'Lancement autorisé uniquement hors des heures de bureau (Paramètres › Pentest).';
  const { day, min } = localNow(d);
  return day === 0 || day === 6 || min >= 22 * 60 || min < 6 * 60 ? null : 'Lancement autorisé uniquement la nuit (22 h – 6 h) et le week-end (Paramètres › Pentest).';
}

// ---------------------------------------------------------------- Règles de l'organisation
db.exec(`CREATE TABLE IF NOT EXISTS custom_rules (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, level INTEGER NOT NULL, mitre TEXT, source_re TEXT, msg_re TEXT, field TEXT, field_re TEXT,
  enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER, hits INTEGER NOT NULL DEFAULT 0, last_hit INTEGER
)`);
db.exec('CREATE TABLE IF NOT EXISTS rule_hits (rule TEXT PRIMARY KEY, hits INTEGER NOT NULL, last_hit INTEGER NOT NULL)');
interface CRow { id: string; title: string; level: number; mitre: string | null; source_re: string | null; msg_re: string | null; field: string | null; field_re: string | null; enabled: number; created_by: string; created_at: number; updated_at: number | null; hits: number; last_hit: number | null }

/** Expression régulière saisie par un administrateur : longueur bornée, sans quantificateurs imbriqués (risque de blocage). */
function safeRe(v: unknown, name: string): RegExp | undefined {
  if (v === undefined || v === null || v === '') return undefined;
  const src = str(v, name, 1, 300);
  if (/\([^)]*[+*][^)]*\)[+*{]/.test(src) || /\\[1-9]/.test(src)) throw new HttpError(400, 'regex_dangereuse', `${name} : quantificateurs imbriqués ou références arrière interdits`);
  try { return new RegExp(src, 'i'); } catch { throw new HttpError(400, 'regex_invalide', name); }
}
const compile = (r: CRow): CustomRule => ({ id: r.id, title: r.title, level: r.level, mitre: r.mitre ?? undefined, tactic: undefined, source: r.source_re ? new RegExp(r.source_re, 'i') : undefined, msg: r.msg_re ? new RegExp(r.msg_re, 'i') : undefined, field: r.field ?? undefined, fieldRe: r.field_re ? new RegExp(r.field_re, 'i') : undefined });
function reloadRules() {
  const extra = JSON.parse(getSetting('platform.rules.builtin') ?? '{}') as { disabled?: string[]; overrides?: Record<string, number> };
  const rows = db.prepare('SELECT * FROM custom_rules WHERE enabled = 1 ORDER BY level DESC, created_at').all() as unknown as CRow[];
  setRuleConfig({ disabled: extra.disabled ?? [], overrides: extra.overrides ?? {}, custom: rows.map(compile) });
  const off = new Set(extra.disabled ?? []);
  setCorrelationConfig(() => off, dedupMinutes);
}
reloadRules();
function flushHits() {
  const h = takeHits(); if (!h.size) return;
  const now = Date.now();
  const up = db.prepare('INSERT INTO rule_hits (rule, hits, last_hit) VALUES (?, ?, ?) ON CONFLICT(rule) DO UPDATE SET hits = hits + excluded.hits, last_hit = excluded.last_hit');
  for (const [id, n] of h) up.run(id, n, now);
}
const ruleIn = (b: Record<string, unknown>) => {
  const title = str(b.title, 'title', 3, 120);
  const level = Number(b.level); if (!Number.isInteger(level) || level < 0 || level > 15) throw new HttpError(400, 'champ_invalide', 'niveau');
  const mitre = typeof b.mitre === 'string' && b.mitre.trim() ? b.mitre.trim().toUpperCase() : null;
  if (mitre && !/^T\d{4}(\.\d{3})?$/.test(mitre)) throw new HttpError(400, 'champ_invalide', 'MITRE (ex. T1110)');
  const source = safeRe(b.source, 'source'); const msg = safeRe(b.msg, 'message');
  const field = typeof b.field === 'string' && b.field.trim() ? b.field.trim() : null;
  if (field && !/^[a-z0-9_.]{1,60}$/i.test(field)) throw new HttpError(400, 'champ_invalide', 'champ');
  const fieldRe = field ? safeRe(b.fieldRe, 'valeur du champ') : undefined;
  if (!source && !msg && !field) throw new HttpError(400, 'condition_requise', 'Indiquez au moins une condition (source, message ou champ).');
  return { title, level, mitre, source: source?.source ?? null, msg: msg?.source ?? null, field, fieldRe: fieldRe?.source ?? null };
};

// ---------------------------------------------------------------- Rétention
const DAY = 86_400_000;
/** Condition SQL ajoutée à la purge des événements (archivage froid : ne supprimer que ce qui est archivé). */
let purgeGuard: () => string = () => '';
export const setPurgeGuard = (f: () => string) => { purgeGuard = f; };
function chunkDelete(sql: string, ...args: (number | string)[]) {
  let total = 0;
  for (let i = 0; i < 200; i++) { const r = db.prepare(sql + ' LIMIT 5000)').run(...args); total += Number(r.changes); if (Number(r.changes) < 5000) break; }
  return total;
}
/** Purge selon la rétention. Le journal d'audit n'est jamais purgé (ajout seul, empreintes chaînées). */
export function purge(): Record<string, number> {
  const r = current('retention'); const now = Date.now();
  if (r.legalHold) return {};
  const lvl = 7;
  const out = {
    alerts: chunkDelete(`DELETE FROM events WHERE id IN (SELECT id FROM events WHERE rlevel >= ? AND ts < ?${purgeGuard()}`, lvl, now - (r.alertsDays as number) * DAY),
    events: chunkDelete(`DELETE FROM events WHERE id IN (SELECT id FROM events WHERE rlevel < ? AND ts < ?${purgeGuard()}`, lvl, now - (r.eventsDays as number) * DAY),
    metrics: Number(db.prepare('DELETE FROM metrics WHERE ts < ?').run(now - (r.metricsDays as number) * DAY).changes),
    jobs: Number(db.prepare("DELETE FROM jobs WHERE status IN ('done', 'failed') AND finished_at < ?").run(now - (r.jobsDays as number) * DAY).changes),
    scans: 0,
  };
  purgeStats(now - Math.max(r.alertsDays as number, r.eventsDays as number) * DAY);
  for (const t of ['expo_scans', 'web_scans']) { try { out.scans += Number(db.prepare(`DELETE FROM ${t} WHERE at < ?`).run(now - (r.scansDays as number) * DAY).changes); } catch { /* table absente */ } }
  return out;
}
function preview(r: Record<string, Val>) {
  const now = Date.now(); const lvl = 7;
  const n = (sql: string, ...a: number[]) => (db.prepare(sql).get(...a) as { n: number }).n;
  const scans = ['expo_scans', 'web_scans'].reduce((a, t) => { try { return a + n(`SELECT COUNT(*) AS n FROM ${t} WHERE at < ?`, now - (r.scansDays as number) * DAY); } catch { return a; } }, 0);
  return {
    alerts: n('SELECT COUNT(*) AS n FROM events WHERE rlevel >= ? AND ts < ?', lvl, now - (r.alertsDays as number) * DAY),
    events: n('SELECT COUNT(*) AS n FROM events WHERE rlevel < ? AND ts < ?', lvl, now - (r.eventsDays as number) * DAY),
    metrics: n('SELECT COUNT(*) AS n FROM metrics WHERE ts < ?', now - (r.metricsDays as number) * DAY),
    jobs: n("SELECT COUNT(*) AS n FROM jobs WHERE status IN ('done', 'failed') AND finished_at < ?", now - (r.jobsDays as number) * DAY),
    scans,
  };
}
function storage() {
  const size = (f: string) => { try { return statSync(join(config.dataDir, f)).size; } catch { return 0; } };
  const c = (t: string) => { try { return (db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n; } catch { return 0; } };
  const oldest = (db.prepare('SELECT MIN(ts) AS t FROM events').get() as { t: number | null }).t;
  return { dbBytes: size('sygnx.db') + size('sygnx.db-wal'), events: c('events'), alerts: (db.prepare('SELECT COUNT(*) AS n FROM events WHERE rlevel >= 7').get() as { n: number }).n, metrics: c('metrics'), audit: c('audit'), jobs: c('jobs'), oldestEvent: oldest };
}

// ---------------------------------------------------------------- Scans planifiés (diagnostic d'exposition, test web OWASP)
const EVERY: Record<string, number> = { daily: DAY, weekly: 7 * DAY, monthly: 30 * DAY };
async function scheduler() {
  const s = current('scans');
  if (s.window === 'offhours' && !offHours()) return;
  const domains = (db.prepare('SELECT domain FROM expo_domains WHERE verified_at IS NOT NULL').all() as { domain: string }[]).map(r => r.domain).filter(d => !excluded(d));
  if (s.exposureEvery !== 'off') {
    const { collect } = await import('./exposure.ts');
    for (const d of domains) {
      const last = (db.prepare('SELECT MAX(at) AS t FROM expo_scans WHERE domain = ?').get(d) as { t: number | null }).t ?? 0;
      if (Date.now() - last < EVERY[s.exposureEvery as string]) continue;
      try {
        const facts = await collect(d);
        db.prepare('INSERT INTO expo_scans (domain, at, by, facts) VALUES (?, ?, ?, ?)').run(d, Date.now(), 'planificateur', JSON.stringify(facts));
        audit({ login: 'planificateur', category: 'exposure', action: 'Diagnostic d\'exposition planifié exécuté', target: d, result: 'success' });
      } catch (e) { audit({ login: 'planificateur', category: 'exposure', action: `Diagnostic planifié en échec : ${(e as Error).message.slice(0, 120)}`, target: d, result: 'failed' }); }
    }
  }
  if (s.webEvery !== 'off') {
    const by = getSetting('platform.scans.webBy');
    if (!by) return; // pas d'attestation enregistrée : aucun test web automatique
    const { authorizedTarget, webAudit } = await import('./webscan.ts');
    for (const d of domains) {
      const url = `https://${d}/`;
      const last = (db.prepare('SELECT MAX(at) AS t FROM web_scans WHERE url = ?').get(url) as { t: number | null }).t ?? 0;
      if (Date.now() - last < EVERY[s.webEvery as string]) continue;
      const id = randomBytes(8).toString('hex');
      try {
        const target = await authorizedTarget(url);
        db.prepare("INSERT INTO web_scans (id, url, by, at, status) VALUES (?, ?, ?, ?, 'running')").run(id, target.toString(), 'planificateur', Date.now());
        const r = await webAudit(target);
        db.prepare("UPDATE web_scans SET status = 'done', finished_at = ?, result = ? WHERE id = ?").run(Date.now(), JSON.stringify(r), id);
        audit({ login: 'planificateur', category: 'pentest', action: `Test OWASP planifié : ${r.findings.length} constat(s), score ${r.score}/100`, target: url, changes: [`Attestation permanente donnée par ${by}`], result: 'success' });
      } catch (e) {
        db.prepare("UPDATE web_scans SET status = 'failed', finished_at = ?, error = ? WHERE id = ?").run(Date.now(), (e as Error).message.slice(0, 200), id);
      }
    }
  }
}

// ---------------------------------------------------------------- Routes
const LABEL: Record<Section, string> = { rules: 'Règles & alertes', retention: 'Rétention', scans: 'Scans', pentest: 'Pentest' };
const ruleOut = (r: CRow) => ({ id: r.id, title: r.title, level: r.level, mitre: r.mitre, source: r.source_re, msg: r.msg_re, field: r.field, fieldRe: r.field_re, enabled: !!r.enabled, createdBy: r.created_by, createdAt: r.created_at, updatedAt: r.updated_at, hits: (db.prepare('SELECT hits, last_hit FROM rule_hits WHERE rule = ?').get(r.id) as { hits: number } | undefined)?.hits ?? 0 });

export function registerSettingsRoutes() {
  route('GET', '/api/platform/settings', c => {
    requireUser(c);
    flushHits();
    const b = JSON.parse(getSetting('platform.rules.builtin') ?? '{}') as { disabled?: string[]; overrides?: Record<string, number> };
    const hits = new Map((db.prepare('SELECT rule, hits, last_hit FROM rule_hits').all() as { rule: string; hits: number; last_hit: number }[]).map(r => [r.rule, r]));
    return {
      values: { rules: current('rules'), retention: current('retention'), scans: current('scans'), pentest: current('pentest') },
      defaults: DEFAULTS,
      builtin: BUILTIN_RULES.map(r => ({ ...r, mitreName: r.mitre ? MITRE_NAMES[r.mitre] ?? null : null, enabled: !(b.disabled ?? []).includes(r.id), override: b.overrides?.[r.id] ?? null, hits: hits.get(r.id)?.hits ?? 0, lastHit: hits.get(r.id)?.last_hit ?? null })),
      custom: (db.prepare('SELECT * FROM custom_rules ORDER BY created_at').all() as unknown as CRow[]).map(ruleOut),
      storage: storage(), purgePreview: preview(current('retention')),
      offHours: offHours(), pentestWindow: pentestWindowProblem(), webAttestedBy: getSetting('platform.scans.webBy') ?? null,
      verifiedDomains: (db.prepare('SELECT domain FROM expo_domains WHERE verified_at IS NOT NULL').all() as { domain: string }[]).map(r => r.domain),
    };
  });

  route('POST', '/api/platform/settings/:section', async c => {
    const s = requireUser(c, 'admin');
    const sec = c.params.section as Section;
    if (!(sec in SCHEMA)) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 32 * 1024);
    const before = current(sec);
    const after = validate(sec, b.values && typeof b.values === 'object' ? b.values as Record<string, unknown> : {});
    if (sec === 'scans' && after.webEvery !== 'off' && before.webEvery === 'off') {
      if (b.attest !== true) throw new HttpError(400, 'attestation_requise', 'Les tests web automatiques exigent une attestation d\'autorisation.');
      setSetting('platform.scans.webBy', s.user.login);
    }
    if (sec === 'scans' && after.webEvery === 'off') db.prepare('DELETE FROM settings WHERE k = ?').run('platform.scans.webBy');
    const changes = Object.keys(after).filter(k => JSON.stringify(after[k]) !== JSON.stringify(before[k]))
      .map(k => `${(SCHEMA[sec] as Record<string, Kind>)[k].label} : ${fmt(before[k])} → ${fmt(after[k])}`);
    if (!changes.length) return { values: after };
    setSetting('platform.' + sec, JSON.stringify(after));
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Paramètres modifiés : ${LABEL[sec]}`, target: sec, changes, result: 'success' });
    return { values: after };
  });

  // Règles intégrées : activer / désactiver, ajuster le niveau.
  route('POST', '/api/rules/builtin/:id', async c => {
    const s = requireUser(c, 'security.manage');
    const rule = BUILTIN_RULES.find(r => r.id === c.params.id);
    if (!rule) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 1024);
    const cur = JSON.parse(getSetting('platform.rules.builtin') ?? '{}') as { disabled?: string[]; overrides?: Record<string, number> };
    const disabled = new Set(cur.disabled ?? []); const overrides = { ...(cur.overrides ?? {}) };
    const changes: string[] = [];
    if (typeof b.enabled === 'boolean' && b.enabled === disabled.has(rule.id)) { if (b.enabled) disabled.delete(rule.id); else disabled.add(rule.id); changes.push(`État : ${b.enabled ? 'désactivée → active' : 'active → désactivée'}`); }
    if (b.level === null && overrides[rule.id] !== undefined) { changes.push(`Niveau : ${overrides[rule.id]} → ${rule.level} (par défaut)`); delete overrides[rule.id]; }
    else if (b.level !== undefined && b.level !== null) {
      const n = Number(b.level); if (!Number.isInteger(n) || n < 0 || n > 15) throw new HttpError(400, 'champ_invalide', 'niveau');
      if (n !== (overrides[rule.id] ?? rule.level)) { changes.push(`Niveau : ${overrides[rule.id] ?? rule.level} → ${n}`); if (n === rule.level) delete overrides[rule.id]; else overrides[rule.id] = n; }
    }
    if (!changes.length) return { ok: true };
    setSetting('platform.rules.builtin', JSON.stringify({ disabled: [...disabled], overrides }));
    reloadRules();
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règle intégrée modifiée : ${rule.id} ${rule.title ?? ''}`.trim(), target: rule.id, changes, result: 'success' });
    return { ok: true };
  });

  // Règles de l'organisation.
  route('POST', '/api/rules/custom', async c => {
    const s = requireUser(c, 'security.manage');
    const r = ruleIn(await readJson(c, 4096));
    if ((db.prepare('SELECT COUNT(*) AS n FROM custom_rules').get() as { n: number }).n >= 200) throw new HttpError(400, 'trop_de_regles');
    const id = 'SX-U' + randomBytes(3).toString('hex').toUpperCase();
    db.prepare('INSERT INTO custom_rules (id, title, level, mitre, source_re, msg_re, field, field_re, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, r.title, r.level, r.mitre, r.source, r.msg, r.field, r.fieldRe, s.user.login, Date.now());
    reloadRules();
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règle de détection créée : ${id} ${r.title}`, target: id, changes: [`Niveau ${r.level}`, ...(r.source ? [`Source ~ ${r.source}`] : []), ...(r.msg ? [`Message ~ ${r.msg}`] : []), ...(r.field ? [`Champ ${r.field} ~ ${r.fieldRe ?? '.'}`] : []), ...(r.mitre ? [`MITRE ${r.mitre}`] : [])], result: 'success' });
    return ruleOut(db.prepare('SELECT * FROM custom_rules WHERE id = ?').get(id) as unknown as CRow);
  });
  route('POST', '/api/rules/custom/:id', async c => {
    const s = requireUser(c, 'security.manage');
    const old = db.prepare('SELECT * FROM custom_rules WHERE id = ?').get(c.params.id) as unknown as CRow | undefined;
    if (!old) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 4096);
    if (b.delete === true) {
      db.prepare('DELETE FROM custom_rules WHERE id = ?').run(old.id); reloadRules();
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règle de détection supprimée : ${old.id} ${old.title}`, target: old.id, result: 'success' });
      return { ok: true };
    }
    if (typeof b.enabled === 'boolean' && Object.keys(b).length === 1) {
      db.prepare('UPDATE custom_rules SET enabled = ?, updated_at = ? WHERE id = ?').run(b.enabled ? 1 : 0, Date.now(), old.id); reloadRules();
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règle de détection ${b.enabled ? 'activée' : 'désactivée'} : ${old.id}`, target: old.id, result: 'success' });
      return ruleOut(db.prepare('SELECT * FROM custom_rules WHERE id = ?').get(old.id) as unknown as CRow);
    }
    const r = ruleIn(b);
    db.prepare('UPDATE custom_rules SET title = ?, level = ?, mitre = ?, source_re = ?, msg_re = ?, field = ?, field_re = ?, updated_at = ? WHERE id = ?')
      .run(r.title, r.level, r.mitre, r.source, r.msg, r.field, r.fieldRe, Date.now(), old.id);
    reloadRules();
    const ch = ([['Titre', old.title, r.title], ['Niveau', old.level, r.level], ['MITRE', old.mitre, r.mitre], ['Source', old.source_re, r.source], ['Message', old.msg_re, r.msg], ['Champ', old.field, r.field], ['Valeur', old.field_re, r.fieldRe]] as [string, unknown, unknown][])
      .filter(([, a, z]) => a !== z).map(([k, a, z]) => `${k} : ${String(a ?? '—')} → ${String(z ?? '—')}`);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règle de détection modifiée : ${old.id}`, target: old.id, changes: ch, result: 'success' });
    return ruleOut(db.prepare('SELECT * FROM custom_rules WHERE id = ?').get(old.id) as unknown as CRow);
  });
  // Essai d'une règle sur un message d'exemple et sur les 2 000 derniers événements reçus.
  route('POST', '/api/rules/test', async c => {
    requireUser(c, 'security.manage');
    const r = ruleIn(await readJson(c, 16 * 1024));
    const rule: CustomRule = { id: 'test', title: r.title, level: r.level, source: r.source ? new RegExp(r.source, 'i') : undefined, msg: r.msg ? new RegExp(r.msg, 'i') : undefined, field: r.field ?? undefined, fieldRe: r.fieldRe ? new RegExp(r.fieldRe, 'i') : undefined };
    const rows = db.prepare('SELECT host, ts, source, msg, fields FROM events ORDER BY id DESC LIMIT 2000').all() as { host: string; ts: number; source: string; msg: string; fields: string }[];
    const matched = rows.filter(e => matchCustom(rule, e.msg, e.source, JSON.parse(e.fields) as Record<string, string>));
    return { scanned: rows.length, matches: matched.length, sample: matched.slice(0, 5).map(e => ({ host: e.host, at: e.ts, source: e.source, msg: e.msg.slice(0, 300) })) };
  });

  route('POST', '/api/retention/purge', c => {
    const s = requireUser(c, 'admin');
    if (current('retention').legalHold) throw new HttpError(409, 'gel_legal', 'Gel légal actif : aucune suppression.');
    const r = purge();
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Purge de rétention lancée manuellement', changes: Object.entries(r).map(([k, n]) => `${k} : ${n} supprimé(s)`), result: 'success' });
    return { deleted: r, storage: storage() };
  });
}

export function startSettings() {
  const tick = () => { try { const r = purge(); const n = Object.values(r).reduce((a, x) => a + x, 0); if (n) audit({ login: 'système', category: 'config', action: `Purge de rétention automatique : ${n} élément(s)`, changes: Object.entries(r).filter(([, x]) => x).map(([k, x]) => `${k} : ${x}`), result: 'success' }); } catch (e) { console.error('rétention :', (e as Error).message); } };
  tick();
  setInterval(tick, 3_600_000).unref();
  setInterval(flushHits, 60_000).unref();
  setInterval(() => void scheduler().catch(e => console.error('planificateur :', (e as Error).message)), 15 * 60_000).unref();
}
