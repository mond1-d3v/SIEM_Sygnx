// Stockage des événements : point d'entrée unique pour les agents, le syslog, les Beats et les connecteurs.
//   - classement par toutes les règles (rules.ts) et corrélation à état (correlation.ts) ;
//   - index plein texte FTS5 tenu à jour par des déclencheurs SQL (insertion et purge) ;
//   - compteurs horaires pré-agrégés (event_stats) : le tableau de bord ne relit plus les événements bruts ;
//   - recherche paginée côté serveur (query.ts).
import { db } from './db.ts';
import { classify, sevOfLevel, type Level, type Rule } from './rules.ts';
import { Correlator } from './correlation.ts';
import { parseQuery } from './query.ts';

db.exec(`
CREATE INDEX IF NOT EXISTS events_host_ts ON events (host, ts);
CREATE INDEX IF NOT EXISTS events_source_ts ON events (source, ts);
CREATE INDEX IF NOT EXISTS events_rule_ts ON events (rule, ts);
CREATE TABLE IF NOT EXISTS event_stats (
  hour INTEGER NOT NULL, dim TEXT NOT NULL, key TEXT NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (hour, dim, key)
) WITHOUT ROWID;
`);
try { db.exec("ALTER TABLE events ADD COLUMN rules TEXT NOT NULL DEFAULT '[]'"); } catch { /* colonne déjà présente */ }

const ftsExisted = !!db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'events_fts'").get();
db.exec(`
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(msg, host, source, fields, rule, content='events', content_rowid='id', tokenize="unicode61 remove_diacritics 2");
CREATE TRIGGER IF NOT EXISTS events_fts_ai AFTER INSERT ON events BEGIN
  INSERT INTO events_fts (rowid, msg, host, source, fields, rule) VALUES (new.id, new.msg, new.host, new.source, new.fields, new.rule);
END;
CREATE TRIGGER IF NOT EXISTS events_fts_ad AFTER DELETE ON events BEGIN
  INSERT INTO events_fts (events_fts, rowid, msg, host, source, fields, rule) VALUES ('delete', old.id, old.msg, old.host, old.source, old.fields, old.rule);
END;
`);
// Base créée par une version antérieure : index plein texte et compteurs reconstruits une fois.
if (!ftsExisted) db.exec("INSERT INTO events_fts (events_fts) VALUES ('rebuild')");

// ---------------------------------------------------------------- Compteurs horaires
const HOUR = 3_600_000;
/** Tranche d'affichage du graphique « événements sur 24 h ». */
export const bucketOf = (level: string, rlevel: number) => (level === 'critical' || rlevel >= 12 ? 'critical' : level === 'warning' || level === 'error' ? 'warning' : 'info');
function backfillStats() {
  const up = db.prepare('INSERT INTO event_stats (hour, dim, key, n) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET n = n + excluded.n');
  const rows = db.prepare('SELECT (ts / 3600000) * 3600000 AS hour, level, rlevel, mitre, source, host, rule, COUNT(*) AS n FROM events GROUP BY 1, 2, 3, 4, 5, 6, 7').all() as
    { hour: number; level: string; rlevel: number; mitre: string | null; source: string; host: string; rule: string; n: number }[];
  db.exec('BEGIN');
  try {
    for (const r of rows) for (const [dim, key] of dims(r.level, r.rlevel, r.mitre, r.source, r.host, r.rule)) up.run(r.hour, dim, key, r.n);
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
}
function dims(level: string, rlevel: number, mitre: string | null | undefined, source: string, host: string, rule: string): [string, string][] {
  const d: [string, string][] = [['bucket', bucketOf(level, rlevel)], ['sev', sevOfLevel(rlevel)], ['source', source], ['host', host], ['rule', rule]];
  if (mitre) d.push(['mitre', mitre]);
  return d;
}

// Après les définitions ci-dessus (bucketOf est une constante : l'appeler plus tôt plante au démarrage).
if (!db.prepare('SELECT 1 FROM event_stats LIMIT 1').get() && db.prepare('SELECT 1 FROM events LIMIT 1').get()) backfillStats();

// ---------------------------------------------------------------- Insertion
export interface NewEvent { agentId?: string | null; host: string; ts: number; source: string; level: Level; msg: string; fields: Record<string, string> }
const insert = db.prepare('INSERT INTO events (agent_id, host, ts, source, level, msg, fields, rule, rlevel, mitre, rules) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
const upStat = db.prepare('INSERT INTO event_stats (hour, dim, key, n) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET n = n + excluded.n');

let disabledRules = () => new Set<string>();
let dedupMs = () => 0;
/** Branché par settings.ts : règles désactivées et fenêtre de déduplication (Paramètres › Règles & alertes). */
export function setCorrelationConfig(disabled: () => Set<string>, dedupMinutes: () => number) {
  disabledRules = disabled; dedupMs = () => dedupMinutes() * 60_000;
}
export const correlator = new Correlator(undefined, () => disabledRules(), () => dedupMs());
type Listener = (e: StoredEvent) => void;
const listeners: Listener[] = [];
/** Abonnement aux événements stockés (regroupement en incidents). Appelé dans la transaction d'insertion. */
export function onEvent(l: Listener) { listeners.push(l); }
export interface StoredEvent { id: number; host: string; ts: number; source: string; msg: string; rule: Rule; rules: Rule[]; fields: Record<string, string> }

/**
 * Classe, corrèle et insère une série d'événements. S'exécute dans la transaction de l'appelant s'il en a ouvert une,
 * sinon dans la sienne. Renvoie le nombre d'événements insérés (alertes de corrélation comprises).
 */
export function insertEvents(list: NewEvent[]): number {
  if (!list.length) return 0;
  const own = !db.isTransaction;
  if (own) db.exec('BEGIN IMMEDIATE');
  const stats = new Map<string, number>();
  let n = 0;
  const put = (e: NewEvent, rules: Rule[], fields: Record<string, string>) => {
    const r = rules[0];
    const res = insert.run(e.agentId ?? null, e.host, e.ts, e.source, e.level, e.msg, JSON.stringify(fields), r.id, r.level, r.mitre ?? null, JSON.stringify(rules.slice(1).map(x => x.id)));
    n++;
    const hour = Math.floor(e.ts / HOUR) * HOUR;
    for (const [dim, key] of dims(e.level, r.level, r.mitre, e.source, e.host, r.id)) { const k = `${hour}\u0000${dim}\u0000${key}`; stats.set(k, (stats.get(k) ?? 0) + 1); }
    const stored: StoredEvent = { id: Number(res.lastInsertRowid), host: e.host, ts: e.ts, source: e.source, msg: e.msg, rule: r, rules, fields };
    for (const l of listeners) l(stored);
  };
  try {
    for (const e of list) {
      const c = classify(e.msg, e.source, e.level, e.fields);
      put(e, c.rules, c.fields);
      for (const a of correlator.push({ ts: e.ts, host: e.host, source: e.source, rules: c.rules.map(r => r.id), fields: c.fields })) {
        const level: Level = a.rule.level >= 12 ? 'critical' : 'error';
        put({ agentId: e.agentId, host: a.host, ts: a.ts, source: 'correlation', level, msg: a.msg, fields: a.fields }, [a.rule], a.fields);
      }
    }
    for (const [k, v] of stats) { const [hour, dim, key] = k.split('\u0000'); upStat.run(Number(hour), dim, key, v); }
    if (own) db.exec('COMMIT');
  } catch (err) { if (own) db.exec('ROLLBACK'); throw err; }
  return n;
}

// ---------------------------------------------------------------- Statistiques du tableau de bord (24 h)
export function stats24h(now = Date.now()) {
  const hourStart = Math.floor(now / HOUR) * HOUR, from = hourStart - 23 * HOUR;
  const rows = db.prepare('SELECT hour, dim, key, n FROM event_stats WHERE hour >= ? AND dim IN (\'bucket\', \'sev\', \'mitre\')').all(from) as { hour: number; dim: string; key: string; n: number }[];
  const buckets = Array.from({ length: 24 }, (_, i) => ({ h: new Date(from + i * HOUR).getHours(), info: 0, warning: 0, critical: 0 }));
  const levels = { critical: 0, high: 0, medium: 0, low: 0 };
  const mitre = new Map<string, number>();
  for (const r of rows) {
    if (r.dim === 'bucket') { const b = buckets[Math.min(23, Math.max(0, Math.round((r.hour - from) / HOUR)))]; b[r.key as 'info'] += r.n; }
    else if (r.dim === 'sev') levels[r.key as keyof typeof levels] += r.n;
    else mitre.set(r.key, (mitre.get(r.key) ?? 0) + r.n);
  }
  return { buckets, levels, mitre: [...mitre].sort((a, b) => b[1] - a[1]).slice(0, 6) };
}
/** Volume par dimension (source, machine, règle) sur une période, depuis les compteurs horaires. */
export function topStats(dim: 'source' | 'host' | 'rule' | 'mitre', from: number, limit = 10) {
  return db.prepare('SELECT key, SUM(n) AS n FROM event_stats WHERE dim = ? AND hour >= ? GROUP BY key ORDER BY n DESC LIMIT ?').all(dim, Math.floor(from / HOUR) * HOUR, limit) as { key: string; n: number }[];
}
export function purgeStats(before: number) { db.prepare('DELETE FROM event_stats WHERE hour < ?').run(before); }

// ---------------------------------------------------------------- Recherche
export type EventRow = { id: number; host: string; ts: number; source: string; level: string; msg: string; fields: string; rule: string; rlevel: number; mitre: string | null; rules: string };
export const eventOut = (e: EventRow) => ({
  id: e.id, at: e.ts, host: e.host, source: e.source, level: e.level, msg: e.msg, fields: JSON.parse(e.fields) as Record<string, string>,
  rule: e.rule, rlevel: e.rlevel, mitre: e.mitre ?? undefined, rules: (() => { try { return JSON.parse(e.rules ?? '[]') as string[]; } catch { return []; } })(),
});
export interface SearchOpts { q?: string; from?: number; to?: number; before?: number; limit?: number; histogram?: boolean }
export function searchEvents(o: SearchOpts) {
  const p = parseQuery(o.q ?? '');
  const where = [...p.where], params: (string | number)[] = [...p.params];
  if (o.from) { where.push('ts >= ?'); params.push(o.from); }
  if (o.to) { where.push('ts <= ?'); params.push(o.to); }
  if (p.fts) { where.push('id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)'); params.push(p.fts); }
  const base = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const limit = Math.min(Math.max(o.limit ?? 100, 1), 1000);
  const page = [...where, ...(o.before ? ['id < ?'] : [])];
  const rows = db.prepare(`SELECT * FROM events ${page.length ? `WHERE ${page.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ?`)
    .all(...params, ...(o.before ? [o.before] : []), limit + 1) as unknown as EventRow[];
  const more = rows.length > limit;
  const items = rows.slice(0, limit).map(eventOut);
  const out: { items: ReturnType<typeof eventOut>[]; next: number | null; terms: string[]; histogram?: { t: number; n: number }[]; total?: number } =
    { items, next: more ? items[items.length - 1].id : null, terms: p.terms };
  if (o.histogram) {
    // Répartition dans le temps des résultats (pas adapté à la période), et total exact.
    const from = o.from ?? (db.prepare(`SELECT MIN(ts) AS t FROM events ${base}`).get(...params) as { t: number | null }).t ?? Date.now();
    const to = o.to ?? Date.now();
    const step = [60_000, 300_000, 900_000, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, 24 * HOUR].find(s => (to - from) / s <= 60) ?? 7 * 24 * HOUR;
    const h = db.prepare(`SELECT (ts / ${step}) * ${step} AS t, COUNT(*) AS n FROM events ${base} GROUP BY 1 ORDER BY 1`).all(...params) as { t: number; n: number }[];
    out.histogram = h; out.total = h.reduce((a, x) => a + x.n, 0);
  }
  return out;
}
