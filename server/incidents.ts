// Cycle de vie des alertes : les alertes (niveau ≥ seuil) sont regroupées en incidents par machine et par technique ATT&CK
// (ou par règle sans technique). Un incident a un statut, un responsable, des commentaires et une chronologie, et s'exporte.
// Chaque changement est tracé dans le journal d'audit chaîné.
import { db } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { alertLevel } from './settings.ts';
import { eventOut, onEvent, type EventRow } from './events.ts';
import { MITRE_NAMES, sevOfLevel } from './rules.ts';

db.exec(`
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY, gkey TEXT NOT NULL, title TEXT NOT NULL, host TEXT NOT NULL, technique TEXT, rule TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'in_progress', 'resolved', 'false_positive')),
  level INTEGER NOT NULL, assignee TEXT, users TEXT NOT NULL DEFAULT '[]', ips TEXT NOT NULL DEFAULT '[]',
  first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, resolved_at INTEGER
);
CREATE INDEX IF NOT EXISTS incidents_open ON incidents (gkey, status, last_ts);
CREATE INDEX IF NOT EXISTS incidents_status ON incidents (status, last_ts);
CREATE TABLE IF NOT EXISTS incident_events (incident_id INTEGER NOT NULL, event_id INTEGER NOT NULL, PRIMARY KEY (incident_id, event_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS incident_notes (
  id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL, ts INTEGER NOT NULL, login TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('created', 'event', 'status', 'assign', 'comment')), text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_notes_inc ON incident_notes (incident_id, ts);
`);

export const STATUSES = { new: 'Nouveau', in_progress: 'En cours', resolved: 'Résolu', false_positive: 'Faux positif' } as const;
type Status = keyof typeof STATUSES;
/** Un incident ouvert regroupe les alertes de même clé tant qu'il a reçu une alerte dans les 24 dernières heures. */
const REGROUP_MS = 24 * 3_600_000;
const MAX_LIST = 20;

interface IncRow { id: number; gkey: string; title: string; host: string; technique: string | null; rule: string; status: Status; level: number; assignee: string | null; users: string; ips: string; first_ts: number; last_ts: number; count: number; created_at: number; updated_at: number; resolved_at: number | null }

const findOpen = db.prepare("SELECT * FROM incidents WHERE gkey = ? AND status IN ('new', 'in_progress') AND last_ts > ? ORDER BY last_ts DESC LIMIT 1");
const create = db.prepare('INSERT INTO incidents (gkey, title, host, technique, rule, level, users, ips, first_ts, last_ts, count, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)');
const grow = db.prepare('UPDATE incidents SET level = MAX(level, ?), users = ?, ips = ?, first_ts = MIN(first_ts, ?), last_ts = MAX(last_ts, ?), count = count + 1, updated_at = ? WHERE id = ?');
const link = db.prepare('INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)');
const note = db.prepare('INSERT INTO incident_notes (incident_id, ts, login, kind, text) VALUES (?, ?, ?, ?, ?)');
const addTo = (json: string, v: string | undefined) => {
  const list = JSON.parse(json) as string[];
  if (v && v !== '-' && !list.includes(v) && list.length < MAX_LIST) list.push(v.slice(0, 120));
  return JSON.stringify(list);
};

/** Rattache une alerte à l'incident ouvert de même clé, ou en ouvre un. Appelé dans la transaction d'insertion des événements. */
export function attach(e: { id: number; host: string; ts: number; rule: { id: string; level: number; mitre?: string; title?: string }; fields: Record<string, string> }, threshold = alertLevel()) {
  if (e.rule.level < threshold) return null;
  const technique = e.rule.mitre ?? null;
  const gkey = `${e.host}|${technique ?? e.rule.id}`;
  const now = Date.now();
  const open = findOpen.get(gkey, e.ts - REGROUP_MS) as unknown as IncRow | undefined;
  if (open) {
    grow.run(e.rule.level, addTo(open.users, e.fields.user), addTo(open.ips, e.fields.src_ip), e.ts, e.ts, now, open.id);
    link.run(open.id, e.id);
    if (e.rule.level > open.level) {
      // La règle la plus grave donne son nom et son explication à l'incident.
      db.prepare('UPDATE incidents SET rule = ?, title = ? WHERE id = ?').run(e.rule.id, `${e.rule.title ?? e.rule.id} — ${e.host}`.slice(0, 200), open.id);
      note.run(open.id, now, 'système', 'event', `Gravité relevée à ${e.rule.level} : ${e.rule.title ?? e.rule.id}`);
    }
    return open.id;
  }
  const what = technique ? `${MITRE_NAMES[technique] ?? technique} (${technique})` : (e.rule.title ?? e.rule.id);
  const title = `${e.rule.title ?? what} — ${e.host}`;
  const r = create.run(gkey, title.slice(0, 200), e.host, technique, e.rule.id, e.rule.level, addTo('[]', e.fields.user), addTo('[]', e.fields.src_ip), e.ts, e.ts, now, now);
  const id = Number(r.lastInsertRowid);
  link.run(id, e.id);
  note.run(id, now, 'système', 'created', `Incident ouvert par la règle ${e.rule.id}${technique ? ` · ${what}` : ''}`);
  return id;
}
onEvent(e => { attach(e); });

const out = (r: IncRow) => ({
  id: r.id, title: r.title, host: r.host, technique: r.technique, techniqueName: r.technique ? MITRE_NAMES[r.technique] ?? null : null, rule: r.rule,
  status: r.status, statusLabel: STATUSES[r.status], level: r.level, severity: sevOfLevel(r.level), assignee: r.assignee,
  users: JSON.parse(r.users) as string[], ips: JSON.parse(r.ips) as string[], firstAt: r.first_ts, lastAt: r.last_ts, count: r.count,
  createdAt: r.created_at, updatedAt: r.updated_at, resolvedAt: r.resolved_at,
});
const get = (id: number) => db.prepare('SELECT * FROM incidents WHERE id = ?').get(id) as unknown as IncRow | undefined;
export function incidentDetail(id: number) {
  const r = get(id);
  if (!r) throw new HttpError(404, 'introuvable');
  const events = (db.prepare('SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id = e.id WHERE ie.incident_id = ? ORDER BY e.ts DESC LIMIT 500').all(id) as unknown as EventRow[]).map(eventOut);
  const notes = db.prepare('SELECT id, ts, login, kind, text FROM incident_notes WHERE incident_id = ? ORDER BY ts, id').all(id) as { id: number; ts: number; login: string; kind: string; text: string }[];
  return { ...out(r), events, notes };
}

function toMarkdown(d: ReturnType<typeof incidentDetail>) {
  const t = (ms: number) => new Date(ms).toLocaleString('fr-FR', { timeZone: 'Europe/Paris' });
  return [
    `# Incident #${d.id} — ${d.title}`, '',
    `- Statut : ${d.statusLabel}${d.assignee ? ` · responsable : ${d.assignee}` : ''}`,
    `- Gravité : niveau ${d.level} (${d.severity})`, `- Machine : ${d.host}`,
    d.technique ? `- Technique ATT&CK : ${d.technique}${d.techniqueName ? ` — ${d.techniqueName}` : ''}` : null,
    d.users.length ? `- Comptes : ${d.users.join(', ')}` : null, d.ips.length ? `- Adresses IP : ${d.ips.join(', ')}` : null,
    `- Période : ${t(d.firstAt)} → ${t(d.lastAt)} (${d.count} alerte(s))`, '',
    '## Chronologie', '', ...d.notes.map(n => `- ${t(n.ts)} · ${n.login} · ${n.text}`), '',
    '## Alertes', '', '| Heure | Niveau | Règle | Message |', '|---|---|---|---|',
    ...d.events.map(e => `| ${t(e.at)} | ${e.rlevel} | ${e.rule} | ${e.msg.replace(/\|/g, '\\|').replace(/\s+/g, ' ').slice(0, 300)} |`),
  ].filter(l => l !== null).join('\n') + '\n';
}

export function registerIncidentRoutes() {
  route('GET', '/api/incidents', c => {
    requireUser(c);
    const status = c.query.get('status');
    const where = status === 'open' ? "WHERE status IN ('new', 'in_progress')" : status && status in STATUSES ? 'WHERE status = ?' : '';
    const rows = db.prepare(`SELECT * FROM incidents ${where} ORDER BY CASE WHEN status IN ('new', 'in_progress') THEN 0 ELSE 1 END, level DESC, last_ts DESC LIMIT 500`)
      .all(...(where.includes('?') ? [status!] : [])) as unknown as IncRow[];
    const counts = Object.fromEntries((db.prepare('SELECT status, COUNT(*) AS n FROM incidents GROUP BY status').all() as { status: string; n: number }[]).map(r => [r.status, r.n]));
    return { items: rows.map(out), counts };
  });

  route('GET', '/api/incidents/:id', c => { requireUser(c); return incidentDetail(Number(c.params.id)); });

  route('GET', '/api/incidents/:id/export', c => {
    requireUser(c);
    const d = incidentDetail(Number(c.params.id));
    if (c.query.get('format') === 'json') return d;
    return { filename: `incident-${d.id}.md`, markdown: toMarkdown(d) };
  });

  route('POST', '/api/incidents/:id', async c => {
    const s = requireUser(c, 'incidents.write');
    const r = get(Number(c.params.id));
    if (!r) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 4096);
    const now = Date.now(), changes: string[] = [];
    if (b.status !== undefined) {
      if (typeof b.status !== 'string' || !(b.status in STATUSES)) throw new HttpError(400, 'statut_invalide');
      const st = b.status as Status;
      if (st !== r.status) {
        db.prepare('UPDATE incidents SET status = ?, resolved_at = ?, updated_at = ? WHERE id = ?').run(st, st === 'resolved' || st === 'false_positive' ? now : null, now, r.id);
        note.run(r.id, now, s.user.login, 'status', `Statut : ${STATUSES[r.status]} → ${STATUSES[st]}`);
        changes.push(`statut : ${STATUSES[r.status]} → ${STATUSES[st]}`);
      }
    }
    if (b.assignee !== undefined) {
      const a = b.assignee === null || b.assignee === '' ? null : String(b.assignee);
      if (a && !db.prepare('SELECT 1 FROM users WHERE login = ? AND disabled = 0').get(a)) throw new HttpError(400, 'utilisateur_inconnu');
      if (a !== r.assignee) {
        db.prepare('UPDATE incidents SET assignee = ?, updated_at = ? WHERE id = ?').run(a, now, r.id);
        note.run(r.id, now, s.user.login, 'assign', a ? `Assigné à ${a}` : 'Responsable retiré');
        changes.push(`responsable : ${r.assignee ?? '—'} → ${a ?? '—'}`);
      }
    }
    if (changes.length) audit({ login: s.user.login, ip: c.ip, category: 'incident', action: `Incident #${r.id} mis à jour`, target: r.title, changes, result: 'success' });
    return incidentDetail(r.id);
  });

  route('POST', '/api/incidents/:id/comments', async c => {
    const s = requireUser(c, 'incidents.write');
    const r = get(Number(c.params.id));
    if (!r) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 8192);
    const text = typeof b.text === 'string' ? b.text.trim().slice(0, 4000) : '';
    if (!text) throw new HttpError(400, 'commentaire_vide');
    const now = Date.now();
    note.run(r.id, now, s.user.login, 'comment', text);
    db.prepare('UPDATE incidents SET updated_at = ? WHERE id = ?').run(now, r.id);
    audit({ login: s.user.login, ip: c.ip, category: 'incident', action: `Commentaire sur l'incident #${r.id}`, target: r.title, result: 'success' });
    return incidentDetail(r.id);
  });
}
