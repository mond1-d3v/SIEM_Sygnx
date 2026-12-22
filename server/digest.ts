// Rapport hebdomadaire : la semaine écoulée en une page lisible par un dirigeant (score, alertes, incidents,
// machines hors ligne, déclarations NIS2 en cours), envoyé le lundi matin aux canaux qui l'ont demandé.
// Rendus : e-mail HTML (tableaux et styles en ligne, lisible dans tous les clients), Markdown pour les
// messageries, JSON pour le webhook. Toute donnée insérée est échappée.
import { db, getSetting } from './db.ts';
import { config } from './config.ts';

const DAY = 86_400_000;
export interface Digest {
  organisation: string; from: number; to: number; console: string;
  score: { now: number | null; before: number | null };
  alerts: { total: number; critical: number; high: number; medium: number; low: number };
  incidents: { opened: number; resolved: number; open: number; openCritical: number; oldest: { id: number; title: string; days: number }[] };
  agents: { total: number; offline: string[] };
  topRules: { rule: string; n: number }[]; topHosts: { host: string; n: number }[];
  nis2: { open: number };
}

export function buildDigest(now = Date.now()): Digest {
  const from = now - 7 * DAY;
  const one = <T>(sql: string, ...p: (string | number)[]) => db.prepare(sql).get(...p) as T;
  const lv = one<{ c: number; h: number; m: number; l: number }>(`SELECT
    SUM(rlevel >= 12) c, SUM(rlevel >= 8 AND rlevel < 12) h, SUM(rlevel >= 5 AND rlevel < 8) m, SUM(rlevel >= 3 AND rlevel < 5) l
    FROM events WHERE ts >= ? AND ts < ? AND rlevel >= 3`, from, now);
  const scoreAt = (t: number) => (one<{ score: number } | undefined>('SELECT score FROM score_days WHERE day <= ? ORDER BY day DESC LIMIT 1', new Date(t).toISOString().slice(0, 10)))?.score ?? null;
  const staleMs = config.agentInterval * 3 * 1000;
  const agents = db.prepare('SELECT hostname, last_seen FROM agents WHERE revoked = 0 ORDER BY hostname').all() as { hostname: string; last_seen: number | null }[];
  const open = db.prepare("SELECT id, title, level, created_at FROM incidents WHERE status IN ('new', 'in_progress') ORDER BY created_at").all() as { id: number; title: string; level: number; created_at: number }[];
  let nis2 = 0; try { nis2 = one<{ n: number }>('SELECT COUNT(*) n FROM nis2_declarations WHERE closed_at IS NULL').n; } catch { /* module NIS2 absent */ }
  return {
    organisation: getSetting('org.name') || 'Mon organisation', from, to: now, console: config.publicUrl || '',
    score: { now: scoreAt(now), before: scoreAt(from) },
    alerts: { total: (lv.c ?? 0) + (lv.h ?? 0) + (lv.m ?? 0) + (lv.l ?? 0), critical: lv.c ?? 0, high: lv.h ?? 0, medium: lv.m ?? 0, low: lv.l ?? 0 },
    incidents: {
      opened: one<{ n: number }>('SELECT COUNT(*) n FROM incidents WHERE created_at >= ? AND created_at < ?', from, now).n,
      resolved: one<{ n: number }>("SELECT COUNT(*) n FROM incidents WHERE resolved_at >= ? AND resolved_at < ? AND status IN ('resolved', 'false_positive')", from, now).n,
      open: open.length, openCritical: open.filter(i => i.level >= 12).length,
      oldest: open.slice(0, 3).map(i => ({ id: i.id, title: i.title, days: Math.floor((now - i.created_at) / DAY) })),
    },
    agents: { total: agents.length, offline: agents.filter(a => a.last_seen == null || now - a.last_seen > staleMs).map(a => a.hostname) },
    topRules: db.prepare("SELECT rule, COUNT(*) n FROM events WHERE ts >= ? AND ts < ? AND rlevel >= 5 AND rule != '' GROUP BY rule ORDER BY n DESC LIMIT 5").all(from, now) as { rule: string; n: number }[],
    topHosts: db.prepare('SELECT host, COUNT(*) n FROM events WHERE ts >= ? AND ts < ? AND rlevel >= 5 GROUP BY host ORDER BY n DESC LIMIT 5').all(from, now) as { host: string; n: number }[],
    nis2: { open: nis2 },
  };
}

const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const md = (s: unknown) => String(s ?? '').replace(/([\\`*_[\]<>|#~])/g, '\\$1');
const d8 = (t: number) => new Date(t).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', timeZone: 'Europe/Paris' });
const trend = (d: Digest) => (d.score.now == null ? null : d.score.before == null ? 0 : d.score.now - d.score.before);

/** Les trois messages essentiels de la semaine, en clair. */
export function headlines(d: Digest): string[] {
  const out: string[] = [];
  const t = trend(d);
  if (d.score.now != null) out.push(`Score de sécurité : ${d.score.now}/100${t ? ` (${t > 0 ? '+' : ''}${t} en 7 jours)` : ''}.`);
  out.push(d.incidents.openCritical ? `${d.incidents.openCritical} incident(s) critique(s) encore ouvert(s) : à traiter en priorité.`
    : d.incidents.open ? `${d.incidents.open} incident(s) ouvert(s), aucun critique.` : 'Aucun incident ouvert.');
  if (d.agents.offline.length) out.push(`${d.agents.offline.length} machine(s) ne remontent plus : ${d.agents.offline.slice(0, 5).join(', ')}${d.agents.offline.length > 5 ? '…' : ''}.`);
  if (d.nis2.open) out.push(`${d.nis2.open} déclaration(s) NIS2 en cours : vérifiez les échéances.`);
  return out;
}

export function digestSubject(d: Digest) {
  const crit = d.incidents.openCritical ? ` · ${d.incidents.openCritical} incident(s) critique(s)` : '';
  return `Sygnx · semaine du ${d8(d.from)} au ${d8(d.to)}${d.score.now != null ? ` · score ${d.score.now}/100` : ''}${crit}`.replace(/[\r\n]+/g, ' ');
}

export function digestHtml(d: Digest): string {
  const sev: [string, number, string][] = [['Critiques', d.alerts.critical, '#b91c1c'], ['Élevées', d.alerts.high, '#c2410c'], ['Moyennes', d.alerts.medium, '#a16207'], ['Faibles', d.alerts.low, '#475569']];
  const t = trend(d);
  const kpi = (label: string, value: string, sub = '') => `<td width="25%" style="padding:6px"><div style="border:1px solid #e2e8f0;border-top:3px solid #2563eb;border-radius:8px;padding:12px 14px">
<div style="font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:#64748b;font-weight:700">${esc(label)}</div>
<div style="font-size:24px;font-weight:800;color:#0f2a5c;margin-top:4px">${esc(value)}</div>${sub ? `<div style="font-size:12px;color:#64748b">${esc(sub)}</div>` : ''}</div></td>`;
  const list = (title: string, rows: string[]) => rows.length ? `<h2 style="font-size:15px;color:#0f2a5c;margin:22px 0 8px">${esc(title)}</h2><table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:13px">${rows.join('')}</table>` : '';
  const row = (a: string, b: string) => `<tr><td style="padding:7px 0;border-bottom:1px solid #e2e8f0">${a}</td><td style="padding:7px 0;border-bottom:1px solid #e2e8f0;text-align:right;color:#475569">${b}</td></tr>`;
  const total = Math.max(1, d.alerts.total);
  return `<!doctype html><html lang="fr"><body style="margin:0;background:#f1f5f9;font-family:Segoe UI,Arial,sans-serif;color:#0f172a">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f1f5f9;padding:24px 0"><tr><td align="center">
<table width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#fff;border-radius:12px;overflow:hidden">
<tr><td style="background:#0f2a5c;padding:22px 28px;color:#fff;border-bottom:4px solid #2563eb">
<div style="font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#bfd5fe;font-weight:800">Rapport hebdomadaire de sécurité</div>
<div style="font-size:20px;font-weight:800;margin-top:4px">${esc(d.organisation)}</div>
<div style="font-size:13px;color:#bfd5fe;margin-top:2px">Du ${esc(d8(d.from))} au ${esc(d8(d.to))}</div></td></tr>
<tr><td style="padding:22px 28px">
<div style="background:#f8fafc;border:1px solid #e2e8f0;border-left:3px solid #2563eb;border-radius:6px;padding:12px 16px;font-size:14px;line-height:1.6">${headlines(d).map(esc).join('<br>')}</div>
<table width="100%" cellpadding="0" cellspacing="0" style="margin:14px -6px 0"><tr>
${kpi('Score', d.score.now == null ? '—' : `${d.score.now}/100`, t ? `${t > 0 ? '+' : ''}${t} en 7 jours` : '')}${kpi('Alertes', String(d.alerts.total), `${d.alerts.critical} critique(s)`)}${kpi('Incidents', String(d.incidents.open), `ouverts · ${d.incidents.opened} nouveau(x), ${d.incidents.resolved} clos`)}${kpi('Machines', `${d.agents.total - d.agents.offline.length}/${d.agents.total}`, 'qui remontent')}
</tr></table>
<h2 style="font-size:15px;color:#0f2a5c;margin:22px 0 8px">Alertes de la semaine par gravité</h2>
<table width="100%" cellpadding="0" cellspacing="0" style="border-radius:4px;overflow:hidden"><tr>${d.alerts.total ? sev.filter(s => s[1]).map(s => `<td style="background:${s[2]};height:10px;width:${((s[1] / total) * 100).toFixed(1)}%"></td>`).join('') : '<td style="background:#e2e8f0;height:10px"></td>'}</tr></table>
<div style="font-size:12px;color:#475569;margin-top:6px">${sev.map(s => `<span style="display:inline-block;width:9px;height:9px;border-radius:2px;background:${s[2]};margin-right:4px"></span>${esc(s[0])} ${s[1]}`).join(' &nbsp; ')}</div>
${list('Incidents ouverts depuis le plus longtemps', d.incidents.oldest.map(i => row(`#${i.id} · ${esc(i.title)}`, `${i.days} j`)))}
${list('Règles les plus déclenchées', d.topRules.map(r => row(`<span style="font-family:Consolas,monospace">${esc(r.rule)}</span>`, String(r.n))))}
${list('Machines les plus concernées', d.topHosts.map(h => row(esc(h.host), String(h.n))))}
${d.console ? `<p style="margin:24px 0 0"><a href="${esc(d.console)}" style="display:inline-block;background:#2563eb;color:#fff;text-decoration:none;font-weight:700;padding:10px 18px;border-radius:8px">Ouvrir la console</a></p>` : ''}
</td></tr>
<tr><td style="padding:14px 28px;border-top:1px solid #e2e8f0;font-size:11.5px;color:#64748b">Envoyé par Sygnx chaque lundi. Pour ne plus le recevoir : Paramètres › Notifications, option « Rapport hebdomadaire » du canal.</td></tr>
</table></td></tr></table></body></html>`;
}

export function digestText(d: Digest): string {
  const t = trend(d);
  return [
    `**Rapport hebdomadaire · ${md(d.organisation)}** (du ${d8(d.from)} au ${d8(d.to)})`, '',
    ...headlines(d).map(h => `• ${md(h)}`), '',
    `Score : ${d.score.now ?? '—'}/100${t ? ` (${t > 0 ? '+' : ''}${t})` : ''} · Alertes : ${d.alerts.total} (${d.alerts.critical} critiques, ${d.alerts.high} élevées) · Incidents : ${d.incidents.opened} nouveaux, ${d.incidents.resolved} clos, ${d.incidents.open} ouverts · Machines : ${d.agents.total - d.agents.offline.length}/${d.agents.total}`,
    ...(d.topRules.length ? ['', `Règles les plus déclenchées : ${d.topRules.map(r => `${md(r.rule)} (${r.n})`).join(', ')}`] : []),
    ...(d.console ? ['', d.console] : []),
  ].join('\n');
}

export const digestJson = (d: Digest) => ({ source: 'sygnx', kind: 'weekly-digest', at: new Date(d.to).toISOString(), from: new Date(d.from).toISOString(), organisation: d.organisation, headlines: headlines(d), score: d.score, alerts: d.alerts, incidents: d.incidents, agents: d.agents, topRules: d.topRules, topHosts: d.topHosts, nis2: d.nis2 });

/** Semaine ISO courante (« 2026-W52 ») et vrai si l'heure d'envoi (lundi 8 h, heure de Paris) est passée. */
export function weekKey(now = Date.now()): { key: string; due: boolean } {
  const parts = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Paris', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', weekday: 'short', hourCycle: 'h23' }).formatToParts(new Date(now)).map(p => [p.type, p.value]));
  const local = Date.UTC(+parts.year, +parts.month - 1, +parts.day);
  const dow = (new Date(local).getUTCDay() + 6) % 7; // lundi = 0
  const thursday = new Date(local + (3 - dow) * DAY);
  const y = thursday.getUTCFullYear();
  const week = 1 + Math.floor((thursday.getTime() - Date.UTC(y, 0, 1)) / DAY / 7); // semaine ISO = celle de son jeudi
  return { key: `${y}-W${String(week).padStart(2, '0')}`, due: dow > 0 || +parts.hour >= 8 };
}
