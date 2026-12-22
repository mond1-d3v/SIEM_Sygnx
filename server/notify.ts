// Canaux d'alerte réels : e-mail (SMTP), Slack, Microsoft Teams, Mattermost, Discord et webhook générique signé (HMAC-SHA256).
// Messages personnalisables par type de canal (Paramètres › Notifications) : HTML pour l'e-mail, Markdown pour les messageries.
// Les adresses de webhook et les accès SMTP sont des secrets : chiffrés en base (seal), jamais renvoyés à la console.
// Protection SSRF des webhooks : HTTPS obligatoire, le nom doit résoudre vers des adresses publiques, aucune redirection suivie.
import { promises as dns } from 'node:dns';
import { isIP } from 'node:net';
import { createHmac, randomBytes } from 'node:crypto';
import { db, getSetting, setSetting } from './db.ts';
import { config } from './config.ts';
import { HttpError, readJson, route, send as sendHttp, str, type Ctx } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { seal, unseal, allow, sha256 } from './security.ts';
import { sevOfLevel } from './rules.ts';
import { dedupMinutes } from './settings.ts';
import { sendMail, EMAIL_RE, type SmtpConfig } from './smtp.ts';
import { buildDigest, digestHtml, digestJson, digestSubject, digestText, weekKey } from './digest.ts';

db.exec(`CREATE TABLE IF NOT EXISTS notify_channels (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL, secret TEXT,
  min_level INTEGER NOT NULL DEFAULT 10, enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  last_ok INTEGER, last_error TEXT
)`);
try { db.exec('ALTER TABLE notify_channels ADD COLUMN digest INTEGER NOT NULL DEFAULT 0'); } catch { /* colonne déjà présente */ }

const TYPES = ['email', 'slack', 'teams', 'mattermost', 'discord', 'webhook'] as const;
type Type = typeof TYPES[number];
const HOSTS: Partial<Record<Type, RegExp>> = { slack: /(^|\.)slack\.com$/, discord: /(^|\.)(discord\.com|discordapp\.com)$/ };

function isPublicIp(ip: string) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return !(a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224);
  }
  const l = ip.toLowerCase();
  return !(l === '::1' || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80') || l === '::' || l.startsWith('::ffff:'));
}
async function checkUrl(type: Type, raw: string): Promise<URL> {
  let u: URL; try { u = new URL(raw); } catch { throw new HttpError(400, 'url_invalide'); }
  if (u.protocol !== 'https:' || u.username || u.password) throw new HttpError(400, 'url_invalide');
  const re = HOSTS[type]; if (re && !re.test(u.hostname)) throw new HttpError(400, 'url_invalide', `Adresse inattendue pour ${type}`);
  const ips = [...(await dns.resolve4(u.hostname).catch(() => [] as string[])), ...(await dns.resolve6(u.hostname).catch(() => [] as string[]))];
  if (!ips.length || !ips.every(isPublicIp)) throw new HttpError(400, 'url_invalide', 'Le webhook doit pointer vers une adresse publique');
  return u;
}

// ---------------------------------------------------------------- Modèles de messages
// Syntaxe (identique pour tous les canaux) : {{variable}}, et des sections {{#alertes}} … {{/alertes}} répétées pour chaque alerte.
export interface Alert { niveau: number; severite: string; couleur: string; machine: string; source: string; message: string; heure: string; regle: string; mitre: string }
export interface Data { titre: string; organisation: string; nombre: number; niveau_max: number; severite: string; couleur: string; date: string; console: string; plus: number; alertes: Alert[]; test: boolean }

const SEV_FR: Record<string, string> = { critical: 'Critique', high: 'Élevée', medium: 'Moyenne', low: 'Faible' };
const SEV_COLOR: Record<string, string> = { critical: '#b91c1c', high: '#c2410c', medium: '#a16207', low: '#2563eb' };

export const FORMATS: Record<Type, { language: string; subject: boolean; max: number; note: string }> = {
  email: { language: 'HTML', subject: true, max: 64 * 1024, note: 'HTML complet avec styles en ligne (attribut style="…" ou balise <style>). Les scripts, formulaires, iframes et liens javascript: sont refusés. Un texte brut est généré automatiquement pour les messageries qui n\'affichent pas le HTML.' },
  slack: { language: 'Slack mrkdwn', subject: false, max: 3500, note: '*gras*, _italique_, `code`, > citation, <https://lien|texte>. Pas de HTML.' },
  teams: { language: 'Markdown (Adaptive Card)', subject: false, max: 3500, note: '**gras**, _italique_, listes « - », liens [texte](https://…). Chaque ligne devient un bloc de texte de la carte ; la première ligne sert de titre.' },
  mattermost: { language: 'Markdown', subject: false, max: 3500, note: '**gras**, _italique_, `code`, ### titres, listes, tableaux Markdown, liens [texte](https://…).' },
  discord: { language: 'Markdown Discord', subject: false, max: 1900, note: '**gras**, *italique*, `code`, > citation, listes. 2 000 caractères au maximum par message.' },
  webhook: { language: 'JSON (format fixe)', subject: false, max: 0, note: 'Corps JSON stable, non modifiable : { source, at, title, level, severity, lines, alerts[] }, signé par HMAC-SHA256 (en-têtes X-Sygnx-Timestamp et X-Sygnx-Signature).' },
};

const DEFAULTS: Record<Exclude<Type, 'webhook'>, { subject?: string; body: string }> = {
  email: {
    subject: '[Sygnx] {{titre}} — {{organisation}}',
    body: `<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{titre}}</title></head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:Segoe UI,Arial,sans-serif;color:#0f172a">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1f5f9;padding:24px 0"><tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden">
  <tr><td style="background:#0f172a;padding:18px 28px;color:#ffffff">
    <div style="font-size:12px;letter-spacing:.08em;text-transform:uppercase;opacity:.75">{{organisation}} · Centre de supervision Sygnx</div>
    <div style="font-size:20px;font-weight:700;margin-top:4px">{{titre}}</div>
  </td></tr>
  <tr><td style="padding:22px 28px 8px">
    <table role="presentation" cellpadding="0" cellspacing="0"><tr>
      <td style="background:{{couleur}};color:#ffffff;border-radius:6px;padding:6px 12px;font-weight:700;font-size:13px">Sévérité {{severite}}</td>
      <td style="padding-left:14px;font-size:13px;color:#475569">{{nombre}} alerte(s) · niveau maximal {{niveau_max}}/15 · {{date}}</td>
    </tr></table>
  </td></tr>
  <tr><td style="padding:8px 28px 4px">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:13px">
      <tr style="background:#f8fafc;color:#475569;text-align:left"><th style="padding:8px;border-bottom:1px solid #e2e8f0">Niveau</th><th style="padding:8px;border-bottom:1px solid #e2e8f0">Machine</th><th style="padding:8px;border-bottom:1px solid #e2e8f0">Événement</th><th style="padding:8px;border-bottom:1px solid #e2e8f0">Heure</th></tr>
      {{#alertes}}<tr>
        <td style="padding:8px;border-bottom:1px solid #f1f5f9"><span style="display:inline-block;min-width:22px;text-align:center;background:{{couleur}};color:#fff;border-radius:4px;padding:2px 6px;font-weight:700">{{niveau}}</span></td>
        <td style="padding:8px;border-bottom:1px solid #f1f5f9;font-weight:600">{{machine}}</td>
        <td style="padding:8px;border-bottom:1px solid #f1f5f9">{{message}}<div style="color:#64748b;font-size:12px">{{source}} · règle {{regle}} {{mitre}}</div></td>
        <td style="padding:8px;border-bottom:1px solid #f1f5f9;white-space:nowrap;color:#475569">{{heure}}</td>
      </tr>{{/alertes}}
    </table>
    {{#plus}}<p style="font-size:13px;color:#475569">… et {{plus}} autre(s) alerte(s) à consulter dans la console.</p>{{/plus}}
  </td></tr>
  <tr><td style="padding:16px 28px 24px"><a href="{{console}}" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-weight:600;padding:10px 18px;border-radius:6px">Ouvrir la console Sygnx</a></td></tr>
  <tr><td style="padding:14px 28px;background:#f8fafc;border-top:1px solid #e2e8f0;font-size:11.5px;color:#64748b">Message automatique envoyé par Sygnx pour {{organisation}}. Ne répondez pas à ce message. Pour modifier les destinataires ou le seuil d'alerte : Paramètres › Notifications.</td></tr>
</table></td></tr></table></body></html>`,
  },
  slack: { body: '*{{titre}}* — {{organisation}}\nSévérité *{{severite}}* · {{nombre}} alerte(s) · {{date}}\n{{#alertes}}• [niv. {{niveau}}] *{{machine}}* · {{source}} : {{message}}\n{{/alertes}}{{#plus}}… et {{plus}} autre(s) alerte(s).\n{{/plus}}<{{console}}|Ouvrir la console>' },
  teams: { body: '**{{titre}}** — {{organisation}}\nSévérité **{{severite}}** · {{nombre}} alerte(s) · {{date}}\n{{#alertes}}- [niv. {{niveau}}] **{{machine}}** · {{source}} : {{message}}\n{{/alertes}}{{#plus}}… et {{plus}} autre(s) alerte(s).\n{{/plus}}[Ouvrir la console]({{console}})' },
  mattermost: { body: '#### {{titre}} — {{organisation}}\nSévérité **{{severite}}** · {{nombre}} alerte(s) · {{date}}\n{{#alertes}}- [niv. {{niveau}}] **{{machine}}** · {{source}} : {{message}}\n{{/alertes}}{{#plus}}… et {{plus}} autre(s) alerte(s).\n{{/plus}}[Ouvrir la console]({{console}})' },
  discord: { body: '**{{titre}}** — {{organisation}}\nSévérité **{{severite}}** · {{nombre}} alerte(s) · {{date}}\n{{#alertes}}• [niv. {{niveau}}] **{{machine}}** · {{source}} : {{message}}\n{{/alertes}}{{#plus}}… et {{plus}} autre(s) alerte(s).\n{{/plus}}<{{console}}>' },
};
export const VARIABLES: [string, string][] = [
  ['titre', 'Titre du message (ex. « 3 nouvelle(s) alerte(s) »)'], ['organisation', 'Nom de votre organisation'], ['nombre', 'Nombre d\'alertes'],
  ['niveau_max', 'Niveau le plus élevé (0 à 15)'], ['severite', 'Sévérité la plus haute : Critique, Élevée, Moyenne, Faible'], ['couleur', 'Couleur associée à la sévérité (#b91c1c…)'],
  ['date', 'Date et heure d\'envoi'], ['console', 'Adresse de la console'], ['plus', 'Alertes non détaillées (au-delà des 10 premières)'],
  ['#alertes … /alertes', 'Bloc répété pour chaque alerte : {{niveau}}, {{severite}}, {{couleur}}, {{machine}}, {{source}}, {{message}}, {{heure}}, {{regle}}, {{mitre}}'],
];

type Tpl = { subject?: string; body: string };
const getTpl = (t: Exclude<Type, 'webhook'>): Tpl & { custom: boolean; updatedBy?: string; updatedAt?: number } => {
  try { const v = JSON.parse(getSetting('notify.tpl.' + t) ?? 'null') as (Tpl & { by: string; at: number }) | null; if (v?.body) return { subject: v.subject, body: v.body, custom: true, updatedBy: v.by, updatedAt: v.at }; } catch { /* modèle par défaut */ }
  return { ...DEFAULTS[t], custom: false };
};

const escHtml = (s: string) => s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
const escMd = (s: string) => s.replace(/[*_`~|<>[\]]/g, m => '\\' + m);
const escNone = (s: string) => s;

export function render(tpl: string, d: Data, esc: (s: string) => string): string {
  const vars: Record<string, unknown> = { ...d };
  const sub = (t: string, v: Record<string, unknown>) => t.replace(/\{\{\s*([a-z_]+)\s*\}\}/g, (m, k: string) => (k in v && typeof v[k] !== 'object' ? esc(String(v[k])) : m));
  const out = tpl.replace(/\{\{#([a-z_]+)\}\}([\s\S]*?)\{\{\/\1\}\}/g, (_, k: string, inner: string) => {
    const v = vars[k];
    if (Array.isArray(v)) return v.map(x => sub(inner, { ...vars, ...(x as object) })).join('');
    return v && v !== '0' ? sub(inner, vars) : '';
  });
  return sub(out, vars);
}
const FORBIDDEN_HTML = /<\s*(script|iframe|object|embed|form|input|button|frame|frameset|applet|base|meta\s+http-equiv)\b|\bon[a-z]+\s*=|javascript\s*:|vbscript\s*:|data\s*:\s*text\/html/i;
function validateTpl(t: Exclude<Type, 'webhook'>, subject: unknown, body: unknown): Tpl {
  const f = FORMATS[t];
  if (typeof body !== 'string' || !body.trim() || body.length > f.max) throw new HttpError(400, 'modele_invalide', `Corps vide ou trop long (${f.max} caractères au maximum).`);
  if (t === 'email') {
    if (FORBIDDEN_HTML.test(body)) throw new HttpError(400, 'html_interdit');
    if (typeof subject !== 'string' || !subject.trim() || subject.length > 300 || /[\r\n]/.test(subject)) throw new HttpError(400, 'modele_invalide', 'Objet vide, trop long ou sur plusieurs lignes.');
    return { subject: subject.trim(), body };
  }
  return { body };
}
const htmlToText = (html: string) => html.replace(/<(style|head)[\s\S]*?<\/\1>/gi, '').replace(/<br\s*\/?>|<\/(p|div|tr|h\d|li)>/gi, '\n').replace(/<\/t[dh]>/gi, '  ').replace(/<[^>]+>/g, '')
  .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/[ \t]+/g, ' ').replace(/\n\s*\n\s*/g, '\n\n').trim();

function sampleData(): Data {
  const now = Date.now();
  const a = (niveau: number, machine: string, source: string, message: string, regle: string, mitre: string, ago: number): Alert => {
    const sev = sevOfLevel(niveau);
    return { niveau, severite: SEV_FR[sev], couleur: SEV_COLOR[sev], machine, source, message, heure: new Date(now - ago).toLocaleTimeString('fr-FR', { timeZone: 'Europe/Paris' }), regle, mitre: mitre ? `· MITRE ${mitre}` : '' };
  };
  return buildData([a(14, 'srv-dc01', 'windows-security', 'Journal de sécurité effacé (événement 1102)', 'SX-60201', 'T1070', 120_000), a(12, 'srv-dc01', 'windows-security', 'Ajout au groupe « Admins du domaine »', 'SX-60154', 'T1098', 300_000), a(10, 'fw-edge-01', 'fortigate', 'Service installé sur un serveur', 'SX-60301', 'T1543', 600_000)], 0, true);
}
function buildData(alertes: Alert[], plus: number, test = false): Data {
  const max = Math.max(0, ...alertes.map(x => x.niveau)); const sev = sevOfLevel(max);
  const org = getSetting('org.name') || 'Mon organisation';
  return {
    titre: test ? 'Message de test — aperçu de vos alertes' : `${alertes.length + plus} nouvelle(s) alerte(s)`, organisation: org, nombre: alertes.length + plus, niveau_max: max,
    severite: SEV_FR[sev], couleur: SEV_COLOR[sev], date: new Date().toLocaleString('fr-FR', { timeZone: 'Europe/Paris' }),
    console: config.publicUrl || 'https://sygnx.votre-domaine.fr', plus, alertes, test,
  };
}

interface Rendered { subject?: string; text: string; html?: string }
export function renderFor(type: Type, d: Data, tpl?: Tpl): Rendered {
  if (type === 'webhook') return { text: JSON.stringify(webhookBody(d), null, 2) };
  const t = tpl ?? getTpl(type);
  if (type === 'email') { const html = render(t.body, d, escHtml); return { subject: render(t.subject ?? DEFAULTS.email.subject!, d, escNone).replace(/[\r\n]+/g, ' '), html, text: htmlToText(html) }; }
  return { text: render(t.body, d, escMd).slice(0, FORMATS[type].max) };
}
const webhookBody = (d: Data) => ({ source: 'sygnx', at: new Date().toISOString(), title: d.titre, organisation: d.organisation, level: d.niveau_max, severity: sevOfLevel(d.niveau_max), test: d.test,
  lines: d.alertes.map(a => `[niv. ${a.niveau}] ${a.machine} · ${a.source} : ${a.message}`), alerts: d.alertes.map(a => ({ level: a.niveau, host: a.machine, source: a.source, message: a.message, rule: a.regle })) });

function payload(type: Type, r: Rendered) {
  if (type === 'slack' || type === 'mattermost') return { text: r.text };
  if (type === 'discord') return { content: r.text.slice(0, 1900) };
  if (type === 'teams') {
    const [first, ...rest] = r.text.split('\n').filter(l => l.trim());
    return { type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: { $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body: [{ type: 'TextBlock', text: first ?? '', weight: 'Bolder', size: 'Medium', wrap: true }, ...rest.map(l => ({ type: 'TextBlock', text: l, wrap: true, spacing: 'Small' }))] } }] };
  }
  return JSON.parse(r.text) as object;
}

// ---------------------------------------------------------------- Envoi
interface Row { id: string; type: string; name: string; url: string; host: string; secret: string | null; min_level: number; enabled: number; digest: number; created_by: string; created_at: number; last_ok: number | null; last_error: string | null }
const heloHost = () => { try { return config.publicUrl ? new URL(config.publicUrl).hostname : 'sygnx.local'; } catch { return 'sygnx.local'; } };

async function deliver(row: Pick<Row, 'id' | 'type' | 'url' | 'secret'>, d: Data, persist = true) {
  return transport(row, renderFor(row.type as Type, d), persist);
}
/** Envoie un message déjà rendu (alerte ou rapport) sur un canal : e-mail, messagerie ou webhook signé. */
async function transport(row: Pick<Row, 'id' | 'type' | 'url' | 'secret'>, r: Rendered, persist = true) {
  const type = row.type as Type;
  try {
    if (type === 'email') {
      const cfg = JSON.parse(unseal(row.url)) as SmtpConfig;
      await sendMail(cfg, { subject: r.subject!, html: r.html!, text: r.text }, heloHost());
    } else {
      const url = await checkUrl(type, unseal(row.url));
      const body = JSON.stringify(payload(type, r)); const at = Date.now();
      const headers: Record<string, string> = { 'content-type': 'application/json', 'user-agent': 'Sygnx-Notify/1.0' };
      if (type === 'webhook' && row.secret) { headers['x-sygnx-timestamp'] = String(at); headers['x-sygnx-signature'] = 'sha256=' + createHmac('sha256', unseal(row.secret)).update(`${at}.${body}`).digest('hex'); }
      const res = await fetch(url, { method: 'POST', body, headers, redirect: 'error', signal: AbortSignal.timeout(10_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
    }
    if (persist) db.prepare('UPDATE notify_channels SET last_ok = ?, last_error = NULL WHERE id = ?').run(Date.now(), row.id);
  } catch (e) {
    const msg = (e as Error).message.slice(0, 200);
    if (persist) db.prepare('UPDATE notify_channels SET last_error = ? WHERE id = ?').run(msg, row.id);
    throw new HttpError(502, 'envoi_refuse', `Envoi refusé : ${msg}`);
  }
}

function smtpFrom(b: Record<string, unknown>): SmtpConfig {
  const host = str(b.smtpHost, 'smtpHost', 3, 253);
  if (!/^[A-Za-z0-9.-]+$/.test(host) && !isIP(host)) throw new HttpError(400, 'champ_invalide', 'smtpHost');
  const port = Number(b.smtpPort); if (!Number.isInteger(port) || port < 1 || port > 65535) throw new HttpError(400, 'champ_invalide', 'smtpPort');
  const security = b.security === 'tls' || b.security === 'starttls' || b.security === 'none' ? b.security : 'starttls';
  const user = typeof b.smtpUser === 'string' && b.smtpUser.trim() ? b.smtpUser.trim().slice(0, 200) : undefined;
  const pass = typeof b.smtpPass === 'string' ? b.smtpPass.slice(0, 500) : undefined;
  if (user && security === 'none') throw new HttpError(400, 'auth_sans_tls');
  const from = str(b.from, 'from', 6, 254); if (!EMAIL_RE.test(from)) throw new HttpError(400, 'champ_invalide', 'from');
  const to = String(b.to ?? '').split(/[\s,;]+/).filter(Boolean);
  if (!to.length || to.length > 20 || !to.every(t => EMAIL_RE.test(t))) throw new HttpError(400, 'champ_invalide', 'to');
  const fromName = typeof b.fromName === 'string' ? b.fromName.trim().replace(/[\r\n"]/g, '').slice(0, 80) : undefined;
  return { host, port, security, user, pass, from, fromName: fromName || 'Sygnx', to };
}

const out = (r: Row) => {
  let extra: Record<string, unknown> = {};
  if (r.type === 'email') { try { const c = JSON.parse(unseal(r.url)) as SmtpConfig; extra = { smtp: { host: c.host, port: c.port, security: c.security, user: c.user ?? null, from: c.from, fromName: c.fromName, to: c.to } }; } catch { /* config illisible */ } }
  return { id: r.id, type: r.type, name: r.name, host: r.host, minLevel: r.min_level, enabled: !!r.enabled, digest: !!r.digest, createdBy: r.created_by, createdAt: r.created_at, lastOk: r.last_ok, lastError: r.last_error, ...extra };
};

// Aperçus HTML servis dans une iframe isolée (CSP « sandbox » : aucun script, aucun accès à la console).
const previews = new Map<string, { html: string; owner: string; exp: number }>();

export function registerNotifyRoutes() {
  route('GET', '/api/notify/channels', c => { requireUser(c); return (db.prepare('SELECT * FROM notify_channels ORDER BY created_at').all() as unknown as Row[]).map(out); });

  route('POST', '/api/notify/channels', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 8192);
    const type = String(b.type) as Type;
    if (!TYPES.includes(type)) throw new HttpError(400, 'champ_invalide', 'type');
    const name = str(b.name, 'name', 1, 80);
    const minLevel = Math.min(15, Math.max(3, Number(b.minLevel) || 10));
    if ((db.prepare('SELECT COUNT(*) AS n FROM notify_channels').get() as { n: number }).n >= 20) throw new HttpError(400, 'trop_de_cibles');
    if (!allow('notify:' + s.user.login, 20, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    let sealed: string, host: string;
    if (type === 'email') { const cfg = smtpFrom(b); sealed = seal(JSON.stringify(cfg)); host = `${cfg.host}:${cfg.port}`; }
    else { const url = await checkUrl(type, str(b.url, 'url', 10, 1000)); sealed = seal(url.toString()); host = url.hostname; }
    const secret = type === 'webhook' ? randomBytes(24).toString('base64url') : null;
    const row = { id: randomBytes(6).toString('hex'), type, url: sealed, secret: secret ? seal(secret) : null };
    // Test réel avant enregistrement : le canal n'est ajouté que s'il accepte le message.
    try { await deliver(row, sampleData(), false); } catch (e) {
      audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Canal d'alerte ${type} refusé au test : ${name}`, target: host, changes: [(e as Error).message], result: 'failed' });
      throw e;
    }
    db.prepare('INSERT INTO notify_channels (id, type, name, url, host, secret, min_level, created_by, created_at, last_ok) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(row.id, type, name, row.url, host, row.secret, minLevel, s.user.login, Date.now(), Date.now());
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Canal d'alerte ${type} connecté : ${name}`, target: host, changes: [`Niveau minimal : ${minLevel}`], result: 'success' });
    return { ...out(db.prepare('SELECT * FROM notify_channels WHERE id = ?').get(row.id) as unknown as Row), secret };
  });

  route('POST', '/api/notify/channels/:id/test', async c => {
    const s = requireUser(c, 'admin');
    const r = db.prepare('SELECT * FROM notify_channels WHERE id = ?').get(c.params.id) as unknown as Row | undefined;
    if (!r) throw new HttpError(404, 'introuvable');
    if (!allow('notify:' + s.user.login, 20, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    try { await deliver(r, sampleData()); } catch (e) { audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Test du canal d'alerte ${r.name} : échec`, target: r.host, changes: [(e as Error).message], result: 'failed' }); throw e; }
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Test du canal d'alerte ${r.name}`, target: r.host, result: 'success' });
    return out(db.prepare('SELECT * FROM notify_channels WHERE id = ?').get(r.id) as unknown as Row);
  });

  route('POST', '/api/notify/channels/:id/update', async c => {
    const s = requireUser(c, 'admin');
    const r = db.prepare('SELECT * FROM notify_channels WHERE id = ?').get(c.params.id) as unknown as Row | undefined;
    if (!r) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 1024);
    const minLevel = b.minLevel === undefined ? r.min_level : Math.min(15, Math.max(3, Number(b.minLevel) || r.min_level));
    const enabled = b.enabled === undefined ? r.enabled : b.enabled ? 1 : 0;
    const digest = b.digest === undefined ? r.digest : b.digest === true ? 1 : 0;
    db.prepare('UPDATE notify_channels SET min_level = ?, enabled = ?, digest = ? WHERE id = ?').run(minLevel, enabled, digest, r.id);
    const changes = [...(minLevel !== r.min_level ? [`Niveau minimal : ${r.min_level} → ${minLevel}`] : []), ...(enabled !== r.enabled ? [`État : ${r.enabled ? 'actif' : 'suspendu'} → ${enabled ? 'actif' : 'suspendu'}`] : []),
      ...(digest !== r.digest ? [`Rapport hebdomadaire : ${digest ? 'activé' : 'désactivé'}`] : [])];
    if (changes.length) audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Canal d'alerte modifié : ${r.name}`, target: r.host, changes, result: 'success' });
    return out(db.prepare('SELECT * FROM notify_channels WHERE id = ?').get(r.id) as unknown as Row);
  });

  route('POST', '/api/notify/channels/:id/delete', c => {
    const s = requireUser(c, 'admin');
    const r = db.prepare('SELECT name, host FROM notify_channels WHERE id = ?').get(c.params.id) as { name: string; host: string } | undefined;
    if (!r) throw new HttpError(404, 'introuvable');
    db.prepare('DELETE FROM notify_channels WHERE id = ?').run(c.params.id);
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Canal d'alerte supprimé : ${r.name}`, target: r.host, result: 'success' });
    return { ok: true };
  });

  // Modèles de messages
  route('GET', '/api/notify/templates', c => {
    requireUser(c);
    const list = (Object.keys(FORMATS) as Type[]).map(t => ({ type: t, ...FORMATS[t], ...(t === 'webhook' ? { body: '', custom: false } : getTpl(t)), defaultSubject: t === 'email' ? DEFAULTS.email.subject : undefined }));
    return { templates: list, variables: VARIABLES };
  });
  route('POST', '/api/notify/templates/:type', async c => {
    const s = requireUser(c, 'admin');
    const t = c.params.type as Type;
    if (!TYPES.includes(t) || t === 'webhook') throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 80 * 1024);
    const before = getTpl(t);
    const tpl = validateTpl(t, b.subject, b.body);
    setSetting('notify.tpl.' + t, JSON.stringify({ ...tpl, by: s.user.login, at: Date.now() }));
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Modèle de notification modifié : ${t}`, target: t,
      changes: [...(tpl.subject !== undefined && tpl.subject !== before.subject ? [`Objet : ${before.subject ?? '—'} → ${tpl.subject}`] : []), `Corps : ${before.body.length} → ${tpl.body.length} caractères (empreinte ${sha256(tpl.body).slice(0, 12)})`], result: 'success' });
    return { ok: true, ...getTpl(t) };
  });
  route('POST', '/api/notify/templates/:type/reset', c => {
    const s = requireUser(c, 'admin');
    const t = c.params.type as Type;
    if (!TYPES.includes(t) || t === 'webhook') throw new HttpError(404, 'introuvable');
    db.prepare('DELETE FROM settings WHERE k = ?').run('notify.tpl.' + t);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Modèle de notification rétabli par défaut : ${t}`, target: t, result: 'success' });
    return { ok: true, ...getTpl(t) };
  });
  route('POST', '/api/notify/preview', async c => {
    const s = requireUser(c);
    const b = await readJson(c, 80 * 1024);
    const t = String(b.type) as Type;
    if (!TYPES.includes(t)) throw new HttpError(400, 'champ_invalide', 'type');
    const r = t === 'webhook' ? renderFor(t, sampleData()) : renderFor(t, sampleData(), validateTpl(t, t === 'email' ? b.subject : undefined, b.body));
    if (!r.html) return { text: r.text };
    const now = Date.now();
    for (const [k, v] of previews) if (v.exp < now) previews.delete(k);
    if (previews.size > 200) previews.clear();
    const id = randomBytes(16).toString('hex');
    previews.set(id, { html: r.html, owner: s.user.login, exp: now + 10 * 60_000 });
    return { subject: r.subject, text: r.text, previewId: id };
  });
  // Rapport hebdomadaire : aperçu (même iframe isolée que les modèles) et envoi immédiat aux canaux abonnés.
  route('POST', '/api/notify/digest/preview', c => {
    const s = requireUser(c, 'admin');
    const id = randomBytes(12).toString('hex');
    for (const [k, p] of previews) if (p.exp < Date.now()) previews.delete(k);
    const d = buildDigest();
    previews.set(id, { html: digestHtml(d), owner: s.user.login, exp: Date.now() + 10 * 60_000 });
    return { id, subject: digestSubject(d), text: digestText(d) };
  });
  route('POST', '/api/notify/digest/send', async c => {
    const s = requireUser(c, 'admin');
    if (!allow(`digest-send:${s.user.login}`, 3, 10 * 60_000)) throw new HttpError(429, 'trop_de_requetes');
    const r = await sendDigest();
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: 'Rapport hebdomadaire envoyé à la demande', changes: [`${r.sent} canal(aux) servi(s), ${r.failed} en échec`], result: r.failed && !r.sent ? 'failed' : 'success' });
    if (!r.sent && !r.failed) throw new HttpError(409, 'aucun_canal_rapport');
    return r;
  });

  route('GET', '/api/notify/preview/:id', (c: Ctx) => {
    const s = requireUser(c);
    const p = previews.get(c.params.id);
    if (!p || p.owner !== s.user.login || p.exp < Date.now()) throw new HttpError(404, 'introuvable');
    sendHttp(c.res, 200, p.html, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data: https:; font-src data: https:; frame-ancestors 'self'",
      'X-Frame-Options': 'SAMEORIGIN', 'Cross-Origin-Resource-Policy': 'same-origin', 'Cross-Origin-Embedder-Policy': 'credentialless',
    });
  });
}

const sentAt = new Map<string, number>();
/** Toutes les 30 s : envoie les nouvelles alertes (niveau ≥ seuil de chaque canal), regroupées en un message. */
async function dispatch() {
  const chans = db.prepare('SELECT * FROM notify_channels WHERE enabled = 1').all() as unknown as Row[];
  const lastId = Number(getSetting('notify.lastEvent') ?? -1);
  const max = (db.prepare('SELECT MAX(id) AS m FROM events').get() as { m: number | null }).m ?? 0;
  if (lastId < 0 || !chans.length) { setSetting('notify.lastEvent', String(max)); return; } // pas d'historique envoyé au premier démarrage
  if (max <= lastId) return;
  const minAll = Math.min(...chans.map(c => c.min_level));
  const evs = db.prepare('SELECT host, ts, source, msg, rule, rlevel, mitre FROM events WHERE id > ? AND id <= ? AND rlevel >= ? ORDER BY rlevel DESC, ts DESC LIMIT 200').all(lastId, max, minAll) as { host: string; ts: number; source: string; msg: string; rule: string; rlevel: number; mitre: string | null }[];
  setSetting('notify.lastEvent', String(max));
  // Déduplication (Paramètres › Règles & alertes) : une même règle sur une même machine n'est notifiée qu'une fois par fenêtre.
  const win = dedupMinutes() * 60_000, now = Date.now();
  for (const [k, t] of sentAt) if (now - t > Math.max(win, 60_000)) sentAt.delete(k);
  const fresh = win ? evs.filter(e => { const k = `${e.rule}|${e.host}`; const t = sentAt.get(k); if (t && now - t < win) return false; sentAt.set(k, now); return true; }) : evs;
  for (const ch of chans) {
    const mine = fresh.filter(e => e.rlevel >= ch.min_level);
    if (!mine.length) continue;
    const alertes: Alert[] = mine.slice(0, 10).map(e => { const sev = sevOfLevel(e.rlevel); return { niveau: e.rlevel, severite: SEV_FR[sev], couleur: SEV_COLOR[sev], machine: e.host, source: e.source, message: e.msg.slice(0, 300), heure: new Date(e.ts).toLocaleString('fr-FR', { timeZone: 'Europe/Paris' }), regle: e.rule, mitre: e.mitre ? `· MITRE ${e.mitre}` : '' }; });
    await deliver(ch, buildData(alertes, Math.max(0, mine.length - 10))).catch(() => undefined);
  }
}
/** Message de service (ex. échéance NIS2) envoyé à tous les canaux actifs, quel que soit leur seuil d'alerte. */
export async function notifyNotice(titre: string, message: string) {
  const chans = db.prepare('SELECT * FROM notify_channels WHERE enabled = 1').all() as unknown as Row[];
  if (!chans.length) return;
  const a: Alert = { niveau: 15, severite: SEV_FR.critical, couleur: SEV_COLOR.critical, machine: 'Sygnx', source: 'nis2', message: message.slice(0, 300), heure: new Date().toLocaleString('fr-FR', { timeZone: 'Europe/Paris' }), regle: 'NIS2-ART23', mitre: '' };
  const d = { ...buildData([a], 0), titre: titre.slice(0, 200) };
  for (const ch of chans) await deliver(ch, d).catch(() => undefined);
}
/** Rapport hebdomadaire à tous les canaux actifs qui l'ont demandé. */
export async function sendDigest(now = Date.now()) {
  const chans = db.prepare('SELECT * FROM notify_channels WHERE enabled = 1 AND digest = 1').all() as unknown as Row[];
  const d = buildDigest(now);
  let sent = 0, failed = 0;
  for (const ch of chans) {
    const type = ch.type as Type;
    const r: Rendered = type === 'email' ? { subject: digestSubject(d), html: digestHtml(d), text: digestText(d) }
      : type === 'webhook' ? { text: JSON.stringify(digestJson(d)) } : { text: digestText(d).slice(0, FORMATS[type].max) };
    try { await transport(ch, r); sent++; } catch { failed++; }
  }
  return { sent, failed };
}
/** Le lundi à partir de 8 h (heure de Paris), une fois par semaine ; rattrapé si le serveur était arrêté. */
async function weekly() {
  const w = weekKey();
  if (!w.due || getSetting('digest.lastWeek') === w.key) return;
  setSetting('digest.lastWeek', w.key);
  const r = await sendDigest();
  if (r.sent || r.failed) audit({ login: 'sygnx', category: 'integration', action: 'Rapport hebdomadaire envoyé', changes: [`Semaine ${w.key} : ${r.sent} canal(aux) servi(s), ${r.failed} en échec`], result: r.failed && !r.sent ? 'failed' : 'success' });
}
export function startNotify() {
  setInterval(() => void dispatch().catch(() => undefined), 30_000).unref();
  // Premier démarrage : la semaine en cours est considérée comme servie (pas d'envoi surprise à l'installation).
  if (!getSetting('digest.lastWeek')) setSetting('digest.lastWeek', weekKey().key);
  setInterval(() => void weekly().catch(() => undefined), 10 * 60_000).unref();
}
