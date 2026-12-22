// Pseudonymisation RGPD des événements anciens : noms de compte, adresses e-mail et (en option) adresses IP sont
// remplacés par un pseudonyme stable « p:xxxxxxxxxxxx » (HMAC-SHA256 avec une clé propre à l'installation, chiffrée
// au repos). Le même compte donne toujours le même pseudonyme : la corrélation reste possible, pas l'identification,
// sauf par la recherche tracée d'une personne (droit d'accès, enquête). Jamais pendant un gel légal, jamais sur les
// alertes d'un incident ouvert, et jamais sur un jour dont le scellé ne se vérifie plus (l'anomalie est signalée).
import { createHmac, randomBytes } from 'node:crypto';
import { db, getSetting, setSetting } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { allow, seal, unseal } from './security.ts';
import { audit } from './audit.ts';
import { requireUser } from './auth.ts';
import { current } from './settings.ts';
import { checkDay, markStale, runSeal } from './seal.ts';

try { db.exec('ALTER TABLE events ADD COLUMN pseudo INTEGER NOT NULL DEFAULT 0'); } catch { /* colonne déjà présente */ }
// L'index plein texte suit les modifications (les déclencheurs existants couvrent insertion et suppression).
db.exec(`CREATE TRIGGER IF NOT EXISTS events_fts_au AFTER UPDATE OF msg, fields ON events BEGIN
  INSERT INTO events_fts (events_fts, rowid, msg, host, source, fields, rule) VALUES ('delete', old.id, old.msg, old.host, old.source, old.fields, old.rule);
  INSERT INTO events_fts (rowid, msg, host, source, fields, rule) VALUES (new.id, new.msg, new.host, new.source, new.fields, new.rule);
END;`);

const DAY = 86_400_000;
// Événements rattachés à un incident encore ouvert : laissés intacts jusqu'à sa clôture.
const OPEN_EVENTS = "SELECT ie.event_id FROM incident_events ie JOIN incidents i ON i.id = ie.incident_id WHERE i.status IN ('new', 'in_progress')";
const USER_KEYS = /^(user|user_?name|username|account|account_?name|login|src_?user|dst_?user|target_?user(_?name)?|subject_?user(_?name)?|targetusername|subjectusername|email|mail|sender|recipient|e?mail_?from|e?mail_?to|owner|caller|client_?user|upn|user_?principal_?name|samaccountname|displayname|cn)$/i;
const IP_KEYS = /^(ip|src_?ip|dst_?ip|source_?ip|dest(ination)?_?ip|client_?ip|remote_?ip|ip_?address|ipaddress|sourceip|destinationip|clientaddress|workstation_?ip|src|dst|addr|address)$/i;
const EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const IPV6_RE = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi;
const SKIP = new Set(['-', '', 'system', 'système', 'local system', 'n/a', 'null', 'anonymous', 'anonymous logon', 'root', 'administrator', 'administrateur', 'localhost', '127.0.0.1', '::1', '0.0.0.0']);

function key(): Buffer {
  const s = getSetting('privacy.key');
  if (s) return Buffer.from(unseal(s), 'base64');
  const k = randomBytes(32);
  setSetting('privacy.key', seal(k.toString('base64')));
  return k;
}
/** Pseudonyme stable d'une valeur (insensible à la casse et aux espaces autour). */
export const pseudonym = (v: string, k = key()) => `p:${createHmac('sha256', k).update(v.trim().toLowerCase()).digest('hex').slice(0, 12)}`;
const isPseudo = (v: string) => /^p:[0-9a-f]{12}$/.test(v);

/** Transforme un événement (message et champs). Renvoie null si rien à changer. */
export function pseudonymize(msg: string, fieldsJson: string, ips: boolean, k = key()): { msg: string; fields: string } | null {
  let fields: Record<string, unknown>;
  try { fields = JSON.parse(fieldsJson) as Record<string, unknown>; } catch { fields = {}; }
  const values = new Set<string>();
  const out: Record<string, unknown> = {};
  for (const [f, v] of Object.entries(fields)) {
    const personal = USER_KEYS.test(f) || (ips && IP_KEYS.test(f));
    if (personal && typeof v === 'string' && !isPseudo(v) && !SKIP.has(v.trim().toLowerCase()) && v.trim().length >= 2) {
      values.add(v); out[f] = pseudonym(v, k);
      // DOMAINE\compte : le compte seul apparaît aussi souvent dans le message.
      const bare = v.includes('\\') ? v.split('\\').pop()! : '';
      if (bare.length >= 3 && !SKIP.has(bare.toLowerCase())) values.add(bare);
    } else out[f] = v;
  }
  let m = msg;
  // Remplace d'abord les valeurs connues (les plus longues d'abord), puis les e-mails et adresses restants.
  for (const v of [...values].sort((a, b) => b.length - a.length)) m = m.split(v).join(pseudonym(v, k));
  m = m.replace(EMAIL_RE, e => pseudonym(e, k));
  if (ips) m = m.replace(IPV4_RE, ip => (SKIP.has(ip) ? ip : pseudonym(ip, k))).replace(IPV6_RE, ip => (SKIP.has(ip.toLowerCase()) ? ip : pseudonym(ip, k)));
  const f2 = JSON.stringify(out);
  return m === msg && f2 === JSON.stringify(fields) ? null : { msg: m, fields: f2 };
}

let lastRun: { at: number; events: number; days: number; blocked: string[] } | null = null;

/** Pseudonymise les jours terminés plus anciens que le délai réglé. */
export async function runPseudo(now = Date.now(), maxDays = 30): Promise<{ events: number; days: number; blocked: string[] }> {
  const r = current('retention');
  const delay = Number(r.pseudoDays);
  if (!delay || r.legalHold) return { events: 0, days: 0, blocked: [] };
  const cutoff = now - delay * DAY;
  // Scelle d'abord ce qui ne l'est pas : la pseudonymisation ne doit jamais masquer une altération antérieure.
  await runSeal(now);
  const end = Date.parse(`${new Date(cutoff).toISOString().slice(0, 10)}T00:00:00Z`);
  // Repère : jours antérieurs déjà traités. Seuls les événements libérés par la clôture d'un incident y reviennent.
  const from = Number(getSetting('privacy.done') ?? 0);
  const fresh = db.prepare(`SELECT DISTINCT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day FROM events WHERE ts >= ? AND ts < ? AND pseudo = 0 AND id NOT IN (${OPEN_EVENTS}) ORDER BY day LIMIT ?`).all(from, end, maxDays) as { day: string }[];
  const freed = db.prepare(`SELECT DISTINCT strftime('%Y-%m-%d', e.ts / 1000, 'unixepoch') AS day FROM incident_events ie JOIN events e ON e.id = ie.event_id WHERE e.pseudo = 0 AND e.ts < ? AND e.id NOT IN (${OPEN_EVENTS}) LIMIT ?`).all(Math.min(from, end), maxDays) as { day: string }[];
  // Retardataires datés d'un jour déjà traité (import d'historique, agent longtemps hors ligne) : repérés par identifiant.
  const top = (db.prepare('SELECT MAX(id) AS m FROM events').get() as { m: number | null }).m ?? 0;
  const savedId = Number(getSetting('privacy.mark') ?? 0);
  const idMark = top < savedId ? 0 : savedId;
  const late = db.prepare(`SELECT DISTINCT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day FROM events WHERE id > ? AND ts < ? AND pseudo = 0 LIMIT ?`).all(idMark, Math.min(from, end), maxDays) as { day: string }[];
  const days = [...new Set([...freed, ...late, ...fresh].map(x => x.day))].sort();
  const k = key(), ips = Boolean(r.pseudoIps);
  const keep = new Set((db.prepare(OPEN_EVENTS).all() as { event_id: number }[]).map(x => x.event_id));
  const upd = db.prepare('UPDATE events SET msg = ?, fields = ?, pseudo = 1 WHERE id = ?');
  const mark = db.prepare('UPDATE events SET pseudo = 1 WHERE id = ?');
  let events = 0; const done: string[] = [], blocked: string[] = [];
  for (const day of days) {
    const bad = (['alerts', 'events'] as const).map(c => checkDay(day, c, now)).find(x => x?.state === 'altered');
    if (bad) { blocked.push(day); continue; }
    const from = Date.parse(`${day}T00:00:00Z`);
    const rows = db.prepare('SELECT id, msg, fields FROM events WHERE ts >= ? AND ts < ? AND pseudo = 0').all(from, from + DAY) as { id: number; msg: string; fields: string }[];
    db.exec('BEGIN');
    try {
      let n = 0;
      for (const row of rows) {
        if (keep.has(row.id)) continue;
        const t = pseudonymize(row.msg, row.fields, ips, k);
        if (t) { upd.run(t.msg, t.fields, row.id); n++; } else mark.run(row.id);
      }
      if (n) markStale(day, `pseudonymisation RGPD (${n} événement(s))`);
      db.exec('COMMIT');
      events += n; done.push(day);
    } catch (e) { db.exec('ROLLBACK'); throw e; }
  }
  // Le repère avance jusqu'au premier jour bloqué (réessayé ensuite), sinon jusqu'à la fin de la tranche traitée.
  const lastFresh = fresh.length ? Date.parse(`${fresh[fresh.length - 1].day}T00:00:00Z`) + DAY : from;
  const firstBlocked = blocked.length ? Date.parse(`${blocked[0]}T00:00:00Z`) : Infinity;
  setSetting('privacy.done', String(Math.max(from, Math.min(fresh.length < maxDays ? end : lastFresh, firstBlocked))));
  if (late.length < maxDays && !late.some(l => blocked.includes(l.day))) setSetting('privacy.mark', String(top));
  if (done.length) await runSeal(now); // nouvelle version des scellés, motif conservé
  lastRun = { at: now, events, days: done.length, blocked };
  if (events) audit({ login: 'système', category: 'privacy', action: `Pseudonymisation RGPD : ${events} événement(s) sur ${done.length} jour(s)`, changes: [`Délai : ${delay} jours`, `Adresses IP : ${ips ? 'oui' : 'non'}`], result: 'success' });
  if (blocked.length) audit({ login: 'système', category: 'integrity', action: `Pseudonymisation suspendue : scellé non conforme pour ${blocked.length} jour(s)`, changes: blocked.slice(0, 20), result: 'failed' });
  return { events, days: done.length, blocked };
}

export function registerPrivacyRoutes() {
  route('GET', '/api/privacy', c => {
    requireUser(c, 'admin');
    const r = current('retention');
    const n = (db.prepare('SELECT COUNT(*) AS n FROM events WHERE pseudo = 1').get() as { n: number }).n;
    return { pseudoDays: r.pseudoDays, pseudoIps: r.pseudoIps, legalHold: r.legalHold, pseudonymized: n, lastRun };
  });
  /** Recherche d'une personne (droit d'accès, enquête) : donne son pseudonyme, à chercher dans la Recherche. Tracée. */
  route('POST', '/api/privacy/lookup', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 1024);
    const v = typeof b.value === 'string' ? b.value.trim() : '';
    const why = typeof b.reason === 'string' ? b.reason.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 200) : '';
    if (v.length < 2 || v.length > 254) throw new HttpError(400, 'champ_invalide', 'Valeur à rechercher (compte, e-mail ou adresse IP).');
    if (why.length < 5) throw new HttpError(400, 'champ_invalide', 'Motif obligatoire (demande d\'accès, enquête…).');
    if (!allow(`pseudo-lookup:${s.user.login}`, 20, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    const p = pseudonym(v);
    const count = (db.prepare('SELECT COUNT(*) AS n FROM events WHERE pseudo = 1 AND (msg LIKE ? OR fields LIKE ?)').get(`%${p}%`, `%${p}%`) as { n: number }).n;
    audit({ login: s.user.login, ip: c.ip, category: 'privacy', action: 'Levée de pseudonyme pour une recherche', target: v.slice(0, 120), changes: [`Motif : ${why}`, `${count} événement(s) concerné(s)`], result: 'success' });
    return { pseudonym: p, events: count };
  });
  route('POST', '/api/privacy/run', async c => {
    const s = requireUser(c, 'admin');
    audit({ login: s.user.login, ip: c.ip, category: 'privacy', action: 'Pseudonymisation lancée à la main', result: 'info' });
    return runPseudo();
  });
}

export function startPrivacy() {
  const tick = () => { runPseudo().catch(e => console.error('pseudonymisation :', (e as Error).message)); };
  setTimeout(tick, 120_000).unref();
  setInterval(tick, 6 * 3_600_000).unref();
}
