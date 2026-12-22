// Scellement des journaux (valeur probante) : chaque jour UTC terminé reçoit, pour les alertes et pour les autres
// événements, une empreinte SHA-256 chaînée de toutes ses lignes. Les scellés d'une exécution forment un lot signé
// en Ed25519 (clé des dossiers de preuves), horodaté RFC 3161 et chaîné au lot précédent. La vérification
// recalcule tout : une ligne modifiée ou supprimée hors purge de rétention est signalée.
// Opérations déclarées (nouvelle version du scellé, motif conservé) : ajouts tardifs et pseudonymisation RGPD.
import { createHash } from 'node:crypto';
import { db, getSetting, setSetting } from './db.ts';
import { HttpError, route } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { current } from './settings.ts';
import { signPayload, stampPack, verifyPack, verifyStamp, type EvidencePack } from './nis2.ts';

db.exec(`CREATE TABLE IF NOT EXISTS seal_days (
  day TEXT NOT NULL, cat TEXT NOT NULL CHECK (cat IN ('alerts', 'events')), version INTEGER NOT NULL,
  count INTEGER NOT NULL, last_id INTEGER NOT NULL, digest TEXT NOT NULL, reason TEXT NOT NULL, batch_id INTEGER NOT NULL,
  PRIMARY KEY (day, cat, version));
CREATE TABLE IF NOT EXISTS seal_batches (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, prev TEXT, pack TEXT NOT NULL, stamped INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS seal_stale (day TEXT PRIMARY KEY, reason TEXT NOT NULL);`);

const DAY = 86_400_000;
const LVL = 7; // même seuil que la rétention : niveau ≥ 7 = alertes
type Cat = 'alerts' | 'events';
const CATS: Cat[] = ['alerts', 'events'];
const catSql = (c: Cat) => (c === 'alerts' ? 'rlevel >= ?' : 'rlevel < ?');
const dayStart = (day: string) => Date.parse(`${day}T00:00:00Z`);
const dayOf = (ts: number) => new Date(ts).toISOString().slice(0, 10);

/** Empreinte chaînée des lignes d'un jour et d'une catégorie, jusqu'à l'identifiant maxId inclus. */
export function digestDay(day: string, cat: Cat, maxId = Number.MAX_SAFE_INTEGER): { count: number; lastId: number; digest: string } {
  const from = dayStart(day);
  let h = createHash('sha256').update(`sygnx-seal/1|${day}|${cat}`).digest();
  let count = 0, lastId = 0;
  const it = db.prepare(`SELECT id, ts, host, source, level, msg, fields, rule, rlevel, mitre FROM events WHERE ts >= ? AND ts < ? AND ${catSql(cat)} AND id <= ? ORDER BY id`)
    .iterate(from, from + DAY, LVL, maxId) as Iterable<{ id: number; ts: number; host: string; source: string; level: string; msg: string; fields: string; rule: string; rlevel: number; mitre: string | null }>;
  for (const r of it) {
    h = createHash('sha256').update(h).update(JSON.stringify([r.id, r.ts, r.host, r.source, r.level, r.msg, r.fields, r.rule, r.rlevel, r.mitre ?? null])).digest();
    count++; lastId = r.id;
  }
  return { count, lastId, digest: h.toString('hex') };
}

const latest = (day: string, cat: Cat) => db.prepare('SELECT * FROM seal_days WHERE day = ? AND cat = ? ORDER BY version DESC LIMIT 1').get(day, cat) as
  { day: string; cat: Cat; version: number; count: number; last_id: number; digest: string; reason: string; batch_id: number } | undefined;

/** Marque un jour à resceller après une opération déclarée (pseudonymisation). */
export const markStale = (day: string, reason: string) => db.prepare('INSERT OR REPLACE INTO seal_stale (day, reason) VALUES (?, ?)').run(day, reason);

let running: Promise<unknown> | null = null;
/** Scelle les jours terminés non scellés, les ajouts tardifs et les jours marqués à resceller. */
export function runSeal(now = Date.now()): Promise<{ entries: number; batch: number | null; timestampError?: string }> {
  if (running) return running as Promise<{ entries: number; batch: number | null }>;
  const p = (async () => {
    const today = dayStart(dayOf(now));
    const entries: { day: string; cat: Cat; version: number; count: number; lastId: number; digest: string; reason: string }[] = [];
    const stale = new Map((db.prepare('SELECT day, reason FROM seal_stale').all() as { day: string; reason: string }[]).map(r => [r.day, r.reason]));
    // Jours touchés depuis le dernier passage : lignes d'identifiant supérieur au repère (les retardataires reçoivent
    // un identifiant neuf), plus les jours marqués. Parcours par clé primaire : coût proportionnel au nouveau.
    const top = (db.prepare('SELECT MAX(id) AS m FROM events').get() as { m: number | null }).m ?? 0;
    // Table vidée par la purge puis réalimentée : SQLite réutilise les identifiants, le repère repart de zéro.
    const saved = Number(getSetting('seal.watermark') ?? 0);
    const mark = top < saved ? 0 : saved;
    const days = new Set<string>(stale.keys());
    for (const r of db.prepare("SELECT DISTINCT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day FROM events WHERE id > ? AND ts < ?").all(mark, today) as { day: string }[]) days.add(r.day);
    // Nouveau repère : juste avant la première ligne pas encore scellable (jour en cours ou horloge légèrement en avance).
    const pend = db.prepare('SELECT MIN(id) AS m FROM events WHERE id > ? AND ts >= ? AND ts < ?').get(mark, today, today + 2 * DAY) as { m: number | null };
    const nextMark = pend.m != null ? pend.m - 1 : top;
    for (const day of [...days].sort()) {
      if (dayStart(day) >= today) continue;
      for (const cat of CATS) {
        const prev = latest(day, cat);
        const d = digestDay(day, cat);
        if (prev && prev.digest === d.digest && prev.count === d.count) continue;
        if (!prev && !d.count) continue;
        const reason = stale.has(day) ? stale.get(day)! : prev ? `ajouts tardifs (${d.count - prev.count})` : 'scellé initial';
        entries.push({ day, cat, version: (prev?.version ?? 0) + 1, ...d, reason });
      }
    }
    if (!entries.length) { db.prepare('DELETE FROM seal_stale').run(); setSetting('seal.watermark', String(Math.max(mark, nextMark))); return { entries: 0, batch: null }; }
    const last = db.prepare('SELECT id, pack FROM seal_batches ORDER BY id DESC LIMIT 1').get() as { id: number; pack: string } | undefined;
    const prevHash = last ? createHash('sha256').update((JSON.parse(last.pack) as EvidencePack).signature).digest('hex') : null;
    const id = (last?.id ?? 0) + 1;
    const signed = signPayload({ format: 'sygnx-seal/1', batch: id, at: new Date(now).toISOString(), prev: prevHash, entries });
    const { pack, timestampError } = await stampPack(signed);
    db.exec('BEGIN');
    try {
      db.prepare('INSERT INTO seal_batches (id, at, prev, pack, stamped) VALUES (?, ?, ?, ?, ?)').run(id, now, prevHash, JSON.stringify(pack), pack.timestamp ? 1 : 0);
      const ins = db.prepare('INSERT INTO seal_days (day, cat, version, count, last_id, digest, reason, batch_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
      for (const e of entries) ins.run(e.day, e.cat, e.version, e.count, e.lastId, e.digest, e.reason, id);
      db.prepare('DELETE FROM seal_stale').run();
      setSetting('seal.watermark', String(Math.max(mark, nextMark)));
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    audit({ login: 'système', category: 'integrity', action: `Journaux scellés : ${entries.length} empreinte(s) de jour, lot n°${id}${pack.timestamp ? ' horodaté RFC 3161' : ''}`, changes: timestampError ? [`Sans horodatage : ${timestampError}`] : [], result: 'success' });
    return { entries: entries.length, batch: id, timestampError };
  })();
  running = p;
  const done = () => { running = null; };
  p.then(done, done);
  return p;
}

export interface SealCheck { day: string; cat: Cat; version: number; state: 'ok' | 'purged' | 'purging' | 'altered'; detail?: string }
/** Vérifie un jour (avant pseudonymisation, par exemple) ; null si jamais scellé. */
export function checkDay(day: string, cat: Cat, now = Date.now()): SealCheck | null {
  const s = latest(day, cat);
  if (!s) return null;
  const r = current('retention');
  const cutoff = now - (cat === 'alerts' ? Number(r.alertsDays) : Number(r.eventsDays)) * DAY;
  const d = digestDay(day, cat, s.last_id);
  if (d.digest === s.digest && d.count === s.count) return { day, cat, version: s.version, state: 'ok' };
  const start = dayStart(day);
  if (!r.legalHold && start + DAY <= cutoff && d.count === 0) return { day, cat, version: s.version, state: 'purged' };
  if (!r.legalHold && start < cutoff && d.count < s.count) return { day, cat, version: s.version, state: 'purging', detail: `${s.count - d.count} ligne(s) déjà purgée(s)` };
  return { day, cat, version: s.version, state: 'altered', detail: d.count === s.count ? 'contenu modifié' : `${s.count} ligne(s) scellée(s), ${d.count} présente(s)` };
}

/** Vérifie tous les scellés et la chaîne des lots (signatures, horodatages, chaînage). */
export function verifyAll(now = Date.now()) {
  const batches = db.prepare('SELECT id, prev, pack FROM seal_batches ORDER BY id').all() as { id: number; prev: string | null; pack: string }[];
  const chain: { batch: number; ok: boolean; reason?: string; stampedAt?: string }[] = [];
  let prevHash: string | null = null;
  for (const b of batches) {
    let pack: EvidencePack;
    try { pack = JSON.parse(b.pack) as EvidencePack; } catch { chain.push({ batch: b.id, ok: false, reason: 'lot illisible' }); continue; }
    const v = verifyPack(pack);
    const payload = v.ok ? JSON.parse(pack.payload) as { batch: number; prev: string | null } : null;
    const reason = !v.ok ? `signature : ${v.reason}` : payload!.batch !== b.id ? 'numéro de lot incohérent' : payload!.prev !== prevHash ? 'chaînage rompu (lot supprimé ou remplacé)' : undefined;
    const st = pack.timestamp ? verifyStamp(pack) : null;
    chain.push({ batch: b.id, ok: !reason && (!st || st.ok), reason: reason ?? (st && !st.ok ? `horodatage : ${st.reason}` : undefined), stampedAt: st?.ok ? st.genTime : undefined });
    prevHash = createHash('sha256').update(pack.signature).digest('hex');
  }
  // Les empreintes en base doivent être celles du lot signé (sinon un scellé a été réécrit).
  const signedEntries = new Map<string, string>();
  for (const b of batches) { try { const p = JSON.parse((JSON.parse(b.pack) as EvidencePack).payload) as { entries: { day: string; cat: string; version: number; digest: string }[] }; for (const e of p.entries) signedEntries.set(`${e.day}|${e.cat}|${e.version}`, e.digest); } catch { /* signalé plus haut */ } }
  const days: SealCheck[] = [];
  for (const r of db.prepare('SELECT day, cat, version, digest FROM seal_days s WHERE version = (SELECT MAX(version) FROM seal_days t WHERE t.day = s.day AND t.cat = s.cat) ORDER BY day, cat').all() as { day: string; cat: Cat; version: number; digest: string }[]) {
    if (signedEntries.get(`${r.day}|${r.cat}|${r.version}`) !== r.digest) { days.push({ day: r.day, cat: r.cat, version: r.version, state: 'altered', detail: 'scellé absent du lot signé' }); continue; }
    days.push(checkDay(r.day, r.cat, now)!);
  }
  const altered = days.filter(d => d.state === 'altered').length + chain.filter(c => !c.ok).length;
  return { ok: altered === 0, batches: chain.length, stamped: chain.filter(c => c.stampedAt).length, days: days.length, altered, chain: chain.filter(c => !c.ok).concat(chain.slice(-5)), problems: days.filter(d => d.state === 'altered'), purged: days.filter(d => d.state === 'purged').length };
}

export function registerSealRoutes() {
  route('GET', '/api/seals', c => {
    requireUser(c);
    const t = db.prepare('SELECT COUNT(*) AS n, MAX(at) AS last, SUM(stamped) AS stamped FROM seal_batches').get() as { n: number; last: number | null; stamped: number | null };
    const d = db.prepare('SELECT COUNT(DISTINCT day) AS n, MIN(day) AS first, MAX(day) AS last FROM seal_days').get() as { n: number; first: string | null; last: string | null };
    return { batches: t.n, lastAt: t.last, stamped: t.stamped ?? 0, days: d.n, firstDay: d.first, lastDay: d.last };
  });
  route('POST', '/api/seals/verify', c => {
    const s = requireUser(c);
    const r = verifyAll();
    audit({ login: s.user.login, ip: c.ip, category: 'integrity', action: `Vérification des scellés : ${r.ok ? 'intègre' : `${r.altered} anomalie(s)`}`, changes: r.problems.slice(0, 20).map(p => `${p.day} ${p.cat} : ${p.detail ?? ''}`), result: r.ok ? 'success' : 'failed' });
    return r;
  });
  route('POST', '/api/seals/run', async c => {
    const s = requireUser(c, 'admin');
    try { const r = await runSeal(); audit({ login: s.user.login, ip: c.ip, category: 'integrity', action: 'Scellement des journaux lancé à la main', result: 'info' }); return r; }
    catch { throw new HttpError(500, 'scellement_echec'); }
  });
}

export function startSeal() {
  const tick = () => { runSeal().catch(e => console.error('scellement :', (e as Error).message)); };
  setTimeout(tick, 90_000).unref();
  setInterval(tick, 3_600_000).unref();
}
