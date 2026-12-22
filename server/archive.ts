// Archivage froid vers un stockage objet compatible S3 (AWS, OVHcloud, Scaleway, MinIO, Wasabi…), sans dépendance :
// signature AWS Signature Version 4 écrite à la main. Chaque jour UTC terminé est exporté au format ECS (NDJSON compressé),
// en parties de 100 000 événements au plus, avec un manifeste d'empreintes SHA-256. Les événements arrivés en retard
// partent dans une partie supplémentaire. Tant que l'archivage est actif, la rétention ne supprime jamais un événement
// qui n'a pas encore été archivé.
import { createHash, createHmac } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { db, getSetting, setSetting } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { seal, unseal } from './security.ts';
import { audit } from './audit.ts';
import { requireUser, confirmOtp } from './auth.ts';
import { eventOut, type EventRow } from './events.ts';
import { toEcs } from './ecs.ts';
import { setPurgeGuard } from './settings.ts';
import { VERSION } from './config.ts';

db.exec(`CREATE TABLE IF NOT EXISTS archive_days (
  day TEXT PRIMARY KEY, last_id INTEGER NOT NULL, parts INTEGER NOT NULL, events INTEGER NOT NULL, bytes INTEGER NOT NULL, updated_at INTEGER NOT NULL)`);

export class S3Error extends Error {}
const SETTING = 'archive.s3';
const PART = 100_000;
const DAY = 86_400_000;

interface Cfg { endpoint: string; region: string; bucket: string; prefix: string; accessKey: string; secret: string; pathStyle: boolean }
export function archiveConfig(): Cfg | null {
  try { const c = JSON.parse(getSetting(SETTING) ?? 'null') as Cfg | null; return c?.endpoint && c.bucket ? c : null; } catch { return null; }
}

// ---------------------------------------------------------------- Signature V4
const sha = (b: string | Buffer) => createHash('sha256').update(b).digest('hex');
const hmac = (k: Buffer | string, s: string) => createHmac('sha256', k).update(s).digest();
/** Encodage RFC 3986 d'AWS (tout sauf A-Z a-z 0-9 - _ . ~), « / » conservé dans les chemins. */
const enc = (s: string, slash = false) => encodeURIComponent(s).replace(/[!'()*]/g, ch => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`).replace(slash ? /%2F/g : /$^/, '/');

/** Signe une requête (en-têtes Authorization et X-Amz-Date ajoutés). Tous les en-têtes fournis sont signés, plus host. */
export function signV4(o: { method: string; url: URL; headers: Record<string, string>; payloadHash: string; region: string; service: string; accessKey: string; secretKey: string; now?: Date }) {
  const amzDate = (o.now ?? new Date()).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const date = amzDate.slice(0, 8);
  const h: Record<string, string> = { host: o.url.host };
  for (const [k, v] of Object.entries(o.headers)) h[k.toLowerCase()] = v.trim().replace(/\s+/g, ' ');
  h['x-amz-date'] = amzDate;
  const names = Object.keys(h).sort();
  const query = [...o.url.searchParams.entries()].map(([k, v]) => [enc(k), enc(v)]).sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : 1) : a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join('&');
  const canonical = [o.method, enc(decodeURIComponent(o.url.pathname), true) || '/', query, names.map(n => `${n}:${h[n]}\n`).join(''), names.join(';'), o.payloadHash].join('\n');
  const scope = `${date}/${o.region}/${o.service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha(canonical)].join('\n');
  const key = hmac(hmac(hmac(hmac(`AWS4${o.secretKey}`, date), o.region), o.service), 'aws4_request');
  const signature = createHmac('sha256', key).update(toSign).digest('hex');
  const out = { ...h, authorization: `AWS4-HMAC-SHA256 Credential=${o.accessKey}/${scope}, SignedHeaders=${names.join(';')}, Signature=${signature}` };
  delete (out as Record<string, string>).host; // posé par fetch
  return { headers: out, signature, canonical };
}

function objectUrl(cfg: Cfg, key: string): URL {
  const base = new URL(cfg.endpoint);
  const path = key.split('/').map(p => enc(p)).join('/');
  return cfg.pathStyle ? new URL(`${base.origin}/${enc(cfg.bucket)}/${path}`) : new URL(`${base.protocol}//${cfg.bucket}.${base.host}/${path}`);
}

async function s3(cfg: Cfg, method: 'PUT' | 'GET' | 'DELETE' | 'HEAD', key: string, body?: Buffer, type = 'application/octet-stream'): Promise<Response> {
  const url = objectUrl(cfg, key);
  const payloadHash = sha(body ?? '');
  const extra: Record<string, string> = { 'x-amz-content-sha256': payloadHash };
  if (body) { extra['content-type'] = type; extra['content-length'] = String(body.length); }
  const { headers } = signV4({ method, url, headers: extra, payloadHash, region: cfg.region, service: 's3', accessKey: cfg.accessKey, secretKey: unseal(cfg.secret) });
  let r: Response;
  try { r = await fetch(url, { method, headers: { ...headers, 'user-agent': `Sygnx/${VERSION}` }, body, redirect: 'error', signal: AbortSignal.timeout(120_000) }); }
  catch { throw new S3Error('stockage injoignable'); }
  if (!r.ok && !(method === 'DELETE' && r.status === 404)) {
    const t = (await r.text()).slice(0, 2000);
    const code = /<Code>([^<]{1,80})<\/Code>/.exec(t)?.[1];
    throw new S3Error(`le stockage a répondu HTTP ${r.status}${code ? ` (${code})` : ''}`);
  }
  return r;
}

// ---------------------------------------------------------------- Archivage
const dayOf = (ts: number) => new Date(ts).toISOString().slice(0, 10);
const keyOf = (cfg: Cfg, day: string, name: string) => `${cfg.prefix}events/${day.slice(0, 4)}/${day.slice(5, 7)}/${day.slice(8, 10)}/${name}`;
let running: Promise<unknown> | null = null;
let lastRun: { at: number; parts: number; events: number; error?: string } | null = null;

/** Archive les jours terminés (et les retardataires). Une seule exécution à la fois. */
export function runArchive(maxParts = 50): Promise<{ parts: number; events: number }> {
  if (running) return running as Promise<{ parts: number; events: number }>;
  const p = (async () => {
    const cfg = archiveConfig();
    if (!cfg) return { parts: 0, events: 0 };
    let parts = 0, events = 0;
    const today = Date.parse(`${dayOf(Date.now())}T00:00:00Z`);
    try {
      while (parts < maxParts) {
        // Premier jour terminé qui a des événements non archivés.
        const next = db.prepare(`SELECT e.id, e.ts FROM events e LEFT JOIN archive_days a ON a.day = strftime('%Y-%m-%d', e.ts / 1000, 'unixepoch')
          WHERE e.ts < ? AND e.id > COALESCE(a.last_id, 0) ORDER BY e.ts LIMIT 1`).get(today) as { id: number; ts: number } | undefined;
        if (!next) break;
        const day = dayOf(next.ts), from = Date.parse(`${day}T00:00:00Z`);
        const a = db.prepare('SELECT * FROM archive_days WHERE day = ?').get(day) as { last_id: number; parts: number; events: number; bytes: number } | undefined;
        const rows = db.prepare('SELECT * FROM events WHERE ts >= ? AND ts < ? AND id > ? ORDER BY id LIMIT ?').all(from, from + DAY, a?.last_id ?? 0, PART) as unknown as EventRow[];
        if (!rows.length) break;
        const body = gzipSync(Buffer.from(rows.map(r => JSON.stringify(toEcs(eventOut(r)))).join('\n') + '\n'), { level: 6 });
        const n = (a?.parts ?? 0) + 1, name = `part-${String(n).padStart(4, '0')}.ndjson.gz`;
        await s3(cfg, 'PUT', keyOf(cfg, day, name), body, 'application/gzip');
        const lastId = rows[rows.length - 1].id;
        // Manifeste du jour (réécrit à chaque partie) : vérification d'intégrité sans base Sygnx.
        const prev = a ? (JSON.parse(String((db.prepare("SELECT v FROM settings WHERE k = ?").get(`archive.manifest.${day}`) as { v: string } | undefined)?.v ?? '{"parts":[]}')) as { parts: unknown[] }).parts : [];
        const manifest = { generator: `Sygnx ${VERSION}`, format: 'ECS 8.17 NDJSON (gzip)', day, parts: [...prev, { name, events: rows.length, firstId: rows[0].id, lastId, sha256: sha(body), bytes: body.length, at: new Date().toISOString() }] };
        await s3(cfg, 'PUT', keyOf(cfg, day, 'manifest.json'), Buffer.from(JSON.stringify(manifest, null, 2)), 'application/json');
        setSetting(`archive.manifest.${day}`, JSON.stringify({ parts: manifest.parts }));
        db.prepare(`INSERT INTO archive_days (day, last_id, parts, events, bytes, updated_at) VALUES (?, ?, 1, ?, ?, ?)
          ON CONFLICT(day) DO UPDATE SET last_id = excluded.last_id, parts = parts + 1, events = events + excluded.events, bytes = bytes + excluded.bytes, updated_at = excluded.updated_at`)
          .run(day, lastId, rows.length, body.length, Date.now());
        parts++; events += rows.length;
      }
      lastRun = { at: Date.now(), parts, events };
      if (parts) audit({ login: 'système', category: 'export', action: `Archivage froid : ${events} événement(s) en ${parts} partie(s)`, target: `${cfg.bucket}/${cfg.prefix}`, result: 'success' });
      return { parts, events };
    } catch (e) {
      const msg = e instanceof S3Error ? e.message : (e as Error).message;
      lastRun = { at: Date.now(), parts, events, error: msg };
      audit({ login: 'système', category: 'export', action: 'Échec de l\'archivage froid', changes: [msg], result: 'failed' });
      throw e;
    }
  })();
  running = p;
  const done = () => { running = null; };
  p.then(done, done);
  return p;
}

// La rétention ne supprime que les événements déjà archivés (quand l'archivage est actif).
setPurgeGuard(() => archiveConfig()
  ? " AND id <= COALESCE((SELECT a.last_id FROM archive_days a WHERE a.day = strftime('%Y-%m-%d', events.ts / 1000, 'unixepoch')), 0)"
  : '');

// ---------------------------------------------------------------- Routes
function status() {
  const cfg = archiveConfig();
  const t = db.prepare('SELECT COUNT(*) AS days, COALESCE(SUM(events), 0) AS events, COALESCE(SUM(bytes), 0) AS bytes, MAX(day) AS last FROM archive_days').get() as { days: number; events: number; bytes: number; last: string | null };
  const today = Date.parse(`${dayOf(Date.now())}T00:00:00Z`);
  const pending = (db.prepare(`SELECT COUNT(*) AS n FROM events e LEFT JOIN archive_days a ON a.day = strftime('%Y-%m-%d', e.ts / 1000, 'unixepoch') WHERE e.ts < ? AND e.id > COALESCE(a.last_id, 0)`).get(today) as { n: number }).n;
  return { configured: Boolean(cfg), settings: cfg ? { endpoint: cfg.endpoint, region: cfg.region, bucket: cfg.bucket, prefix: cfg.prefix, accessKey: cfg.accessKey, pathStyle: cfg.pathStyle } : null, archived: t, pending, running: Boolean(running), lastRun };
}

export function registerArchiveRoutes() {
  route('GET', '/api/archive', c => { requireUser(c, 'admin'); return status(); });

  route('POST', '/api/archive/settings', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 8192);
    const before = archiveConfig();
    if (b.disable === true) {
      confirmOtp(c, s, b.otp, 'désactivation de l\'archivage froid');
      db.prepare('DELETE FROM settings WHERE k = ?').run(SETTING);
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Archivage froid désactivé (la rétention reprend sans attendre l\'archivage)', result: 'success' });
      return { ok: true };
    }
    const str = (v: unknown) => typeof v === 'string' ? v.trim() : '';
    const endpoint = str(b.endpoint).replace(/\/+$/, '');
    let u: URL;
    try { u = new URL(endpoint); } catch { throw new HttpError(400, 'champ_invalide', 'Adresse du stockage invalide.'); }
    const local = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
    if ((u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) || u.username || u.password || u.search || (u.pathname !== '/' && u.pathname !== '')) throw new HttpError(400, 'champ_invalide', 'Adresse HTTPS du service (sans chemin), par exemple https://s3.gra.io.cloud.ovh.net');
    const region = str(b.region) || 'us-east-1';
    const bucket = str(b.bucket);
    const prefix = str(b.prefix).replace(/^\/+/, '');
    const accessKey = str(b.accessKey);
    const secretIn = typeof b.secret === 'string' ? b.secret : '';
    if (!/^[a-z0-9-]{1,40}$/.test(region)) throw new HttpError(400, 'champ_invalide', 'Région invalide.');
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket) || bucket.includes('..')) throw new HttpError(400, 'champ_invalide', 'Nom de compartiment invalide.');
    if (prefix && (!/^[A-Za-z0-9!_.*'()/-]{1,200}$/.test(prefix) || prefix.includes('..') || !prefix.endsWith('/'))) throw new HttpError(400, 'champ_invalide', 'Préfixe invalide (lettres, chiffres, « - _ . / », terminé par « / »).');
    if (!/^[A-Za-z0-9+/=_.-]{3,128}$/.test(accessKey)) throw new HttpError(400, 'champ_invalide', 'Clé d\'accès invalide.');
    if (secretIn.length > 256) throw new HttpError(400, 'champ_invalide', 'secret');
    const keep = !secretIn && before && before.endpoint === endpoint && before.accessKey === accessKey;
    if (!secretIn && !keep) throw new HttpError(400, 'champ_invalide', 'Clé secrète requise.');
    const cfg: Cfg = { endpoint, region, bucket, prefix, accessKey, secret: keep ? before.secret : seal(secretIn), pathStyle: b.pathStyle !== false };
    confirmOtp(c, s, b.otp, 'réglage de l\'archivage froid');
    // Essai réel : écriture, relecture, effacement d'un petit objet.
    const probe = `${prefix}.sygnx-essai-${Date.now()}.txt`, content = Buffer.from(`Essai d'écriture Sygnx ${new Date().toISOString()}\n`);
    try {
      await s3(cfg, 'PUT', probe, content, 'text/plain');
      const got = Buffer.from(await (await s3(cfg, 'GET', probe)).arrayBuffer());
      if (!got.equals(content)) throw new S3Error('relecture différente de l\'écriture');
      await s3(cfg, 'DELETE', probe).catch(() => undefined); // compartiment verrouillé (WORM) : l'effacement peut être refusé
    } catch (e) { throw new HttpError(422, 'stockage_injoignable', e instanceof S3Error ? e.message : 'Stockage injoignable.'); }
    setSetting(SETTING, JSON.stringify(cfg));
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Archivage froid configuré (essai d\'écriture réussi)', result: 'success',
      changes: [`Stockage : ${endpoint}`, `Compartiment : ${bucket}/${prefix}`, `Région : ${region}`, `Clé : ${accessKey}`, `Secret : ${secretIn ? 'modifié' : 'conservé'}`] });
    return { ok: true };
  });

  route('POST', '/api/archive/run', async c => {
    const s = requireUser(c, 'admin');
    if (!archiveConfig()) throw new HttpError(409, 'archivage_inactif');
    audit({ login: s.user.login, ip: c.ip, category: 'export', action: 'Archivage froid lancé à la main', result: 'info' });
    try { return await runArchive(); }
    catch (e) { throw new HttpError(502, 'stockage_echec', e instanceof S3Error ? e.message : 'Échec de l\'archivage.'); }
  });
}

export function startArchive() {
  const tick = () => { if (archiveConfig()) runArchive().catch(e => console.error('archivage :', (e as Error).message)); };
  setTimeout(tick, 60_000).unref();
  setInterval(tick, 3_600_000).unref();
}
