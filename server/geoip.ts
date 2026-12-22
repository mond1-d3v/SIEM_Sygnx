// Enrichissement des adresses IP, entièrement local : pays (base DB-IP Lite, CC BY 4.0) et réputation (Spamhaus
// DROP, abuse.ch Feodo Tracker, Emerging Threats « compromised »). Les bases sont TÉLÉCHARGÉES par le serveur :
// aucune adresse observée n'est envoyée à un tiers. Recherche par dichotomie dans des tableaux typés (quelques
// microsecondes par adresse, quelques dizaines de Mo en mémoire).
//   Mise à jour : réputation chaque jour, pays chaque mois ; SYGNX_GEOIP=0 désactive tout téléchargement.
import { createReadStream, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { createInterface } from 'node:readline';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { config, VERSION } from './config.ts';
import { isPublicIp, setEnricher } from './rules.ts';

const DIR = join(config.dataDir, 'geo');
const COUNTRY_FILE = join(DIR, 'dbip-country-lite.csv.gz');
export const ENABLED = process.env.SYGNX_GEOIP !== '0';
export const LISTS = [
  { id: 'spamhaus-drop', name: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop_v4.json', file: 'spamhaus-drop-v4.json' },
  { id: 'spamhaus-drop', name: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop_v6.json', file: 'spamhaus-drop-v6.json' },
  { id: 'feodo', name: 'abuse.ch Feodo Tracker (C2 de botnets)', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt', file: 'feodo.txt' },
  { id: 'et-compromised', name: 'Emerging Threats (machines compromises)', url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', file: 'et-compromised.txt' },
] as const;

// ---------------------------------------------------------------- Adresses → entiers
export function v4(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some(n => n > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
/** 64 bits de poids fort d'une adresse IPv6 (granularité /64, suffisante pour un pays ou une liste de blocs). */
export function v6hi(ip: string): bigint | null {
  if (isIP(ip) !== 6) return null;
  let [head, tail = ''] = ip.toLowerCase().split('::') as [string, string?];
  if (ip.includes('.')) return null; // forme mixte IPv4 : traitée en IPv4 par l'appelant
  const h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  if (groups.length !== 8) return null;
  return groups.slice(0, 4).reduce((a, g) => (a << 16n) | BigInt(parseInt(g || '0', 16)), 0n);
}
const norm = (ip: string) => ip.trim().replace(/^::ffff:(?=\d+\.)/i, '');

// ---------------------------------------------------------------- Tables de plages triées
class Ranges4 {
  s = new Uint32Array(0); e = new Uint32Array(0); tag = new Uint16Array(0);
  static from(rows: [number, number, number][]): Ranges4 {
    rows.sort((a, b) => a[0] - b[0]);
    const r = new Ranges4(); r.s = Uint32Array.from(rows, x => x[0]); r.e = Uint32Array.from(rows, x => x[1]); r.tag = Uint16Array.from(rows, x => x[2]);
    return r;
  }
  /** Toutes les étiquettes des plages qui contiennent n (les plages peuvent se chevaucher entre listes). */
  find(n: number): number | null {
    let lo = 0, hi = this.s.length - 1, at = -1;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (this.s[mid] <= n) { at = mid; lo = mid + 1; } else hi = mid - 1; }
    return at >= 0 && n <= this.e[at] ? this.tag[at] : null;
  }
  get size() { return this.s.length; }
}
class Ranges6 {
  s = new BigUint64Array(0); e = new BigUint64Array(0); tag = new Uint16Array(0);
  static from(rows: [bigint, bigint, number][]): Ranges6 {
    rows.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    const r = new Ranges6(); r.s = BigUint64Array.from(rows, x => x[0]); r.e = BigUint64Array.from(rows, x => x[1]); r.tag = Uint16Array.from(rows, x => x[2]);
    return r;
  }
  find(n: bigint): number | null {
    let lo = 0, hi = this.s.length - 1, at = -1;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (this.s[mid] <= n) { at = mid; lo = mid + 1; } else hi = mid - 1; }
    return at >= 0 && n <= this.e[at] ? this.tag[at] : null;
  }
  get size() { return this.s.length; }
}
const cc = (s: string) => (s.charCodeAt(0) << 8) | s.charCodeAt(1);
const ccStr = (n: number) => String.fromCharCode(n >> 8, n & 255);

let country4 = new Ranges4(), country6 = new Ranges6();
/** Une table par liste de réputation (une adresse peut figurer sur plusieurs listes). */
let rep: { name: string; r4: Ranges4; r6: Ranges6 }[] = [];
let loadedAt: { country: number | null; reputation: number | null } = { country: null, reputation: null };

/** Bloc CIDR → plage [début, fin]. */
export function cidr4(c: string): [number, number] | null {
  const [ip, bits = '32'] = c.trim().split('/');
  const n = v4(ip), b = Number(bits);
  if (n === null || !Number.isInteger(b) || b < 0 || b > 32) return null;
  const size = 2 ** (32 - b);
  const start = Math.floor(n / size) * size;
  return [start, start + size - 1];
}
export function cidr6(c: string): [bigint, bigint] | null {
  const [ip, bits = '128'] = c.trim().split('/');
  const n = v6hi(ip), b = Number(bits);
  if (n === null || !Number.isInteger(b) || b < 0 || b > 128) return null;
  const keep = BigInt(Math.min(b, 64));
  const mask = keep === 0n ? 0n : ((1n << 64n) - 1n) ^ ((1n << (64n - keep)) - 1n);
  return [n & mask, (n & mask) | (((1n << 64n) - 1n) ^ mask)];
}

// ---------------------------------------------------------------- Chargement des bases présentes sur le disque
/** Tableaux parallèles (moins de mémoire que des tuples : la base compte environ 700 000 plages). */
function ranges4Of(s: number[], e: number[], t: number[]): Ranges4 {
  const r = new Ranges4(); r.s = Uint32Array.from(s); r.e = Uint32Array.from(e); r.tag = Uint16Array.from(t);
  for (let i = 1; i < r.s.length; i++) if (r.s[i] < r.s[i - 1]) return Ranges4.from(s.map((x, k) => [x, e[k], t[k]])); // base non triée : cas rare
  return r;
}
async function loadCountry(file = COUNTRY_FILE) {
  if (!existsSync(file)) return;
  const s4: number[] = [], e4: number[] = [], t4: number[] = [];
  const r6: [bigint, bigint, number][] = [];
  const rl = createInterface({ input: createReadStream(file).pipe(createGunzip()), crlfDelay: Infinity });
  for await (const line of rl) {
    const [a, b, c] = line.split(',');
    if (!c || !/^[A-Z]{2}$/.test(c) || c === 'ZZ') continue;
    if (a.includes(':')) { const x = v6hi(a), y = v6hi(b); if (x !== null && y !== null) r6.push([x, y, cc(c)]); }
    else { const x = v4(a), y = v4(b); if (x !== null && y !== null) { s4.push(x); e4.push(y); t4.push(cc(c)); } }
  }
  if (s4.length < 1000) throw new Error('Base de pays incomplète');
  country4 = ranges4Of(s4, e4, t4); country6 = Ranges6.from(r6);
  loadedAt.country = statSync(file).mtimeMs;
}
function parseList(text: string): { r4: [number, number, number][]; r6: [bigint, bigint, number][] } {
  const r4: [number, number, number][] = [], r6: [bigint, bigint, number][] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    let c = line;
    if (line.startsWith('{')) { try { const o = JSON.parse(line) as { cidr?: string }; if (!o.cidr) continue; c = o.cidr; } catch { continue; } }
    c = c.split(/[\s;,]/)[0];
    if (c.includes(':')) { const r = cidr6(c); if (r) r6.push([r[0], r[1], 1]); }
    else { const r = cidr4(c); if (r) r4.push([r[0], r[1], 1]); }
  }
  return { r4, r6 };
}
/** Fusionne les plages qui se chevauchent ou se touchent (une même liste peut contenir un bloc et une adresse incluse). */
function merge4(rows: [number, number, number][]): [number, number, number][] {
  rows.sort((a, b) => a[0] - b[0]);
  const out: [number, number, number][] = [];
  for (const r of rows) { const l = out.at(-1); if (l && r[0] <= l[1] + 1) l[1] = Math.max(l[1], r[1]); else out.push([r[0], r[1], r[2]]); }
  return out;
}
function merge6(rows: [bigint, bigint, number][]): [bigint, bigint, number][] {
  rows.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const out: [bigint, bigint, number][] = [];
  for (const r of rows) { const l = out.at(-1); if (l && r[0] <= l[1] + 1n) { if (r[1] > l[1]) l[1] = r[1]; } else out.push([r[0], r[1], r[2]]); }
  return out;
}
function loadReputation() {
  const by = new Map<string, { r4: [number, number, number][]; r6: [bigint, bigint, number][] }>();
  let newest = 0;
  for (const l of LISTS) {
    const f = join(DIR, l.file);
    if (!existsSync(f)) continue;
    const p = parseList(readFileSync(f, 'utf8'));
    const cur = by.get(l.name) ?? { r4: [], r6: [] };
    cur.r4.push(...p.r4); cur.r6.push(...p.r6); by.set(l.name, cur);
    newest = Math.max(newest, statSync(f).mtimeMs);
  }
  rep = [...by].map(([name, v]) => ({ name, r4: Ranges4.from(merge4(v.r4)), r6: Ranges6.from(merge6(v.r6)) }));
  loadedAt.reputation = newest || null;
}

// ---------------------------------------------------------------- Interrogation
export interface IpInfo { country: string | null; lists: string[] }
export function lookup(raw: string): IpInfo | null {
  const ip = norm(raw);
  if (!isPublicIp(ip)) return null;
  const n4 = v4(ip);
  if (n4 !== null) {
    const c = country4.find(n4);
    return { country: c === null ? null : ccStr(c), lists: rep.filter(l => l.r4.find(n4) !== null).map(l => l.name) };
  }
  const n6 = v6hi(ip);
  if (n6 === null) return null;
  const c = country6.find(n6);
  return { country: c === null ? null : ccStr(c), lists: rep.filter(l => l.r6.find(n6) !== null).map(l => l.name) };
}
/** Ajoute pays et réputation aux champs d'un événement (src_ip → src_country, src_reputation ; idem dst_ip). */
export function enrich(f: Record<string, string>) {
  for (const side of ['src', 'dst'] as const) {
    const ip = f[`${side}_ip`];
    if (!ip || ip.length > 64) continue;
    const i = lookup(ip);
    if (!i) continue;
    if (i.country && !f[`${side}_country`]) f[`${side}_country`] = i.country;
    if (i.lists.length) f[`${side}_reputation`] = i.lists.join(', ');
  }
}

// ---------------------------------------------------------------- Téléchargement
const UA = { 'user-agent': `Sygnx/${VERSION} (+geoip)` };
async function fetchTo(url: string, file: string, max: number, check: (b: Buffer) => boolean) {
  const r = await fetch(url, { headers: UA, signal: AbortSignal.timeout(5 * 60_000), redirect: 'follow' });
  if (!r.ok) throw new Error(`${new URL(url).hostname} : HTTP ${r.status}`);
  const b = Buffer.from(await r.arrayBuffer());
  if (b.length > max) throw new Error(`${new URL(url).hostname} : fichier trop volumineux`);
  if (!check(b)) throw new Error(`${new URL(url).hostname} : contenu inattendu`);
  mkdirSync(DIR, { recursive: true, mode: 0o700 });
  writeFileSync(`${file}.tmp`, b, { mode: 0o600 });
  renameSync(`${file}.tmp`, file);
}
export async function updateReputation() {
  const errors: string[] = [];
  for (const l of LISTS) {
    try { await fetchTo(l.url, join(DIR, l.file), 20 * 2 ** 20, b => { const t = b.toString('utf8', 0, Math.min(b.length, 4096)); return /\d+\.\d+\.\d+\.\d+|[0-9a-f]+:[0-9a-f:]+/i.test(t) && !/<html/i.test(t); }); }
    catch (e) { errors.push((e as Error).message); }
  }
  loadReputation();
  if (errors.length === LISTS.length) throw new Error(errors[0]);
  return errors;
}
export async function updateCountry(now = new Date()) {
  // Publication mensuelle : le mois en cours, sinon le précédent (en début de mois).
  const months = [0, 1].map(k => { const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - k, 1)); return d.toISOString().slice(0, 7); });
  let last: Error | null = null;
  for (const m of months) {
    try {
      await fetchTo(`https://download.db-ip.com/free/dbip-country-lite-${m}.csv.gz`, COUNTRY_FILE, 200 * 2 ** 20, b => b[0] === 0x1f && b[1] === 0x8b);
      await loadCountry();
      return m;
    } catch (e) { last = e as Error; }
  }
  throw last ?? new Error('Base de pays indisponible');
}

export function geoStatus() {
  return { enabled: ENABLED, countryAt: loadedAt.country, reputationAt: loadedAt.reputation, ranges: country4.size + country6.size, lists: rep.map(l => ({ name: l.name, entries: l.r4.size + l.r6.size })) };
}

/** Charge les bases présentes, branche l'enrichissement, puis les tient à jour (réputation : 24 h, pays : 30 j). */
export function startGeo() {
  setEnricher(enrich);
  loadReputation();
  void loadCountry().catch(e => console.error('GeoIP :', (e as Error).message));
  if (!ENABLED) return;
  const tick = async () => {
    const now = Date.now();
    if (!loadedAt.reputation || now - loadedAt.reputation > 24 * 3_600_000) await updateReputation().catch(e => console.error('Réputation IP :', (e as Error).message));
    if (!loadedAt.country || now - loadedAt.country > 30 * 86_400_000) await updateCountry().catch(e => console.error('GeoIP :', (e as Error).message));
  };
  setTimeout(() => void tick(), 20_000).unref();
  setInterval(() => void tick(), 6 * 3_600_000).unref();
}

/** Pour les tests : charge des listes et une base de pays depuis des fichiers donnés. */
export async function loadForTest(country: string | null, lists: Record<string, string>) {
  if (country) await loadCountry(country);
  rep = Object.entries(lists).map(([name, text]) => { const p = parseList(text); return { name, r4: Ranges4.from(merge4(p.r4)), r6: Ranges6.from(merge6(p.r6)) }; });
}
