// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Vulnérabilités : mises à jour de sécurité remontées par les agents (KB + CVE sous Windows, paquets sous Debian/Ubuntu,
// CVE sous RHEL/Fedora), enrichies par trois sources publiques officielles :
//  - CISA KEV (Known Exploited Vulnerabilities) : catalogue complet des failles activement exploitées, téléchargé chaque jour ;
//  - FIRST EPSS : probabilité d'exploitation à 30 jours, fichier complet (toutes les CVE) téléchargé chaque jour ;
//  - NIST NVD (API 2.0) : score CVSS officiel, vecteur, description ; à défaut, l'enregistrement CVE.org (CNA / CISA-ADP).
// Seuls des identifiants CVE publics sont envoyés à ces services : aucune information sur les machines ne quitte le serveur.
import { readFileSync, writeFileSync, existsSync, statSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { join } from 'node:path';
import { config } from './config.ts';
import { db, getSetting, setSetting } from './db.ts';
import { seal, unseal } from './security.ts';

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=';
const ENV_NVD_KEY = process.env.SYGNX_NVD_KEY ?? '';
// Clé API NVD : variable d'environnement, sinon saisie dans la console (chiffrée en base, jamais renvoyée).
let nvdKeyCache: string | undefined;
export function nvdKey(): string {
  if (ENV_NVD_KEY) return ENV_NVD_KEY;
  if (nvdKeyCache === undefined) { const s = getSetting('nvd.key'); try { nvdKeyCache = s ? unseal(s) : ''; } catch { nvdKeyCache = ''; } }
  return nvdKeyCache;
}
export const nvdKeySource = (): 'env' | 'console' | null => (ENV_NVD_KEY ? 'env' : nvdKey() ? 'console' : null);
export const NVD_KEY_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Vérifie la clé auprès de la NVD (requête réelle sur une CVE connue) : une clé refusée renvoie 403/404. */
export async function testNvdKey(k: string): Promise<'ok' | 'refusee' | 'injoignable'> {
  try {
    const r = await fetch(NVD_URL + 'CVE-2021-44228', { signal: AbortSignal.timeout(20_000), headers: { ...UA, apiKey: k } });
    return r.ok ? 'ok' : r.status === 403 || r.status === 404 || r.status === 401 ? 'refusee' : 'injoignable';
  } catch { return 'injoignable'; }
}
export function saveNvdKey(k: string | null) {
  if (k) setSetting('nvd.key', seal(k)); else db.prepare("DELETE FROM settings WHERE k = 'nvd.key'").run();
  nvdKeyCache = k ?? '';
}
const DAY = 86_400_000;
const UA = { 'user-agent': 'Sygnx/1.0 (+vulnerability enrichment)' };
const kevFile = join(config.dataDir, 'kev.json');
const epssGz = join(config.dataDir, 'epss.csv.gz');
const epssFile = join(config.dataDir, 'epss.json'); // repli : scores obtenus par l'API (si le fichier complet est indisponible)
const cvssFile = join(config.dataDir, 'cvss.json');
export const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;

// ---------------------------------------------------------------- CISA KEV
export interface KevEntry { id: string; vendor: string; product: string; name: string; added: string; due: string; ransomware: boolean; desc: string; action: string; cwes: string[] }
let kev = new Map<string, KevEntry>();
const loadJson = <T,>(f: string, fallback: T): T => { try { return JSON.parse(readFileSync(f, 'utf8')) as T; } catch { return fallback; } };

function loadKev() {
  type Raw = { cveID: string; vendorProject?: string; product?: string; vulnerabilityName?: string; dateAdded?: string; dueDate?: string; knownRansomwareCampaignUse?: string; shortDescription?: string; requiredAction?: string; cwes?: string[] };
  const j = loadJson<{ vulnerabilities?: Raw[] }>(kevFile, {});
  kev = new Map((j.vulnerabilities ?? []).filter(v => CVE_RE.test(v.cveID)).map(v => [v.cveID, {
    id: v.cveID, vendor: v.vendorProject ?? '', product: v.product ?? '', name: v.vulnerabilityName ?? '', added: v.dateAdded ?? '', due: v.dueDate ?? '',
    ransomware: (v.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known', desc: v.shortDescription ?? '', action: v.requiredAction ?? '', cwes: Array.isArray(v.cwes) ? v.cwes.slice(0, 5) : [],
  }]));
}

// ---------------------------------------------------------------- FIRST EPSS (fichier complet)
let epss = new Map<string, [number, number]>(); // CVE → [probabilité, centile]
let epssApi: Record<string, { p: number; pct?: number; at: number }> = {};
let epssDate = '';
function loadEpss() {
  if (!existsSync(epssGz)) return;
  try {
    const text = gunzipSync(readFileSync(epssGz)).toString('utf8');
    const next = new Map<string, [number, number]>();
    let i = 0;
    for (const line of text.split('\n')) {
      if (i++ < 2) { const m = /score_date:(\d{4}-\d{2}-\d{2})/.exec(line); if (m) epssDate = m[1]; continue; }
      const a = line.indexOf(','), b = line.indexOf(',', a + 1);
      if (a < 0 || b < 0) continue;
      next.set(line.slice(0, a), [Number(line.slice(a + 1, b)), Number(line.slice(b + 1))]);
    }
    if (next.size > 1000) epss = next;
  } catch { /* fichier corrompu : on garde la version en mémoire */ }
}
export function epssOf(id: string): { p: number; pct: number | null } | null {
  const e = epss.get(id); if (e) return { p: e[0], pct: e[1] };
  const a = epssApi[id]; return a ? { p: a.p, pct: a.pct ?? null } : null;
}

// ---------------------------------------------------------------- CVSS (NVD, puis CVE.org)
export interface CvssInfo { score: number | null; severity: string; vector: string; version: string; source: string; published: string; desc: string; cwe: string; refs: string[]; at: number }
let cvss: Record<string, CvssInfo> = {};
let cvssDirty = 0;
const saveCvss = () => { if (!cvssDirty) return; try { writeFileSync(cvssFile, JSON.stringify(cvss), { mode: 0o600 }); cvssDirty = 0; } catch { /* lecture seule */ } };

type Metric = { cvssData?: { version?: string; vectorString?: string; baseScore?: number; baseSeverity?: string }; baseSeverity?: string; type?: string };
function bestNvd(m: Record<string, Metric[] | undefined> | undefined) {
  for (const k of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
    const list = m?.[k]; if (!list?.length) continue;
    const x = list.find(v => v.type === 'Primary') ?? list[0];
    if (x.cvssData?.baseScore != null) return { score: x.cvssData.baseScore, severity: (x.cvssData.baseSeverity ?? x.baseSeverity ?? '').toLowerCase(), vector: x.cvssData.vectorString ?? '', version: x.cvssData.version ?? '' };
  }
  return null;
}

async function fromNvd(id: string): Promise<CvssInfo | null | 'missing'> {
  const r = await fetch(NVD_URL + id, { signal: AbortSignal.timeout(20_000), headers: { ...UA, ...(nvdKey() ? { apiKey: nvdKey() } : {}) } });
  if (r.status === 404) return 'missing';
  if (!r.ok) return null; // 403/429/503 : limite de débit ou panne → on réessaiera
  const j = (await r.json()) as { vulnerabilities?: { cve: { published?: string; descriptions?: { lang: string; value: string }[]; metrics?: Record<string, Metric[]>; weaknesses?: { description?: { value: string }[] }[]; references?: { url: string }[] } }[] };
  const c = j.vulnerabilities?.[0]?.cve;
  if (!c) return 'missing';
  const b = bestNvd(c.metrics);
  return {
    score: b?.score ?? null, severity: b?.severity ?? '', vector: b?.vector ?? '', version: b?.version ?? '', source: b ? 'NVD' : 'NVD (non évaluée)',
    published: (c.published ?? '').slice(0, 10), desc: (c.descriptions?.find(d => d.lang === 'en')?.value ?? '').slice(0, 1200),
    cwe: c.weaknesses?.flatMap(w => w.description ?? []).map(d => d.value).find(v => /^CWE-\d+$/.test(v)) ?? '',
    refs: (c.references ?? []).map(x => x.url).filter(u => /^https:\/\//.test(u)).slice(0, 6), at: Date.now(),
  };
}

/** Repli : enregistrement officiel CVE.org (dépôt cvelistV5), métriques du CNA ou de CISA-ADP (« vulnrichment »). */
async function fromCveOrg(id: string): Promise<CvssInfo | null> {
  const [, year, num] = /^CVE-(\d{4})-(\d+)$/.exec(id)!;
  const bucket = num.length <= 3 ? '0xxx' : `${num.slice(0, -3)}xxx`;
  const r = await fetch(`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${year}/${bucket}/${id}.json`, { signal: AbortSignal.timeout(20_000), headers: UA });
  if (!r.ok) return null;
  type C = { metrics?: Record<string, { baseScore?: number; baseSeverity?: string; vectorString?: string; version?: string } | undefined>[]; descriptions?: { lang: string; value: string }[]; problemTypes?: { descriptions?: { cweId?: string }[] }[]; references?: { url: string }[] };
  const j = (await r.json()) as { cveMetadata?: { datePublished?: string }; containers?: { cna?: C; adp?: C[] } };
  const cs = [j.containers?.cna, ...(j.containers?.adp ?? [])].filter(Boolean) as C[];
  let best: { score: number; severity: string; vector: string; version: string; src: string } | null = null;
  for (const [i, c] of cs.entries()) for (const m of c.metrics ?? []) for (const k of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0']) {
    const v = m[k]; if (v?.baseScore == null || best) continue;
    best = { score: v.baseScore, severity: (v.baseSeverity ?? '').toLowerCase(), vector: v.vectorString ?? '', version: v.version ?? k.slice(5).replace('_', '.'), src: i === 0 ? 'CVE.org (CNA)' : 'CVE.org (CISA-ADP)' };
  }
  const cna = j.containers?.cna;
  return {
    score: best?.score ?? null, severity: best?.severity ?? '', vector: best?.vector ?? '', version: best?.version ?? '', source: best?.src ?? 'CVE.org (non évaluée)',
    published: (j.cveMetadata?.datePublished ?? '').slice(0, 10), desc: (cna?.descriptions?.find(d => d.lang.startsWith('en'))?.value ?? '').slice(0, 1200),
    cwe: cna?.problemTypes?.flatMap(p => p.descriptions ?? []).map(d => d.cweId ?? '').find(Boolean) ?? '',
    refs: (cna?.references ?? []).map(x => x.url).filter(u => /^https:\/\//.test(u)).slice(0, 6), at: Date.now(),
  };
}

// File d'attente : l'API NVD limite à 5 requêtes / 30 s sans clé (50 avec SYGNX_NVD_KEY).
const queue: string[] = []; const queued = new Set<string>();
let lastNvd = 0, nvdBackoffUntil = 0, pumping = false;
const spacing = () => (nvdKey() ? 700 : 6500);
async function fetchCvss(id: string): Promise<CvssInfo | null> {
  let info: CvssInfo | null = null;
  if (Date.now() >= nvdBackoffUntil) {
    const wait = lastNvd + spacing() - Date.now();
    lastNvd = Math.max(Date.now(), lastNvd + spacing());
    if (wait > 0) await new Promise(r => setTimeout(r, wait));
    try {
      const r = await fromNvd(id);
      if (r === null) nvdBackoffUntil = Date.now() + 60_000; else if (r !== 'missing') info = r;
    } catch { nvdBackoffUntil = Date.now() + 60_000; }
  }
  if (!info || info.score == null) { try { const o = await fromCveOrg(id); if (o && (o.score != null || !info)) info = { ...o, desc: o.desc || info?.desc || '' }; } catch { /* hors ligne */ } }
  if (info) { cvss[id] = info; cvssDirty++; if (cvssDirty >= 20) saveCvss(); }
  return info;
}
function enqueue(ids: string[], front = false) {
  const fresh = ids.filter(id => CVE_RE.test(id) && !queued.has(id) && (!cvss[id] || (cvss[id].score == null && Date.now() - cvss[id].at > 7 * DAY)));
  fresh.forEach(id => queued.add(id));
  if (front) queue.unshift(...fresh); else queue.push(...fresh);
  void pump();
}
async function pump() {
  if (pumping) return; pumping = true;
  try { while (queue.length) { const id = queue.shift()!; queued.delete(id); if (!cvss[id] || cvss[id].score == null) await fetchCvss(id); } }
  finally { pumping = false; saveCvss(); }
}

/** Fiche complète d'une CVE (recherche à la demande) : CVSS officiel, EPSS, présence dans le catalogue KEV, machines touchées. */
export async function lookup(id: string) {
  const info = cvss[id] && cvss[id].score != null ? cvss[id] : (await fetchCvss(id)) ?? cvss[id] ?? null;
  let e = epssOf(id);
  if (!e) { await epssFromApi([id]); e = epssOf(id); }
  return { id, cvss: info, epss: e, kev: kev.get(id) ?? null, fleet: vulns().find(v => v.id === id)?.machines ?? [] };
}

async function epssFromApi(ids: string[]) {
  for (let i = 0; i < ids.length && i < 1000; i += 100) {
    try {
      const r = await fetch(`https://api.first.org/data/v1/epss?cve=${ids.slice(i, i + 100).join(',')}`, { signal: AbortSignal.timeout(20_000), headers: UA });
      if (!r.ok) break;
      const j = (await r.json()) as { data?: { cve: string; epss: string; percentile?: string }[] };
      for (const d of j.data ?? []) epssApi[d.cve] = { p: Number(d.epss) || 0, pct: Number(d.percentile) || 0, at: Date.now() };
    } catch { break; }
  }
  try { writeFileSync(epssFile, JSON.stringify(epssApi), { mode: 0o600 }); } catch { /* lecture seule */ }
}

const stale = (f: string) => !existsSync(f) || Date.now() - statSync(f).mtimeMs > DAY;
async function download(url: string, file: string, check: (b: Buffer) => boolean) {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(60_000), headers: UA });
    if (!r.ok) return false;
    const b = Buffer.from(await r.arrayBuffer());
    if (!check(b)) return false;
    writeFileSync(file, b, { mode: 0o600 });
    return true;
  } catch { return false; }
}

let refreshing: Promise<void> | null = null;
export function refreshFeeds(force = false): Promise<void> {
  refreshing ??= (async () => {
    if (force || stale(kevFile)) await download(KEV_URL, kevFile, b => { try { return Array.isArray((JSON.parse(b.toString('utf8')) as { vulnerabilities?: unknown }).vulnerabilities); } catch { return false; } });
    loadKev();
    if (force || stale(epssGz) || !epss.size) { await download(EPSS_URL, epssGz, b => b.length > 100_000 && b[0] === 0x1f && b[1] === 0x8b); loadEpss(); }
    // Repli EPSS par l'API si le fichier complet n'a pas pu être chargé.
    if (!epss.size) await epssFromApi([...new Set(items().flatMap(i => i.cves))].filter(c => !epssApi[c] || Date.now() - epssApi[c].at > DAY));
    // CVSS : d'abord les CVE présentes sur le parc, puis le catalogue KEV (les plus récentes d'abord).
    enqueue([...new Set(items().flatMap(i => i.cves))], true);
    enqueue([...kev.values()].sort((a, b) => b.added.localeCompare(a.added)).map(k => k.id));
  })().finally(() => { refreshing = null; });
  return refreshing;
}

// ---------------------------------------------------------------- Vulnérabilités du parc
interface Item { host: string; platform: string; kb?: string; title?: string; severity?: string; cves: string[]; pkg?: string; from?: string; to?: string }
function items(): Item[] {
  const rows = db.prepare("SELECT hostname, platform, updates FROM agents WHERE revoked = 0 AND updates IS NOT NULL").all() as { hostname: string; platform: string; updates: string }[];
  const out: Item[] = [];
  for (const r of rows) {
    let u: { items?: unknown[] } = {};
    try { u = JSON.parse(r.updates) as typeof u; } catch { continue; }
    for (const x of (u.items ?? []).slice(0, 300)) {
      const o = (typeof x === 'object' && x ? x : {}) as Record<string, unknown>;
      const s = (v: unknown, n = 200) => (typeof v === 'string' ? v.slice(0, n) : undefined);
      const cves = (Array.isArray(o.cves) ? o.cves : o.cve ? [o.cve] : []).map(c => String(c)).filter(c => CVE_RE.test(c));
      out.push({ host: r.hostname, platform: r.platform, kb: s(o.kb, 80), title: s(o.title, 300), severity: s(o.severity, 40), cves, pkg: s(o.pkg), from: s(o.from, 80), to: s(o.to, 80) });
    }
  }
  return out;
}

/** Note CVSS estimée depuis la gravité de l'éditeur, en attendant (ou à défaut) le score officiel. */
const EST: Record<string, number> = { critical: 9.3, important: 7.8, high: 7.8, moderate: 5.5, medium: 5.5, low: 3.1 };

export function vulns() {
  const by = new Map<string, { id: string; title: string; cvss: number; epss: number; epssPct: number | null; kev: boolean; pkg: string; fixed: string; machines: Set<string>; published: string; estimated: boolean; vector?: string; kevDue?: string; ransomware?: boolean }>();
  for (const i of items()) {
    const sev = (i.severity ?? '').toLowerCase();
    const keys = i.cves.length ? i.cves : [i.kb || i.pkg || i.title || '?'];
    for (const k of keys) {
      const isCve = CVE_RE.test(k);
      const real = isCve ? cvss[k] : undefined;
      const k2 = isCve ? kev.get(k) : undefined;
      const e = isCve ? epssOf(k) : null;
      const v = by.get(k) ?? {
        id: k, title: i.title ?? (i.pkg ? `Mise à jour de sécurité du paquet ${i.pkg}` : k),
        cvss: real?.score ?? EST[sev] ?? (i.pkg && !isCve ? 7.0 : 5.0), epss: e?.p ?? 0, epssPct: e?.pct ?? null, kev: !!k2,
        pkg: i.kb ? `Windows (${i.kb})` : i.pkg ? `${i.pkg}${i.from ? ' ' + i.from : ''}` : '—', fixed: i.kb || i.to || 'mise à jour disponible',
        machines: new Set<string>(), published: real?.published ?? '', estimated: real?.score == null, vector: real?.vector || undefined, kevDue: k2?.due, ransomware: k2?.ransomware,
      };
      if (k2?.name && !i.title) v.title = k2.name;
      v.machines.add(i.host);
      by.set(k, v);
    }
  }
  return [...by.values()].map(v => ({ ...v, machines: [...v.machines] })).sort((a, b) => Number(b.kev) - Number(a.kev) || b.cvss - a.cvss || b.machines.length - a.machines.length).slice(0, 500);
}

/** Catalogue KEV complet, filtré et paginé, enrichi des scores CVSS et EPSS connus. */
export function kevCatalog(o: { q?: string; ransomware?: boolean; offset?: number; limit?: number; sort?: string }) {
  const q = (o.q ?? '').trim().toLowerCase().slice(0, 100);
  let list = [...kev.values()];
  if (q) list = list.filter(k => `${k.id} ${k.vendor} ${k.product} ${k.name}`.toLowerCase().includes(q));
  if (o.ransomware) list = list.filter(k => k.ransomware);
  const rows = list.map(k => { const e = epssOf(k.id); const c = cvss[k.id]; return { ...k, epss: e?.p ?? null, epssPct: e?.pct ?? null, cvss: c?.score ?? null, severity: c?.severity ?? '', vector: c?.vector ?? '' }; });
  const sort = o.sort ?? 'added';
  rows.sort((a, b) => sort === 'epss' ? (b.epss ?? -1) - (a.epss ?? -1) : sort === 'cvss' ? (b.cvss ?? -1) - (a.cvss ?? -1) : b.added.localeCompare(a.added));
  const offset = Math.max(0, o.offset ?? 0), limit = Math.min(Math.max(o.limit ?? 50, 1), 200);
  return { total: rows.length, ransomware: [...kev.values()].filter(k => k.ransomware).length, items: rows.slice(offset, offset + limit) };
}

export const kevOf = (id: string) => kev.get(id) ?? null;
export const cvssOf = (id: string) => cvss[id] ?? null;
export { enqueue as enqueueCvss };

export function feedsInfo() {
  const kevWithCvss = [...kev.keys()].filter(id => cvss[id]?.score != null).length;
  return {
    kev: kev.size, kevAt: existsSync(kevFile) ? statSync(kevFile).mtimeMs : null,
    epss: epss.size || Object.keys(epssApi).length, epssAt: existsSync(epssGz) ? statSync(epssGz).mtimeMs : null, epssDate,
    cvss: Object.values(cvss).filter(c => c.score != null).length, kevWithCvss, cvssQueue: queue.length, nvdKey: !!nvdKey(),
  };
}

export function startFeeds() {
  cvss = loadJson(cvssFile, {});
  epssApi = loadJson(epssFile, {});
  loadKev(); loadEpss();
  setTimeout(() => void refreshFeeds(), 5_000).unref();
  setInterval(() => void refreshFeeds(), 6 * 3_600_000).unref();
  setInterval(saveCvss, 60_000).unref();
}
