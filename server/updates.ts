// Versions et mises à jour :
//  - version du produit Sygnx (vX.Y.Z : Z mineure, Y majeure, X refonte) et détection d'une nouvelle publication
//    (GitHub Releases du dépôt, ou manifeste JSON indiqué par SYGNX_UPDATE_URL) → bandeau dans la console ;
//  - services utilisés par Sygnx (Trivy, base de vulnérabilités Trivy, flux CISA KEV / FIRST EPSS) : version installée,
//    dernière version publiée, et mise à jour en un clic (administrateur, confirmation, tracée dans le journal).
// Sécurité de la mise à jour de Trivy : téléchargement depuis la publication officielle GitHub (aquasecurity/trivy)
// uniquement, empreinte SHA-256 vérifiée contre le fichier de sommes de contrôle de la même publication, extraction dans
// le dossier de données de Sygnx, contrôle de la version obtenue avant de basculer. Aucune commande shell.
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync, rmSync, existsSync, readdirSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { config, VERSION } from './config.ts';
import { setSetting } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { allow } from './security.ts';
import { trivyStatus, resetTrivy, run as trivyRun, cacheDir } from './trivy.ts';
import { feedsInfo, refreshFeeds } from './vulns.ts';
import { geoStatus, updateCountry, updateReputation, ENABLED as GEO_ON } from './geoip.ts';

const UA = { 'user-agent': `Sygnx/${VERSION} (+update check)`, accept: 'application/vnd.github+json' };
const VER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]{1,40})?$/;
const parse = (v: string) => (VER_RE.exec(v.trim()) ?? []).slice(1, 4).map(Number);
const cmp = (a: string, b: string) => { const x = parse(a), y = parse(b); for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0); return 0; };
const kindOf = (from: string, to: string) => { const x = parse(from), y = parse(to); return y[0] !== x[0] ? 'refonte' : y[1] !== x[1] ? 'majeure' : 'mineure'; };
const ch = (n: number) => String.fromCharCode(n);
const CTRL = new RegExp(`[${ch(0)}-${ch(8)}${ch(11)}-${ch(31)}${ch(127)}]`, 'g'); // caractères de contrôle (hors \t et \n)
const clean = (s: unknown, max: number) => (typeof s === 'string' ? s.replace(CTRL, '').slice(0, max) : '');
const inDocker = existsSync('/.dockerenv') || process.env.SYGNX_DOCKER === '1';

// ---------------------------------------------------------------- Version du produit
const REPO = process.env.SYGNX_RELEASES_REPO ?? 'mond1-d3v/SIEM_Sygnx';
const MANIFEST = process.env.SYGNX_UPDATE_URL ?? '';
const CHECK = process.env.SYGNX_UPDATE_CHECK !== '0';
interface Release { version: string; name: string; date: string; notes: string; url: string }
let latest: Release | null = null, checkedAt = 0, checkError = '';

async function checkRelease() {
  if (!CHECK) { checkError = 'desactive'; return; }
  try {
    let rel: Release | null = null;
    if (MANIFEST) {
      // Manifeste : { "version": "1.0.1", "name": "…", "date": "2027-01-10", "notes": "…", "url": "https://…" }
      const r = await fetch(MANIFEST, { signal: AbortSignal.timeout(15_000), headers: UA });
      if (!r.ok) throw new Error(String(r.status));
      const j = (await r.json()) as Record<string, unknown>;
      rel = { version: clean(j.version, 40), name: clean(j.name, 120), date: clean(j.date, 40), notes: clean(j.notes, 6000), url: clean(j.url, 500) };
    } else {
      const r = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { signal: AbortSignal.timeout(15_000), headers: UA });
      if (r.status === 404) { latest = null; checkError = 'aucune_publication'; checkedAt = Date.now(); return; }
      if (!r.ok) throw new Error(String(r.status));
      const j = (await r.json()) as { tag_name?: string; name?: string; published_at?: string; body?: string; html_url?: string };
      rel = { version: clean(j.tag_name, 40).replace(/^v/, ''), name: clean(j.name, 120), date: clean(j.published_at, 40), notes: clean(j.body, 6000), url: clean(j.html_url, 500) };
    }
    if (!VER_RE.test(rel.version)) throw new Error('version');
    if (!/^https:\/\//.test(rel.url)) rel.url = '';
    latest = rel; checkError = '';
  } catch { checkError = 'injoignable'; }
  checkedAt = Date.now();
}
function versionInfo() {
  const up = !!latest && cmp(latest.version, VERSION) > 0;
  return { current: VERSION, latest, updateAvailable: up, kind: up && latest ? kindOf(VERSION, latest.version) : null, checkedAt: checkedAt || null, error: checkError || null, docker: inDocker, source: MANIFEST ? 'manifeste' : `github:${REPO}` };
}

// ---------------------------------------------------------------- Trivy : dernière version publiée
let trivyLatest: { version: string; at: number } | null = null;
async function checkTrivy(force = false) {
  if (!force && trivyLatest && Date.now() - trivyLatest.at < 6 * 3_600_000) return;
  try {
    const r = await fetch('https://api.github.com/repos/aquasecurity/trivy/releases/latest', { signal: AbortSignal.timeout(15_000), headers: UA });
    if (!r.ok) return;
    const j = (await r.json()) as { tag_name?: string };
    const v = clean(j.tag_name, 40).replace(/^v/, '');
    if (VER_RE.test(v)) trivyLatest = { version: v, at: Date.now() };
  } catch { /* hors ligne */ }
}
function trivyAsset(v: string): string | null {
  const a = process.arch, p = process.platform;
  if (p === 'win32' && a === 'x64') return `trivy_${v}_windows-64bit.zip`;
  if (p === 'linux' && (a === 'x64' || a === 'arm64')) return `trivy_${v}_Linux-${a === 'arm64' ? 'ARM64' : '64bit'}.tar.gz`;
  if (p === 'darwin') return `trivy_${v}_macOS-${a === 'arm64' ? 'ARM64' : '64bit'}.tar.gz`;
  return null;
}
async function download(url: string, max: number): Promise<Buffer> {
  const r = await fetch(url, { signal: AbortSignal.timeout(10 * 60_000), headers: { 'user-agent': UA['user-agent'] }, redirect: 'follow' });
  if (!r.ok) throw new Error(`Téléchargement refusé (${r.status})`);
  const len = Number(r.headers.get('content-length') ?? 0);
  if (len > max) throw new Error('Fichier trop volumineux');
  const b = Buffer.from(await r.arrayBuffer());
  if (b.length > max) throw new Error('Fichier trop volumineux');
  return b;
}
function extract(archive: string, dest: string): Promise<void> {
  // Windows : tar.exe du système (bsdtar, sait lire les .zip) ; Linux / macOS : tar.
  const tar = process.platform === 'win32' ? join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe') : 'tar';
  return new Promise((res, rej) => {
    const p = spawn(tar, ['-xf', archive, '-C', dest], { windowsHide: true });
    let err = ''; p.stderr.on('data', (d: Buffer) => { err += d.toString(); });
    p.on('error', rej);
    p.on('close', c => (c === 0 ? res() : rej(new Error(`Extraction impossible : ${err.slice(0, 200)}`))));
  });
}
async function updateTrivy(step: (s: string) => void): Promise<string> {
  await checkTrivy(true);
  if (!trivyLatest) throw new Error('Impossible de joindre GitHub pour connaître la dernière version');
  const v = trivyLatest.version;
  const asset = trivyAsset(v);
  if (!asset) throw new Error(`Plateforme non prise en charge (${process.platform}/${process.arch})`);
  const base = `https://github.com/aquasecurity/trivy/releases/download/v${v}/`;
  step('Lecture des sommes de contrôle officielles');
  const sums = (await download(base + `trivy_${v}_checksums.txt`, 1_000_000)).toString('utf8');
  const want = sums.split('\n').map(l => l.trim().split(/\s+/)).find(([, f]) => f === asset)?.[0];
  if (!want || !/^[0-9a-f]{64}$/.test(want)) throw new Error('Somme de contrôle introuvable pour ' + asset);
  step(`Téléchargement de ${asset}`);
  const bin = await download(base + asset, 300_000_000);
  step('Vérification de l\'empreinte SHA-256');
  if (createHash('sha256').update(bin).digest('hex') !== want) throw new Error('Empreinte SHA-256 différente de la publication officielle : fichier rejeté');
  step('Installation');
  const root = join(config.dataDir, 'tools', 'trivy');
  const tmp = join(root, `.tmp-${randomBytes(4).toString('hex')}`);
  mkdirSync(tmp, { recursive: true, mode: 0o700 });
  try {
    const arc = join(tmp, asset);
    writeFileSync(arc, bin, { mode: 0o600 });
    await extract(arc, tmp);
    rmSync(arc, { force: true });
    const exe = process.platform === 'win32' ? 'trivy.exe' : 'trivy';
    if (!existsSync(join(tmp, exe))) throw new Error('Exécutable absent de l\'archive');
    const dir = join(root, v);
    rmSync(dir, { recursive: true, force: true });
    renameSync(tmp, dir);
    step('Contrôle de la nouvelle version');
    const prev = trivyStatus().bin;
    setSetting('trivy.bin', join(dir, exe));
    const st = resetTrivy();
    if (!st.available || st.version !== v) {
      if (prev) setSetting('trivy.bin', prev); resetTrivy();
      throw new Error('La nouvelle version ne démarre pas : retour à la version précédente');
    }
    // Anciennes versions installées par Sygnx : supprimées (la version active est conservée).
    for (const d of readdirSync(root)) if (d !== v) rmSync(join(root, d), { recursive: true, force: true });
    return v;
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}

// ---------------------------------------------------------------- Base de vulnérabilités Trivy
let dbInfo: { updatedAt: string; nextUpdate: string } | null = null;
async function readTrivyDb() {
  if (!trivyStatus().available) { dbInfo = null; return; }
  try {
    const r = await trivyRun(['version', '--format', 'json', '--cache-dir', cacheDir], 30_000);
    const j = JSON.parse(r.out) as { VulnerabilityDB?: { UpdatedAt?: string; NextUpdate?: string } };
    dbInfo = j.VulnerabilityDB ? { updatedAt: j.VulnerabilityDB.UpdatedAt ?? '', nextUpdate: j.VulnerabilityDB.NextUpdate ?? '' } : null;
  } catch { dbInfo = null; }
}

// ---------------------------------------------------------------- Tâches de mise à jour
interface Job { running: boolean; step: string; by: string; startedAt: number; finishedAt?: number; error?: string; result?: string }
const jobs = new Map<string, Job>();
const TOOLS = ['trivy', 'trivy-db', 'feeds', 'geo'] as const;
const LABEL: Record<string, string> = { trivy: 'Trivy', 'trivy-db': 'base de vulnérabilités Trivy', feeds: 'flux CISA KEV / FIRST EPSS', geo: 'bases GeoIP et réputation IP' };
type ToolId = typeof TOOLS[number];

async function toolsList() {
  await Promise.all([checkTrivy(), readTrivyDb()]);
  const t = trivyStatus(), f = feedsInfo();
  const feedsAt = Math.min(f.kevAt ?? 0, f.epssAt ?? 0);
  const managed = !!t.bin && t.bin.startsWith(join(config.dataDir, 'tools'));
  return {
    docker: inDocker,
    tools: [
      { id: 'trivy', name: 'Trivy', vendor: 'Aqua Security (open source)', role: 'Analyse des images de conteneurs et des fichiers IaC', installed: t.available ? t.version : null,
        latest: trivyLatest?.version ?? null, updateAvailable: !!trivyLatest && (!t.available || cmp(trivyLatest.version, t.version) > 0), canUpdate: !!trivyAsset(trivyLatest?.version ?? '0.0.0'),
        detail: t.available ? (managed ? 'Installé et géré par Sygnx' : `Installé sur le serveur${process.env.SYGNX_TRIVY ? ' (SYGNX_TRIVY)' : ''} ; la mise à jour installe une copie gérée par Sygnx`) : 'Non installé : « Installer » télécharge la version officielle', job: jobs.get('trivy') ?? null },
      { id: 'trivy-db', name: 'Base de vulnérabilités Trivy', vendor: 'Aqua Security (trivy-db)', role: 'Données utilisées pour les analyses d\'images (republiée toutes les 6 h)', installed: dbInfo?.updatedAt || null,
        latest: dbInfo?.nextUpdate || null, updateAvailable: t.available && (!dbInfo || Date.parse(dbInfo.nextUpdate) < Date.now()), canUpdate: t.available,
        detail: !t.available ? 'Nécessite Trivy' : dbInfo ? `Prochaine publication prévue le ${new Date(dbInfo.nextUpdate).toLocaleString('fr-FR')}` : 'Pas encore téléchargée', job: jobs.get('trivy-db') ?? null },
      { id: 'feeds', name: 'Flux CISA KEV et FIRST EPSS', vendor: 'CISA · FIRST', role: 'Failles activement exploitées et probabilité d\'exploitation', installed: feedsAt ? new Date(feedsAt).toISOString() : null,
        latest: null, updateAvailable: !feedsAt || Date.now() - feedsAt > 24 * 3_600_000, canUpdate: true,
        detail: `${f.kev} failles KEV · ${f.epss.toLocaleString('fr-FR')} scores EPSS · mise à jour automatique toutes les 6 h`, job: jobs.get('feeds') ?? null },
      geoTool(),
    ],
  };
}

function geoTool() {
  const g = geoStatus();
  const at = Math.min(g.countryAt ?? 0, g.reputationAt ?? 0);
  const lists = g.lists.map(l => `${l.name} (${l.entries.toLocaleString('fr-FR')})`).join(' · ');
  return { id: 'geo', name: 'Pays et réputation des adresses IP', vendor: 'DB-IP Lite (CC BY 4.0) · Spamhaus DROP · abuse.ch · Emerging Threats', role: 'Pays d\'origine et adresses malveillantes connues, ajoutés à chaque journal (consultation locale, aucune adresse envoyée)', installed: at ? new Date(at).toISOString() : null,
    latest: null, updateAvailable: GEO_ON && (!g.countryAt || !g.reputationAt || Date.now() - (g.reputationAt ?? 0) > 36 * 3_600_000), canUpdate: GEO_ON,
    detail: !GEO_ON ? 'Désactivé (SYGNX_GEOIP=0) : déposez les fichiers dans le dossier de données « geo » pour un serveur sans Internet' : `${g.ranges ? `${g.ranges.toLocaleString('fr-FR')} plages pays` : 'Base de pays absente'} · ${lists || 'aucune liste de réputation'} · réputation chaque jour, pays chaque mois · IP Geolocation by DB-IP (db-ip.com)`, job: jobs.get('geo') ?? null };
}

async function runJob(id: ToolId, login: string, ip: string) {
  const job: Job = { running: true, step: 'Démarrage', by: login, startedAt: Date.now() };
  jobs.set(id, job);
  const step = (s: string) => { job.step = s; };
  const label = LABEL[id][0].toUpperCase() + LABEL[id].slice(1);
  try {
    if (id === 'trivy') { const before = trivyStatus().version || 'absent'; const v = await updateTrivy(step); job.result = `${before} → ${v}`; }
    else if (id === 'trivy-db') { step('Téléchargement de la base'); const r = await trivyRun(['image', '--download-db-only', '--cache-dir', cacheDir], 15 * 60_000); if (r.code !== 0) throw new Error(r.err.split('\n').filter(Boolean).pop()?.slice(0, 200) || 'Échec'); await readTrivyDb(); job.result = dbInfo?.updatedAt ? `base du ${new Date(dbInfo.updatedAt).toLocaleString('fr-FR')}` : 'à jour'; }
    else if (id === 'geo') { step('Listes de réputation'); const errs = await updateReputation(); step('Base de pays'); const m = await updateCountry(); const g = geoStatus(); job.result = `pays ${m} · ${g.lists.reduce((a, l) => a + l.entries, 0)} blocs malveillants${errs.length ? ` · ${errs.length} liste(s) indisponible(s)` : ''}`; }
    else { step('Téléchargement des flux'); await refreshFeeds(true); const f = feedsInfo(); job.result = `${f.kev} KEV · ${f.epss} EPSS`; }
    audit({ login, ip, category: 'integration', action: `Mise à jour terminée : ${label}`, target: job.result, result: 'success' });
  } catch (e) {
    job.error = e instanceof Error ? e.message.slice(0, 300) : 'Échec';
    audit({ login, ip, category: 'integration', action: `Échec de la mise à jour : ${label}`, target: job.error, result: 'failed' });
  } finally { job.running = false; job.finishedAt = Date.now(); job.step = job.error ? 'Échec' : 'Terminé'; }
}

export function registerUpdateRoutes() {
  route('GET', '/api/version', c => { requireUser(c); return versionInfo(); });
  route('POST', '/api/version/check', async c => {
    const s = requireUser(c, 'admin');
    if (!allow(`vcheck:${s.user.login}`, 6, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    await checkRelease();
    return versionInfo();
  });
  route('GET', '/api/tools', async c => { requireUser(c); return toolsList(); });
  route('POST', '/api/tools/check', async c => {
    const s = requireUser(c, 'admin');
    if (!allow(`tcheck:${s.user.login}`, 6, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    await Promise.all([checkTrivy(true), checkRelease()]);
    return toolsList();
  });
  route('POST', '/api/tools/:id/update', async c => {
    const s = requireUser(c, 'admin');
    const id = c.params.id as ToolId;
    if (!TOOLS.includes(id)) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 1024);
    if (b.confirm !== true) throw new HttpError(400, 'confirmation_requise');
    if (jobs.get(id)?.running) throw new HttpError(409, 'maj_en_cours');
    if (!allow(`tupdate:${s.user.login}`, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    audit({ login: s.user.login, ip: c.ip, category: 'integration', action: `Mise à jour lancée (confirmée) : ${LABEL[id]}`, result: 'info' });
    void runJob(id, s.user.login, c.ip);
    return { started: true };
  });
}

export function startUpdates() {
  setTimeout(() => void checkRelease(), 8_000).unref();
  setInterval(() => void checkRelease(), 6 * 3_600_000).unref();
}
