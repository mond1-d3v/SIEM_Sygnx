// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Analyses Trivy (Aqua Security, open source) lancées par le serveur Sygnx :
//  - images de conteneurs (registre public ou privé) : vulnérabilités des paquets système et applicatifs ;
//  - fichiers d'infrastructure (Dockerfile, docker-compose, Kubernetes, Terraform…) : erreurs de configuration.
// Trivy n'a pas besoin de Docker : il télécharge les couches de l'image directement depuis le registre.
// Sécurité : arguments passés sans shell (aucune injection), référence d'image validée, une analyse à la fois,
// délai maximal, réservé aux administrateurs et tracé dans le journal. Les résultats sont enrichis par KEV / EPSS / NVD.
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir, homedir } from 'node:os';
import { randomBytes } from 'node:crypto';
import { config } from './config.ts';
import { db, getSetting } from './db.ts';
import { HttpError, readJson, route, str } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { allow } from './security.ts';
import { epssOf, kevOf, cvssOf, enqueueCvss, CVE_RE } from './vulns.ts';

db.exec(`CREATE TABLE IF NOT EXISTS trivy_scans (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, by TEXT NOT NULL, at INTEGER NOT NULL, finished_at INTEGER,
  status TEXT NOT NULL, summary TEXT, result TEXT, error TEXT
)`);
// Analyses interrompues par un redémarrage du serveur.
db.prepare("UPDATE trivy_scans SET status = 'failed', error = 'Serveur redémarré pendant l''analyse' WHERE status IN ('running', 'queued')").run();

const IMAGE_RE = /^[a-z0-9](?:[a-z0-9._\-/:@]{0,254})$/i;
export const cacheDir = join(config.dataDir, 'trivy-cache');

/** Emplacement de Trivy : SYGNX_TRIVY, sinon la version installée par Sygnx (Services & mises à jour), le PATH, l'installation winget. */
function findTrivy(): string | null {
  const cands = [process.env.SYGNX_TRIVY, getSetting('trivy.bin'), 'trivy'];
  if (process.platform === 'win32') {
    const base = join(homedir(), 'AppData', 'Local', 'Microsoft', 'WinGet', 'Packages');
    try { for (const d of readdirSync(base)) if (d.startsWith('AquaSecurity.Trivy')) cands.push(join(base, d, 'trivy.exe')); } catch { /* absent */ }
  }
  for (const c of cands) {
    if (!c) continue;
    try { const r = spawnSync(c, ['--version'], { timeout: 10_000, encoding: 'utf8', windowsHide: true }); if (r.status === 0) return c; } catch { /* suivant */ }
  }
  return null;
}
let bin: string | null | undefined; let version = '';
function trivy() {
  if (bin === undefined) {
    bin = findTrivy();
    if (bin) version = /Version:\s*(\S+)/.exec(spawnSync(bin, ['--version'], { encoding: 'utf8', windowsHide: true }).stdout ?? '')?.[1] ?? '';
  }
  return bin;
}
export const trivyStatus = () => ({ available: !!trivy(), version, bin: bin ?? null });
/** Après une mise à jour : relit l'emplacement et la version de Trivy. */
export function resetTrivy() { bin = undefined; version = ''; return trivyStatus(); }

export function run(args: string[], timeoutMs: number): Promise<{ code: number | null; out: string; err: string }> {
  return new Promise((resolve, reject) => {
    const b = trivy(); if (!b) return reject(new HttpError(503, 'trivy_absent'));
    const p = spawn(b, args, { windowsHide: true, env: { ...process.env, TRIVY_NO_PROGRESS: 'true', TRIVY_DISABLE_VEX_NOTICE: 'true' } });
    let out = '', err = '';
    p.stdout.on('data', (d: Buffer) => { if (out.length < 64 * 1024 * 1024) out += d.toString('utf8'); });
    p.stderr.on('data', (d: Buffer) => { if (err.length < 64 * 1024) err += d.toString('utf8'); });
    const t = setTimeout(() => p.kill(), timeoutMs);
    p.on('error', e => { clearTimeout(t); reject(e); });
    p.on('close', code => { clearTimeout(t); resolve({ code, out, err }); });
  });
}

// ---------------------------------------------------------------- Normalisation des résultats
type TVuln = { VulnerabilityID: string; PkgName: string; InstalledVersion?: string; FixedVersion?: string; Status?: string; Severity?: string; Title?: string; PrimaryURL?: string; CVSS?: Record<string, { V3Score?: number; V40Score?: number; V2Score?: number; V3Vector?: string }> };
type TMis = { ID: string; Title?: string; Message?: string; Resolution?: string; Severity?: string; PrimaryURL?: string; Status?: string; CauseMetadata?: { StartLine?: number; EndLine?: number } };
type TResult = { Target: string; Class?: string; Type?: string; Vulnerabilities?: TVuln[]; Misconfigurations?: TMis[] };
const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const sevKey = (s?: string) => (SEVS.includes((s ?? '').toUpperCase()) ? (s ?? '').toUpperCase() : 'UNKNOWN');

function normImage(j: { ArtifactName?: string; Metadata?: { OS?: { Family?: string; Name?: string; EOSL?: boolean }; ImageID?: string; RepoDigests?: string[] }; Results?: TResult[] }) {
  const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  const vulns: { id: string; pkg: string; installed: string; fixed: string; severity: string; title: string; target: string; cvss: number | null; epss: number | null; kev: boolean; url: string }[] = [];
  const cves: string[] = [];
  for (const r of j.Results ?? []) for (const v of r.Vulnerabilities ?? []) {
    const sev = sevKey(v.Severity); counts[sev]++;
    const nvd = v.CVSS?.nvd ?? Object.values(v.CVSS ?? {})[0];
    const isCve = CVE_RE.test(v.VulnerabilityID);
    if (isCve) cves.push(v.VulnerabilityID);
    if (vulns.length < 3000) vulns.push({
      id: v.VulnerabilityID, pkg: v.PkgName, installed: v.InstalledVersion ?? '', fixed: v.FixedVersion ?? '', severity: sev, title: (v.Title ?? '').slice(0, 300), target: r.Target,
      cvss: nvd?.V40Score ?? nvd?.V3Score ?? (isCve ? cvssOf(v.VulnerabilityID)?.score : undefined) ?? nvd?.V2Score ?? null,
      epss: isCve ? epssOf(v.VulnerabilityID)?.p ?? null : null, kev: isCve && !!kevOf(v.VulnerabilityID), url: /^https:\/\//.test(v.PrimaryURL ?? '') ? v.PrimaryURL! : '',
    });
  }
  enqueueCvss([...new Set(cves)].filter(id => !vulns.find(v => v.id === id)?.cvss));
  const rank = (s: string) => SEVS.indexOf(s);
  vulns.sort((a, b) => Number(b.kev) - Number(a.kev) || rank(a.severity) - rank(b.severity) || (b.epss ?? 0) - (a.epss ?? 0));
  const os = j.Metadata?.OS;
  return {
    summary: { counts, total: Object.values(counts).reduce((a, b) => a + b, 0), kev: vulns.filter(v => v.kev).length, fixable: vulns.filter(v => v.fixed).length, os: os ? `${os.Family ?? ''} ${os.Name ?? ''}`.trim() : '', eosl: !!os?.EOSL },
    result: { image: j.ArtifactName ?? '', digest: j.Metadata?.RepoDigests?.[0] ?? '', targets: (j.Results ?? []).map(r => ({ target: r.Target, type: r.Type ?? '', n: r.Vulnerabilities?.length ?? 0 })), vulns },
  };
}

function normConfig(j: { Results?: TResult[] }) {
  const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  const issues: { id: string; title: string; message: string; fix: string; severity: string; file: string; line: number | null; url: string }[] = [];
  for (const r of j.Results ?? []) for (const m of r.Misconfigurations ?? []) {
    if (m.Status && m.Status !== 'FAIL') continue;
    const sev = sevKey(m.Severity); counts[sev]++;
    issues.push({ id: m.ID, title: (m.Title ?? '').slice(0, 300), message: (m.Message ?? '').slice(0, 600), fix: (m.Resolution ?? '').slice(0, 600), severity: sev, file: r.Target, line: m.CauseMetadata?.StartLine ?? null, url: /^https:\/\//.test(m.PrimaryURL ?? '') ? m.PrimaryURL! : '' });
  }
  issues.sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity));
  return { summary: { counts, total: issues.length, files: (j.Results ?? []).length }, result: { issues: issues.slice(0, 2000) } };
}

// ---------------------------------------------------------------- File d'attente (une analyse à la fois)
const jobs: (() => Promise<void>)[] = []; let busy = false;
async function next() {
  if (busy) return; busy = true;
  try { while (jobs.length) await jobs.shift()!(); } finally { busy = false; }
}
const finish = (id: string, status: 'done' | 'failed', data: { summary?: unknown; result?: unknown; error?: string }) =>
  db.prepare('UPDATE trivy_scans SET status = ?, finished_at = ?, summary = ?, result = ?, error = ? WHERE id = ?')
    .run(status, Date.now(), data.summary ? JSON.stringify(data.summary) : null, data.result ? JSON.stringify(data.result) : null, data.error ?? null, id);
const errLine = (err: string) => (err.split('\n').map(l => l.trim()).filter(l => /FATAL|ERROR|error/i.test(l)).pop() ?? err.trim().split('\n').pop() ?? 'échec').replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').slice(0, 400);

type Row = { id: string; kind: string; target: string; by: string; at: number; finished_at: number | null; status: string; summary: string | null; result?: string | null; error: string | null };
const out = (r: Row, full = false) => ({
  id: r.id, kind: r.kind, target: r.target, by: r.by, at: r.at, finishedAt: r.finished_at, status: r.status, error: r.error,
  summary: r.summary ? JSON.parse(r.summary) as unknown : null, ...(full ? { result: r.result ? JSON.parse(r.result) as unknown : null } : {}),
});

export function registerTrivyRoutes() {
  route('GET', '/api/trivy', c => {
    requireUser(c);
    return { status: trivyStatus(), scans: (db.prepare('SELECT id, kind, target, by, at, finished_at, status, summary, error FROM trivy_scans ORDER BY at DESC LIMIT 50').all() as Row[]).map(r => out(r)) };
  });

  route('GET', '/api/trivy/:id', c => {
    requireUser(c);
    const r = db.prepare('SELECT * FROM trivy_scans WHERE id = ?').get(c.params.id) as Row | undefined;
    if (!r) throw new HttpError(404, 'introuvable');
    return out(r, true);
  });

  route('POST', '/api/trivy/image', async c => {
    const s = requireUser(c, 'admin');
    const image = str((await readJson(c, 2048)).image, 'image', 1, 255);
    if (!IMAGE_RE.test(image) || image.includes('..') || image.includes('//')) throw new HttpError(400, 'image_invalide');
    if (!trivy()) throw new HttpError(503, 'trivy_absent');
    if (!allow('trivy:' + s.user.login, 20, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    if ((db.prepare("SELECT COUNT(*) AS n FROM trivy_scans WHERE status IN ('queued', 'running')").get() as { n: number }).n >= 5) throw new HttpError(409, 'scan_en_cours');
    const id = randomBytes(8).toString('hex');
    db.prepare("INSERT INTO trivy_scans (id, kind, target, by, at, status) VALUES (?, 'image', ?, ?, ?, 'queued')").run(id, image, s.user.login, Date.now());
    audit({ login: s.user.login, ip: c.ip, category: 'scan', action: "Analyse Trivy d'une image de conteneur", target: image, command: `trivy image --scanners vuln --format json ${image}`, result: 'info' });
    jobs.push(async () => {
      db.prepare("UPDATE trivy_scans SET status = 'running' WHERE id = ?").run(id);
      try {
        const r = await run(['image', '--quiet', '--format', 'json', '--scanners', 'vuln', '--timeout', '15m', '--cache-dir', cacheDir, '--', image], 16 * 60_000);
        if (r.code !== 0) { finish(id, 'failed', { error: errLine(r.err) }); return; }
        finish(id, 'done', normImage(JSON.parse(r.out) as Parameters<typeof normImage>[0]));
      } catch (e) { finish(id, 'failed', { error: e instanceof HttpError ? e.code : String((e as Error).message).slice(0, 300) }); }
    });
    void next();
    return { id };
  });

  // Fichiers d'infrastructure collés ou déposés dans la console : écrits dans un dossier temporaire, analysés, puis effacés.
  route('POST', '/api/trivy/config', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 2 * 1024 * 1024);
    const files = Array.isArray(b.files) ? b.files.slice(0, 20) : [];
    if (!files.length) throw new HttpError(400, 'champ_invalide', 'files');
    if (!trivy()) throw new HttpError(503, 'trivy_absent');
    if (!allow('trivy:' + s.user.login, 60, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    const dir = mkdtempSync(join(tmpdir(), 'sygnx-iac-'));
    const names: string[] = [];
    try {
      for (const f of files as { name?: unknown; content?: unknown }[]) {
        const name = String(f.name ?? '').split(/[\\/]/).pop()!.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '').slice(0, 100) || 'fichier';
        if (typeof f.content !== 'string' || f.content.length > 512 * 1024) throw new HttpError(400, 'champ_invalide', 'content');
        let n = name, i = 1; while (names.includes(n)) n = `${i++}-${name}`;
        names.push(n); writeFileSync(join(dir, n), f.content, { mode: 0o600 });
      }
      const id = randomBytes(8).toString('hex');
      db.prepare("INSERT INTO trivy_scans (id, kind, target, by, at, status) VALUES (?, 'config', ?, ?, ?, 'running')").run(id, names.join(', ').slice(0, 250), s.user.login, Date.now());
      audit({ login: s.user.login, ip: c.ip, category: 'scan', action: "Analyse Trivy de fichiers d'infrastructure", target: names.join(', ').slice(0, 200), result: 'info' });
      const r = await run(['config', '--quiet', '--format', 'json', '--cache-dir', cacheDir, dir], 5 * 60_000);
      if (r.code !== 0) { finish(id, 'failed', { error: errLine(r.err) }); throw new HttpError(500, 'erreur', errLine(r.err)); }
      const n = normConfig(JSON.parse(r.out) as Parameters<typeof normConfig>[0]);
      finish(id, 'done', n);
      return { id, ...n };
    } finally { try { rmSync(dir, { recursive: true, force: true }); } catch { /* nettoyage */ } }
  });
}

export const trivyCacheReady = () => existsSync(cacheDir);
