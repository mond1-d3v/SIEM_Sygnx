// Règles Sigma de l'organisation : stockage, activation, import (fichiers .yml collés ou chargés, ou paquet officiel
// SigmaHQ téléchargé depuis GitHub), essai sur les derniers événements. Toute modification est tracée dans l'audit.
// Les règles sont recompilées au démarrage et à chaque modification ; le moteur est indexé par source de journaux.
import { db } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { allow } from './security.ts';
import { VERSION } from './config.ts';
import { setSigmaMatcher } from './rules.ts';
import { compileSigmaText, compileSigma, Ctx, SigmaEngine, type CompiledSigma, type CompileResult } from './sigma.ts';
import { parseYaml } from './yaml.ts';
import { readZip, ZipError } from './zip.ts';

db.exec(`CREATE TABLE IF NOT EXISTS sigma_rules (
  id TEXT PRIMARY KEY, uuid TEXT NOT NULL UNIQUE, title TEXT NOT NULL, level INTEGER NOT NULL, sigma_level TEXT NOT NULL, status TEXT NOT NULL,
  logsource TEXT NOT NULL, author TEXT NOT NULL, mitre TEXT, yaml TEXT NOT NULL, origin TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL
)`);
interface Row { id: string; uuid: string; title: string; level: number; sigma_level: string; status: string; logsource: string; author: string; mitre: string | null; yaml: string; origin: string; enabled: number; created_by: string; created_at: number }

const MAX_RULES = 5000;
const LEVELS = ['informational', 'low', 'medium', 'high', 'critical'];
let engine = new SigmaEngine([]);

/** Recompile les règles actives et branche le moteur dans la classification. */
export function reloadSigma(): number {
  const rows = db.prepare('SELECT yaml FROM sigma_rules WHERE enabled = 1').all() as { yaml: string }[];
  const list: CompiledSigma[] = [];
  for (const r of rows) { try { const c = compileSigma(parseYaml(r.yaml)[0]); if (c.ok) list.push(c.rule); } catch { /* règle devenue illisible : ignorée */ } }
  engine = new SigmaEngine(list);
  setSigmaMatcher(list.length ? (msg, source, f) => engine.match(msg, source, f) : null);
  return list.length;
}

/** Ré-émet le YAML d'une règle isolée : chaque document est stocké seul, tel qu'importé. */
function splitDocs(text: string): string[] {
  const out: string[] = []; let cur: string[] = [];
  for (const l of text.replace(/^\uFEFF/, '').split(/\r?\n/)) { if (/^---\s*(#.*)?$/.test(l)) { if (cur.join('').trim()) out.push(cur.join('\n')); cur = []; } else cur.push(l); }
  if (cur.join('').trim()) out.push(cur.join('\n'));
  return out;
}
interface Outcome { imported: number; updated: number; rejected: { title: string; error: string }[] }
function store(texts: { yaml: string; origin: string }[], login: string, keepEnabled = true): Outcome {
  const res: Outcome = { imported: 0, updated: 0, rejected: [] };
  const count = () => (db.prepare('SELECT count(*) AS n FROM sigma_rules').get() as { n: number }).n;
  const get = db.prepare('SELECT id, enabled FROM sigma_rules WHERE uuid = ?');
  const ins = db.prepare('INSERT INTO sigma_rules (id, uuid, title, level, sigma_level, status, logsource, author, mitre, yaml, origin, enabled, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)');
  const upd = db.prepare('UPDATE sigma_rules SET title = ?, level = ?, sigma_level = ?, status = ?, logsource = ?, author = ?, mitre = ?, yaml = ?, origin = ?, enabled = ? WHERE uuid = ?');
  db.exec('BEGIN');
  try {
    let n = count();
    for (const t of texts) {
      const one = compileSigmaText(t.yaml);
      if (one.error) { res.rejected.push({ title: '(fichier)', error: one.error }); continue; }
      const c = one.results[0];
      if (!c) continue;
      if (!c.ok) { res.rejected.push({ title: c.title, error: c.error }); continue; }
      const r = c.rule, title = r.rule.title!.replace(/ \(Sigma\)$/, '');
      const prev = get.get(r.uuid) as { id: string; enabled: number } | undefined;
      if (prev) { upd.run(title, r.rule.level, r.sigmaLevel, r.status, r.logsource, r.author, r.rule.mitre ?? null, t.yaml, t.origin, keepEnabled ? prev.enabled : 1, r.uuid); res.updated++; continue; }
      if (n >= MAX_RULES) { res.rejected.push({ title, error: `limite de ${MAX_RULES} règles atteinte` }); continue; }
      const clash = db.prepare('SELECT 1 FROM sigma_rules WHERE id = ?').get(r.rule.id);
      if (clash) { res.rejected.push({ title, error: 'identifiant en collision avec une règle existante' }); continue; }
      ins.run(r.rule.id, r.uuid, title, r.rule.level, r.sigmaLevel, r.status, r.logsource, r.author, r.rule.mitre ?? null, t.yaml, t.origin, login, Date.now()); n++; res.imported++;
    }
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  reloadSigma();
  return res;
}

// ---------------------------------------------------------------- Paquet officiel SigmaHQ
const REPO = 'SigmaHQ/sigma';
interface Job { running: boolean; step: string; by: string; startedAt: number; finishedAt?: number; result?: string; error?: string }
let job: Job | null = null;
export const sigmaJob = () => job;
async function fetchBuf(url: string, max: number, accept = 'application/octet-stream'): Promise<Buffer> {
  const u = new URL(url);
  if (u.protocol !== 'https:' || !['api.github.com', 'github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com'].includes(u.hostname)) throw new Error('adresse de téléchargement inattendue');
  const r = await fetch(url, { headers: { 'user-agent': `Sygnx/${VERSION} (+sigma)`, accept }, signal: AbortSignal.timeout(120_000), redirect: 'follow' });
  if (!r.ok) throw new Error(`GitHub : HTTP ${r.status}`);
  if (!/^(api\.)?github\.com$|githubusercontent\.com$/.test(new URL(r.url).hostname)) throw new Error('redirection inattendue');
  const b = Buffer.from(await r.arrayBuffer());
  if (b.length > max) throw new Error('fichier trop volumineux');
  return b;
}
export async function importSigmaHQ(minLevel: string, login: string, ip: string) {
  job = { running: true, step: 'Recherche de la dernière publication', by: login, startedAt: Date.now() };
  const j = job;
  try {
    const rel = JSON.parse((await fetchBuf(`https://api.github.com/repos/${REPO}/releases/latest`, 2 * 2 ** 20, 'application/vnd.github+json')).toString('utf8')) as { tag_name?: string; assets?: { name: string; browser_download_url: string }[] };
    const tag = String(rel.tag_name ?? '').slice(0, 40);
    const asset = rel.assets?.find(a => a.name === 'sigma_core.zip');
    if (!/^r\d{4}-\d{2}-\d{2}$/.test(tag) || !asset) throw new Error('publication SigmaHQ inattendue');
    j.step = `Téléchargement du paquet ${tag}`;
    const zip = await fetchBuf(asset.browser_download_url, 50 * 2 ** 20);
    j.step = 'Lecture et compilation des règles';
    const files = readZip(zip, { filter: n => /^rules[^/]*\/.+\.ya?ml$/i.test(n), maxEntryBytes: 512 * 1024 });
    const min = LEVELS.indexOf(minLevel);
    const keep: { yaml: string; origin: string }[] = []; let skippedLevel = 0, skippedStatus = 0;
    for (const f of files) {
      const text = f.data.toString('utf8');
      const lv = /^level:\s*(\w+)/m.exec(text)?.[1]?.toLowerCase() ?? 'medium';
      const st = /^status:\s*(\w+)/m.exec(text)?.[1]?.toLowerCase() ?? 'experimental';
      if (LEVELS.indexOf(lv) < min) { skippedLevel++; continue; }
      if (!['stable', 'test'].includes(st)) { skippedStatus++; continue; }
      keep.push({ yaml: text, origin: `SigmaHQ ${tag}` });
    }
    const r = store(keep, login);
    const unsupported = r.rejected.length;
    j.result = `${tag} : ${r.imported} ajoutée(s), ${r.updated} mise(s) à jour, ${unsupported} non applicable(s) (source non collectée…), ${skippedLevel} sous le niveau « ${minLevel} », ${skippedStatus} expérimentale(s) ignorée(s)`;
    audit({ login, ip, category: 'config', action: 'Règles Sigma importées depuis SigmaHQ', target: tag, changes: [j.result], result: 'success' });
  } catch (e) {
    j.error = (e instanceof ZipError || e instanceof Error ? e.message : 'échec').slice(0, 300);
    audit({ login, ip, category: 'config', action: 'Échec de l\'import des règles SigmaHQ', target: j.error, result: 'failed' });
  } finally { j.running = false; j.finishedAt = Date.now(); j.step = j.error ? 'Échec' : 'Terminé'; }
}

// ---------------------------------------------------------------- Routes
const out = (r: Row & { hits?: number | null; last_hit?: number | null }) => ({ id: r.id, uuid: r.uuid, title: r.title, level: r.level, sigmaLevel: r.sigma_level, status: r.status, logsource: r.logsource, author: r.author, mitre: r.mitre, origin: r.origin, enabled: !!r.enabled, createdBy: r.created_by, createdAt: r.created_at, hits: r.hits ?? 0, lastHit: r.last_hit ?? null });
function preview(results: CompileResult[]) {
  const ok = results.filter((x): x is Extract<CompileResult, { ok: true }> => x.ok).map(x => x.rule);
  const rows = db.prepare('SELECT host, ts, source, msg, fields FROM events ORDER BY id DESC LIMIT 5000').all() as { host: string; ts: number; source: string; msg: string; fields: string }[];
  const matched: { rule: string; host: string; at: number; source: string; msg: string }[] = []; let matches = 0;
  for (const e of rows) {
    const c = new Ctx({ msg: e.msg, source: e.source, fields: JSON.parse(e.fields) as Record<string, string> });
    for (const r of ok) if (r.test(c)) { matches++; if (matched.length < 8) matched.push({ rule: r.rule.title!, host: e.host, at: e.ts, source: e.source, msg: e.msg.slice(0, 300) }); }
  }
  return {
    rules: results.map(x => (x.ok ? { ok: true, id: x.rule.rule.id, title: x.rule.rule.title!.replace(/ \(Sigma\)$/, ''), level: x.rule.rule.level, sigmaLevel: x.rule.sigmaLevel, logsource: x.rule.logsource, mitre: x.rule.rule.mitre ?? null } : { ok: false, title: x.title, error: x.error })),
    scanned: rows.length, matches, sample: matched,
  };
}
const yamlIn = (b: Record<string, unknown>) => {
  if (typeof b.yaml !== 'string' || !b.yaml.trim()) throw new HttpError(400, 'champ_invalide', 'yaml');
  if (b.yaml.length > 1024 * 1024) throw new HttpError(413, 'trop_volumineux');
  return b.yaml;
};

export function registerSigmaRoutes() {
  route('GET', '/api/sigma', c => {
    requireUser(c);
    const rows = db.prepare('SELECT s.*, h.hits, h.last_hit FROM sigma_rules s LEFT JOIN rule_hits h ON h.rule = s.id ORDER BY s.enabled DESC, s.level DESC, s.title').all() as unknown as (Row & { hits: number | null; last_hit: number | null })[];
    return { rules: rows.map(out), active: engine.size, job };
  });
  route('POST', '/api/sigma/preview', async c => {
    const s = requireUser(c, 'security.manage');
    if (!allow(`sigmaprev:${s.user.login}`, 30, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const r = compileSigmaText(yamlIn(await readJson(c, 1100 * 1024)));
    if (r.error) throw new HttpError(400, 'yaml_invalide', r.error);
    if (r.results.length > 200) throw new HttpError(400, 'trop_de_regles', 'Au plus 200 règles par import');
    return preview(r.results);
  });
  route('POST', '/api/sigma/import', async c => {
    const s = requireUser(c, 'security.manage');
    if (!allow(`sigmaimp:${s.user.login}`, 20, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const docs = splitDocs(yamlIn(await readJson(c, 1100 * 1024)));
    if (docs.length > 200) throw new HttpError(400, 'trop_de_regles', 'Au plus 200 règles par import');
    const r = store(docs.map(yaml => ({ yaml, origin: 'Import manuel' })), s.user.login, false);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règles Sigma importées : ${r.imported} ajoutée(s), ${r.updated} mise(s) à jour`, changes: r.rejected.slice(0, 20).map(x => `Refusée : ${x.title} (${x.error})`), result: r.imported + r.updated ? 'success' : 'failed' });
    return r;
  });
  route('POST', '/api/sigma/sigmahq', async c => {
    const s = requireUser(c, 'security.manage');
    const b = await readJson(c, 1024);
    const minLevel = typeof b.minLevel === 'string' && LEVELS.includes(b.minLevel) ? b.minLevel : 'medium';
    if (job?.running) throw new HttpError(409, 'import_en_cours');
    if (!allow(`sigmahq:${s.user.login}`, 4, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Import des règles SigmaHQ lancé (niveau minimal : ${minLevel})`, result: 'info' });
    void importSigmaHQ(minLevel, s.user.login, c.ip);
    return { started: true };
  });
  route('POST', '/api/sigma/bulk', async c => {
    const s = requireUser(c, 'security.manage');
    const b = await readJson(c, 1024);
    if (b.action !== 'enable' && b.action !== 'disable' && b.action !== 'delete') throw new HttpError(400, 'champ_invalide', 'action');
    const origin = typeof b.origin === 'string' && b.origin.length <= 60 ? b.origin : null;
    const where = origin ? 'WHERE origin = ?' : '';
    const args = origin ? [origin] : [];
    const n = b.action === 'delete' ? Number(db.prepare(`DELETE FROM sigma_rules ${where}`).run(...args).changes)
      : Number(db.prepare(`UPDATE sigma_rules SET enabled = ? ${where}`).run(b.action === 'enable' ? 1 : 0, ...args).changes);
    reloadSigma();
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règles Sigma : ${b.action === 'delete' ? 'suppression' : b.action === 'enable' ? 'activation' : 'désactivation'} de ${n} règle(s)${origin ? ` (${origin})` : ''}`, result: 'success' });
    return { changed: n };
  });
  route('POST', '/api/sigma/:id', async c => {
    const s = requireUser(c, 'security.manage');
    const row = db.prepare('SELECT * FROM sigma_rules WHERE id = ?').get(c.params.id) as Row | undefined;
    if (!row) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 1024);
    if (b.delete === true) {
      db.prepare('DELETE FROM sigma_rules WHERE id = ?').run(row.id);
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règle Sigma supprimée : ${row.title}`, target: row.id, result: 'success' });
    } else if (typeof b.enabled === 'boolean') {
      db.prepare('UPDATE sigma_rules SET enabled = ? WHERE id = ?').run(b.enabled ? 1 : 0, row.id);
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Règle Sigma ${b.enabled ? 'activée' : 'désactivée'} : ${row.title}`, target: row.id, result: 'success' });
    } else throw new HttpError(400, 'champ_invalide');
    reloadSigma();
    return { ok: true };
  });
  route('GET', '/api/sigma/:id/yaml', c => {
    requireUser(c);
    const row = db.prepare('SELECT yaml FROM sigma_rules WHERE id = ?').get(c.params.id) as { yaml: string } | undefined;
    if (!row) throw new HttpError(404, 'introuvable');
    return { yaml: row.yaml };
  });
}

export function startSigma() { reloadSigma(); }
