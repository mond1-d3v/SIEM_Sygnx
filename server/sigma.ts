// Règles Sigma (format ouvert de SigmaHQ) compilées vers le moteur Sygnx.
//  - Source de journaux (logsource) → sources Sygnx : journaux Windows (agent ou Winlogbeat), Sysmon, PowerShell,
//    Defender, journaux Linux (sshd, sudo, auditd…). Une règle dont la source n'est pas collectée est refusée, avec la raison.
//  - Champs Sigma (CommandLine, Image, TargetUserName…) → champs Sygnx (cmd, image, user…) ou champ du même nom.
//  - Modificateurs : contains, startswith, endswith, all, re (i, m, s), cidr, windash, base64, base64offset, exists,
//    gt/gte/lt/lte, cased, fieldref. Conditions : and, or, not, parenthèses, « 1 of / all of motif* / them ».
//    Les agrégations (| count …) et les modificateurs inconnus sont refusés plutôt qu'approximés.
// Correspondance insensible à la casse (sauf « cased » et « re »), jokers * et ? avec échappement \* \? \\.
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import type { Rule } from './rules.ts';
import { parseYaml, YamlError, type YVal } from './yaml.ts';
const CTRL_RE = new RegExp(`[${String.fromCharCode(0)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]+`, 'g'); // caractères de contrôle

type F = Record<string, string>;
export interface SigmaEvent { msg: string; source: string; fields: F }
export interface CompiledSigma {
  rule: Rule; uuid: string; status: string; sigmaLevel: string; author: string; logsource: string; description: string;
  /** Clés de l'index par source (« * » = toutes). */
  sources: string[];
  test: (e: Ctx) => boolean;
}
export type CompileResult = { ok: true; rule: CompiledSigma } | { ok: false; title: string; error: string };

// ---------------------------------------------------------------- Sources de journaux
const SYSMON: Record<string, string[]> = {
  process_creation: ['1'], network_connection: ['3'], process_termination: ['5'], driver_load: ['6'], image_load: ['7'],
  create_remote_thread: ['8'], raw_access_thread: ['9'], process_access: ['10'], file_event: ['11'], registry_add: ['12'],
  registry_delete: ['12'], registry_set: ['13'], registry_rename: ['14'], registry_event: ['12', '13', '14'], create_stream_hash: ['15'],
  pipe_created: ['17', '18'], wmi_event: ['19', '20', '21'], dns_query: ['22'], file_delete: ['23', '26'], file_delete_detected: ['26'],
  clipboard_capture: ['24'], process_tampering: ['25'], file_block_executable: ['27'], file_block_shredding: ['28'], file_executable_detected: ['29'],
  sysmon_status: ['4', '16'], sysmon_error: ['255'],
};
const LINUX_AUTH = ['sshd', 'sudo', 'su', 'login', 'systemd-logind', 'passwd', 'useradd', 'usermod', 'userdel', 'groupadd', 'chpasswd', 'polkitd', 'pam', 'cron', 'crond'];
const WINDOWS_SOURCES = new Set(['windows-security', 'system', 'application', 'defender', 'sysmon', 'powershell', 'windows powershell', 'hyperv', 'windows']);
interface Ls { keys: string[]; test: (source: string, f: F) => boolean; label: string }

function logsource(ls: Record<string, YVal>): Ls | string {
  const product = String(ls.product ?? '').toLowerCase(), service = String(ls.service ?? '').toLowerCase(), category = String(ls.category ?? '').toLowerCase();
  const label = [product, service, category].filter(Boolean).join(' / ') || '(aucune)';
  const eid = (src: string, ids: string[]): Ls => ({ keys: [src], test: (s, f) => s === src && ids.includes(f.event_id ?? ''), label });
  const src = (...names: string[]): Ls => ({ keys: names, test: s => names.includes(s), label });
  if (product === 'windows') {
    if (category) {
      if (category === 'process_creation') return { keys: ['sysmon', 'windows-security'], test: (s, f) => (s === 'sysmon' && f.event_id === '1') || (s === 'windows-security' && f.event_id === '4688'), label };
      if (category === 'ps_script') return eid('powershell', ['4104']);
      if (category === 'ps_module') return eid('powershell', ['4103']);
      if (category === 'ps_classic_start') return eid('windows powershell', ['400']);
      if (category === 'ps_classic_provider_start') return eid('windows powershell', ['600']);
      if (SYSMON[category]) return eid('sysmon', SYSMON[category]);
      return `catégorie Windows « ${category} » non collectée`;
    }
    const map: Record<string, string> = { security: 'windows-security', system: 'system', application: 'application', windefend: 'defender', sysmon: 'sysmon', powershell: 'powershell', 'powershell-classic': 'windows powershell' };
    if (service) { const s = map[service] ?? service.replace(/-operational$/, ''); return src(s); }
    return 'source Windows sans service ni catégorie';
  }
  if (product === 'linux') {
    if (category) return `catégorie Linux « ${category} » non collectée (nécessite auditd/eBPF)`;
    if (service === 'auth') return src(...LINUX_AUTH);
    if (['sshd', 'sudo', 'auditd', 'cron', 'clamav', 'vsftpd', 'guacamole', 'modsecurity', 'syslog'].includes(service)) {
      if (service === 'syslog') return { keys: ['*'], test: s => !WINDOWS_SOURCES.has(s), label };
      if (service === 'cron') return src('cron', 'crond', 'CRON');
      return src(service);
    }
    if (!service) return { keys: ['*'], test: s => !WINDOWS_SOURCES.has(s), label };
    return `service Linux « ${service} » non collecté`;
  }
  return `source « ${label} » non collectée par Sygnx`;
}

// ---------------------------------------------------------------- Champs
/** Noms Sigma → noms Sygnx (le premier présent l'emporte ; le nom d'origine est toujours essayé d'abord). */
const ALIAS: Record<string, string[]> = {
  eventid: ['event_id'], commandline: ['cmd', 'command_line'], processcommandline: ['cmd', 'command_line'], image: ['image', 'process', 'NewProcessName'],
  newprocessname: ['image'], parentimage: ['parent_image', 'ParentProcessName'], parentprocessname: ['parent_image'], parentcommandline: ['parent_cmd'],
  originalfilename: ['original_file'], user: ['user'], targetusername: ['user'], subjectusername: ['by'], ipaddress: ['src_ip'], sourceip: ['src_ip'],
  destinationip: ['dst_ip'], destinationport: ['dst_port'], sourceport: ['src_port'], destinationhostname: ['dst_host'], queryname: ['dns_query'],
  targetfilename: ['file'], targetobject: ['registry_key'], details: ['registry_value'], logontype: ['logon_type'], servicename: ['service'],
  imagepath: ['service_path'], servicefilename: ['service_path'], taskname: ['task'], scriptblocktext: ['script'], provider_name: ['provider'],
  hashes: ['hashes'], targetimage: ['target_image'], grantedaccess: ['granted_access'], imageloaded: ['image_loaded'], pipename: ['pipe'],
  workstationname: ['workstation'], membername: ['member'], targetsid: ['target_sid'], groupname: ['group'],
  keywords: [], message: ['msg'],
};
export class Ctx {
  e: SigmaEvent; private lower = new Map<string, string | undefined>(); private allText: string | null = null;
  constructor(e: SigmaEvent) { this.e = e; }
  /** Valeur brute d'un champ Sigma, ou undefined. */
  raw(name: string): string | undefined {
    const f = this.e.fields;
    if (name in f) return f[name];
    const k = name.toLowerCase();
    if (k === 'msg' || k === 'message') return this.e.msg;
    for (const a of ALIAS[k] ?? []) if (a in f) return f[a];
    for (const key of Object.keys(f)) if (key.toLowerCase() === k) return f[key];
    return undefined;
  }
  low(name: string): string | undefined {
    if (!this.lower.has(name)) this.lower.set(name, this.raw(name)?.toLowerCase());
    return this.lower.get(name);
  }
  /** Texte de l'événement pour les mots-clés (message et valeurs des champs). */
  text(): string { return (this.allText ??= `${this.e.msg}\n${Object.values(this.e.fields).join('\n')}`.toLowerCase()); }
}

// ---------------------------------------------------------------- Valeurs et modificateurs
class Unsupported extends Error {}
const DANGEROUS_RE = /\([^)]*[+*][^)]*\)(?:[+*]|\{\d+,\d*\})|\\[1-9]/;
type Pred = (c: Ctx) => boolean;

/** Motif Sigma (jokers) → expression régulière, ou chaîne simple si aucun joker. */
function pattern(v: string, mode: 'eq' | 'contains' | 'startswith' | 'endswith', cased: boolean): (s: string) => boolean {
  let re = '', wild = false;
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (c === '\\' && (v[i + 1] === '*' || v[i + 1] === '?' || v[i + 1] === '\\')) { re += `\\${v[++i]}`; continue; }
    if (c === '*') { re += '.*'; wild = true; continue; }
    if (c === '?') { re += '.'; wild = true; continue; }
    re += c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  }
  if (!wild) {
    const lit = v.replace(/\\([*?\\])/g, '$1'), t = cased ? lit : lit.toLowerCase();
    if (mode === 'contains') return s => s.includes(t);
    if (mode === 'startswith') return s => s.startsWith(t);
    if (mode === 'endswith') return s => s.endsWith(t);
    return s => s === t;
  }
  const rx = new RegExp(`^${mode === 'contains' || mode === 'endswith' ? '.*' : ''}${re}${mode === 'contains' || mode === 'startswith' ? '.*' : ''}$`, `s${cased ? '' : 'i'}`);
  return s => rx.test(s);
}
function cidrTest(c: string): (ip: string) => boolean {
  const [net, bitsS] = c.split('/'); const bits = Number(bitsS ?? (net.includes(':') ? 128 : 32));
  const fam = isIP(net); if (!fam || !Number.isInteger(bits) || bits < 0 || bits > (fam === 4 ? 32 : 128)) throw new Unsupported(`bloc CIDR invalide « ${c} »`);
  const toBig = (ip: string): bigint | null => {
    const v = ip.replace(/^::ffff:(?=\d+\.)/i, '');
    if (isIP(v) === 4 && fam === 4) return v.split('.').reduce((a, p) => (a << 8n) | BigInt(Number(p)), 0n);
    if (isIP(v) === 6 && fam === 6) {
      const [h, t = ''] = v.toLowerCase().split('::'); const hs = h ? h.split(':') : [], ts = t ? t.split(':') : [];
      const g = v.includes('::') ? [...hs, ...Array(8 - hs.length - ts.length).fill('0'), ...ts] : hs;
      if (g.length !== 8 || g.some(x => x.includes('.'))) return null;
      return g.reduce((a, x) => (a << 16n) | BigInt(parseInt(x || '0', 16)), 0n);
    }
    return null;
  };
  const width = BigInt(fam === 4 ? 32 : 128), base = toBig(net)!, shift = width - BigInt(bits);
  return ip => { const n = toBig(ip.trim()); return n !== null && n >> shift === base >> shift; };
}
const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');
/** Trois formes base64 d'une chaîne selon son décalage dans le texte encodé (modificateur base64offset). */
function b64offsets(s: string): string[] {
  const start = [0, 2, 3], end = [0, -3, -2];
  return [0, 1, 2].map(i => { const enc = b64(' '.repeat(i) + s); const e = end[(s.length + i) % 3]; return enc.slice(start[i], e || undefined); });
}
function windash(v: string): string[] {
  const out = new Set([v]);
  for (const d of ['-', '/', '\u2013', '\u2014', '\u2015']) out.add(v.replace(/(^|\s)-/g, `$1${d}`));
  return [...out];
}

function fieldPred(spec: string, values: YVal): Pred {
  const [field, ...mods] = spec.split('|');
  const set = new Set(mods);
  for (const m of mods) if (!['contains', 'startswith', 'endswith', 'all', 're', 'i', 'm', 's', 'cidr', 'windash', 'base64', 'base64offset', 'exists', 'gt', 'gte', 'lt', 'lte', 'cased', 'fieldref'].includes(m)) throw new Unsupported(`modificateur « ${m} » non pris en charge`);
  const list = (Array.isArray(values) ? values : [values]) as YVal[];
  if (list.some(v => v !== null && typeof v === 'object')) throw new Unsupported(`valeur complexe pour « ${field} »`);
  const all = set.has('all');
  const combine = (ps: Pred[]): Pred => (ps.length === 1 ? ps[0] : all ? c => ps.every(p => p(c)) : c => ps.some(p => p(c)));

  if (!field) {
    // Mots-clés avec modificateurs (ex. « |contains|all ») : recherche dans tout le texte.
    return combine(list.map(v => { const t = String(v).toLowerCase(); return (c: Ctx) => c.text().includes(t); }));
  }
  if (set.has('exists')) { const want = list[0] === true || list[0] === 'true'; return c => (c.raw(field) !== undefined) === want; }
  if (set.has('fieldref')) return combine(list.map(v => { const other = String(v); return (c: Ctx) => { const a = c.low(field), b = c.low(other); return a !== undefined && a === b; }; }));
  for (const op of ['gt', 'gte', 'lt', 'lte'] as const) if (set.has(op)) {
    return combine(list.map(v => { const n = Number(v); if (!Number.isFinite(n)) throw new Unsupported(`nombre attendu pour « ${field}|${op} »`);
      return (c: Ctx) => { const x = Number(c.raw(field)); return Number.isFinite(c.raw(field) === undefined ? NaN : x) && (op === 'gt' ? x > n : op === 'gte' ? x >= n : op === 'lt' ? x < n : x <= n); }; }));
  }
  if (set.has('cidr')) return combine(list.map(v => { const t = cidrTest(String(v)); return (c: Ctx) => { const x = c.raw(field); return x !== undefined && t(x); }; }));
  if (set.has('re')) {
    return combine(list.map(v => {
      let src = String(v), flags = `${set.has('i') ? 'i' : ''}${set.has('m') ? 'm' : ''}${set.has('s') ? 's' : ''}`;
      // Drapeaux en tête à la manière de PCRE / Python : (?i), (?s), (?m), (?is)…
      const lead = /^\(\?([ims]+)\)/.exec(src);
      if (lead) { src = src.slice(lead[0].length); for (const f of lead[1]) if (!flags.includes(f)) flags += f; }
      if (src.length > 1000 || DANGEROUS_RE.test(src)) throw new Unsupported(`expression régulière refusée (longueur ou quantificateurs imbriqués) pour « ${field} »`);
      let rx: RegExp; try { rx = new RegExp(src, flags); } catch { throw new Unsupported(`expression régulière invalide pour « ${field} »`); }
      return (c: Ctx) => { const x = c.raw(field); return x !== undefined && rx.test(x.slice(0, 8000)); };
    }));
  }
  const cased = set.has('cased');
  const mode = set.has('contains') ? 'contains' : set.has('startswith') ? 'startswith' : set.has('endswith') ? 'endswith' : 'eq';
  const preds: Pred[] = [];
  for (const v of list) {
    if (v === null) { preds.push(c => { const x = c.raw(field); return x === undefined || x === ''; }); continue; }
    let variants = [typeof v === 'boolean' ? String(v) : String(v)];
    if (set.has('windash')) variants = variants.flatMap(windash);
    if (set.has('base64offset')) variants = variants.flatMap(b64offsets);
    else if (set.has('base64')) variants = variants.map(b64);
    const tests = variants.map(x => pattern(x, set.has('base64offset') && mode === 'eq' ? 'contains' : mode, cased || set.has('base64') || set.has('base64offset')));
    preds.push(cased || set.has('base64') || set.has('base64offset')
      ? c => { const x = c.raw(field); return x !== undefined && tests.some(t => t(x)); }
      : c => { const x = c.low(field); return x !== undefined && tests.some(t => t(x)); });
  }
  return combine(preds);
}
/** Une sélection : correspondance (ET), liste de correspondances (OU) ou liste de mots-clés (OU). */
function selection(name: string, v: YVal): Pred {
  if (Array.isArray(v)) {
    if (!v.length) throw new Unsupported(`sélection « ${name} » vide`);
    if (v.every(x => x !== null && typeof x === 'object' && !Array.isArray(x))) { const ps = v.map(x => selection(name, x)); return c => ps.some(p => p(c)); }
    if (v.every(x => x === null || typeof x !== 'object')) { const ts = v.map(x => pattern(String(x), 'contains', false)); return c => { const t = c.text(); return ts.some(f => f(t)); }; }
    throw new Unsupported(`sélection « ${name} » mélangeant mots-clés et champs`);
  }
  if (v !== null && typeof v === 'object') {
    const ps = Object.entries(v).map(([k, x]) => fieldPred(k, x));
    if (!ps.length) throw new Unsupported(`sélection « ${name} » vide`);
    return c => ps.every(p => p(c));
  }
  if (typeof v === 'string' || typeof v === 'number') { const t = pattern(String(v), 'contains', false); return c => t(c.text()); }
  throw new Unsupported(`sélection « ${name} » invalide`);
}

// ---------------------------------------------------------------- Condition
function condition(expr: string, sels: Record<string, Pred>): Pred {
  if (expr.includes('|')) throw new Unsupported('agrégations (| count, near…) non prises en charge');
  const toks = expr.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const names = Object.keys(sels);
  const glob = (p: string) => { const rx = new RegExp(`^${p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`); return names.filter(n => rx.test(n)); };
  const peek = () => toks[i]?.toLowerCase();
  const or = (): Pred => { let l = and(); while (peek() === 'or') { i++; const a = l, b = and(); l = c => a(c) || b(c); } return l; };
  const and = (): Pred => { let l = not(); while (peek() === 'and') { i++; const a = l, b = not(); l = c => a(c) && b(c); } return l; };
  const not = (): Pred => { if (peek() === 'not') { i++; const p = not(); return c => !p(c); } return atom(); };
  const atom = (): Pred => {
    const t = toks[i++];
    if (t === undefined) throw new Unsupported('condition incomplète');
    if (t === '(') { const p = or(); if (toks[i++] !== ')') throw new Unsupported('parenthèse non fermée'); return p; }
    const q = t.toLowerCase();
    if (q === '1' || q === 'all' || q === 'any') {
      if (toks[i++]?.toLowerCase() !== 'of') throw new Unsupported(`« ${t} of » attendu`);
      const target = toks[i++]; if (!target) throw new Unsupported('condition incomplète');
      const list = target.toLowerCase() === 'them' ? names.filter(n => !n.startsWith('_')) : glob(target);
      if (!list.length) throw new Unsupported(`aucune sélection ne correspond à « ${target} »`);
      const ps = list.map(n => sels[n]);
      return q === 'all' ? c => ps.every(p => p(c)) : c => ps.some(p => p(c));
    }
    if (!(t in sels)) throw new Unsupported(`sélection « ${t} » inconnue`);
    return sels[t];
  };
  const p = or();
  if (i !== toks.length) throw new Unsupported(`condition mal formée près de « ${toks[i]} »`);
  return p;
}

// ---------------------------------------------------------------- Règle complète
const LEVEL: Record<string, number> = { informational: 3, low: 5, medium: 8, high: 11, critical: 13 };
const TACTIC: Record<string, string> = {
  'initial-access': 'Accès initial', execution: 'Exécution', persistence: 'Persistance', 'privilege-escalation': 'Élévation de privilèges',
  'defense-evasion': 'Évasion', stealth: 'Évasion', 'defense-impairment': 'Évasion', 'credential-access': 'Accès aux identifiants', discovery: 'Découverte',
  'lateral-movement': 'Mouvement latéral', collection: 'Collecte', 'command-and-control': 'Commande et contrôle', exfiltration: 'Exfiltration',
  impact: 'Impact', reconnaissance: 'Reconnaissance', 'resource-development': 'Préparation',
};
const clean = (v: YVal, max: number) => (typeof v === 'string' || typeof v === 'number' ? String(v).replace(CTRL_RE, ' ').trim().slice(0, max) : '');
export const sigmaRuleId = (uuid: string) => `SIGMA-${uuid.replace(/-/g, '').slice(0, 10).toUpperCase()}`;

export function compileSigma(doc: YVal): CompileResult {
  const o = doc && typeof doc === 'object' && !Array.isArray(doc) ? doc : null;
  const title = clean(o?.title ?? '', 200) || '(sans titre)';
  try {
    if (!o) throw new Unsupported('document qui n\'est pas une règle');
    if (!o.detection || typeof o.detection !== 'object' || Array.isArray(o.detection)) throw new Unsupported('section « detection » absente');
    if (!o.logsource || typeof o.logsource !== 'object' || Array.isArray(o.logsource)) throw new Unsupported('section « logsource » absente');
    if (o.correlation || o.action) throw new Unsupported('règles de corrélation et documents « action » non pris en charge');
    const ls = logsource(o.logsource);
    if (typeof ls === 'string') throw new Unsupported(ls);
    const det = o.detection as Record<string, YVal>;
    const sels: Record<string, Pred> = {};
    for (const [k, v] of Object.entries(det)) if (k !== 'condition' && k !== 'timeframe') sels[k] = selection(k, v);
    if (det.timeframe) throw new Unsupported('fenêtre temporelle (timeframe) non prise en charge');
    const conds = Array.isArray(det.condition) ? det.condition.map(String) : typeof det.condition === 'string' ? [det.condition] : [];
    if (!conds.length) throw new Unsupported('condition absente');
    const cps = conds.map(x => condition(x, sels));
    const match: Pred = cps.length === 1 ? cps[0] : c => cps.some(p => p(c));
    const sigmaLevel = clean(o.level ?? 'medium', 20).toLowerCase();
    const level = LEVEL[sigmaLevel]; if (level === undefined) throw new Unsupported(`niveau « ${sigmaLevel} » inconnu`);
    const uuid = clean(o.id ?? '', 64) || createHash('sha256').update(title).digest('hex').slice(0, 32);
    if (!/^[0-9a-zA-Z-]{8,64}$/.test(uuid)) throw new Unsupported('identifiant (id) invalide');
    const tags = (Array.isArray(o.tags) ? o.tags : []).map(t => String(t).toLowerCase());
    const mitre = tags.map(t => /^attack\.(t\d{4}(?:\.\d{3})?)$/.exec(t)?.[1]).find(Boolean)?.toUpperCase();
    const tactic = tags.map(t => TACTIC[t.replace(/^attack\./, '')]).find(Boolean);
    const test = ls.test;
    return { ok: true, rule: {
      rule: { id: sigmaRuleId(uuid), level, mitre, tactic, title: `${title} (Sigma)` }, uuid, status: clean(o.status ?? '', 20) || 'experimental', sigmaLevel,
      author: clean(o.author ?? '', 200), logsource: ls.label, description: clean(o.description ?? '', 600), sources: ls.keys,
      test: c => test(c.e.source, c.e.fields) && match(c),
    } };
  } catch (e) {
    if (e instanceof Unsupported) return { ok: false, title, error: e.message };
    throw e;
  }
}
/** Lit un fichier YAML (un ou plusieurs documents) et compile chaque règle. */
export function compileSigmaText(text: string): { results: CompileResult[]; error?: string } {
  try { return { results: parseYaml(text).map(compileSigma) }; }
  catch (e) { if (e instanceof YamlError) return { results: [], error: `YAML illisible, ${e.message}` }; throw e; }
}

// ---------------------------------------------------------------- Moteur : index par source
export class SigmaEngine {
  private by = new Map<string, CompiledSigma[]>();
  private any: CompiledSigma[] = [];
  size = 0;
  constructor(list: CompiledSigma[]) {
    for (const r of list) {
      if (r.sources.includes('*')) { this.any.push(r); continue; }
      for (const s of r.sources) { const a = this.by.get(s) ?? []; a.push(r); this.by.set(s, a); }
    }
    this.size = list.length;
  }
  match(msg: string, source: string, fields: F): Rule[] {
    const cands = this.by.get(source);
    if (!cands && !this.any.length) return [];
    const c = new Ctx({ msg, source, fields });
    const out: Rule[] = [];
    for (const r of cands ?? []) { try { if (r.test(c)) out.push(r.rule); } catch { /* règle défaillante : ignorée */ } }
    for (const r of this.any) { try { if (r.test(c)) out.push(r.rule); } catch { /* idem */ } }
    return out;
  }
}
