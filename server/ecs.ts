// Normalisation ECS (Elastic Common Schema 8.x) des événements Sygnx, pour l'export et l'API.
// Les champs connus (noms Sygnx ou noms d'origine Windows/Sysmon) sont rangés dans leur emplacement ECS ;
// les autres sont conservés dans « labels » (aucune perte d'information). Export NDJSON page par page, borné.
import { HttpError, route } from './http.ts';
import { requireUser } from './auth.ts';
import { allow } from './security.ts';
import { audit } from './audit.ts';
import { searchEvents, eventOut } from './events.ts';
import { QueryError } from './query.ts';
import { BUILTIN_RULES } from './rules.ts';
const CTRL_RE = new RegExp(`[${String.fromCharCode(0)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]+`, 'g'); // caractères de contrôle

type Ev = ReturnType<typeof eventOut>;
type Doc = Record<string, unknown>;
const ECS_VERSION = '8.17.0';
const TITLES = new Map(BUILTIN_RULES.map(r => [r.id, r.title]));

/** Champ Sygnx (ou nom d'origine) → chemin ECS ; « n » = valeur numérique. */
const MAP: Record<string, [string, 'n'?]> = {
  src_ip: ['source.ip'], SourceIp: ['source.ip'], IpAddress: ['source.ip'], src_port: ['source.port', 'n'], SourcePort: ['source.port', 'n'],
  src_country: ['source.geo.country_iso_code'], dst_ip: ['destination.ip'], DestinationIp: ['destination.ip'], dst_port: ['destination.port', 'n'],
  DestinationPort: ['destination.port', 'n'], dst_country: ['destination.geo.country_iso_code'], dst_host: ['destination.domain'], DestinationHostname: ['destination.domain'],
  user: ['user.name'], TargetUserName: ['user.target.name'], by: ['user.effective.name'], SubjectUserName: ['user.effective.name'], member: ['user.target.name'], group: ['group.name'],
  cmd: ['process.command_line'], command_line: ['process.command_line'], CommandLine: ['process.command_line'], image: ['process.executable'], Image: ['process.executable'],
  pid: ['process.pid', 'n'], ProcessId: ['process.pid', 'n'], parent_image: ['process.parent.executable'], ParentImage: ['process.parent.executable'],
  parent_cmd: ['process.parent.command_line'], ParentCommandLine: ['process.parent.command_line'], OriginalFileName: ['process.pe.original_file_name'],
  file: ['file.path'], TargetFilename: ['file.path'], registry_key: ['registry.path'], TargetObject: ['registry.path'], dns_query: ['dns.question.name'], QueryName: ['dns.question.name'],
  service: ['service.name'], ServiceName: ['service.name'], event_id: ['event.code'], provider: ['event.provider'], logon_type: ['winlog.logon.type'],
  collector: ['agent.type'], beat_version: ['agent.version'], url: ['url.original'], method: ['http.request.method'],
};
const set = (o: Doc, path: string, v: unknown) => {
  const parts = path.split('.'); let cur = o;
  for (const p of parts.slice(0, -1)) cur = (cur[p] ??= {}) as Doc;
  if (cur[parts[parts.length - 1]] === undefined) cur[parts[parts.length - 1]] = v;
};
const basename = (p: string) => p.split(/[\\/]/).pop() ?? p;

export function toEcs(e: Ev): Doc {
  const d: Doc = {
    '@timestamp': new Date(e.at).toISOString(),
    ecs: { version: ECS_VERSION },
    message: e.msg,
    host: { name: e.host },
    log: { level: e.level },
    event: { id: String(e.id), kind: e.rlevel >= 5 ? 'alert' : 'event', severity: e.rlevel, dataset: `sygnx.${e.source}`, module: e.source },
    rule: { id: e.rule, ...(TITLES.get(e.rule) ? { name: TITLES.get(e.rule) } : {}), ruleset: e.rule.startsWith('SIGMA-') ? 'sigma' : e.rule.startsWith('SX-C') ? 'organisation' : 'sygnx' },
  };
  if (e.mitre) {
    const tech = e.mitre.split('.')[0];
    d.threat = { framework: 'MITRE ATT&CK', technique: { id: [tech], ...(e.mitre.includes('.') ? { subtechnique: { id: [e.mitre] } } : {}) } };
  }
  const labels: Record<string, string> = {};
  for (const [k, v] of Object.entries(e.fields)) {
    const m = MAP[k];
    if (!m) { labels[k] = v; continue; }
    const num = Number(v);
    set(d, m[0], m[1] === 'n' && Number.isFinite(num) ? num : v);
  }
  const ex = (d.process as Doc | undefined)?.executable;
  if (typeof ex === 'string') set(d, 'process.name', basename(ex));
  const pex = ((d.process as Doc | undefined)?.parent as Doc | undefined)?.executable;
  if (typeof pex === 'string') set(d, 'process.parent.name', basename(pex));
  const rep = [e.fields.src_reputation, e.fields.dst_reputation].filter(Boolean);
  if (rep.length) set(d, 'threat.indicator.provider', rep.join(', '));
  if (e.rules.length) set(d, 'rule.reference', e.rules.join(','));
  if (Object.keys(labels).length) d.labels = labels;
  return JSON.parse(JSON.stringify(d)) as Doc; // retire les clés indéfinies
}

export function registerEcsRoutes() {
  route('GET', '/api/events/export', async c => {
    const s = requireUser(c);
    if (!allow(`ecs:${s.user.login}`, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const n = (k: string) => { const v = Number(c.query.get(k)); return Number.isFinite(v) && v > 0 ? v : undefined; };
    const q = (c.query.get('q') ?? '').replace(CTRL_RE, ' ').slice(0, 2000);
    const max = Math.min(n('limit') ?? 10_000, 50_000);
    let first;
    try { first = searchEvents({ q, from: n('from'), to: n('to'), limit: Math.min(1000, max) }); }
    catch (e) { if (e instanceof QueryError) throw new HttpError(400, 'requete_invalide', e.message); throw new HttpError(400, 'requete_invalide'); }
    c.res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store',
      'Content-Disposition': `attachment; filename="sygnx-evenements-ecs-${new Date().toISOString().slice(0, 10)}.ndjson"` });
    let page = first, sent = 0;
    for (;;) {
      for (const e of page.items) { if (sent >= max) break; if (!c.res.write(`${JSON.stringify(toEcs(e))}\n`)) await new Promise(r => c.res.once('drain', r)); sent++; }
      if (sent >= max || !page.next) break;
      page = searchEvents({ q, from: n('from'), to: n('to'), before: page.next, limit: Math.min(1000, max - sent) });
    }
    c.res.end();
    audit({ login: s.user.login, ip: c.ip, category: 'export', action: `Export ECS de ${sent} événement(s)`, target: q.slice(0, 200) || '(tout)', result: 'success', client: s.api ? 'api' : undefined });
  });
}
