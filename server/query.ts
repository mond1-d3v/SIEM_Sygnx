// Langage de recherche des événements (page Recherche) → clause SQL paramétrée. Pur, sans base de données.
//
//   texte libre              recherche plein texte (FTS5) dans le message, la machine, la source, les champs et la règle
//   "phrase exacte"          suite de mots
//   host:srv-ad01            machine (alias : host.name)
//   source:sshd              source / programme
//   rule:SX-60122            règle (principale ou secondaire) ; rule:SX-COR-* pour un préfixe
//   level>=10  level:12      niveau 0-15 de la règle principale
//   mitre:T1110              technique ATT&CK
//   src_ip:203.0.113.5       tout autre champ ; alias ECS : source.ip, destination.ip, user.name, event.code
//   -clé:valeur              exclusion ; une valeur terminée par * est un préfixe
//
// Toutes les valeurs passent en paramètres liés : aucune concaténation de saisie utilisateur dans le SQL.

export const ALIASES: Record<string, string> = {
  'source.ip': 'src_ip', 'destination.ip': 'dst_ip', 'source.port': 'srcport', 'destination.port': 'dstport',
  'user.name': 'user', 'event.code': 'event_id', 'host.name': 'host', 'event.provider': 'provider', 'process.command_line': 'cmd',
  'rule.id': 'rule', 'threat.technique.id': 'mitre', 'log.level': 'level_name', ip: 'src_ip', user_name: 'user',
};
const COLUMNS = new Set(['host', 'source', 'rule', 'mitre', 'level', 'level_name']);
const FIELD_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,40}$/;

export interface ParsedQuery { where: string[]; params: (string | number)[]; fts: string | null; terms: string[] }
export class QueryError extends Error {}

/** Découpe la requête en jetons (guillemets respectés). */
export function tokenize(q: string): string[] {
  const out: string[] = [];
  const re = /(-?[A-Za-z_][\w.-]*(?:>=|<=|>|<|:|=))?("(?:[^"\\]|\\.)*"|\S+)?/g;
  let m: RegExpExecArray | null;
  const s = q.slice(0, 2000);
  while ((m = re.exec(s))) {
    if (m.index === re.lastIndex) { re.lastIndex++; continue; }
    const tok = (m[1] ?? '') + (m[2] ?? '');
    if (tok.trim()) out.push(tok.trim());
  }
  return out.slice(0, 40);
}
const unquote = (v: string) => (v.startsWith('"') && v.endsWith('"') && v.length >= 2 ? v.slice(1, -1).replace(/\\(.)/g, '$1') : v);

export function parseQuery(q: string): ParsedQuery {
  const where: string[] = [], params: (string | number)[] = [], text: string[] = [];
  for (const tok of tokenize(q)) {
    const m = /^(-?)([A-Za-z_][\w.-]*)(>=|<=|>|<|:|=)(.*)$/s.exec(tok);
    if (!m || !m[4]) { text.push(unquote(tok.replace(/^-(?=")/, ''))); continue; }
    const neg = m[1] === '-', op = m[3] === '=' ? ':' : m[3];
    let key = m[2].toLowerCase(); key = ALIASES[key] ?? key;
    const raw = unquote(m[4]);
    if (!FIELD_RE.test(key)) throw new QueryError(`champ invalide : ${m[2]}`);
    let clause: string;
    if (key === 'level') {
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 0 || n > 15) throw new QueryError('level attend un entier de 0 à 15');
      clause = `rlevel ${op === ':' ? '=' : op} ?`; params.push(n);
    } else if (op !== ':') {
      throw new QueryError(`l'opérateur ${op} n'est permis qu'avec level`);
    } else {
      const prefix = raw.endsWith('*') && raw.length > 1;
      const val = prefix ? raw.slice(0, -1) : raw;
      const cmp = prefix ? "LIKE ? ESCAPE '\\'" : '= ? COLLATE NOCASE';
      const v = prefix ? val.replace(/[\\%_]/g, c => '\\' + c) + '%' : val;
      if (key === 'rule') {
        // Règle principale ou l'une des règles secondaires.
        clause = `(rule ${cmp} OR EXISTS (SELECT 1 FROM json_each(events.rules) WHERE value ${cmp}))`; params.push(v, v);
      } else if (key === 'level_name') {
        clause = `level ${cmp}`; params.push(v);
      } else if (COLUMNS.has(key)) {
        clause = `${key} ${cmp}`; params.push(v);
      } else {
        clause = `json_extract(fields, ?) ${cmp}`; params.push(`$."${key}"`, v);
      }
    }
    where.push(neg ? `NOT (${clause})` : clause);
  }
  // Texte libre → FTS5 : chaque mot devient une phrase entre guillemets (aucun opérateur FTS injectable).
  const words = text.flatMap(t => (t.includes(' ') ? [t] : t.split(/\s+/))).map(w => w.replace(/"/g, '').trim()).filter(Boolean).slice(0, 20);
  const fts = words.length ? words.map(w => `"${w}"`).join(' AND ') : null;
  return { where, params, fts, terms: words };
}
