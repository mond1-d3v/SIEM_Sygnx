// Lecteur YAML restreint, sans dépendance, suffisant pour les règles Sigma : correspondances et séquences en blocs,
// séquences de correspondances (« - clé: valeur »), scalaires simples / entre apostrophes / entre guillemets,
// scalaires en bloc (| et >), listes et correspondances en ligne simples ([a, b], {a: b}), commentaires, documents
// multiples (---). Refuse explicitement ce qu'il ne sait pas lire (ancres, alias, étiquettes, clés complexes)
// plutôt que de mal interpréter une règle. Profondeur et taille bornées.
export class YamlError extends Error {
  line: number;
  constructor(line: number, msg: string) { super(`ligne ${line} : ${msg}`); this.line = line; }
}
export type YVal = string | number | boolean | null | YVal[] | { [k: string]: YVal };

interface Line { n: number; indent: number; text: string }
const MAX_DEPTH = 40;

/** Retire un commentaire de fin de ligne (hors chaînes entre apostrophes ou guillemets). */
function stripComment(s: string): string {
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === '\\' && q === '"') i++; else if (c === q) { if (q === "'" && s[i + 1] === "'") i++; else q = null; } continue; }
    if (c === "'" || c === '"') { if (i === 0 || /[\s:[,{-]/.test(s[i - 1])) q = c; continue; }
    if (c === '#' && (i === 0 || /\s/.test(s[i - 1]))) return s.slice(0, i).trimEnd();
  }
  return s.trimEnd();
}

function scalar(raw: string, n: number): YVal {
  const s = raw.trim();
  if (s === '' || s === '~' || s === 'null' || s === 'Null' || s === 'NULL') return null;
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) throw new YamlError(n, 'apostrophe non fermée');
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith('"')) {
    if (!s.endsWith('"') || s.length < 2) throw new YamlError(n, 'guillemet non fermé');
    return s.slice(1, -1).replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g, (_, e: string) => {
      if (e[0] === 'x' || e[0] === 'u') return String.fromCharCode(parseInt(e.slice(1), 16));
      return ({ n: '\n', t: '\t', r: '\r', '0': '\0', '"': '"', '\\': '\\', '/': '/', ' ': ' ' } as Record<string, string>)[e] ?? `\\${e}`;
    });
  }
  if (s.startsWith('[')) return flowSeq(s, n);
  if (s.startsWith('{')) return flowMap(s, n);
  if (/^[&*!]/.test(s)) throw new YamlError(n, 'ancres, alias et étiquettes non pris en charge');
  if (s === 'true' || s === 'True') return true;
  if (s === 'false' || s === 'False') return false;
  if (/^-?(0|[1-9]\d{0,15})$/.test(s)) return Number(s);
  if (/^-?\d+\.\d+$/.test(s)) return Number(s);
  return s;
}
/** Découpe « a, 'b, c', d » au premier niveau. */
function splitFlow(inner: string, n: number): string[] {
  const out: string[] = []; let cur = '', q: string | null = null, depth = 0;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (q) { cur += c; if (c === '\\' && q === '"') { cur += inner[++i] ?? ''; } else if (c === q) q = null; continue; }
    if (c === "'" || c === '"') { q = c; cur += c; continue; }
    if (c === '[' || c === '{') depth++;
    if (c === ']' || c === '}') depth--;
    if (c === ',' && depth === 0) { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  if (q || depth) throw new YamlError(n, 'liste en ligne mal fermée');
  if (cur.trim()) out.push(cur);
  return out;
}
function flowSeq(s: string, n: number): YVal[] {
  if (!s.endsWith(']')) throw new YamlError(n, 'liste en ligne mal fermée');
  return splitFlow(s.slice(1, -1), n).map(x => scalar(x, n));
}
function flowMap(s: string, n: number): Record<string, YVal> {
  if (!s.endsWith('}')) throw new YamlError(n, 'correspondance en ligne mal fermée');
  const o: Record<string, YVal> = Object.create(null) as Record<string, YVal>;
  for (const part of splitFlow(s.slice(1, -1), n)) {
    const k = keyOf(part.trim(), n);
    if (!k) throw new YamlError(n, 'correspondance en ligne invalide');
    if (k.key === '__proto__' || k.key === 'constructor' || k.key === 'prototype') throw new YamlError(n, 'clé interdite');
    o[k.key] = scalar(k.rest, n);
  }
  return o;
}
/** « clé: reste » → { key, rest }, ou null si la ligne n'est pas une paire clé/valeur. */
function keyOf(t: string, n: number): { key: string; rest: string } | null {
  if (t.startsWith('? ')) throw new YamlError(n, 'clés complexes non prises en charge');
  let key: string, after: string;
  if (t.startsWith("'") || t.startsWith('"')) {
    const q = t[0]; let i = 1;
    for (; i < t.length; i++) { if (t[i] === '\\' && q === '"') { i++; continue; } if (t[i] === q) { if (q === "'" && t[i + 1] === "'") { i++; continue; } break; } }
    if (t[i + 1] !== ':') return null;
    key = String(scalar(t.slice(0, i + 1), n)); after = t.slice(i + 2);
  } else {
    const m = /^([^\s'"#[\]{},][^#]*?)\s*:(?:\s+|$)/.exec(t);
    if (!m) return null;
    key = m[1]; after = t.slice(m[0].length);
    if (/^[&*!]/.test(key)) throw new YamlError(n, 'ancres, alias et étiquettes non pris en charge');
  }
  return { key, rest: after.trim() };
}

class Parser {
  i = 0;
  lines: Line[]; raw: string[];
  constructor(lines: Line[], raw: string[]) { this.lines = lines; this.raw = raw; }
  peek() { return this.lines[this.i]; }
  /** Bloc dont la première ligne a l'indentation « indent ». */
  block(indent: number, depth: number): YVal {
    if (depth > MAX_DEPTH) throw new YamlError(this.peek()?.n ?? 0, 'imbrication trop profonde');
    const l = this.peek();
    if (!l || l.indent < indent) return null;
    return l.text.startsWith('- ') || l.text === '-' ? this.seq(l.indent, depth) : this.map(l.indent, depth);
  }
  seq(indent: number, depth: number): YVal[] {
    const out: YVal[] = [];
    for (let l = this.peek(); l && l.indent === indent && (l.text.startsWith('- ') || l.text === '-'); l = this.peek()) {
      const rest = l.text === '-' ? '' : l.text.slice(2);
      const restTrim = rest.trimStart();
      if (!restTrim) { this.i++; out.push(this.child(indent, depth)); continue; }
      // « - clé: valeur » ouvre une correspondance dont les clés suivantes sont alignées sur « clé ».
      const inner = indent + 2 + (rest.length - restTrim.length);
      if (keyOf(restTrim, l.n) && !restTrim.startsWith('[') && !restTrim.startsWith('{')) {
        this.lines[this.i] = { n: l.n, indent: inner, text: restTrim };
        out.push(this.map(inner, depth + 1));
      } else if (restTrim.startsWith('- ')) {
        this.lines[this.i] = { n: l.n, indent: inner, text: restTrim };
        out.push(this.seq(inner, depth + 1));
      } else { this.i++; out.push(this.value(restTrim, l, indent, depth)); }
    }
    return out;
  }
  map(indent: number, depth: number): Record<string, YVal> {
    const out: Record<string, YVal> = Object.create(null) as Record<string, YVal>;
    for (let l = this.peek(); l && l.indent === indent; l = this.peek()) {
      if (l.text.startsWith('- ')) throw new YamlError(l.n, 'élément de liste inattendu');
      const k = keyOf(l.text, l.n);
      if (!k) throw new YamlError(l.n, `« clé: valeur » attendu`);
      if (k.key === '__proto__' || k.key === 'constructor' || k.key === 'prototype') throw new YamlError(l.n, 'clé interdite');
      if (Object.prototype.hasOwnProperty.call(out, k.key)) throw new YamlError(l.n, `clé « ${k.key} » en double`);
      this.i++;
      out[k.key] = k.rest ? this.value(k.rest, l, indent, depth) : this.child(indent, depth);
    }
    const nx = this.peek();
    if (nx && nx.indent > indent) throw new YamlError(nx.n, 'indentation inattendue');
    return out;
  }
  /** Valeur sur les lignes suivantes, plus indentées (ou une liste au même niveau, forme compacte). */
  child(indent: number, depth: number): YVal {
    const nx = this.peek();
    if (!nx) return null;
    if (nx.indent > indent) return this.block(nx.indent, depth + 1);
    if (nx.indent === indent && nx.text.startsWith('- ')) return this.seq(indent, depth + 1);
    return null;
  }
  value(rest: string, l: Line, indent: number, depth: number): YVal {
    const m = /^([|>])([+-]?)(\d?)\s*$/.exec(rest);
    if (m) return this.blockScalar(m[1] === '>', m[2], l, indent);
    // Scalaire simple qui continue sur les lignes plus indentées (repliées par des espaces).
    let s = rest;
    if (!/^['"[{]/.test(rest)) { while (this.peek() && this.peek().indent > indent && !keyOf(this.peek().text, this.peek().n)) { s += ` ${this.peek().text}`; this.i++; } }
    else if ((rest[0] === "'" || rest[0] === '"') && !this.closed(rest)) {
      while (this.peek() && !this.closed(s)) { s += ` ${this.peek().text}`; this.i++; }
    }
    void depth;
    return scalar(s, l.n);
  }
  closed(s: string) { const q = s[0]; if (s.length < 2 || !s.endsWith(q)) return false; return q === '"' ? !/(^|[^\\])(\\\\)*\\"$/.test(s.slice(0, -1) + '"') || s.length === 2 : true; }
  blockScalar(folded: boolean, chomp: string, l: Line, indent: number): string {
    // Lignes brutes (les commentaires font partie du texte dans un scalaire en bloc).
    const start = l.n; // numéro de ligne (1-based) de l'en-tête
    const parts: string[] = []; let ind = -1, last = start;
    for (let r = start; r < this.raw.length; r++) {
      const t = this.raw[r];
      if (!t.trim()) { parts.push(''); continue; }
      const li = t.length - t.trimStart().length;
      if (li <= indent) break;
      if (ind < 0) ind = li;
      if (li < ind) break;
      parts.push(t.slice(ind)); last = r + 1;
    }
    parts.length = Math.max(0, last - start);
    while (this.peek() && this.peek().n <= last) this.i++;
    let text = folded ? parts.reduce((a, p, k) => (k === 0 ? p : p === '' || parts[k - 1] === '' ? `${a}\n${p}` : `${a} ${p}`), '') : parts.join('\n');
    if (chomp !== '-') text += '\n';
    if (chomp === '') text = text.replace(/\n+$/, '\n');
    return text;
  }
}

/** Lit un ou plusieurs documents YAML. */
export function parseYaml(src: string, maxBytes = 512 * 1024): YVal[] {
  if (src.length > maxBytes) throw new YamlError(0, 'document trop volumineux');
  const raw = src.replace(/^\uFEFF/, '').split(/\r?\n/);
  const docs: { lines: Line[] }[] = [{ lines: [] }];
  raw.forEach((t, k) => {
    if (/^---\s*(#.*)?$/.test(t)) { docs.push({ lines: [] }); return; }
    if (/^\.\.\.\s*$/.test(t)) return;
    if (/^%/.test(t)) throw new YamlError(k + 1, 'directives non prises en charge');
    if (/^ *\t/.test(t) && t.trim()) throw new YamlError(k + 1, 'tabulation dans l\'indentation');
    const c = stripComment(t);
    if (!c.trim()) return;
    docs[docs.length - 1].lines.push({ n: k + 1, indent: c.length - c.trimStart().length, text: c.trim() });
  });
  return docs.filter(d => d.lines.length).map(d => {
    const p = new Parser(d.lines, raw);
    const v = p.block(d.lines[0].indent, 0);
    const left = p.peek();
    if (left) throw new YamlError(left.n, 'contenu inattendu');
    return v;
  });
}
