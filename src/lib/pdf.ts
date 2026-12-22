// Générateur PDF autonome (aucune dépendance, aucun réseau) : transforme le HTML des rapports Sygnx
// — produit par nos propres gabarits, voir report.ts — en un vrai document PDF A4 paginé.
// Le HTML est lu par un petit analyseur à balises connues : rien n'est interprété par le navigateur,
// donc aucune exécution possible et compatible avec la CSP (Trusted Types).
import { initials } from './initials.ts';

/** Ce que l'en-tête PDF lit des métadonnées du document (DocMeta de report.ts y est conforme) : type local, pour que
 *  ce module reste autonome et testable hors navigateur. */
export interface PdfMeta {
  ref: string; date: Date; author: string; version: string;
  profile: { legalName: string; address: string; siret: string; contactName: string; contactTitle: string; contactEmail: string; contactPhone: string; classification: string };
}

type Tone = 'ok' | 'ko' | 'mid' | 'na';
interface Run { text: string; bold?: boolean; badge?: Tone }
type Block =
  | { t: 'h1' | 'h2' | 'h3' | 'p' | 'sub' | 'seal' | 'li'; runs: Run[] }
  | { t: 'kpis'; items: { label: string; value: string }[] }
  | { t: 'table'; cls: string; rows: { head: boolean; cells: Run[][] }[] };

// ---------------------------------------------------------------- Analyse du HTML des rapports
const ENT: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'" };
const decode = (s: string) => s.replace(/&(#\d+|#x[0-9a-f]+|[a-z]+\d*|#39);/gi, (m, e: string) =>
  e[0] === '#' ? String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : +e.slice(1)) : ENT[e.toLowerCase()] ?? m);
const cls = (attrs: string) => /class="([^"]*)"/.exec(attrs)?.[1].split(/\s+/) ?? [];

function parse(html: string): Block[] {
  const blocks: Block[] = [];
  let runs: Run[] | null = null; let kind = 'p' as 'h1' | 'h2' | 'h3' | 'p' | 'sub' | 'seal' | 'li';
  let sign = false;
  let table: Extract<Block, { t: 'table' }> | null = null; let cell: Run[] | null = null; let head = false;
  let kpis: Extract<Block, { t: 'kpis' }> | null = null; let kpi: { label: string; value: string } | null = null;
  let bold = 0; let badge: Tone | null = null; let inKpiValue = false;
  const flush = () => { if (runs && runs.some(r => r.text.trim())) blocks.push({ t: kind, runs }); runs = null; };
  const open = (k: typeof kind) => { flush(); kind = k; runs = []; };
  const re = /<(\/?)([a-z0-9]+)([^>]*)>|([^<]+)/gi;
  for (let m; (m = re.exec(html));) {
    if (m[4] !== undefined) {
      const text = decode(m[4]).replace(/\s+/g, ' ');
      if (!text.trim() && !(cell || runs)) continue;
      if (kpi) { if (inKpiValue) kpi.value += text; else kpi.label += text; continue; }
      const target = cell ?? runs ?? (open('p'), runs!);
      target.push({ text, bold: bold > 0 || head || undefined, badge: badge ?? undefined });
      continue;
    }
    const close = m[1] === '/'; const tag = m[2].toLowerCase(); const c = cls(m[3]);
    if (tag === 'br') { (cell ?? runs)?.push({ text: '\n' }); continue; }
    if (close) {
      if (['h1', 'h2', 'h3', 'p', 'li'].includes(tag) || (tag === 'div' && (kind as string) === 'seal' && runs)) flush();
      else if (tag === 'em') badge = null;
      else if (tag === 'section') sign = false;
      else if (tag === 'b' || tag === 'strong') { if (kpi && inKpiValue) inKpiValue = false; else bold = Math.max(0, bold - 1); }
      else if (tag === 'th') { head = false; cell = null; }
      else if (tag === 'span') badge = null;
      else if (tag === 'td') cell = null;
      else if (tag === 'table') { if (table) blocks.push(table); table = null; }
      else if (tag === 'div' && kpi) { kpis!.items.push({ label: kpi.label.trim(), value: kpi.value.trim() }); kpi = null; }
      else if (tag === 'div' && kpis && !kpi) { blocks.push(kpis); kpis = null; }
      continue;
    }
    switch (tag) {
      case 'h1': open('h1'); break;
      case 'h2': open('h2'); break;
      case 'h3': open('h3'); break;
      case 'em': badge = 'mid'; break; // « À compléter » : pastille ambre
      case 'section': if (c.includes('sign')) sign = true; break;
      case 'p': open(c.includes('sub') ? 'sub' : 'p'); break;
      case 'li': open('li'); break;
      case 'div':
        if (c.includes('kpis')) { flush(); kpis = { t: 'kpis', items: [] }; }
        else if (c.includes('kpi') && kpis) kpi = { label: '', value: '' };
        else if (c.includes('seal')) open('seal');
        break;
      case 'table': flush(); table = { t: 'table', cls: sign ? 'sign' : c.join(' '), rows: [] }; break;
      case 'tr': table?.rows.push({ head: false, cells: [] }); break;
      case 'th': case 'td': {
        const row = table?.rows[table.rows.length - 1]; if (!row) break;
        cell = []; row.cells.push(cell); if (tag === 'th') { head = true; row.head = true; }
        break;
      }
      case 'b': case 'strong': if (kpi) inKpiValue = true; else bold++; break;
      case 'span': { const t = c.find(x => ['ok', 'ko', 'mid', 'na'].includes(x)) as Tone | undefined; if (c.includes('b') && t) badge = t; break; }
    }
  }
  flush(); if (table) blocks.push(table); if (kpis) blocks.push(kpis);
  return blocks;
}

// ---------------------------------------------------------------- Polices standard PDF (métriques Helvetica)
const W_REG = [278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584];
const W_BOLD = [278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584];
// Caractères hors ASCII : encodage WinAnsi (accents français, ponctuation typographique).
const WIN: Record<string, number> = { '€': 128, '‚': 130, '„': 132, '…': 133, '‰': 137, 'Œ': 140, '‘': 145, '’': 146, '“': 147, '”': 148, '•': 149, '–': 150, '—': 151, '™': 153, 'œ': 156, 'Ÿ': 159 };
const enc = (ch: string) => { const c = ch.charCodeAt(0); if (c < 128 || (c >= 160 && c < 256)) return c; return WIN[ch] ?? (ch === '→' ? 62 : ch === '·' ? 183 : ch === '✓' ? 118 : 63); };
const base = (ch: string) => ch.normalize('NFD')[0];
function width(text: string, bold: boolean, size: number) {
  const t = bold ? W_BOLD : W_REG; let w = 0;
  for (const ch of text) { const b = base(ch).charCodeAt(0); w += b >= 32 && b <= 126 ? t[b - 32] : ch === '—' ? 1000 : ch === '…' ? 1000 : 556; }
  return (w * size) / 1000;
}
const pdfStr = (s: string) => { let o = '('; for (const ch of s) { const c = enc(ch); o += c === 40 || c === 41 || c === 92 ? '\\' + String.fromCharCode(c) : String.fromCharCode(c); } return o + ')'; };

// ---------------------------------------------------------------- Mise en page
const PW = 595.28, PH = 841.89, M = 46, CW = PW - 2 * M;
// Charte : un bleu nuit pour la structure, un bleu d'accent, des neutres ardoise ; la couleur vive est réservée aux états.
const INK = '0.059 0.09 0.165', GREY = '0.392 0.455 0.545', LINE = '0.886 0.91 0.941', ACCENT = '0.145 0.388 0.922';
const NAVY = '0.059 0.165 0.361', PANEL = '0.973 0.98 0.988', ZEBRA = '0.984 0.988 0.992', WHITE = '1 1 1', SOFTBLUE = '0.749 0.835 0.996';
const TONE: Record<Tone, [string, string]> = { ok: ['0.863 0.988 0.906', '0.086 0.396 0.204'], ko: ['0.996 0.886 0.886', '0.6 0.106 0.106'], mid: ['0.996 0.953 0.78', '0.573 0.251 0.055'], na: ['0.945 0.961 0.976', '0.278 0.333 0.412'] };
/** Couleur des gravités (barre de répartition). */
const SEV: [RegExp, string, string][] = [
  [/^crit/i, '0.863 0.149 0.149', 'Critique'], [/^(élev|elev|high|haute)/i, '0.918 0.345 0.047', 'Élevée'],
  [/^(moy|med)/i, '0.851 0.467 0.024', 'Moyenne'], [/^(faible|low|basse)/i, '0.392 0.455 0.545', 'Faible'],
];
const fx = (n: number) => n.toFixed(2);

interface Seg { text: string; bold: boolean; badge?: Tone; w: number }
/** Découpe des segments en lignes de largeur maximale `max`. */
function wrap(runs: Run[], size: number, max: number): Seg[][] {
  const lines: Seg[][] = [[]]; let x = 0;
  const push = (s: Seg) => { const line = lines[lines.length - 1]; if (x + s.w > max && line.length) { lines.push([]); x = 0; if (!s.badge && !s.text.trim()) return; } lines[lines.length - 1].push(s); x += s.w; };
  for (const r of runs) {
    if (r.text === '\n') { lines.push([]); x = 0; continue; }
    const bold = !!r.bold;
    if (r.badge) { const t = r.text.trim(); if (!t) continue; push({ text: t, bold: true, badge: r.badge, w: width(t, true, size - 1.5) + 12 }); push({ text: ' ', bold, w: width(' ', bold, size) }); continue; }
    for (const word of r.text.split(/(\s+)/)) {
      if (!word) continue;
      const w = width(word, bold, size);
      if (w > max) { // mot trop long (empreinte, URL) : coupe dure
        let chunk = ''; for (const ch of word) { if (width(chunk + ch, bold, size) > max - x && chunk) { push({ text: chunk, bold, w: width(chunk, bold, size) }); chunk = ''; } chunk += ch; }
        if (chunk) push({ text: chunk, bold, w: width(chunk, bold, size) });
      } else push({ text: /^\s+$/.test(word) ? ' ' : word, bold, w: /^\s+$/.test(word) ? width(' ', bold, size) : w });
    }
  }
  return lines.map(l => { while (l.length && !l[l.length - 1].badge && !l[l.length - 1].text.trim()) l.pop(); while (l.length && !l[0].badge && !l[0].text.trim()) l.shift(); return l; });
}
const plain = (runs: Run[]) => runs.map(r => r.text).join('').replace(/\s+/g, ' ').trim();

/** Rectangle à coins arrondis (chemin PDF, coordonnées « haut-gauche » converties). */
function rrPath(x: number, y: number, w: number, h: number, r: number) {
  const k = 0.5523 * r, X = x, Y = PH - y - h; // coin bas-gauche en coordonnées PDF
  r = Math.min(r, w / 2, h / 2);
  return [`${fx(X + r)} ${fx(Y)} m`, `${fx(X + w - r)} ${fx(Y)} l`, `${fx(X + w - r + k)} ${fx(Y)} ${fx(X + w)} ${fx(Y + r - k)} ${fx(X + w)} ${fx(Y + r)} c`,
    `${fx(X + w)} ${fx(Y + h - r)} l`, `${fx(X + w)} ${fx(Y + h - r + k)} ${fx(X + w - r + k)} ${fx(Y + h)} ${fx(X + w - r)} ${fx(Y + h)} c`,
    `${fx(X + r)} ${fx(Y + h)} l`, `${fx(X + r - k)} ${fx(Y + h)} ${fx(X)} ${fx(Y + h - r + k)} ${fx(X)} ${fx(Y + h - r)} c`,
    `${fx(X)} ${fx(Y + r)} l`, `${fx(X)} ${fx(Y + r - k)} ${fx(X + r - k)} ${fx(Y)} ${fx(X + r)} ${fx(Y)} c`, 'h'].join(' ');
}
/** Arc de cercle (degrés, 0 = haut, sens horaire), découpé en segments de Bézier d'au plus 90°. */
function arcPath(cx: number, cy: number, r: number, a0: number, a1: number) {
  const P = (a: number) => { const t = ((a - 90) * Math.PI) / 180; return [cx + r * Math.cos(t), PH - (cy + r * Math.sin(t))]; };
  const out: string[] = []; const [sx, sy] = P(a0); out.push(`${fx(sx)} ${fx(sy)} m`);
  for (let a = a0; a < a1 - 0.01;) {
    const b = Math.min(a1, a + 90), d = ((b - a) * Math.PI) / 180, k = (4 / 3) * Math.tan(d / 4) * r;
    const t0 = ((a - 90) * Math.PI) / 180, t1 = ((b - 90) * Math.PI) / 180;
    const [x0, y0] = [cx + r * Math.cos(t0), cy + r * Math.sin(t0)], [x1, y1] = [cx + r * Math.cos(t1), cy + r * Math.sin(t1)];
    const c1 = [x0 - k * Math.sin(t0), y0 + k * Math.cos(t0)], c2 = [x1 + k * Math.sin(t1), y1 - k * Math.cos(t1)];
    out.push(`${fx(c1[0])} ${fx(PH - c1[1])} ${fx(c2[0])} ${fx(PH - c2[1])} ${fx(x1)} ${fx(PH - y1)} c`);
    a = b;
  }
  return out.join(' ');
}

class Doc {
  pages: string[][] = [];
  y = 0;
  constructor() { this.add(); }
  get ops() { return this.pages[this.pages.length - 1]; }
  add() { this.pages.push([]); this.y = M + 26; }
  ensure(h: number) { if (this.y + h > PH - M - 22) { this.add(); return true; } return false; }
  text(x: number, y: number, s: string, size: number, bold = false, color = INK) {
    this.ops.push(`BT ${color} rg /${bold ? 'F2' : 'F1'} ${size} Tf ${fx(x)} ${fx(PH - y)} Td ${pdfStr(s)} Tj ET`);
  }
  rect(x: number, y: number, w: number, h: number, fill: string) { this.ops.push(`${fill} rg ${fx(x)} ${fx(PH - y - h)} ${fx(w)} ${fx(h)} re f`); }
  rr(x: number, y: number, w: number, h: number, r: number, fill?: string, stroke?: string, lw = 0.8) {
    this.ops.push(`${fill ? `${fill} rg ` : ''}${stroke ? `${stroke} RG ${lw} w ` : ''}${rrPath(x, y, w, h, r)} ${fill && stroke ? 'B' : fill ? 'f' : 'S'}`);
  }
  hline(x1: number, x2: number, y: number, color = LINE, w = 0.7) { this.ops.push(`${color} RG ${w} w ${fx(x1)} ${fx(PH - y)} m ${fx(x2)} ${fx(PH - y)} l S`); }
  arc(cx: number, cy: number, r: number, a0: number, a1: number, color: string, lw: number) { this.ops.push(`${color} RG ${lw} w 1 J ${arcPath(cx, cy, r, a0, a1)} S 0 J`); }
  /** Écrit une ligne de segments ; `y` = ligne de base. */
  line(segs: Seg[], x: number, y: number, size: number, color = INK) {
    for (const s of segs) {
      if (s.badge) {
        const [bg, fg] = TONE[s.badge];
        this.rr(x, y - size + 0.5, s.w, size + 3.5, (size + 3.5) / 2, bg);
        this.text(x + 6, y, s.text, size - 1.5, true, fg);
      } else if (s.text.trim()) this.text(x, y, s.text, size, s.bold, color);
      x += s.w;
    }
  }
}

/** Couleur d'un score sur 100 : vert ≥ 80, ambre ≥ 60, rouge en dessous. */
const scoreColor = (n: number) => (n >= 80 ? '0.086 0.639 0.29' : n >= 60 ? '0.851 0.467 0.024' : '0.863 0.149 0.149');

function kpis(doc: Doc, items: { label: string; value: string }[]) {
  const n = Math.min(4, items.length) || 1, gap = 10, w = (CW - gap * (n - 1)) / n, h = 60;
  for (let i = 0; i < items.length; i += n) {
    doc.ensure(h + 12);
    items.slice(i, i + n).forEach((k, j) => {
      const x = M + j * (w + gap), y = doc.y;
      doc.rr(x, y, w, h, 6, WHITE, LINE);
      doc.rr(x, y, w, 3.2, 1.6, ACCENT);
      doc.text(x + 12, y + 19, fit(k.label.toUpperCase(), true, 7, w - 24), 7, true, GREY);
      const score = /^(\d{1,3})\s*\/\s*100$/.exec(k.value);
      if (score) {
        const v = Math.min(100, +score[1]), cx = x + w - 26, cy = y + 36, r = 13;
        doc.arc(cx, cy, r, 0, 359.9, LINE, 4.5);
        if (v > 0) doc.arc(cx, cy, r, 0, (v / 100) * 359.9, scoreColor(v), 4.5);
        doc.text(x + 12, y + 46, score[1], 21, true, NAVY);
        doc.text(x + 14 + width(score[1], true, 21), y + 46, '/100', 9, false, GREY);
      } else {
        const v = wrap([{ text: k.value, bold: true }], 18, w - 24)[0] ?? [];
        doc.line(v, x + 12, y + 46, 18, NAVY);
      }
    });
    doc.y += h + 12;
  }
}

/** Fiche « informations du document » : grille de libellés et valeurs dans un encadré. */
function infoPanel(doc: Doc, rows: { cells: Run[][] }[]) {
  const pairs = rows.map(r => [plain(r.cells[0] ?? []), plain(r.cells[1] ?? [])]).filter(([k]) => k);
  const cols = 3, gap = 14, cw = (CW - 28 - gap * (cols - 1)) / cols, rowH = 30;
  const h = Math.ceil(pairs.length / cols) * rowH + 16;
  doc.ensure(h + 10);
  doc.rr(M, doc.y, CW, h, 6, PANEL, LINE);
  pairs.forEach(([k, v], i) => {
    const x = M + 14 + (i % cols) * (cw + gap), y = doc.y + 12 + Math.floor(i / cols) * rowH;
    doc.text(x, y + 8, fit(k.toUpperCase(), true, 6.6, cw), 6.6, true, GREY);
    doc.text(x, y + 20, fit(v, true, 8.8, cw), 8.8, true, INK);
  });
  doc.y += h + 14;
}

/** Bloc de visa : deux cadres avec zone de signature. */
function signBoxes(doc: Doc, rows: { cells: Run[][] }[]) {
  const cells = rows.flatMap(r => r.cells); const n = Math.max(1, cells.length), gap = 14, w = (CW - gap * (n - 1)) / n, h = 112;
  doc.ensure(h + 10);
  cells.forEach((cell, i) => {
    const x = M + i * (w + gap), y = doc.y;
    doc.rr(x, y, w, h, 6, WHITE, LINE);
    const parts = cell.map(r => r.text).join('').split('\n').map(t => t.trim()).filter(t => t && !/^Signature/i.test(t));
    parts.forEach((t, k) => doc.text(x + 12, y + 18 + k * 12, fit(t, k === 0, k === 0 ? 9 : 8.5, w - 24), k === 0 ? 9 : 8.5, k === 0, k === 0 ? NAVY : INK));
    doc.text(x + 12, y + h - 26, 'Signature', 7, true, GREY);
    doc.hline(x + 12, x + w - 12, y + h - 12, '0.796 0.835 0.882', 0.8);
  });
  doc.y += h + 12;
}

/** Barre de répartition par gravité, au-dessus d'un tableau dont la première colonne est la gravité. */
function severityBar(doc: Doc, rows: { head: boolean; cells: Run[][] }[]) {
  const counts = new Map<string, number>();
  for (const r of rows) {
    if (r.head) continue;
    const t = plain(r.cells[0] ?? []); const s = SEV.find(([re]) => re.test(t));
    if (s) counts.set(s[2], (counts.get(s[2]) ?? 0) + 1);
  }
  const total = [...counts.values()].reduce((a, b) => a + b, 0);
  if (total < 2) return;
  doc.ensure(34);
  let x = M; const y = doc.y, h = 8;
  doc.rr(M, y, CW, h, 4, LINE);
  const parts = SEV.filter(([, , l]) => counts.get(l));
  parts.forEach(([, color, l], i) => {
    const w = (CW * counts.get(l)!) / total;
    if (i === 0 || i === parts.length - 1) doc.rr(x, y, w, h, 4, color);
    if (i > 0 && i < parts.length - 1) doc.rect(x, y, w, h, color);
    if (parts.length > 1 && i === 0) doc.rect(x + w - 4, y, 4, h, color);
    if (parts.length > 1 && i === parts.length - 1) doc.rect(x, y, Math.min(4, w), h, color);
    x += w;
  });
  let lx = M;
  for (const [, color, l] of parts) {
    const label = `${l} ${counts.get(l)}`;
    doc.rr(lx, y + 15, 7, 7, 1.5, color); doc.text(lx + 11, y + 21.5, label, 8, false, GREY);
    lx += width(label, false, 8) + 26;
  }
  doc.y += 34;
}

function layout(doc: Doc, blocks: Block[]) {
  let section = 0;
  blocks.forEach((b, bi) => {
    if (b.t === 'kpis') { kpis(doc, b.items); return; }
    if (b.t === 'table') {
      // Tableau « libellé / valeur » court (fiche d'identité, en-tête de déclaration) : présenté en fiche.
      const kv = b.rows.length <= 12 && b.rows.every(r => !r.head && r.cells.length === 2 && plain(r.cells[1]).length <= 46 && plain(r.cells[0]).length <= 34);
      if (b.cls.includes('sign')) { signBoxes(doc, b.rows); return; }
      if (b.cls.includes('info') || kv) { infoPanel(doc, b.rows); return; }
      const h0 = b.rows[0]?.head ? plain(b.rows[0].cells[0] ?? []) : '';
      if (/^(sévérité|gravité|severity)$/i.test(h0)) severityBar(doc, b.rows);
      table(doc, b.rows); return;
    }
    if (b.t === 'h1') {
      const lines = wrap(b.runs.map(r => ({ ...r, bold: true })), 22, CW);
      doc.ensure(lines.length * 27 + 30);
      doc.y += 4;
      lines.forEach(l => { doc.line(l, M, doc.y + 22, 22, NAVY); doc.y += 27; });
      doc.rect(M, doc.y + 2, 36, 3, ACCENT);
      doc.y += 14;
      return;
    }
    if (b.t === 'h2') {
      const next = blocks[bi + 1];
      doc.ensure(44 + (next && next.t !== 'h2' ? 40 : 0)); // pas de titre seul en bas de page
      doc.y += 16;
      let text = plain(b.runs); const num = /^(\d+)\.\s+/.exec(text);
      section = num ? +num[1] : section + 1;
      if (num) text = text.slice(num[0].length);
      const label = String(num ? +num[1] : section).padStart(2, '0');
      doc.rr(M, doc.y - 1, 22, 16, 4, NAVY);
      doc.text(M + 11 - width(label, true, 8) / 2, doc.y + 10.2, label, 8, true, WHITE);
      doc.text(M + 30, doc.y + 11, fit(text, true, 13, CW - 30), 13, true, NAVY);
      doc.y += 22; doc.hline(M, M + CW, doc.y, LINE, 0.8); doc.y += 10;
      return;
    }
    const st = { h3: [10.5, true, NAVY, 10, 4], p: [9.6, false, INK, 3, 6], sub: [9.2, false, GREY, 0, 12], seal: [7.4, false, GREY, 14, 4], li: [9.6, false, INK, 1, 3] }[b.t] as [number, boolean, string, number, number];
    const [size, bold, color, before, after] = st;
    const indent = b.t === 'li' ? 14 : b.t === 'seal' ? 12 : 0;
    const lines = wrap(b.runs.map(r => ({ ...r, bold: r.bold || bold })), size, CW - indent - (b.t === 'seal' ? 12 : 0));
    const lh = size * 1.42;
    doc.ensure(before + lh * Math.min(lines.length, 3) + after);
    doc.y += before;
    if (b.t === 'seal') {
      const h = lines.length * lh + 14;
      doc.ensure(h);
      doc.rr(M, doc.y, CW, h, 5, PANEL, LINE); doc.rect(M, doc.y + 4, 2.5, h - 8, ACCENT);
      doc.y += 7;
    }
    lines.forEach((l, i) => {
      doc.ensure(lh);
      if (b.t === 'li' && i === 0) doc.rr(M + 3, doc.y + size * 0.42, 4, 4, 1, ACCENT);
      doc.line(l, M + indent, doc.y + size, size, color); doc.y += lh;
    });
    if (b.t === 'seal') doc.y += 7;
    doc.y += after;
  });
}

function table(doc: Doc, rows: { head: boolean; cells: Run[][] }[]) {
  if (!rows.length) return;
  const size = 8.6, pad = 6, lh = size * 1.34;
  const ncol = Math.max(...rows.map(r => r.cells.length));
  // largeur naturelle de chaque colonne, puis répartition proportionnelle avec un minimum
  const nat = Array.from({ length: ncol }, (_, c) => Math.max(30, ...rows.map(r => {
    const cell = r.cells[c]; if (!cell) return 0;
    return Math.min(260, cell.reduce((a, x) => a + width(x.text, !!x.bold || r.head, size) + (x.badge ? 12 : 0), 0)) + pad * 2;
  })));
  const total = nat.reduce((a, b) => a + b, 0);
  let cols = nat.map(w => (w / total) * CW);
  const min = Math.min(56, CW / ncol);
  cols = cols.map(w => Math.max(min, w)); const s = CW / cols.reduce((a, b) => a + b, 0); cols = cols.map(w => w * s);
  const header = rows[0].head ? rows[0] : null;
  let zebra = 0;
  const drawRow = (r: { head: boolean; cells: Run[][] }, repeat = false) => {
    const hsize = r.head ? 7.4 : size;
    const wrapped = cols.map((w, c) => wrap((r.cells[c] ?? []).map(x => (r.head ? { ...x, text: x.text.toUpperCase(), bold: true } : x)), hsize, w - pad * 2));
    const h = Math.max(...wrapped.map(l => l.length), 1) * (r.head ? hsize * 1.3 : lh) + pad * 2;
    if (!repeat && doc.ensure(h) && header && r !== header) drawRow(header, true);
    if (r.head) doc.rr(M, doc.y, CW, h, 4, NAVY);
    else if (zebra++ % 2 === 1) doc.rect(M, doc.y, CW, h, ZEBRA);
    let x = M;
    wrapped.forEach((lines, c) => { lines.forEach((l, i) => doc.line(l, x + pad, doc.y + pad + hsize + i * (r.head ? hsize * 1.3 : lh), hsize, r.head ? WHITE : INK)); x += cols[c]; });
    doc.y += h;
    if (!r.head) doc.hline(M, M + CW, doc.y, LINE, 0.5);
  };
  doc.y += 2;
  rows.forEach(r => drawRow(r));
  doc.y += 12;
}

// ---------------------------------------------------------------- Sérialisation PDF
function hex16(s: string) { let o = '<FEFF'; for (const ch of s) { const c = ch.charCodeAt(0); o += c.toString(16).padStart(4, '0').toUpperCase(); } return o + '>'; }

/** Coupe un texte à la largeur donnée (points), avec « … ». */
function fit(text: string, bold: boolean, size: number, max: number) {
  if (width(text, bold, size) <= max) return text;
  let t = text; while (t && width(t + '…', bold, size) > max) t = t.slice(0, -1);
  return t + '…';
}
const RED = '0.725 0.11 0.11';

export function htmlToPdf(title: string, bodyHtml: string, meta?: PdfMeta | null, kind = 'Rapport de sécurité'): Uint8Array {
  const doc = new Doc();
  const BAND = 118; // hauteur du bandeau de la première page
  const top = meta ? BAND + 30 : M + 26;
  doc.y = top;
  layout(doc, parse(bodyHtml));
  const now = meta?.date ?? new Date();
  const n = doc.pages.length;
  const org = meta?.profile.legalName || 'Organisation';
  const T = (x: number, y: number, t: string, size: number, bold = false, color = INK) => `BT ${color} rg /${bold ? 'F2' : 'F1'} ${size} Tf ${fx(x)} ${fx(PH - y)} Td ${pdfStr(t)} Tj ET`;
  const R = (x: number, y: number, t: string, size: number, bold = false, color = INK) => T(x - width(t, bold, size), y, t, size, bold, color);
  doc.pages.forEach((ops, i) => {
    const pre: string[] = [];
    if (meta && i === 0) {
      const p = meta.profile;
      // Bandeau bleu nuit pleine largeur, filet d'accent en bas.
      pre.push(`${NAVY} rg 0 ${fx(PH - BAND)} ${fx(PW)} ${BAND} re f`, `${ACCENT} rg 0 ${fx(PH - BAND - 3)} ${fx(PW)} 3 re f`);
      // Monogramme de l'organisation dans une tuile blanche arrondie.
      const ini = initials(p.legalName);
      pre.push(`${WHITE} rg ${rrPath(M, 30, 46, 46, 9)} f`, T(M + 23 - width(ini, true, 15) / 2, 58.5, ini, 15, true, NAVY));
      pre.push(T(M + 60, 44, fit(org, true, 14, CW * 0.5), 14, true, WHITE));
      const lines = [p.address, p.siret && `SIRET ${p.siret}`, [p.contactName && `${p.contactName}${p.contactTitle ? `, ${p.contactTitle}` : ''}`, p.contactEmail, p.contactPhone].filter(Boolean).join(' · ')].filter(Boolean) as string[];
      lines.slice(0, 3).forEach((l, k) => pre.push(T(M + 60, 58 + k * 11, fit(l, false, 8, CW * 0.52), 8, false, SOFTBLUE)));
      const rx = M + CW;
      pre.push(R(rx, 40, kind.toUpperCase(), 7.6, true, SOFTBLUE));
      pre.push(R(rx, 56, `Réf. ${meta.ref}`, 8.4, true, WHITE));
      pre.push(R(rx, 68, now.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' }), 8.2, false, SOFTBLUE));
      const cls = p.classification.toUpperCase(); const cw = width(cls, true, 7.2) + 16;
      pre.push(`${RED} rg ${rrPath(rx - cw, 79, cw, 15, 7.5)} f`, T(rx - cw + 8, 89.6, cls, 7.2, true, WHITE));
    } else {
      pre.push(`${NAVY} rg ${M} ${fx(PH - 33)} 3 14 re f`);
      pre.push(T(M + 9, 30.5, fit(meta ? `${org} · ${title}` : `SYGNX · ${title}`, true, 8.5, CW * 0.7), 8.5, true, NAVY));
      if (meta) pre.push(R(M + CW, 30.5, `Réf. ${meta.ref}`, 7.5, false, GREY));
      pre.push(`${LINE} RG 0.6 w ${M} ${fx(PH - 40)} m ${M + CW} ${fx(PH - 40)} l S`);
    }
    const foot = meta ? `${org} · ${meta.profile.classification} · Document établi avec Sygnx v${meta.version} le ${now.toLocaleDateString('fr-FR')}`
      : `Généré le ${now.toLocaleDateString('fr-FR')} à ${now.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })} · Document confidentiel`;
    const pg = `${i + 1} / ${n}`, pw = width(pg, true, 7.5) + 14;
    ops.unshift(...pre);
    ops.push(`${LINE} RG 0.6 w ${M} 40 m ${M + CW} 40 l S`, `BT ${GREY} rg /F1 7.3 Tf ${M} 25 Td ${pdfStr(fit(foot, false, 7.3, CW - pw - 12))} Tj ET`,
      `${PANEL} rg ${rrPath(M + CW - pw, PH - 33, pw, 13, 6.5)} f`, `BT ${NAVY} rg /F2 7.5 Tf ${fx(M + CW - pw + 7)} 23.6 Td ${pdfStr(pg)} Tj ET`);
  });

  const objs: string[] = [];
  const add = (s: string) => { objs.push(s); return objs.length; };
  const catalog = add(''); const pagesId = add('');
  const f1 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  const f2 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  const kids: number[] = [];
  for (const ops of doc.pages) {
    const stream = ops.join('\n');
    const c = add(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
    kids.push(add(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${PW} ${PH}] /Resources << /Font << /F1 ${f1} 0 R /F2 ${f2} 0 R >> >> /Contents ${c} 0 R >>`));
  }
  objs[catalog - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R /Lang (fr-FR) >>`;
  objs[pagesId - 1] = `<< /Type /Pages /Kids [${kids.map(k => `${k} 0 R`).join(' ')}] /Count ${kids.length} >>`;
  const d = now.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  const info = add(`<< /Title ${hex16(title)}${meta ? ` /Author ${hex16(meta.author)} /Subject ${hex16(`${kind} — ${meta.ref}`)} /Keywords ${hex16(meta.profile.classification)}` : ''} /Producer (Sygnx) /Creator (Sygnx) /CreationDate (D:${d}Z) >>`);

  let out = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n'; const offs: number[] = [];
  objs.forEach((o, i) => { offs.push(out.length); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const xref = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n${offs.map(o => `${String(o).padStart(10, '0')} 00000 n \n`).join('')}`;
  out += `trailer\n<< /Size ${objs.length + 1} /Root ${catalog} 0 R /Info ${info} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  const bytes = new Uint8Array(out.length);
  for (let i = 0; i < out.length; i++) bytes[i] = out.charCodeAt(i) & 0xff;
  return bytes;
}
