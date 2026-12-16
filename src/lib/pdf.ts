// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Générateur PDF autonome (aucune dépendance, aucun réseau) : transforme le HTML des rapports Sygnx
// — produit par nos propres gabarits, voir report.ts — en un vrai document PDF A4 paginé.
// Le HTML est lu par un petit analyseur à balises connues : rien n'est interprété par le navigateur,
// donc aucune exécution possible et compatible avec la CSP (Trusted Types).
import { initials, type DocMeta } from './report';

type Tone = 'ok' | 'ko' | 'mid' | 'na';
interface Run { text: string; bold?: boolean; badge?: Tone }
type Block =
  | { t: 'h1' | 'h2' | 'p' | 'sub' | 'seal' | 'li'; runs: Run[] }
  | { t: 'kpis'; items: { label: string; value: string }[] }
  | { t: 'table'; rows: { head: boolean; cells: Run[][] }[] };

// ---------------------------------------------------------------- Analyse du HTML des rapports
const ENT: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'" };
const decode = (s: string) => s.replace(/&(#\d+|#x[0-9a-f]+|[a-z]+\d*|#39);/gi, (m, e: string) =>
  e[0] === '#' ? String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : +e.slice(1)) : ENT[e.toLowerCase()] ?? m);
const cls = (attrs: string) => /class="([^"]*)"/.exec(attrs)?.[1].split(/\s+/) ?? [];

function parse(html: string): Block[] {
  const blocks: Block[] = [];
  let runs: Run[] | null = null; let kind = 'p' as 'h1' | 'h2' | 'p' | 'sub' | 'seal' | 'li';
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
      if (['h1', 'h2', 'p', 'li'].includes(tag) || (tag === 'div' && (kind as string) === 'seal' && runs)) flush();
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
      case 'p': open(c.includes('sub') ? 'sub' : 'p'); break;
      case 'li': open('li'); break;
      case 'div':
        if (c.includes('kpis')) { flush(); kpis = { t: 'kpis', items: [] }; }
        else if (c.includes('kpi') && kpis) kpi = { label: '', value: '' };
        else if (c.includes('seal')) open('seal');
        break;
      case 'table': flush(); table = { t: 'table', rows: [] }; break;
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
const INK = '0.059 0.09 0.165', GREY = '0.39 0.455 0.545', LINE = '0.886 0.91 0.941', ACCENT = '0.145 0.388 0.922';
const TONE: Record<Tone, [string, string]> = { ok: ['0.863 0.988 0.906', '0.086 0.396 0.204'], ko: ['0.996 0.886 0.886', '0.6 0.106 0.106'], mid: ['0.996 0.953 0.78', '0.573 0.251 0.055'], na: ['0.945 0.961 0.976', '0.278 0.333 0.412'] };

interface Seg { text: string; bold: boolean; badge?: Tone; w: number }
/** Découpe des segments en lignes de largeur maximale `max`. */
function wrap(runs: Run[], size: number, max: number): Seg[][] {
  const lines: Seg[][] = [[]]; let x = 0;
  const push = (s: Seg) => { const line = lines[lines.length - 1]; if (x + s.w > max && line.length) { lines.push([]); x = 0; if (!s.badge && !s.text.trim()) return; } lines[lines.length - 1].push(s); x += s.w; };
  for (const r of runs) {
    if (r.text === '\n') { lines.push([]); x = 0; continue; }
    const bold = !!r.bold;
    if (r.badge) { const t = r.text.trim(); push({ text: t, bold: true, badge: r.badge, w: width(t, true, size - 1.5) + 10 }); push({ text: ' ', bold, w: width(' ', bold, size) }); continue; }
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

class Doc {
  pages: string[][] = [];
  y = 0;
  constructor() { this.add(); }
  get ops() { return this.pages[this.pages.length - 1]; }
  add() { this.pages.push([]); this.y = M + 22; }
  ensure(h: number) { if (this.y + h > PH - M - 18) { this.add(); return true; } return false; }
  text(x: number, y: number, s: string, size: number, bold = false, color = INK) {
    this.ops.push(`BT ${color} rg /${bold ? 'F2' : 'F1'} ${size} Tf ${x.toFixed(2)} ${(PH - y).toFixed(2)} Td ${pdfStr(s)} Tj ET`);
  }
  rect(x: number, y: number, w: number, h: number, fill: string) { this.ops.push(`${fill} rg ${x.toFixed(2)} ${(PH - y - h).toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re f`); }
  stroke(x: number, y: number, w: number, h: number, color = LINE) { this.ops.push(`${color} RG 0.8 w ${x.toFixed(2)} ${(PH - y - h).toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re S`); }
  hline(x1: number, x2: number, y: number, color = LINE, w = 0.7) { this.ops.push(`${color} RG ${w} w ${x1.toFixed(2)} ${(PH - y).toFixed(2)} m ${x2.toFixed(2)} ${(PH - y).toFixed(2)} l S`); }
  /** Écrit une ligne de segments ; `y` = ligne de base. */
  line(segs: Seg[], x: number, y: number, size: number, color = INK) {
    for (const s of segs) {
      if (s.badge) {
        const [bg, fg] = TONE[s.badge];
        this.rect(x, y - size + 1, s.w, size + 3, bg);
        this.text(x + 5, y, s.text, size - 1.5, true, fg);
      } else if (s.text.trim()) this.text(x, y, s.text, size, s.bold, color);
      x += s.w;
    }
  }
}

function layout(doc: Doc, blocks: Block[]) {
  for (const b of blocks) {
    if (b.t === 'kpis') {
      const n = Math.min(4, b.items.length) || 1, gap = 10, w = (CW - gap * (n - 1)) / n, h = 50;
      for (let i = 0; i < b.items.length; i += n) {
        doc.ensure(h + 8);
        b.items.slice(i, i + n).forEach((k, j) => {
          const x = M + j * (w + gap);
          doc.rect(x, doc.y, w, h, '0.973 0.98 0.988'); doc.stroke(x, doc.y, w, h);
          const label = wrap([{ text: k.label }], 8.5, w - 20)[0];
          doc.line(label, x + 10, doc.y + 16, 8.5, GREY);
          const v = wrap([{ text: k.value, bold: true }], 15, w - 20)[0];
          doc.line(v, x + 10, doc.y + 38, 15);
        });
        doc.y += h + 10;
      }
      continue;
    }
    if (b.t === 'table') { table(doc, b.rows); continue; }
    const st = { h1: [19, true, INK, 8, 6], h2: [12.5, true, INK, 18, 8], p: [10, false, INK, 4, 6], sub: [9.5, false, GREY, 0, 10], seal: [7.5, false, GREY, 16, 0], li: [10, false, INK, 2, 3] }[b.t] as [number, boolean, string, number, number];
    const [size, bold, color, before, after] = st;
    const indent = b.t === 'li' ? 12 : 0;
    const lines = wrap(b.runs.map(r => ({ ...r, bold: r.bold || bold })), size, CW - indent);
    const lh = size * 1.35;
    doc.ensure(before + lh * Math.min(lines.length, 3) + after);
    doc.y += before;
    if (b.t === 'seal') { doc.hline(M, M + CW, doc.y); doc.y += 6; }
    lines.forEach((l, i) => {
      if (doc.ensure(lh)) doc.y += 0;
      if (b.t === 'li' && i === 0) doc.text(M + 2, doc.y + size, '•', size, false, ACCENT);
      doc.line(l, M + indent, doc.y + size, size, color); doc.y += lh;
    });
    if (b.t === 'h2') { doc.hline(M, M + CW, doc.y + 1); doc.y += 4; }
    doc.y += after;
  }
}

function table(doc: Doc, rows: { head: boolean; cells: Run[][] }[]) {
  if (!rows.length) return;
  const size = 8.8, pad = 5, lh = size * 1.32;
  const ncol = Math.max(...rows.map(r => r.cells.length));
  // largeur naturelle de chaque colonne, puis répartition proportionnelle avec un minimum
  const nat = Array.from({ length: ncol }, (_, c) => Math.max(30, ...rows.map(r => {
    const cell = r.cells[c]; if (!cell) return 0;
    return Math.min(260, cell.reduce((a, x) => a + width(x.text, !!x.bold || r.head, size) + (x.badge ? 10 : 0), 0)) + pad * 2;
  })));
  const total = nat.reduce((a, b) => a + b, 0);
  let cols = nat.map(w => (w / total) * CW);
  const min = Math.min(56, CW / ncol);
  cols = cols.map(w => Math.max(min, w)); const s = CW / cols.reduce((a, b) => a + b, 0); cols = cols.map(w => w * s);
  const header = rows[0].head ? rows[0] : null;
  const drawRow = (r: { head: boolean; cells: Run[][] }) => {
    const wrapped = cols.map((w, c) => wrap((r.cells[c] ?? []).map(x => ({ ...x, bold: x.bold || r.head })), size, w - pad * 2));
    const h = Math.max(...wrapped.map(l => l.length)) * lh + pad * 2;
    if (doc.ensure(h) && header && r !== header) { drawRow(header); }
    if (r.head) doc.rect(M, doc.y, CW, h, '0.957 0.965 0.98');
    let x = M;
    wrapped.forEach((lines, c) => { lines.forEach((l, i) => doc.line(l, x + pad, doc.y + pad + size + i * lh, size, r.head ? GREY : INK)); x += cols[c]; });
    doc.y += h; doc.hline(M, M + CW, doc.y, LINE, r.head ? 1 : 0.5);
  };
  doc.y += 2;
  rows.forEach(drawRow);
  doc.y += 10;
}

// ---------------------------------------------------------------- Sérialisation PDF
function hex16(s: string) { let o = '<FEFF'; for (const ch of s) { const c = ch.charCodeAt(0); o += c.toString(16).padStart(4, '0').toUpperCase(); } return o + '>'; }

/** Coupe un texte à la largeur donnée (points), avec « … ». */
function fit(text: string, bold: boolean, size: number, max: number) {
  if (width(text, bold, size) <= max) return text;
  let t = text; while (t && width(t + '…', bold, size) > max) t = t.slice(0, -1);
  return t + '…';
}
const NAVY = '0.059 0.165 0.361', RED = '0.624 0.071 0.224';

export function htmlToPdf(title: string, bodyHtml: string, meta?: DocMeta, kind = 'Rapport de sécurité'): Uint8Array {
  const doc = new Doc();
  const top = meta ? M + 96 : M + 22; // la première page porte l'en-tête de l'organisation
  doc.y = top;
  layout(doc, parse(bodyHtml));
  const now = meta?.date ?? new Date();
  const n = doc.pages.length;
  const org = meta?.profile.legalName || 'Organisation';
  const T = (x: number, y: number, t: string, size: number, bold = false, color = INK) => `BT ${color} rg /${bold ? 'F2' : 'F1'} ${size} Tf ${x.toFixed(2)} ${(PH - y).toFixed(2)} Td ${pdfStr(t)} Tj ET`;
  const R = (x: number, y: number, t: string, size: number, bold = false, color = INK) => T(x - width(t, bold, size), y, t, size, bold, color);
  doc.pages.forEach((ops, i) => {
    const pre: string[] = [];
    if (meta && i === 0) {
      const p = meta.profile;
      const ini = initials(p.legalName);
      pre.push(`${NAVY} rg ${M} ${(PH - M - 40).toFixed(2)} 40 40 re f`, T(M + 20 - width(ini, true, 13) / 2, M + 25, ini, 13, true, '1 1 1'));
      pre.push(T(M + 52, M + 12, fit(org, true, 13, CW * 0.56), 13, true));
      const lines = [p.address, p.siret && `SIRET ${p.siret}`, [p.contactName && `${p.contactName}${p.contactTitle ? `, ${p.contactTitle}` : ''}`, p.contactEmail, p.contactPhone].filter(Boolean).join(' · ')].filter(Boolean) as string[];
      lines.slice(0, 3).forEach((l, k) => pre.push(T(M + 52, M + 25 + k * 11, fit(l, false, 8.2, CW * 0.6), 8.2, false, GREY)));
      const rx = M + CW;
      pre.push(R(rx, M + 10, `Référence : ${meta.ref}`, 8.2, false, GREY), R(rx, M + 21, `Date : ${now.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' })}`, 8.2, false, GREY), R(rx, M + 32, 'Version du document : 1.0', 8.2, false, GREY));
      const cls = p.classification.toUpperCase(); const cw = width(cls, true, 7.5) + 12;
      pre.push(`${RED} RG 1.1 w ${(rx - cw).toFixed(2)} ${(PH - M - 50).toFixed(2)} ${cw.toFixed(2)} 13 re S`, T(rx - cw + 6, M + 46.5, cls, 7.5, true, RED));
      pre.push(`${NAVY} RG 2.2 w ${M} ${(PH - M - 60).toFixed(2)} m ${M + CW} ${(PH - M - 60).toFixed(2)} l S`);
      pre.push(T(M, M + 82, kind.toUpperCase(), 7.8, true, GREY));
    } else {
      pre.push(`${meta ? NAVY : ACCENT} rg ${M} ${(PH - 30).toFixed(2)} 3 12 re f`);
      pre.push(T(M + 8, 28.5, fit(meta ? `${org} · ${title}` : `SYGNX · ${title}`, true, 8.5, CW * 0.7), 8.5, true, meta ? NAVY : ACCENT));
      if (meta) pre.push(R(M + CW, 28.5, `Réf. ${meta.ref}`, 7.5, false, GREY));
      pre.push(`${LINE} RG 0.6 w ${M} ${(PH - 36).toFixed(2)} m ${M + CW} ${(PH - 36).toFixed(2)} l S`);
    }
    const foot = meta ? `${org} · ${meta.profile.classification} · Document établi avec Sygnx v${meta.version} le ${now.toLocaleDateString('fr-FR')}`
      : `Généré le ${now.toLocaleDateString('fr-FR')} à ${now.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })} · Document confidentiel`;
    const pg = `Page ${i + 1} / ${n}`;
    ops.unshift(...pre);
    ops.push(`${LINE} RG 0.6 w ${M} 38 m ${M + CW} 38 l S`, `BT ${GREY} rg /F1 7.5 Tf ${M} 26 Td ${pdfStr(fit(foot, false, 7.5, CW - 70))} Tj ET`, `BT ${GREY} rg /F1 7.5 Tf ${(M + CW - width(pg, false, 7.5)).toFixed(2)} 26 Td ${pdfStr(pg)} Tj ET`);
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
