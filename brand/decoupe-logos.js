// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Découpe les éléments de marque Sygnx à partir de logo_principal.png (RGBA, fond transparent).
const fs = require('fs'), zlib = require('zlib');
const [, , src, out] = process.argv;
function decode(file) {
  const b = fs.readFileSync(file); let i = 8, idat = [], W, H;
  while (i < b.length) { const len = b.readUInt32BE(i), t = b.toString('ascii', i + 4, i + 8); if (t === 'IHDR') { W = b.readUInt32BE(i + 8); H = b.readUInt32BE(i + 12); } if (t === 'IDAT') idat.push(b.slice(i + 8, i + 8 + len)); i += 12 + len; }
  const raw = zlib.inflateSync(Buffer.concat(idat)), st = W * 4 + 1, px = Buffer.alloc(W * H * 4);
  for (let y = 0; y < H; y++) { const f = raw[y * st]; for (let x = 0; x < W * 4; x++) { const a = raw[y * st + 1 + x], l = x >= 4 ? px[y * W * 4 + x - 4] : 0, u = y ? px[(y - 1) * W * 4 + x] : 0, ul = (y && x >= 4) ? px[(y - 1) * W * 4 + x - 4] : 0; let v;
    switch (f) { case 0: v = a; break; case 1: v = a + l; break; case 2: v = a + u; break; case 3: v = a + ((l + u) >> 1); break; case 4: { const p = l + u - ul, pa = Math.abs(p - l), pb = Math.abs(p - u), pc = Math.abs(p - ul); v = a + (pa <= pb && pa <= pc ? l : pb <= pc ? u : ul); } } px[y * W * 4 + x] = v & 255; } }
  return { W, H, px };
}
const crcT = []; for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crcT[n] = c >>> 0; }
const crc = s => { let c = ~0; for (const x of s) c = crcT[(c ^ x) & 255] ^ (c >>> 8); return (~c) >>> 0; };
const chunk = (t, d) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); };
function encode(file, w, h, get) {
  const o = Buffer.alloc(h * (w * 4 + 1));
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const p = get(x, y), k = y * (w * 4 + 1) + 1 + x * 4; o[k] = p[0]; o[k + 1] = p[1]; o[k + 2] = p[2]; o[k + 3] = p[3]; }
  const ih = Buffer.alloc(13); ih.writeUInt32BE(w, 0); ih.writeUInt32BE(h, 4); ih[8] = 8; ih[9] = 6;
  fs.writeFileSync(file, Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ih), chunk('IDAT', zlib.deflateSync(o, { level: 9 })), chunk('IEND', Buffer.alloc(0))]));
  console.log(file, w + 'x' + h, fs.statSync(file).size, 'o');
}
const { W, H, px } = decode(src);
const at = (x, y) => (x < 0 || y < 0 || x >= W || y >= H) ? [0, 0, 0, 0] : [px[(y * W + x) * 4], px[(y * W + x) * 4 + 1], px[(y * W + x) * 4 + 2], px[(y * W + x) * 4 + 3]];
const isBlue = p => p[3] > 40 && p[2] > 150 && p[2] - p[0] > 80;
const isLetter = p => p[3] > 40 && !isBlue(p) && p[0] > 150 && Math.abs(p[0] - p[2]) < 40;
function bbox(test, x0, x1, y0 = 0) { let a = W, b = H, c = 0, d = 0; for (let y = y0; y < H; y++) for (let x = x0; x < x1; x++) if (test(at(x, y))) { a = Math.min(a, x); c = Math.max(c, x); b = Math.min(b, y); d = Math.max(d, y); } return { x: a, y: b, w: c - a + 1, h: d - b + 1 }; }
// Rééchantillonnage par moyenne (alpha prémultiplié) d'un rectangle source vers w×h, avec recoloration optionnelle.
function sample(r, w, h, recolor) {
  const sx = r.w / w, sy = r.h / h;
  return (x, y) => { let R = 0, G = 0, B = 0, A = 0, n = 0;
    for (let yy = Math.floor(r.y + y * sy); yy < Math.max(Math.floor(r.y + (y + 1) * sy), Math.floor(r.y + y * sy) + 1); yy++)
      for (let xx = Math.floor(r.x + x * sx); xx < Math.max(Math.floor(r.x + (x + 1) * sx), Math.floor(r.x + x * sx) + 1); xx++) {
        n++; let p = at(xx, yy); if (p[3] < 8) continue; if (recolor) p = recolor(p); R += p[0] * p[3]; G += p[1] * p[3]; B += p[2] * p[3]; A += p[3]; }
    return A ? [Math.round(R / A), Math.round(G / A), Math.round(B / A), Math.round(A / n)] : [0, 0, 0, 0]; };
}
const BRAND = [0x25, 0x63, 0xeb], NAVY = [0x0b, 0x12, 0x26], WHITE = [0xf8, 0xfa, 0xfc];
const mark = bbox(isBlue, 0, 760);
const word = bbox(p => isLetter(p) || isBlue(p), 690, W, 140);
console.log('mark', mark, 'word', word);
// Symbole : carré centré avec 6 % de marge, couleur de marque exacte.
const side = Math.round(Math.max(mark.w, mark.h) * 1.06), sq = { x: Math.round(mark.x + mark.w / 2 - side / 2), y: Math.round(mark.y + mark.h / 2 - side / 2), w: side, h: side };
const toBrand = p => (isBlue(p) ? [...BRAND, p[3]] : [0, 0, 0, 0]);
for (const n of [32, 64, 192]) encode(`${out}/sygnx-${n}.png`, n, n, sample(sq, n, n, toBrand));
encode(`${out}/sygnx-mark-white-64.png`, 64, 64, sample(sq, 64, 64, p => (isBlue(p) ? [...WHITE, p[3]] : [0, 0, 0, 0])));
// Logotype « SYGNX » : lettres claires (fonds sombres) ou bleu nuit (fonds clairs), X en bleu de marque.
const wh = 96, ww = Math.round(word.w * wh / word.h);
encode(`${out}/sygnx-wordmark-light.png`, ww, wh, sample(word, ww, wh, p => (isBlue(p) ? [...BRAND, p[3]] : [...WHITE, p[3]])));
encode(`${out}/sygnx-wordmark-dark.png`, ww, wh, sample(word, ww, wh, p => (isBlue(p) ? [...BRAND, p[3]] : [...NAVY, p[3]])));
