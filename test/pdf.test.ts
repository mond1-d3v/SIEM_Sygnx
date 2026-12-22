// Générateur PDF des rapports : structure valide (table xref exacte), pagination, contenu hostile, cas limites.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { htmlToPdf } = await import('../src/lib/pdf.ts');

const latin1 = (b: Uint8Array) => Array.from(b, c => String.fromCharCode(c)).join('');
const meta = (over: Record<string, unknown> = {}) => ({
  ref: 'GH-TEST-20261222-ABC123', date: new Date('2026-12-22T10:00:00Z'), title: 'Test', author: 'Analyste', authorTitle: 'RSSI', version: '9.9.9',
  profile: { legalName: 'Groupe Horizon SAS', address: '12 quai Saint-Antoine, 69002 Lyon', siret: '000 000 000 00000', contactName: 'Camille Martin', contactTitle: 'RSSI', contactEmail: 'rssi@example.org', contactPhone: '', classification: 'Diffusion restreinte', sector: 'Industrie', ...over },
});

/** Vérifie l'en-tête, la fin de fichier et que chaque entrée xref pointe exactement sur « n 0 obj ». */
function check(bytes: Uint8Array) {
  const s = latin1(bytes);
  assert.ok(s.startsWith('%PDF-1.4\n'), 'en-tête PDF');
  assert.ok(s.endsWith('%%EOF\n'), 'fin de fichier');
  const start = +/startxref\n(\d+)\n%%EOF\n$/.exec(s)![1];
  assert.equal(s.slice(start, start + 5), 'xref\n', 'startxref pointe sur la table');
  const [, count] = /^xref\n0 (\d+)\n/.exec(s.slice(start))!;
  const entries = s.slice(start).split('\n').slice(3, 2 + +count);
  entries.forEach((e, i) => assert.equal(s.slice(+e.slice(0, 10), +e.slice(0, 10) + `${i + 1} 0 obj`.length), `${i + 1} 0 obj`, `objet ${i + 1}`));
  // Longueur déclarée de chaque flux = longueur réelle.
  for (const m of s.matchAll(/<< \/Length (\d+) >>\nstream\n/g)) {
    const from = m.index! + m[0].length;
    assert.equal(s.slice(from + +m[1], from + +m[1] + 10), '\nendstream', 'longueur de flux');
  }
  return s;
}
const pages = (s: string) => +/\/Type \/Pages \/Kids \[[^\]]*\] \/Count (\d+)/.exec(s)![1];

test('rapport complet : structure valide, en-tête, fiche, indicateurs, tableau de gravités, visa', () => {
  const rows = ['critique', 'élevée', 'moyenne', 'faible'].map((sev, i) => `<tr><td><span class="b ${i < 2 ? 'ko' : 'mid'}">${sev}</span></td><td><b>Constat ${i}</b><br>détail</td><td>srv-${i}</td></tr>`).join('');
  const html = `<h1>Score de sécurité : 78/100</h1><p class="sub">Sous-titre</p><table class="info"><tr><td>Organisation</td><td><b>Groupe Horizon SAS</b></td></tr></table>
<div class="kpis"><div class="kpi">Score<b>78/100</b></div><div class="kpi">Points<b>9</b></div></div>
<h2>Points à corriger</h2><table><tr><th>Sévérité</th><th>Constat</th><th>Machines</th></tr>${rows}</table>
<ul><li>Élément « accentué » — œuvre</li></ul><div class="seal">Empreinte SHA-256 : ${'a'.repeat(64)}</div>
<section class="sign"><h2>Visa</h2><table><tr><td><b>Établi par</b><br>Analyste<br><br>Signature :</td><td><b>Validé par</b><br>Nom :</td></tr></table></section>`;
  const s = check(htmlToPdf('Score', html, meta(), 'Rapport de posture'));
  assert.ok(pages(s) <= 2);
  assert.match(s, /\(GROUPE HORIZON SAS\)|\(Groupe Horizon SAS\)/);
  assert.match(s, /\(RAPPORT DE POSTURE\)/);
  assert.match(s, /\(DIFFUSION RESTREINTE\)/);
  assert.match(s, /\(Critique 1\)/, 'légende de la barre de gravité');
  assert.match(s, /\(Signature\)/);
  assert.match(s, /\/Lang \(fr-FR\)/);
});

test('long tableau : pagination avec en-tête répété et numéros de page', () => {
  const rows = Array.from({ length: 120 }, (_, i) => `<tr><td>ligne ${i}</td><td>${'texte '.repeat(8)}</td></tr>`).join('');
  const s = check(htmlToPdf('Long', `<h1>Long</h1><table><tr><th>Col A</th><th>Col B</th></tr>${rows}</table>`, meta()));
  const n = pages(s);
  assert.ok(n >= 3, `plusieurs pages (${n})`);
  assert.equal(s.match(/\(COL\)/g)!.length, 2 * n, 'en-tête (deux colonnes) de tableau répété sur chaque page');
  assert.ok(s.includes(`(${n} / ${n})`), 'pagination « n / n »');
});

test('contenu hostile ou inattendu : échappé, jamais interprété', () => {
  const evil = 'a) Tj ET 0 0 1 rg (x\\) /JavaScript (app.alert(1)) <script>alert(1)</script> ';
  const html = `<h1>${evil.replace(/</g, '&lt;')}</h1><p>${'X'.repeat(3000)}</p><p>émoji 🚀 → ✓ · €</p><table><tr><td></td></tr></table><div class="kpis"></div>`;
  const s = check(htmlToPdf(evil, html, meta({ legalName: '', classification: '' })));
  // Chaque opération de texte est une chaîne PDF fermée correctement : rien ne déborde dans le flux d'opérateurs.
  const ops = s.split('\n').filter(l => l.startsWith('BT '));
  assert.ok(ops.length > 10);
  for (const l of ops) assert.match(l, /^BT [\d. ]+ rg \/F[12] [\d.]+ Tf -?[\d.]+ -?[\d.]+ Td \((?:[^()\\]|\\.)*\) Tj ET$/, l.slice(0, 120));
});

test('cas limites : corps vide, sans métadonnées', () => {
  check(htmlToPdf('Vide', '', meta()));
  const s = check(htmlToPdf('Sans en-tête', '<h2>Seul</h2><p>texte</p>'));
  assert.match(s, /\(SYGNX · Sans en-tête\)|SYGNX/);
});
