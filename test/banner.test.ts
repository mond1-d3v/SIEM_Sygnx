// Logo de démarrage : forme de l'art en demi-blocs et largeur du bandeau quelle que soit la taille du terminal.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { WIDE, MEDIUM, NARROW } from '../server/banner-art.ts';
import { banner } from '../server/banner.ts';

test('art en demi-blocs : lignes de même largeur, masque de couleur aligné', () => {
  for (const a of [WIDE, MEDIUM, NARROW]) {
    const w = a.text[0].length;
    assert.equal(a.text.length, a.color.length);
    a.text.forEach((l, i) => {
      assert.equal(l.length, w);
      assert.equal(a.color[i].length, w);
      assert.match(l, /^[█▀▄░]+$/);
      assert.match(a.color[i], /^[bw.]+$/);
      [...l].forEach((ch, j) => assert.equal(ch === '░', a.color[i][j] === '.'));
    });
    assert.ok(a.color.join('').includes('b') && a.color.join('').includes('w'), 'symbole bleu et nom clair');
  }
  assert.ok(WIDE.text[0].length > MEDIUM.text[0].length && MEDIUM.text[0].length > NARROW.text[0].length);
});

test('le bandeau ne dépasse jamais la largeur du terminal', () => {
  const log = console.log;
  const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, ''); // eslint-disable-line no-control-regex
  try {
    for (const cols of [200, 103, 102, 80, 64, 60, 53, 50, 40, 30, 20]) {
      let out = '';
      console.log = (s: string) => { out += s; };
      process.env.COLUMNS = String(cols);
      process.env.SYGNX_BANNER_COLOR = '1';
      banner({ urls: ['https://sygnx.example:8443'], envAdmin: false, setupCode: null, accountExists: true, https: true });
      const lines = out.split('\n').map(strip);
      const art = lines.filter(l => /[█▀▄░●]|S · Y/.test(l));
      assert.ok(art.length > 0, `logo présent à ${cols} colonnes`);
      for (const l of art) assert.ok(l.length <= cols, `${cols} colonnes : ligne de ${l.length}`);
    }
  } finally {
    console.log = log;
    delete process.env.COLUMNS; delete process.env.SYGNX_BANNER_COLOR;
  }
});
