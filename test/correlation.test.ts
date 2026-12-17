// Corrélation à état : seuils, comptage distinct, séquences et déduplication.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { Correlator } = await import('../server/correlation.ts');
const T0 = Date.parse('2026-12-17T09:00:00Z');
const fail = (i: number, ip = '203.0.113.45', user = 'admin') => ({ ts: T0 + i * 10_000, host: 'dc01', source: 'windows-security', rules: ['SX-60122'], fields: { src_ip: ip, user } });

test('seuil : 10 échecs en 5 min → une alerte, pas avant', () => {
  const c = new Correlator();
  const out = Array.from({ length: 10 }, (_, i) => c.push(fail(i))).map(a => a.map(x => x.rule.id));
  assert.deepEqual(out.slice(0, 9).flat(), []);
  assert.deepEqual(out[9], ['SX-COR-1001']);
});

test('seuil : échecs trop espacés → aucune alerte', () => {
  const c = new Correlator();
  const all = Array.from({ length: 12 }, (_, i) => c.push({ ...fail(0), ts: T0 + i * 60_000 })).flat();
  assert.equal(all.length, 0);
});

test('déduplication : pas de nouvelle alerte dans la fenêtre, à nouveau après', () => {
  const c = new Correlator();
  const first = Array.from({ length: 30 }, (_, i) => c.push(fail(i))).flat();
  assert.equal(first.filter(a => a.rule.id === 'SX-COR-1001').length, 1);
  const later = Array.from({ length: 10 }, (_, i) => c.push({ ...fail(i), ts: T0 + 3_600_000 + i * 1000 })).flat();
  assert.equal(later.filter(a => a.rule.id === 'SX-COR-1001').length, 1);
});

test('déduplication réglable (Paramètres › Règles & alertes)', () => {
  const c = new Correlator(undefined, () => new Set(), () => 2 * 3_600_000);
  Array.from({ length: 10 }, (_, i) => c.push(fail(i)));
  const later = Array.from({ length: 10 }, (_, i) => c.push({ ...fail(i), ts: T0 + 3_600_000 + i * 1000 })).flat();
  assert.equal(later.filter(a => a.rule.id === 'SX-COR-1001').length, 0);
});

test('comptage distinct : pulvérisation sur 8 comptes', () => {
  const c = new Correlator();
  const out = Array.from({ length: 8 }, (_, i) => c.push(fail(i, '198.51.100.9', `user${i}`))).flat();
  assert.deepEqual(out.map(a => a.rule.id), ['SX-COR-1003']);
  assert.equal(out[0].fields.count, '8');
});

test('séquence : 5 échecs puis une réussite depuis la même IP', () => {
  const c = new Correlator();
  for (let i = 0; i < 5; i++) c.push(fail(i));
  const ok = c.push({ ts: T0 + 60_000, host: 'dc01', source: 'windows-security', rules: ['SX-60124'], fields: { src_ip: '203.0.113.45', user: 'admin' } });
  assert.deepEqual(ok.map(a => a.rule.id), ['SX-COR-1004']);
  assert.equal(ok[0].rule.level, 13);
  assert.match(ok[0].msg, /5 échecs puis une connexion réussie \(compte admin\)/);
});

test('séquence : réussite depuis une autre IP → rien', () => {
  const c = new Correlator();
  for (let i = 0; i < 5; i++) c.push(fail(i));
  assert.equal(c.push({ ts: T0 + 60_000, host: 'dc01', source: 'windows-security', rules: ['SX-60124'], fields: { src_ip: '198.51.100.1' } }).length, 0);
});

test('règle de corrélation désactivée', () => {
  const c = new Correlator(undefined, () => new Set(['SX-COR-1001']));
  assert.equal(Array.from({ length: 10 }, (_, i) => c.push(fail(i))).flat().length, 0);
});
