// Enrichissement local des adresses IP : pays (format DB-IP Lite) et réputation (formats Spamhaus DROP, listes simples).
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const { v4, v6hi, cidr4, cidr6, lookup, enrich, loadForTest } = await import('../server/geoip.ts');
const { classify, setEnricher } = await import('../server/rules.ts');

test('conversions et blocs CIDR, y compris les cas limites', () => {
  assert.equal(v4('0.0.0.0'), 0); assert.equal(v4('255.255.255.255'), 4294967295);
  for (const bad of ['256.1.1.1', '1.2.3', '1.2.3.4.5', ' 1.2.3.4', 'a.b.c.d', '']) assert.equal(v4(bad), null, bad);
  assert.deepEqual(cidr4('10.1.2.3/8'), [v4('10.0.0.0'), v4('10.255.255.255')]);
  assert.deepEqual(cidr4('0.0.0.0/0'), [0, 4294967295]);
  assert.deepEqual(cidr4('8.8.8.8'), [v4('8.8.8.8'), v4('8.8.8.8')]);
  for (const bad of ['1.2.3.4/33', '1.2.3.4/-1', '1.2.3.4/x', '300.0.0.0/8']) assert.equal(cidr4(bad), null, bad);
  assert.equal(v6hi('2001:db8::1'), 0x20010db800000000n);
  assert.equal(v6hi('::'), 0n);
  assert.equal(v6hi('2001:db8::1::2'), null); assert.equal(v6hi('zz::1'), null);
  assert.deepEqual(cidr6('2a00:1450::/32'), [0x2a00145000000000n, 0x2a001450ffffffffn]);
  assert.equal(cidr6('2a00::/129'), null);
});

test('pays et réputation : recherche, chevauchements, IPv6, adresses privées ignorées', async () => {
  const csv = ['0.0.0.0,0.255.255.255,ZZ', '1.0.0.0,1.0.0.255,AU', '2.0.0.0,2.15.255.255,FR', 'garbage line', '2.16.0.0,2.16.255.255,de']
    .concat(Array.from({ length: 1200 }, (_, i) => `${60 + Math.floor(i / 250)}.${i % 250}.0.0,${60 + Math.floor(i / 250)}.${i % 250}.255.255,US`))
    .concat(['2a01:e00::,2a01:e3f:ffff:ffff:ffff:ffff:ffff:ffff,FR']).join('\n');
  const f = join(tmpdir(), `sygnx-geo-${process.pid}.csv.gz`);
  writeFileSync(f, gzipSync(csv));
  await loadForTest(f, {
    'Spamhaus DROP': '{"cidr":"2.10.0.0/16","sblid":"SBL1","rir":"ripe"}\n{"cidr":"2.10.5.0/24"}\n{bad json\n{"type":"metadata","records":2}',
    'Feodo': '# commentaire\n2.10.5.7\n2a01:e00:1::/48\n\n',
  });
  assert.deepEqual(lookup('2.3.4.5'), { country: 'FR', lists: [] });
  assert.deepEqual(lookup('1.0.0.255'), { country: 'AU', lists: [] });
  assert.equal(lookup('1.0.1.0')?.country, null, 'hors de toute plage');
  assert.equal(lookup('2.16.1.1')?.country, null, 'code pays non conforme ignoré');
  assert.deepEqual(lookup('2.10.5.7'), { country: 'FR', lists: ['Spamhaus DROP', 'Feodo'] });
  assert.deepEqual(lookup('2.10.200.1'), { country: 'FR', lists: ['Spamhaus DROP'] }, 'bloc englobant conservé après fusion');
  assert.deepEqual(lookup('::ffff:2.10.5.7')?.lists, ['Spamhaus DROP', 'Feodo']);
  assert.deepEqual(lookup('2a01:e00:1:2::9'), { country: 'FR', lists: ['Feodo'] });
  assert.deepEqual(lookup('2a01:e00:2::1'), { country: 'FR', lists: [] });
  for (const p of ['10.1.2.3', '192.168.1.1', '127.0.0.1', '::1', 'fe80::1', 'n/a', '']) assert.equal(lookup(p), null, p);

  const fields: Record<string, string> = { src_ip: '2.10.5.7', dst_ip: '192.168.1.10' };
  enrich(fields);
  assert.deepEqual(fields, { src_ip: '2.10.5.7', dst_ip: '192.168.1.10', src_country: 'FR', src_reputation: 'Spamhaus DROP, Feodo' });
  const kept: Record<string, string> = { src_ip: '2.3.4.5', src_country: 'BE' };
  enrich(kept); assert.equal(kept.src_country, 'BE', 'un pays déjà fourni par la source n\'est pas remplacé');
  const long: Record<string, string> = { src_ip: '1'.repeat(100) };
  enrich(long); assert.deepEqual(Object.keys(long), ['src_ip']);

  // Règles qui s'appuient sur l'enrichissement.
  setEnricher(enrich);
  const inbound = classify('Failed password for root from 2.10.5.7 port 22 ssh2', 'sshd', 'warning', {});
  assert.ok(inbound.rules.some(r => r.id === 'SX-90011'), 'connexion depuis une adresse listée');
  assert.equal(inbound.fields.src_country, 'FR');
  const c2 = classify('connexion sortante', 'firewall', 'info', { src_ip: '192.168.1.5', dst_ip: '2.10.5.7' });
  assert.equal(c2.rule.id, 'SX-90012'); assert.equal(c2.rule.level, 12);
  const clean = classify('connexion sortante', 'firewall', 'info', { src_ip: '192.168.1.5', dst_ip: '2.3.4.5' });
  assert.ok(!clean.rules.some(r => r.id.startsWith('SX-9001')));
  assert.equal(clean.fields.dst_country, 'FR');
  setEnricher(() => { throw new Error('panne'); });
  assert.doesNotThrow(() => classify('x', 'y', 'info', { src_ip: '2.10.5.7' }), 'une panne d\'enrichissement ne bloque jamais la collecte');
});
