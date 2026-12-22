// Réponse active : normalisation des adresses, garde-fous et format de l'alerte CrowdSec (celui de `cscli decisions add`).
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
test('garde-fous : adresses réservées, internes, protégées, la sienne, les agents', async () => {
  const { guard, normIp, banAlert } = await import('../server/response.ts');
  assert.equal(normIp(' 203.0.113.7 '), '203.0.113.7');
  assert.equal(normIp('::ffff:203.0.113.7'), '203.0.113.7');
  for (const bad of ['203.0.113.07', '203.0.113', '203.0.113.7/24', 'fe80::1%eth0', 'exemple.fr', 42, '1.2.3.4; reboot']) assert.equal(normIp(bad), null, String(bad));
  assert.match(guard('127.0.0.1', '1.1.1.1')!, /réservée/);
  assert.match(guard('224.0.0.5', '1.1.1.1')!, /réservée/);
  assert.match(guard('192.168.1.10', '1.1.1.1')!, /réseau interne/);
  assert.equal(guard('192.168.1.10', '1.1.1.1', { allowPrivate: true }), null);
  assert.match(guard('203.0.113.7', '203.0.113.7')!, /votre propre adresse/);
  assert.match(guard('198.51.100.20', '1.1.1.1', { protected: ['198.51.100.0/24'] })!, /liste protégée/);
  assert.equal(guard('203.0.113.7', '1.1.1.1'), null);
  const a = banAlert('203.0.113.7', '4h', 'test', 'admin.test')[0];
  for (const k of ['scenario', 'scenario_hash', 'scenario_version', 'message', 'events_count', 'start_at', 'stop_at', 'capacity', 'leakspeed', 'simulated', 'events', 'source']) assert.ok(k in a, k);
  assert.deepEqual(a.decisions[0], { duration: '4h', origin: 'cscli', scenario: a.message, scope: 'Ip', type: 'ban', value: '203.0.113.7' });
});
