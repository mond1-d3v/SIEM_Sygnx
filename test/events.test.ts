// Chaîne complète sur une vraie base SQLite jetable : insertion → règles → corrélation → incidents → recherche → statistiques.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { db } = await import('../server/db.ts');
const { insertEvents, searchEvents, stats24h, topStats } = await import('../server/events.ts');
await import('../server/incidents.ts');

const now = Date.now();
const fail = (i: number) => ({ host: 'dc01', ts: now - 60_000 + i * 1000, source: 'windows-security', level: 'warning' as const, msg: 'An account failed to log on.', fields: { event_id: '4625', user: 'admin', src_ip: '203.0.113.45' } });

test('10 échecs + 1 réussite : événements, alertes de corrélation et incidents', () => {
  const n = insertEvents([
    ...Array.from({ length: 10 }, (_, i) => fail(i)),
    { host: 'dc01', ts: now - 30_000, source: 'windows-security', level: 'info', msg: 'An account was successfully logged on.', fields: { event_id: '4624', logon_type: '3', user: 'admin', src_ip: '203.0.113.45' } },
    { host: 'srv-web01', ts: now - 20_000, source: 'sshd', level: 'info', msg: 'Failed password for root from 198.51.100.7 port 22 ssh2', fields: {} },
  ]);
  // 12 événements reçus + 2 alertes de corrélation (force brute, puis réussite après échecs)
  assert.equal(n, 14);
  const cor = db.prepare("SELECT rule, rlevel FROM events WHERE source = 'correlation' ORDER BY id").all() as { rule: string; rlevel: number }[];
  assert.deepEqual(cor.map(r => r.rule), ['SX-COR-1001', 'SX-COR-1004']);
  // Les deux alertes (niveau ≥ 10) portent sur T1110 / dc01 : un seul incident.
  const inc = db.prepare('SELECT * FROM incidents').all() as { host: string; technique: string; count: number; level: number; ips: string; rule: string }[];
  assert.equal(inc.length, 1);
  assert.equal(inc[0].host, 'dc01');
  assert.equal(inc[0].technique, 'T1110');
  assert.equal(inc[0].count, 2);
  assert.equal(inc[0].level, 13);
  assert.equal(inc[0].rule, 'SX-COR-1004'); // la règle la plus grave nomme l'incident
  assert.deepEqual(JSON.parse(inc[0].ips), ['203.0.113.45']);
});

test('recherche : filtres, plein texte, alias ECS, pagination', () => {
  assert.equal(searchEvents({ q: 'host:dc01 event.code:4625' }).items.length, 10);
  assert.equal(searchEvents({ q: 'failed' }).items.length, 11); // 10 Windows + 1 SSH (insensible à la casse)
  assert.equal(searchEvents({ q: 'level>=10' }).items.length, 2);
  assert.equal(searchEvents({ q: 'rule:SX-COR-*' }).items.length, 2);
  assert.equal(searchEvents({ q: 'source.ip:198.51.100.7' }).items.length, 1); // IP extraite du message SSH
  assert.equal(searchEvents({ q: '-host:dc01' }).items.length, 1);
  const p1 = searchEvents({ q: 'host:dc01', limit: 5 });
  assert.equal(p1.items.length, 5);
  assert.ok(p1.next);
  const p2 = searchEvents({ q: 'host:dc01', limit: 50, before: p1.next! });
  assert.equal(p2.items.length, 8);
  assert.equal(p2.next, null);
  const h = searchEvents({ q: 'host:dc01', histogram: true });
  assert.equal(h.total, 13);
});

test('règles secondaires conservées et interrogeables', () => {
  insertEvents([{ host: 'ts01', ts: now, source: 'windows-security', level: 'info', msg: 'RDP', fields: { event_id: '4624', logon_type: '10', src_ip: '203.0.113.200' } }]);
  const r = searchEvents({ q: 'rule:SX-60124 host:ts01' }).items;
  assert.equal(r.length, 1);
  assert.equal(r[0].rule, 'SX-60125');
  assert.deepEqual(r[0].rules, ['SX-60124']);
});

test('compteurs horaires = événements réellement stockés', () => {
  const s = stats24h();
  const total = s.buckets.reduce((a, b) => a + b.info + b.warning + b.critical, 0);
  const real = (db.prepare('SELECT COUNT(*) AS n FROM events').get() as { n: number }).n;
  assert.equal(total, real);
  assert.equal(Object.values(s.levels).reduce((a, b) => a + b, 0), real);
  assert.equal(s.mitre[0][0], 'T1110');
  assert.equal(topStats('host', now - 3_600_000)[0].key, 'dc01');
});

test('purge : l\'index plein texte suit la suppression', () => {
  db.prepare("DELETE FROM events WHERE host = 'srv-web01'").run();
  assert.equal(searchEvents({ q: 'root' }).items.length, 0);
});
