// Mise à niveau : base qui contient des événements mais pas encore de compteurs horaires. Le serveur doit démarrer et
// reconstruire les compteurs (régression : la reconstruction appelait une constante pas encore initialisée).
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

test('démarrage sur une base sans compteurs : reconstruits, pas de plantage', async () => {
  const { db } = await import('../server/db.ts');
  db.prepare("INSERT INTO events (host, ts, source, level, msg, rule, rlevel) VALUES ('srv', ?, 'sshd', 'warning', 'Failed password', 'SX-5710', 5)").run(Date.now());
  await import('../server/events.ts');
  const n = db.prepare("SELECT SUM(n) AS n FROM event_stats WHERE dim = 'source' AND key = 'sshd'").get() as { n: number };
  assert.equal(n.n, 1);
});
