// Indicateur de couverture : mesuré sur les données reçues, angles morts classés par poids, jalons figés.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { db } = await import('../server/db.ts');
await import('../server/events.ts');
await import('../server/ingest.ts');
await import('../server/connectors.ts');
await import('../server/exposure.ts');
await import('../server/incidents.ts');
const { coverage, milestone } = await import('../server/coverage.ts');

const NOW = Date.now();
const H = 3_600_000;
const stat = db.prepare("INSERT INTO event_stats (hour, dim, key, n) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET n = n + excluded.n");
const agent = db.prepare("INSERT INTO agents (id, secret_hash, hostname, platform, enrolled_at, last_seen) VALUES (?, 'x', ?, ?, ?, ?)");

test('espace vide : 0 %, chaque domaine manquant avec son action', () => {
  const c = coverage(NOW);
  assert.equal(c.score, 0);
  assert.equal(c.gaps.length, 7);
  assert.equal(c.gaps[0].id, 'agents', 'le manque le plus lourd en premier');
  assert.ok(c.areas.every(a => a.fix && a.route));
});

test('couverture mesurée : agents actifs ou muets, familles de sources, machines sans agent, jalons', () => {
  db.prepare("INSERT INTO users (login, name, role, pass, created_at) VALUES ('cov@x.fr', 'C', 'admin', '!', ?)").run(NOW - 3_000_000);
  agent.run('a1', 'srv-web', 'linux', NOW - 2_700_000, NOW - 60_000);
  agent.run('a2', 'pc-rh', 'windows', NOW - 2_600_000, NOW - 3 * H); // muet depuis 3 h
  db.prepare("INSERT INTO checks (agent_id, check_id, status, updated_at) VALUES ('a1', 'lnx.auditd', 'fail', ?)").run(NOW - 60_000);
  const h = Math.floor(NOW / H) * H - H;
  stat.run(h, 'source', 'sshd', 120); stat.run(h, 'source', 'windows-security', 40); stat.run(h, 'source', 'sysmon', 15);
  stat.run(h, 'host', 'srv-web', 100); stat.run(h, 'host', 'imprimante-2', 5); // envoie du syslog sans agent
  stat.run(h - 10 * 24 * H, 'source', 'filterlog', 999); // trop ancien : ne compte pas
  const c = coverage(NOW);
  const by = Object.fromEntries(c.areas.map(a => [a.id, a]));
  assert.equal(by.agents.state, 'partial');
  assert.match(by.agents.detail, /1 agent\(s\) actif\(s\) sur 2, 1 machine\(s\) qui envoient des journaux sans agent/);
  assert.equal(by.auth.state, 'ok'); assert.match(by.auth.detail, /160 événement/);
  assert.equal(by.endpoint.state, 'ok');
  assert.equal(by.network.state, 'missing', 'filterlog hors fenêtre');
  assert.equal(by.posture.state, 'partial');
  assert.ok(c.score > 0 && c.score < 100);

  milestone('report', NOW - 2_640_000);
  milestone('findings', NOW - 2_580_000);
  milestone('findings', NOW); // jamais réécrit
  const m = coverage(NOW).milestones;
  assert.equal(m.findings, NOW - 2_580_000);
  assert.equal(m.minutesToValue, 7);
});
