// Rapport hebdomadaire : calendrier (semaine ISO, lundi 8 h heure de Paris), chiffres de la semaine, échappement.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { db, setSetting } = await import('../server/db.ts');
await import('../server/incidents.ts'); // crée la table des incidents
const { buildDigest, digestHtml, digestText, digestSubject, digestJson, headlines, weekKey } = await import('../server/digest.ts');

test('semaine ISO et heure d\'envoi (lundi 8 h, heure de Paris, été comme hiver)', () => {
  assert.deepEqual(weekKey(Date.parse('2026-12-21T06:59:00Z')), { key: '2026-W52', due: false }, 'lundi 7 h 59 à Paris');
  assert.deepEqual(weekKey(Date.parse('2026-12-21T07:00:00Z')), { key: '2026-W52', due: true }, 'lundi 8 h à Paris');
  assert.deepEqual(weekKey(Date.parse('2026-12-27T22:59:00Z')), { key: '2026-W52', due: true }, 'dimanche 23 h 59 à Paris');
  assert.deepEqual(weekKey(Date.parse('2026-12-27T23:30:00Z')), { key: '2026-W53', due: false }, 'lundi 0 h 30 à Paris : nouvelle semaine');
  assert.equal(weekKey(Date.parse('2027-01-01T12:00:00Z')).key, '2026-W53', 'le 1er janvier 2027 appartient à la semaine 53 de 2026');
  assert.equal(weekKey(Date.parse('2027-01-04T12:00:00Z')).key, '2027-W01');
  assert.deepEqual(weekKey(Date.parse('2026-06-01T05:59:00Z')), { key: '2026-W23', due: false }, 'heure d\'été : 7 h 59 à Paris');
  assert.deepEqual(weekKey(Date.parse('2026-06-01T06:00:00Z')), { key: '2026-W23', due: true }, 'heure d\'été : 8 h à Paris');
});

test('chiffres de la semaine : alertes par gravité, incidents, machines hors ligne, score', () => {
  const now = Date.parse('2026-12-21T08:00:00Z'), DAY = 86_400_000;
  setSetting('org.name', 'Horizon <script>alert(1)</script> & Cie');
  const ev = db.prepare('INSERT INTO events (host, ts, source, level, msg, rule, rlevel) VALUES (?, ?, ?, ?, ?, ?, ?)');
  ev.run('srv-a', now - DAY, 'sshd', 'warn', 'm', 'SX-1', 13);
  ev.run('srv-a', now - DAY, 'sshd', 'warn', 'm', 'SX-1', 13);
  ev.run('srv-b', now - 2 * DAY, 'sshd', 'warn', 'm', 'SX-2', 9);
  ev.run('srv-b', now - 3 * DAY, 'sshd', 'info', 'm', 'SX-3', 6);
  ev.run('srv-b', now - 3 * DAY, 'sshd', 'info', 'm', '', 3);
  ev.run('srv-c', now - 9 * DAY, 'sshd', 'warn', 'm', 'SX-1', 14); // hors de la semaine
  const inc = db.prepare('INSERT INTO incidents (gkey, title, host, rule, status, level, first_ts, last_ts, created_at, updated_at, resolved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
  inc.run('k1', 'Force brute <b>SSH</b>', 'srv-a', 'SX-1', 'new', 13, now - DAY, now - DAY, now - 2 * DAY, now, null);
  inc.run('k2', 'Ancien', 'srv-b', 'SX-2', 'resolved', 9, now - 20 * DAY, now - 20 * DAY, now - 20 * DAY, now, now - DAY);
  inc.run('k3', 'Encore ouvert', 'srv-b', 'SX-2', 'in_progress', 9, now - 20 * DAY, now - 20 * DAY, now - 20 * DAY, now, null);
  const ag = db.prepare("INSERT INTO agents (id, secret_hash, hostname, platform, enrolled_at, last_seen) VALUES (?, 'x', ?, 'linux', 0, ?)");
  ag.run('a1', 'srv-a', now - 10_000); ag.run('a2', 'srv-zombie', now - 3 * DAY);
  db.prepare('INSERT INTO score_days (day, score) VALUES (?, ?), (?, ?)').run('2026-12-14', 70, '2026-12-21', 78);

  const d = buildDigest(now);
  assert.deepEqual(d.alerts, { total: 5, critical: 2, high: 1, medium: 1, low: 1 });
  assert.equal(d.incidents.opened, 1); assert.equal(d.incidents.resolved, 1); assert.equal(d.incidents.open, 2); assert.equal(d.incidents.openCritical, 1);
  assert.equal(d.incidents.oldest[0].title, 'Encore ouvert'); assert.equal(d.incidents.oldest[0].days, 20);
  assert.deepEqual(d.agents, { total: 2, offline: ['srv-zombie'] });
  assert.deepEqual(d.score, { now: 78, before: 70 });
  assert.deepEqual({ ...d.topRules[0] }, { rule: 'SX-1', n: 2 });
  const h = headlines(d);
  assert.match(h[0], /78\/100 \(\+8 en 7 jours\)/); assert.match(h[1], /1 incident\(s\) critique/); assert.match(h[2], /srv-zombie/);

  const html = digestHtml(d);
  assert.ok(!html.includes('<script>alert(1)'), 'nom d\'organisation échappé');
  assert.ok(!html.includes('<b>SSH</b>'), 'titre d\'incident échappé');
  assert.match(html, /Horizon &lt;script&gt;/);
  assert.match(digestSubject(d), /score 78\/100 · 1 incident\(s\) critique\(s\)/);
  assert.ok(!/[\r\n]/.test(digestSubject(d)), 'objet sur une ligne (pas d\'injection d\'en-tête)');
  assert.match(digestText(d), /Horizon \\<script\\>/, 'Markdown échappé');
  assert.equal(digestJson(d).kind, 'weekly-digest');
});
