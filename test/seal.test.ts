// Scellement des journaux et pseudonymisation RGPD : empreintes, lots signés chaînés, détection d'altération,
// purge légitime, ajouts tardifs, et pseudonymisation qui reste vérifiable (nouvelle version motivée).
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { db, setSetting } = await import('../server/db.ts');
const { runSeal, verifyAll, checkDay } = await import('../server/seal.ts');
const { runPseudo, pseudonymize, pseudonym } = await import('../server/privacy.ts');
const { purge } = await import('../server/settings.ts');
await import('../server/incidents.ts');

const DAY = 86_400_000;
const NOW = Date.parse('2026-06-20T12:00:00Z');
const ins = db.prepare("INSERT INTO events (host, ts, source, level, msg, fields, rule, rlevel) VALUES ('pc-compta', ?, 'wineventlog', 'info', ?, ?, ?, ?)");
const reset = () => { db.exec("DELETE FROM events; DELETE FROM seal_days; DELETE FROM seal_batches; DELETE FROM seal_stale; DELETE FROM settings WHERE k IN ('platform.retention', 'seal.watermark', 'privacy.done', 'privacy.mark')"); };

test('pseudonymisation : comptes, e-mails, DOMAINE\\compte, IP en option, valeurs système conservées', () => {
  const k = Buffer.alloc(32, 7);
  const t = pseudonymize('Échec de connexion de CORP\\jdupont (jean.dupont@exemple.fr) depuis 192.0.2.44 via SYSTEM',
    JSON.stringify({ TargetUserName: 'CORP\\jdupont', src_ip: '192.0.2.44', user: 'SYSTEM', EventID: 4625 }), false, k)!;
  const f = JSON.parse(t.fields) as Record<string, unknown>;
  assert.equal(f.TargetUserName, pseudonym('CORP\\jdupont', k));
  assert.equal(f.src_ip, '192.0.2.44', 'IP conservée sans l\'option');
  assert.equal(f.user, 'SYSTEM'); assert.equal(f.EventID, 4625);
  assert.doesNotMatch(t.msg, /jdupont|jean\.dupont/);
  assert.match(t.msg, /192\.0\.2\.44/); assert.match(t.msg, /SYSTEM/);
  assert.equal(pseudonym('JDupont ', k), pseudonym('jdupont', k), 'stable, insensible à la casse');
  const t2 = pseudonymize('connexion depuis 192.0.2.44', JSON.stringify({ src_ip: '192.0.2.44' }), true, k)!;
  assert.doesNotMatch(t2.msg + t2.fields, /192\.0\.2\.44/);
  assert.equal(pseudonymize('service démarré', '{"service":"spooler"}', true, k), null, 'rien à changer');
  assert.equal(pseudonymize(t.msg, t.fields, false, k), null, 'idempotent');
});

test('scellés : lots signés chaînés, altération détectée, purge reconnue, ajouts tardifs versionnés', async () => {
  reset();
  for (let d = 1; d <= 3; d++) for (let i = 0; i < 4; i++) ins.run(NOW - d * DAY + i * 1000, `ligne ${d}-${i}`, '{}', i === 0 ? 'auth_fail' : '', i === 0 ? 10 : 3);
  ins.run(NOW, 'du jour : pas encore scellé', '{}', '', 3);
  const r = await runSeal(NOW);
  assert.equal(r.batch, 1); assert.equal(r.entries, 6, '3 jours × (alertes + événements)');
  assert.equal((await runSeal(NOW)).entries, 0, 'rien de neuf');
  let v = verifyAll(NOW);
  assert.ok(v.ok); assert.equal(v.days, 6); assert.equal(v.batches, 1);

  // Ajout tardif : nouvelle version, motif « ajouts tardifs », lot 2 chaîné au lot 1.
  ins.run(NOW - 2 * DAY + 60_000, 'retardataire', '{}', '', 3);
  const r2 = await runSeal(NOW);
  assert.equal(r2.batch, 2); assert.equal(r2.entries, 1);
  assert.equal((db.prepare("SELECT reason FROM seal_days WHERE version = 2").get() as { reason: string }).reason, 'ajouts tardifs (1)');
  assert.ok(verifyAll(NOW).ok);

  // Altération directe en base : détectée, jour et catégorie identifiés.
  const day2 = new Date(NOW - 2 * DAY).toISOString().slice(0, 10);
  db.prepare("UPDATE events SET msg = 'effacé par l''attaquant' WHERE msg = 'ligne 2-0'").run();
  v = verifyAll(NOW);
  assert.equal(v.ok, false); assert.deepEqual(v.problems.map(p => [p.day, p.cat, p.detail]), [[day2, 'alerts', 'contenu modifié']]);
  db.prepare("UPDATE events SET msg = 'ligne 2-0' WHERE msg = 'effacé par l''attaquant'").run();
  db.prepare("DELETE FROM events WHERE msg = 'ligne 3-2'").run();
  v = verifyAll(NOW);
  assert.equal(v.ok, false); assert.match(v.problems[0].detail!, /3 ligne\(s\) scellée\(s\), 2 présente\(s\)/);
  ins.run(NOW - 3 * DAY + 2000, 'ligne 3-2', '{}', '', 3); // réinsertion : nouvel id, l'altération reste visible
  assert.equal(verifyAll(NOW).ok, false);

  // Table vidée puis réalimentée (identifiants réutilisés sous le repère) : les nouvelles lignes sont quand même scellées.
  db.exec('DELETE FROM events');
  ins.run(NOW - 5 * DAY, 'après remise à zéro', '{}', '', 3);
  assert.equal((await runSeal(NOW)).entries, 1);

  // Lot falsifié (empreinte réécrite en base) : refusé.
  reset();
  for (let i = 0; i < 3; i++) ins.run(NOW - DAY + i, `x${i}`, '{}', '', 3);
  await runSeal(NOW);
  db.prepare("UPDATE seal_days SET digest = 'aa' || substr(digest, 3)").run();
  assert.match(verifyAll(NOW).problems[0].detail!, /absent du lot signé/);

  // Purge de rétention légitime : reconnue comme telle, pas comme une altération.
  reset();
  for (let i = 0; i < 3; i++) ins.run(NOW - 20 * DAY + i, `ancien ${i}`, '{}', '', 3);
  await runSeal(NOW);
  setSetting('platform.retention', JSON.stringify({ eventsDays: 7 }));
  assert.equal(purge().events, 3);
  v = verifyAll(NOW);
  assert.ok(v.ok); assert.equal(v.purged, 1);
  reset();
});

test('pseudonymisation des jours anciens : rescellée avec motif, vérifiable, refusée sur un jour altéré', async () => {
  reset();
  const old = NOW - 100 * DAY, recent = NOW - 10 * DAY;
  ins.run(old, 'ouverture de session de mlefevre', JSON.stringify({ user: 'mlefevre' }), '', 3);
  ins.run(old + 1000, 'courriel de paul.martin@exemple.fr', '{}', '', 3);
  const kept = Number(ins.run(old + 2000, 'preuve : session de mlefevre', JSON.stringify({ user: 'mlefevre' }), 'auth_fail', 10).lastInsertRowid);
  db.prepare("INSERT INTO incidents (id, gkey, title, host, rule, status, level, first_ts, last_ts, created_at, updated_at) VALUES (900, 'g', 'Brute force', 'pc-compta', 'auth_fail', 'in_progress', 10, ?, ?, ?, ?)").run(old, old, old, old);
  db.prepare('INSERT INTO incident_events (incident_id, event_id) VALUES (900, ?)').run(kept);
  ins.run(recent, 'ouverture de session de mlefevre', JSON.stringify({ user: 'mlefevre' }), '', 3);
  setSetting('platform.retention', JSON.stringify({ eventsDays: 365, pseudoDays: 90 }));
  const r = await runPseudo(NOW);
  assert.deepEqual(r, { events: 2, days: 1, blocked: [] });
  const rows = db.prepare('SELECT msg, fields, pseudo FROM events ORDER BY ts').all() as { msg: string; fields: string; pseudo: number }[];
  assert.doesNotMatch(rows[0].msg + rows[0].fields + rows[1].msg, /mlefevre|paul\.martin/);
  assert.match(rows[3].msg, /mlefevre/, 'jour récent intact');
  assert.equal(rows[3].pseudo, 0);
  // Recherche plein texte : l'index suit la modification.
  assert.equal((db.prepare("SELECT COUNT(*) AS n FROM events_fts WHERE events_fts MATCH 'mlefevre'").get() as { n: number }).n, 2, 'jour récent + preuve d\'incident ouvert');
  const day = new Date(old).toISOString().slice(0, 10);
  assert.equal(checkDay(day, 'events', NOW)!.version, 2);
  assert.match((db.prepare("SELECT reason FROM seal_days WHERE day = ? AND version = 2").get(day) as { reason: string }).reason, /pseudonymisation RGPD \(2/);
  assert.ok(verifyAll(NOW).ok);

  assert.match((db.prepare('SELECT msg FROM events WHERE id = ?').get(kept) as { msg: string }).msg, /mlefevre/, 'incident ouvert : intact');
  db.prepare("UPDATE incidents SET status = 'resolved' WHERE id = 900").run();
  assert.equal((await runPseudo(NOW)).events, 1, 'incident clos : pseudonymisé');
  assert.doesNotMatch((db.prepare('SELECT msg FROM events WHERE id = ?').get(kept) as { msg: string }).msg, /mlefevre/);
  db.exec('DELETE FROM incident_events; DELETE FROM incidents');

  // Retardataire daté d'un jour déjà traité : pseudonymisé au passage suivant.
  ins.run(old + 5000, 'import tardif : session de mlefevre', JSON.stringify({ user: 'mlefevre' }), '', 3);
  assert.equal((await runPseudo(NOW)).events, 1);
  assert.equal((db.prepare("SELECT COUNT(*) AS n FROM events WHERE msg LIKE 'import tardif%' AND msg NOT LIKE '%mlefevre%'").get() as { n: number }).n, 1);
  assert.ok(verifyAll(NOW).ok);

  // Jour altéré : la pseudonymisation refuse (elle effacerait la preuve).
  ins.run(NOW - 95 * DAY, 'compte rgirard', JSON.stringify({ user: 'rgirard' }), '', 3);
  await runSeal(NOW);
  db.prepare("UPDATE events SET msg = 'compte rgirard modifié' WHERE msg = 'compte rgirard'").run();
  const r2 = await runPseudo(NOW);
  assert.equal(r2.blocked.length, 1);
  assert.match((db.prepare("SELECT msg FROM events WHERE msg LIKE 'compte%'").get() as { msg: string }).msg, /rgirard/);

  // Gel légal : rien.
  setSetting('platform.retention', JSON.stringify({ eventsDays: 365, pseudoDays: 90, legalHold: true }));
  assert.deepEqual(await runPseudo(NOW), { events: 0, days: 0, blocked: [] });
  reset();
});
