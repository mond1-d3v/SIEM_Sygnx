// Archivage froid S3 : signature V4 contre les vecteurs officiels d'AWS, puis cycle complet contre un faux S3 qui
// vérifie la signature de chaque requête (parties, manifeste, retardataires, panne, et rétention qui attend l'archivage).
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';

const { db, setSetting } = await import('../server/db.ts');
const { seal } = await import('../server/security.ts');
const { signV4, runArchive } = await import('../server/archive.ts');
const { purge } = await import('../server/settings.ts');
const sha = (b: string | Buffer) => createHash('sha256').update(b).digest('hex');

test('signature V4 : vecteurs de test officiels d\'AWS', () => {
  // aws-sig-v4-test-suite « get-vanilla ».
  const v = signV4({ method: 'GET', url: new URL('https://example.amazonaws.com/'), headers: {}, payloadHash: sha(''), region: 'us-east-1', service: 'service', accessKey: 'AKIDEXAMPLE', secretKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', now: new Date('2015-08-30T12:36:00Z') });
  assert.equal(v.signature, '5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31');
  // Documentation S3 « GET Object » (en-tête Range).
  const g = signV4({ method: 'GET', url: new URL('https://examplebucket.s3.amazonaws.com/test.txt'), headers: { Range: 'bytes=0-9', 'x-amz-content-sha256': sha('') }, payloadHash: sha(''), region: 'us-east-1', service: 's3', accessKey: 'AKIAIOSFODNN7EXAMPLE', secretKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', now: new Date('2013-05-24T00:00:00Z') });
  assert.equal(g.signature, 'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41');
  assert.match(g.headers.authorization, /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20130524\/us-east-1\/s3\/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=/);
});

test('cycle d\'archivage : parties ECS, manifeste, retardataires, panne, rétention protégée', async () => {
  const objects = new Map<string, Buffer>();
  let fail = false, badSig = 0;
  const srv = createServer((q, r) => {
    const chunks: Buffer[] = []; q.on('data', d => chunks.push(d as Buffer)); q.on('end', () => {
      const body = Buffer.concat(chunks);
      // Recalcule la signature à partir de la requête reçue (en-têtes signés listés dans Authorization).
      const auth = String(q.headers.authorization ?? '');
      const signed = /SignedHeaders=([^,]+)/.exec(auth)?.[1].split(';') ?? [];
      const hdrs: Record<string, string> = {};
      for (const h of signed) if (h !== 'host' && h !== 'x-amz-date') hdrs[h] = String(q.headers[h]);
      const amz = String(q.headers['x-amz-date']);
      const now = new Date(`${amz.slice(0, 4)}-${amz.slice(4, 6)}-${amz.slice(6, 8)}T${amz.slice(9, 11)}:${amz.slice(11, 13)}:${amz.slice(13, 15)}Z`);
      const url = new URL(`http://${q.headers.host}${q.url}`);
      const exp = signV4({ method: q.method!, url, headers: hdrs, payloadHash: String(q.headers['x-amz-content-sha256']), region: 'eu-west-par', service: 's3', accessKey: 'AKTEST', secretKey: 'secret-test', now });
      if (!auth.endsWith(`Signature=${exp.signature}`) || q.headers['x-amz-content-sha256'] !== sha(body)) { badSig++; r.writeHead(403); r.end('<Error><Code>SignatureDoesNotMatch</Code></Error>'); return; }
      if (fail) { r.writeHead(503); r.end('<Error><Code>SlowDown</Code></Error>'); return; }
      const key = decodeURIComponent(url.pathname);
      if (q.method === 'PUT') { objects.set(key, body); r.writeHead(200); r.end(); }
      else if (q.method === 'GET') { const o = objects.get(key); r.writeHead(o ? 200 : 404); r.end(o); }
      else if (q.method === 'DELETE') { objects.delete(key); r.writeHead(204); r.end(); }
    });
  });
  await new Promise<void>(ok => srv.listen(0, '127.0.0.1', ok));
  const endpoint = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;
  try {
    const ins = db.prepare("INSERT INTO events (host, ts, source, level, msg, fields, rule, rlevel) VALUES ('srv-a', ?, 'syslog', 'info', ?, '{\"src_ip\":\"203.0.113.9\"}', '', 3)");
    const d1 = Date.parse('2026-01-10T08:00:00Z'), d2 = Date.parse('2026-01-11T09:00:00Z');
    for (let i = 0; i < 5; i++) ins.run(d1 + i * 1000, `événement j1 n°${i}`);
    for (let i = 0; i < 3; i++) ins.run(d2 + i * 1000, `événement j2 n°${i}`);
    ins.run(Date.now(), 'aujourd\'hui : jamais archivé avant la fin du jour');
    setSetting('archive.s3', JSON.stringify({ endpoint, region: 'eu-west-par', bucket: 'journaux', prefix: 'sygnx/', accessKey: 'AKTEST', secret: seal('secret-test'), pathStyle: true }));

    const r1 = await runArchive();
    assert.deepEqual(r1, { parts: 2, events: 8 });
    assert.equal(badSig, 0, 'signatures acceptées');
    const p1 = objects.get('/journaux/sygnx/events/2026/01/10/part-0001.ndjson.gz')!;
    const lines = gunzipSync(p1).toString().trim().split('\n').map(l => JSON.parse(l) as { '@timestamp': string; message: string; host: { name: string } });
    assert.equal(lines.length, 5); assert.equal(lines[0].host.name, 'srv-a'); assert.match(lines[0].message, /j1 n°0/);
    const m1 = JSON.parse(objects.get('/journaux/sygnx/events/2026/01/10/manifest.json')!.toString()) as { parts: { sha256: string; events: number }[] };
    assert.equal(m1.parts[0].sha256, sha(p1)); assert.equal(m1.parts[0].events, 5);
    assert.equal((await runArchive()).parts, 0, 'rien de neuf : rien n\'est renvoyé');

    // Retardataire (agent resté hors ligne) : nouvelle partie, manifeste complété.
    ins.run(d1 + 3_600_000, 'retardataire du j1');
    assert.deepEqual(await runArchive(), { parts: 1, events: 1 });
    const m2 = JSON.parse(objects.get('/journaux/sygnx/events/2026/01/10/manifest.json')!.toString()) as { parts: { name: string }[] };
    assert.deepEqual(m2.parts.map(p => p.name), ['part-0001.ndjson.gz', 'part-0002.ndjson.gz']);

    // Panne du stockage : l'erreur remonte, rien n'est marqué archivé, et la rétention ne supprime pas ce qui manque.
    ins.run(d2 + 7_200_000, 'pendant la panne');
    fail = true;
    await assert.rejects(runArchive(), /HTTP 503 \(SlowDown\)/);
    fail = false;
    setSetting('retention', JSON.stringify({ alertsDays: 30, eventsDays: 7, metricsDays: 7, jobsDays: 30, scansDays: 365, legalHold: false }));
    const before = (db.prepare("SELECT COUNT(*) AS n FROM events WHERE host = 'srv-a'").get() as { n: number }).n;
    const deleted = purge().events;
    assert.equal(deleted, 9, 'seuls les 9 événements archivés sont purgés');
    assert.equal((db.prepare("SELECT COUNT(*) AS n FROM events WHERE host = 'srv-a'").get() as { n: number }).n, before - 9);
    assert.equal((db.prepare("SELECT COUNT(*) AS n FROM events WHERE msg = 'pendant la panne'").get() as { n: number }).n, 1, 'non archivé : conservé');
    assert.deepEqual(await runArchive(), { parts: 1, events: 1 });
    assert.equal(purge().events, 1);
  } finally { srv.close(); db.prepare("DELETE FROM settings WHERE k IN ('archive.s3', 'retention')").run(); }
});
