// Horodatage RFC 3161 : vérification complète de jetons réels (DigiCert RSA, SSL.com, FreeTSA hors magasin Mozilla),
// refus des jetons altérés, détournés ou rejoués, vérification dans le navigateur et par le script autonome.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const { buildRequest, tokenFromResponse, verifyToken, TsaError } = await import('../server/tsa.ts');
const { verifyStampInBrowser } = await import('../src/lib/tst.ts');
const fx = JSON.parse(readFileSync(new URL('./fixtures/rfc3161.json', import.meta.url), 'utf8')) as {
  pack: { signature: string; timestamp: { token: string; genTime: string } } & Record<string, unknown>;
  tokens: Record<string, { tsa: string; genTime: string; trusted: boolean; signer: string; token: string }>;
};
const digest = createHash('sha256').update(Buffer.from(fx.pack.signature, 'base64')).digest();
const tok = (k: string) => Buffer.from(fx.tokens[k].token, 'base64');

test('requête TimeStampReq conforme et réponses refusées', () => {
  const req = buildRequest(digest, Buffer.from([0x80, 1, 2]));
  assert.equal(req[0], 0x30);
  assert.ok(req.includes(digest), 'empreinte présente');
  assert.ok(req.includes(Buffer.from('0609608648016503040201', 'hex')), 'OID SHA-256');
  assert.ok(req.includes(Buffer.from([0x02, 0x04, 0x00, 0x80, 1, 2])), 'nonce positif (octet 0 ajouté)');
  assert.ok(req.subarray(-3).equals(Buffer.from([0x01, 0x01, 0xff])), 'certReq = TRUE');
  assert.throws(() => buildRequest(Buffer.alloc(20), Buffer.from([1])), TsaError);
  // Statut « refusé » (2), réponse vide, réponse sans jeton.
  assert.throws(() => tokenFromResponse(Buffer.from('30053003020102', 'hex')), /statut 2/);
  assert.throws(() => tokenFromResponse(Buffer.from('30053003020100', 'hex')), /sans jeton/);
  assert.throws(() => tokenFromResponse(Buffer.alloc(0)), TsaError);
  assert.throws(() => tokenFromResponse(Buffer.from('3084ffffffff', 'hex')), TsaError, 'longueur absurde');
});

test('jetons réels : date, autorité, chaîne de confiance', () => {
  const d = verifyToken(tok('digicert'), digest);
  assert.equal(d.genTime, fx.tokens.digicert.genTime); assert.equal(d.trusted, true);
  assert.match(d.signerSubject, /DigiCert/); assert.match(d.chain.at(-1)!, /DigiCert Trusted Root G4/);
  const s = verifyToken(tok('sslcom'), digest);
  assert.equal(s.trusted, true); assert.match(s.signerSubject, /SSL\.com/);
  const f = verifyToken(tok('freetsa'), digest);
  assert.equal(f.trusted, false, 'FreeTSA n\'est pas dans le magasin Mozilla');
  // Racine ajoutée par l'organisation (celle présente dans le jeton FreeTSA, pour l'essai) : reconnue.
  const der = tok('freetsa'); const pems: string[] = [];
  for (let i = der.indexOf(Buffer.from([0x30, 0x82])); i >= 0 && i < der.length; i = der.indexOf(Buffer.from([0x30, 0x82]), i + 1)) {
    try { const len = der.readUInt16BE(i + 2) + 4; const c = new X509Certificate(der.subarray(i, i + len)); if (c.ca && c.checkIssued(c)) pems.push(c.toString()); } catch { /* pas un certificat */ }
  }
  assert.ok(pems.length >= 1, 'racine FreeTSA trouvée dans le jeton');
  assert.equal(verifyToken(tok('freetsa'), digest, { extraRoots: pems }).trusted, true);
});

test('jetons altérés, détournés ou rejoués : refusés', () => {
  const other = createHash('sha256').update('autre dossier').digest();
  assert.throws(() => verifyToken(tok('digicert'), other), /autre empreinte/);
  assert.throws(() => verifyToken(tok('digicert'), digest, { nonce: Buffer.from([1, 2, 3]) }), /nonce/);
  // Altération d'un octet, région par région (jeton DigiCert : TSTInfo 0-183, certificat signataire 184-1960,
  // autorité intermédiaire 1961-3680, racine croisée inutilisée 3681-5105, signataire et signature ensuite).
  const t = tok('digicert');
  const flip = (pos: number) => { const x = Buffer.from(t); x[pos] ^= 0x01; return x; };
  for (const pos of [10, 60, 120, 170, 200, 400, 800, 1500, 5200, 5500, t.length - 300, t.length - 5])
    assert.throws(() => verifyToken(flip(pos), digest), TsaError, `octet ${pos} : altération non détectée`);
  // Intermédiaire altéré : le jeton reste signé par la TSA, mais la chaîne n'est plus de confiance.
  for (const pos of [2100, 2600, 3200]) {
    let trusted = true;
    try { trusted = verifyToken(flip(pos), digest).trusted; } catch (e) { assert.ok(e instanceof TsaError || e instanceof Error); trusted = false; }
    assert.equal(trusted, false, `octet ${pos} : chaîne altérée encore « de confiance »`);
  }
  assert.throws(() => verifyToken(t.subarray(0, t.length - 1), digest), TsaError, 'tronqué');
  assert.throws(() => verifyToken(Buffer.concat([t, Buffer.from([0])]), digest), TsaError, 'octet en trop');
  assert.throws(() => verifyToken(Buffer.from('3000', 'hex'), digest), TsaError);
});

test('vérification dans le navigateur (WebCrypto) : mêmes conclusions', async () => {
  for (const k of ['digicert', 'sslcom', 'freetsa']) {
    const v = await verifyStampInBrowser(fx.pack.signature, { token: fx.tokens[k].token, genTime: fx.tokens[k].genTime });
    assert.equal(v.ok, true, `${k} : ${v.reason}`); assert.equal(v.genTime, fx.tokens[k].genTime);
  }
  const wrongSig = Buffer.alloc(64, 7).toString('base64');
  assert.match((await verifyStampInBrowser(wrongSig, { token: fx.tokens.digicert.token })).reason!, /autre empreinte/);
  assert.match((await verifyStampInBrowser(fx.pack.signature, { token: fx.tokens.digicert.token, genTime: '2020-01-01T00:00:00.000Z' })).reason!, /date/);
  const x = tok('digicert'); x[x.length - 20] ^= 1;
  assert.equal((await verifyStampInBrowser(fx.pack.signature, { token: x.toString('base64') })).ok, false);
  assert.equal((await verifyStampInBrowser(fx.pack.signature, { token: 'pas du base64 !' })).ok, false);
  assert.equal((await verifyStampInBrowser(fx.pack.signature, {})).ok, false);
});

test('script autonome verify-evidence.mjs : horodatage contrôlé, altération refusée', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sygnx-tsa-'));
  try {
    const run = (pack: unknown) => { const f = join(dir, 'p.json'); writeFileSync(f, JSON.stringify(pack)); return spawnSync(process.execPath, ['scripts/verify-evidence.mjs', f], { encoding: 'utf8' }); };
    const ok = run(fx.pack);
    assert.equal(ok.status, 0, ok.stderr); assert.match(ok.stdout, /Horodatage\s+.*RFC 3161.*chaîne de confiance/);
    const lied = run({ ...fx.pack, timestamp: { ...fx.pack.timestamp, genTime: '2020-01-01T00:00:00.000Z' } });
    assert.equal(lied.status, 1); assert.match(lied.stderr, /date affichée/);
    const swapped = run({ ...fx.pack, timestamp: { ...fx.pack.timestamp, token: Buffer.from('3003020100', 'hex').toString('base64') } });
    assert.equal(swapped.status, 1); assert.match(swapped.stderr, /horodatage RFC 3161 invalide/);
    const untrusted = run({ ...fx.pack, timestamp: { standard: 'RFC 3161', imprint: 'SHA-256(signature)', tsa: fx.tokens.freetsa.tsa, genTime: fx.tokens.freetsa.genTime, token: fx.tokens.freetsa.token } });
    assert.equal(untrusted.status, 0); assert.match(untrusted.stdout, /NON RECONNUE/);
    const { timestamp: _, ...plain } = fx.pack;
    const none = run(plain);
    assert.equal(none.status, 0); assert.match(none.stdout, /Horodatage\s+aucun/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
