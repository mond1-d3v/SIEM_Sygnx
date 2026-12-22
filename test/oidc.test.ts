// SSO OpenID Connect : vérification du jeton d'identité (signatures RS/PS/ES réelles, attaques classiques)
// et correspondance avec les comptes (domaines, groupes, création, liaison, dernier administrateur).
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, sign, createHmac, constants, type KeyObject } from 'node:crypto';

process.env.SYGNX_OIDC_ALLOW_HTTP = '1';
const { db } = await import('../server/db.ts');
const { verifyIdToken, mapUser, discover, OidcError, resetOidcCache } = await import('../server/oidc.ts');

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const rsa2 = generateKeyPairSync('rsa', { modulusLength: 2048 });
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

function jwt(claims: Record<string, unknown>, o: { alg?: string; kid?: string; key?: KeyObject; raw?: (input: Buffer) => Buffer } = {}) {
  const alg = o.alg ?? 'RS256';
  const head = b64({ alg, kid: o.kid ?? 'r1', typ: 'JWT' }), body = b64(claims);
  const input = Buffer.from(`${head}.${body}`);
  let sig: Buffer;
  if (o.raw) sig = o.raw(input);
  else if (alg.startsWith('PS')) sig = sign('sha256', input, { key: o.key ?? rsa.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
  else if (alg.startsWith('ES')) sig = sign('sha256', input, { key: o.key ?? ec.privateKey, dsaEncoding: 'ieee-p1363' });
  else sig = sign('sha256', input, o.key ?? rsa.privateKey);
  return `${head}.${body}.${sig.toString('base64url')}`;
}

let idp: Server, ISS = '', jwksHits = 0;
let keys: unknown[] = [];
const setKeys = (...k: [KeyObject, string][]) => { keys = k.map(([pub, kid]) => ({ ...pub.export({ format: 'jwk' }), kid, use: 'sig' })); };
setKeys([rsa.publicKey, 'r1'], [ec.publicKey, 'e1']);
let declaredIssuer: string | null = null;

await new Promise<void>(ok => {
  idp = createServer((q, r) => {
    r.setHeader('content-type', 'application/json');
    if (q.url === '/t/.well-known/openid-configuration') r.end(JSON.stringify({ issuer: declaredIssuer ?? ISS, authorization_endpoint: `${ISS}/auth`, token_endpoint: `${ISS}/token`, jwks_uri: `${ISS}/keys`, code_challenge_methods_supported: ['S256'] }));
    else if (q.url === '/t/keys') { jwksHits++; r.end(JSON.stringify({ keys })); }
    else { r.statusCode = 404; r.end('{}'); }
  }).listen(0, '127.0.0.1', () => { ISS = `http://127.0.0.1:${(idp.address() as { port: number }).port}/t`; ok(); });
});
test.after(() => { idp.close(); });

const now = () => Math.floor(Date.now() / 1000);
const base = () => ({ iss: ISS, aud: 'app-1', sub: 'sub-1', nonce: 'n-1', iat: now(), exp: now() + 300, preferred_username: 'alice@exemple.fr', name: 'Alice' });
const opts = () => ({ issuer: ISS, clientId: 'app-1', nonce: 'n-1', jwksUri: `${ISS}/keys` });

test('découverte : émetteur exact, HTTPS, gabarit multi-locataire refusé', async () => {
  resetOidcCache();
  const d = await discover(ISS);
  assert.equal(d.issuer, ISS); assert.equal(d.jwks_uri, `${ISS}/keys`);
  declaredIssuer = 'https://login.microsoftonline.com/{tenantid}/v2.0';
  await assert.rejects(discover(ISS, true), /multi-locataire/);
  declaredIssuer = 'http://127.0.0.1:1/autre';
  await assert.rejects(discover(ISS, true), /émetteur déclaré différent/);
  declaredIssuer = null;
  await assert.rejects(discover('http://exemple.fr/t'), /HTTPS obligatoire/);
  await assert.rejects(discover('https://user:pw@exemple.fr'), /adresse invalide/);
  await discover(ISS, true);
});

test('jeton d\'identité : signatures RS256, PS256 et ES256 acceptées', async () => {
  resetOidcCache();
  assert.equal((await verifyIdToken(jwt(base()), opts())).sub, 'sub-1');
  assert.equal((await verifyIdToken(jwt(base(), { alg: 'PS256' }), opts())).sub, 'sub-1');
  assert.equal((await verifyIdToken(jwt(base(), { alg: 'ES256', kid: 'e1' }), opts())).sub, 'sub-1');
  assert.equal((await verifyIdToken(jwt({ ...base(), aud: ['app-1', 'autre'], azp: 'app-1' }), opts())).sub, 'sub-1');
});

test('jeton d\'identité : attaques et incohérences refusées', async () => {
  resetOidcCache();
  const bad = async (t: string, re: RegExp, o = opts()) => assert.rejects(verifyIdToken(t, o), (e: unknown) => e instanceof OidcError && re.test(e.message), re.source);
  // alg « none », HS256 signé avec la clé publique (confusion d'algorithme), algorithme inconnu.
  await bad(`${b64({ alg: 'none' })}.${b64(base())}.`, /algorithme de signature refusé/);
  const pubPem = rsa.publicKey.export({ type: 'spki', format: 'pem' });
  await bad(jwt(base(), { alg: 'HS256', raw: i => createHmac('sha256', pubPem).update(i).digest() }), /algorithme de signature refusé/);
  // Clé RSA annoncée pour une signature ES256 (et l'inverse).
  await bad(jwt(base(), { alg: 'ES256', kid: 'r1' }), /incompatible/);
  await bad(jwt(base(), { alg: 'RS256', kid: 'e1' }), /incompatible/);
  // Signé par une autre clé, contenu modifié après signature.
  await bad(jwt(base(), { key: rsa2.privateKey }), /signature du jeton d'identité invalide/);
  const t = jwt(base()); const [h, , s] = t.split('.');
  await bad(`${h}.${b64({ ...base(), preferred_username: 'admin@exemple.fr' })}.${s}`, /signature du jeton d'identité invalide/);
  // Revendications.
  await bad(jwt({ ...base(), iss: 'https://pirate.exemple' }), /émetteur/);
  await bad(jwt({ ...base(), aud: 'autre-app' }), /autre application/);
  await bad(jwt({ ...base(), aud: ['app-1', 'autre'] }), /azp/);
  await bad(jwt({ ...base(), azp: 'autre' }), /azp/);
  await bad(jwt({ ...base(), exp: now() - 600 }), /expiré/);
  await bad(jwt({ ...base(), exp: undefined }), /expiré/);
  await bad(jwt({ ...base(), iat: now() + 3600 }), /futur/);
  await bad(jwt({ ...base(), nbf: now() + 3600 }), /pas encore valide/);
  await bad(jwt({ ...base(), nonce: 'autre' }), /nonce/);
  await bad(jwt({ ...base(), nonce: undefined }), /nonce/);
  await bad(jwt({ ...base(), sub: '' }), /sub/);
  await bad(jwt(base(), { kid: 'inconnue' }), /clé de signature inconnue/);
  // Format.
  await bad('a.b', /mal formé/);
  await bad('a.b.c', /mal formé/);
  await bad(`${b64({ alg: 'RS256', kid: 'r1', crit: ['exp'] })}.${b64(base())}.AA`, /crit/);
  await bad('x'.repeat(20_000), /trop long/);
});

test('rotation des clés : un kid inconnu relit le JWKS (une fois par minute au plus)', async () => {
  resetOidcCache();
  await verifyIdToken(jwt(base()), opts());
  const before = jwksHits;
  setKeys([rsa2.publicKey, 'r2']);
  assert.equal((await verifyIdToken(jwt(base(), { kid: 'r2', key: rsa2.privateKey }), opts())).sub, 'sub-1');
  assert.equal(jwksHits, before + 1);
  // Kid inconnu juste après : pas de nouvelle lecture (pas d'amplification).
  await assert.rejects(verifyIdToken(jwt(base(), { kid: 'r9' }), opts()), /inconnue/);
  assert.equal(jwksHits, before + 1);
  setKeys([rsa.publicKey, 'r1'], [ec.publicKey, 'e1']);
});

test('comptes : domaines, groupes, création, liaison, rôle suivi, dernier administrateur', () => {
  const cfg = { issuer: ISS, clientId: 'app-1', secret: '', label: 'Entra', domains: ['exemple.fr'], autoCreate: true, adminGroups: ['g-admin'], allowedGroups: [], requireMfa: false };
  const cl = (o: Record<string, unknown> = {}) => ({ sub: 's-alice', preferred_username: 'Alice@Exemple.fr', name: 'Alice Martin', groups: ['g-admin'], ...o });
  // Création (administrateur via le groupe), identifiant normalisé en minuscules.
  const a = mapUser(cfg, ISS, cl());
  assert.equal(a.created, true); assert.equal(a.user.login, 'alice@exemple.fr'); assert.equal(a.user.role, 'admin');
  // Seconde connexion : même compte, pas de création.
  assert.equal(mapUser(cfg, ISS, cl()).created, false);
  // Dernier administrateur : la rétrogradation par l'annuaire est refusée.
  assert.throws(() => mapUser(cfg, ISS, cl({ groups: [] })), /dernier administrateur/);
  // Avec un autre administrateur, la sortie du groupe rétrograde et ferme les sessions.
  mapUser(cfg, ISS, { sub: 's-bob', preferred_username: 'bob@exemple.fr', groups: ['g-admin'] });
  const down = mapUser(cfg, ISS, cl({ groups: [] }));
  assert.equal(down.user.role, 'user'); assert.equal(down.roleChange, 'admin → user');
  // Domaine, groupes autorisés, adresse non vérifiée, identifiant sans domaine.
  assert.throws(() => mapUser(cfg, ISS, cl({ sub: 's-x', preferred_username: 'x@pirate.fr' })), /domaine pirate\.fr non autorisé/);
  assert.throws(() => mapUser({ ...cfg, allowedGroups: ['g-soc'] }, ISS, cl({ sub: 's-y', preferred_username: 'y@exemple.fr', groups: ['autre'] })), /groupes autorisés/);
  assert.throws(() => mapUser(cfg, ISS, { sub: 's-z', email: 'z@exemple.fr', email_verified: false }), /non vérifiée/);
  assert.throws(() => mapUser(cfg, ISS, { sub: 's-w', preferred_username: 'admin' }), /inutilisable/);
  // MFA exigée.
  assert.throws(() => mapUser({ ...cfg, requireMfa: true }, ISS, cl({ sub: 's-m', preferred_username: 'm@exemple.fr', amr: ['pwd'] })), /multifacteur/);
  assert.equal(mapUser({ ...cfg, requireMfa: true, adminGroups: [] }, ISS, cl({ sub: 's-m2', preferred_username: 'm2@exemple.fr', amr: ['pwd', 'mfa'] })).created, true);
  // Sans création automatique : seuls les comptes existants (invités) sont liés, une seule identité par compte.
  db.prepare("INSERT INTO users (login, name, role, pass, totp, totp_last, created_at) VALUES ('carol@exemple.fr', 'Carol', 'user', '!x', NULL, 0, 0)").run();
  const noAuto = { ...cfg, autoCreate: false, adminGroups: [] };
  assert.throws(() => mapUser(noAuto, ISS, { sub: 's-dan', preferred_username: 'dan@exemple.fr' }), /demandez une invitation/);
  const linked = mapUser(noAuto, ISS, { sub: 's-carol', preferred_username: 'carol@exemple.fr' });
  assert.equal(linked.linked, true); assert.equal(linked.user.role, 'user');
  assert.throws(() => mapUser(noAuto, ISS, { sub: 's-carol-2', preferred_username: 'carol@exemple.fr' }), /déjà lié/);
  // Compte désactivé dans Sygnx.
  db.prepare("UPDATE users SET disabled = 1 WHERE login = 'carol@exemple.fr'").run();
  assert.throws(() => mapUser(noAuto, ISS, { sub: 's-carol', preferred_username: 'carol@exemple.fr' }), /désactivé/);
  // Le compte SSO n'a pas de mot de passe utilisable.
  const p = db.prepare("SELECT pass FROM users WHERE login = 'alice@exemple.fr'").get() as { pass: string };
  assert.equal(p.pass, '!sso');
});
