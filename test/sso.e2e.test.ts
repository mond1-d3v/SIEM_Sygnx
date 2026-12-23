// SSO OpenID Connect de bout en bout : serveur réel (base jetable) et faux annuaire local qui signe ses jetons en RS256.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createHmac } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const ROOT = resolve(import.meta.dirname, '..');
const dir = mkdtempSync(join(tmpdir(), 'sygnx-sso-'));
const port = 20000 + Math.floor(Math.random() * 20000);
const base = `http://127.0.0.1:${port}`;
let srv: ChildProcess;
let cookie = '', csrf = '', adminSecret = '';

function totp(secretB32: string, step: number) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secretB32.replace(/=+$/, '')) bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g)!.map(b => parseInt(b, 2)));
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac('sha1', key).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
let lastStep = 0;
async function freshOtp() {
  for (;;) {
    const now = Math.floor(Date.now() / 30_000), s = Math.max(now - 1, lastStep + 1);
    if (s <= now + 1) { lastStep = s; return totp(adminSecret, s); }
    await new Promise(r => setTimeout(r, 1000));
  }
}
async function req(path: string, o: { body?: unknown; auth?: boolean; csrf?: boolean } = {}) {
  const headers: Record<string, string> = {};
  if (o.body !== undefined) headers['content-type'] = 'application/json';
  if (o.auth !== false && cookie) headers.cookie = cookie;
  if (o.csrf !== false && csrf) headers['x-csrf-token'] = csrf;
  const r = await fetch(base + path, { method: o.body !== undefined ? 'POST' : 'GET', headers, body: o.body !== undefined ? JSON.stringify(o.body) : undefined, redirect: 'manual' });
  const text = await r.text();
  let json: Record<string, unknown> = {};
  try { json = JSON.parse(text) as Record<string, unknown>; } catch { /* pas du JSON */ }
  return { status: r.status, headers: r.headers, text, json };
}

before(async () => {
  srv = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'server/main.ts'], {
    cwd: ROOT, env: { ...process.env, SYGNX_PORT: String(port), SYGNX_DATA: dir, SYGNX_HOST: '127.0.0.1', SYGNX_ADMIN_LOGIN: '', SYGNX_GEOIP: '0', SYGNX_TSA: '0', SYGNX_OIDC_ALLOW_HTTP: '1', NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '', code = '';
  await new Promise<void>((ok, ko) => {
    const t = setTimeout(() => ko(new Error('serveur muet : ' + out)), 20_000);
    const on = (b: Buffer) => {
      out += b.toString();
      const m = out.replace(new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g'), '').match(/Code d'activation\s+([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})/);
      if (m) { clearTimeout(t); code = m[1]; ok(); }
    };
    srv.stdout!.on('data', on); srv.stderr!.on('data', on);
    srv.on('exit', c => ko(new Error(`serveur arrêté (${c}) : ${out}`)));
  });
  const b = await req('/api/auth/activate/begin', { body: { code }, auth: false });
  adminSecret = String(b.json.secret);
  lastStep = Math.floor(Date.now() / 30_000);
  const f = await fetch(base + '/api/auth/activate/finish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code, login: 'admin.test', name: 'Admin Test', org: 'Test SAS', password: 'Tr3s-Long-Mot-De-Passe!', otp: totp(adminSecret, lastStep) }) });
  const j = await f.json() as { csrf: string };
  cookie = (f.headers.get('set-cookie') ?? '').split(';')[0]; csrf = j.csrf;
});
after(() => { srv?.kill(); setTimeout(() => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* Windows */ } }, 500); });

test('SSO OpenID Connect : flux complet avec PKCE, liaison au navigateur, rejeu et usurpation refusés', { timeout: 90_000 }, async () => {
  const { createServer } = await import('node:http');
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const kp = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pending = new Map<string, { nonce: string; challenge: string; redirect: string }>();
  let who: Record<string, unknown> = { sub: 'e2e-sub-1', preferred_username: 'jeanne@e2e.fr', name: 'Jeanne SSO', groups: ['soc'] };
  let lastToken: Record<string, string> = {};
  let ISS = '';
  const idp = createServer((q, r) => {
    const u = new URL(q.url!, ISS);
    if (u.pathname === '/tenant/.well-known/openid-configuration') { r.setHeader('content-type', 'application/json'); r.end(JSON.stringify({ issuer: ISS, authorization_endpoint: `${ISS}/auth`, token_endpoint: `${ISS}/token`, jwks_uri: `${ISS}/keys`, code_challenge_methods_supported: ['S256'], token_endpoint_auth_methods_supported: ['client_secret_post'] })); return; }
    if (u.pathname === '/tenant/keys') { r.setHeader('content-type', 'application/json'); r.end(JSON.stringify({ keys: [{ ...kp.publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig', alg: 'RS256' }] })); return; }
    if (u.pathname === '/tenant/auth') {
      const code = `code-${Math.random().toString(36).slice(2)}`;
      pending.set(code, { nonce: u.searchParams.get('nonce')!, challenge: u.searchParams.get('code_challenge')!, redirect: u.searchParams.get('redirect_uri')! });
      r.writeHead(302, { Location: `${u.searchParams.get('redirect_uri')}?code=${code}&state=${u.searchParams.get('state')}` }); r.end(); return;
    }
    if (u.pathname === '/tenant/token') {
      let body = ''; q.on('data', d => body += d); q.on('end', () => {
        const f = Object.fromEntries(new URLSearchParams(body)); lastToken = f;
        const p = pending.get(f.code); pending.delete(f.code);
        r.setHeader('content-type', 'application/json');
        const ok = p && f.client_secret === 'le-secret' && f.client_id === 'app-e2e' && f.redirect_uri === p.redirect && createHash('sha256').update(f.code_verifier).digest('base64url') === p.challenge;
        if (!ok) { r.statusCode = 400; r.end(JSON.stringify({ error: 'invalid_grant' })); return; }
        const now = Math.floor(Date.now() / 1000);
        const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1' })).toString('base64url');
        const c = Buffer.from(JSON.stringify({ iss: ISS, aud: 'app-e2e', iat: now, exp: now + 300, nonce: p!.nonce, ...who })).toString('base64url');
        r.end(JSON.stringify({ id_token: `${h}.${c}.${sign('sha256', Buffer.from(`${h}.${c}`), kp.privateKey).toString('base64url')}`, token_type: 'Bearer' }));
      }); return;
    }
    r.statusCode = 404; r.end();
  });
  await new Promise<void>(ok => idp.listen(0, '127.0.0.1', ok));
  ISS = `http://127.0.0.1:${(idp.address() as { port: number }).port}/tenant`;
  try {
    // Sans SSO configuré : bouton absent, démarrage renvoyé vers la page de connexion.
    assert.equal((await req('/api/auth/state', { auth: false })).json.sso, null);
    // Réglage : TOTP exigé, annuaire injoignable refusé, création automatique sans domaine refusée.
    const cfg = { issuer: ISS, clientId: 'app-e2e', secret: 'le-secret', label: 'Entra e2e', domains: 'e2e.fr', autoCreate: true, adminGroups: 'g-admins' };
    assert.equal((await req('/api/sso', { body: { ...cfg, otp: '000000' } })).status, 401);
    assert.equal((await req('/api/sso', { body: { ...cfg, issuer: 'http://127.0.0.1:1/x', otp: await freshOtp() } })).status, 422);
    assert.equal((await req('/api/sso', { body: { ...cfg, domains: '', otp: await freshOtp() } })).status, 400);
    const saved = await req('/api/sso', { body: { ...cfg, otp: await freshOtp() } });
    assert.equal(saved.status, 200, saved.text);
    const conf = await req('/api/sso');
    assert.equal((conf.json.config as { hasSecret: boolean; secret?: string }).hasSecret, true);
    assert.equal((conf.json.config as { secret?: string }).secret, undefined, 'le secret ne ressort jamais');
    assert.match(String(conf.json.redirectUri), /\/api\/auth\/oidc\/callback$/);
    assert.deepEqual((await req('/api/auth/state', { auth: false })).json.sso, { label: 'Entra e2e' });
    const db = new DatabaseSync(join(dir, 'sygnx.db'), { readOnly: true });
    assert.doesNotMatch(String((db.prepare("SELECT v FROM settings WHERE k = 'sso.oidc'").get() as { v: string }).v), /le-secret/, 'secret chiffré au repos');
    db.close();

    // Parcours du navigateur : démarrage → annuaire → retour.
    const login = async () => {
      const st = await fetch(`${base}/api/auth/oidc/start`, { redirect: 'manual' });
      assert.equal(st.status, 302);
      const bind = st.headers.get('set-cookie')!.split(';')[0];
      const authUrl = new URL(st.headers.get('location')!);
      assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256');
      assert.ok(authUrl.searchParams.get('nonce') && authUrl.searchParams.get('state'));
      const ar = await fetch(authUrl, { redirect: 'manual' });
      const cb = ar.headers.get('location')!;
      return { bind, cb };
    };
    const { bind, cb } = await login();
    // Lien de retour ouvert dans un autre navigateur (sans le cookie de liaison) : refusé, et la demande est consommée.
    const stolen = await fetch(cb, { redirect: 'manual' });
    assert.equal(stolen.status, 303); assert.equal(stolen.headers.get('location'), '/#sso-err=sso_expire');
    const after = await fetch(cb, { redirect: 'manual', headers: { cookie: bind } });
    assert.equal(after.headers.get('location'), '/#sso-err=sso_expire', 'state à usage unique');
    // Parcours normal.
    const ok = await login();
    const done = await fetch(ok.cb, { redirect: 'manual', headers: { cookie: ok.bind } });
    assert.equal(done.headers.get('location'), '/#sso-ok');
    assert.ok(lastToken.code_verifier && lastToken.code_verifier.length >= 43, 'PKCE envoyé');
    const sess = done.headers.getSetCookie().find(x => x.startsWith('sygnx_sid='))!.split(';')[0];
    assert.match(done.headers.getSetCookie().join('\n'), /SameSite=Strict/);
    const st = await fetch(`${base}/api/auth/state`, { headers: { cookie: sess } }).then(r => r.json()) as { user: { login: string; role: string; totp: boolean } };
    // Compte créé à la première connexion SSO : rôle « Opérateur » (aucun droit d'administration), sans photo.
    assert.deepEqual(st.user, { login: 'jeanne@e2e.fr', name: 'Jeanne SSO', role: 'user', roleId: 'operator', roleLabel: 'Opérateur', perms: ['incidents.write'], avatar: null, totp: false });
    // Rejeu du même retour : refusé.
    assert.equal((await fetch(ok.cb, { redirect: 'manual', headers: { cookie: ok.bind } })).headers.get('location'), '/#sso-err=sso_expire');
    // Le compte SSO ne peut pas se connecter par mot de passe.
    assert.equal((await req('/api/auth/login', { body: { login: 'jeanne@e2e.fr', password: '!sso' }, auth: false, csrf: false })).status, 401);
    // Groupe administrateur de l'annuaire → rôle administrateur à la connexion suivante.
    who = { ...who, groups: ['g-admins'] };
    const again = await login();
    const d2 = await fetch(again.cb, { redirect: 'manual', headers: { cookie: again.bind } });
    const sess2 = d2.headers.getSetCookie().find(x => x.startsWith('sygnx_sid='))!.split(';')[0];
    const st2 = await fetch(`${base}/api/auth/state`, { headers: { cookie: sess2 } }).then(r => r.json()) as { user: { role: string }; csrf: string };
    assert.equal(st2.user.role, 'admin');
    // Action sensible sans TOTP Sygnx : refusée ; enrôlement puis confirmation possible.
    const h = { cookie: sess2, 'x-csrf-token': st2.csrf, 'content-type': 'application/json' };
    assert.equal((await fetch(`${base}/api/sso`, { method: 'POST', headers: h, body: JSON.stringify({ disable: true, otp: '123456' }) })).status, 403);
    const en = await fetch(`${base}/api/auth/totp/begin`, { method: 'POST', headers: h, body: '{}' }).then(r => r.json()) as { secret: string };
    const step = Math.floor(Date.now() / 30_000);
    assert.equal((await fetch(`${base}/api/auth/totp/finish`, { method: 'POST', headers: h, body: JSON.stringify({ otp: '000000' }) })).status, 400);
    assert.equal((await fetch(`${base}/api/auth/totp/finish`, { method: 'POST', headers: h, body: JSON.stringify({ otp: totp(en.secret, step) }) })).status, 200);
    assert.equal((await fetch(`${base}/api/auth/totp/begin`, { method: 'POST', headers: h, body: '{}' })).status, 409, 'déjà actif');
    // Domaine non autorisé et usurpation d'un compte local (identifiant sans domaine) : refusés et tracés.
    who = { sub: 'e2e-sub-2', preferred_username: 'mallory@pirate.fr' };
    const bad = await login();
    assert.equal((await fetch(bad.cb, { redirect: 'manual', headers: { cookie: bad.bind } })).headers.get('location'), '/#sso-err=sso_compte');
    who = { sub: 'e2e-sub-3', preferred_username: 'admin.test' };
    const bad2 = await login();
    assert.equal((await fetch(bad2.cb, { redirect: 'manual', headers: { cookie: bad2.bind } })).headers.get('location'), '/#sso-err=sso_compte');
    const audit = await req('/api/audit/search?q=SSO');
    assert.match(audit.text, /Connexion SSO \(Entra e2e\) : compte créé/);
    assert.match(audit.text, /rôle user → admin/);
    assert.match(audit.text, /domaine pirate\.fr non autorisé/);
    assert.match(audit.text, /Échec de connexion SSO : demande inconnue/);
    // Désactivation (TOTP de l'administrateur local) : le bouton disparaît, le démarrage est refusé.
    assert.equal((await req('/api/sso', { body: { disable: true, otp: await freshOtp() } })).status, 200);
    assert.equal((await req('/api/auth/state', { auth: false })).json.sso, null);
    assert.equal((await fetch(`${base}/api/auth/oidc/start`, { redirect: 'manual' })).headers.get('location'), '/#sso-err=sso_inactif');
    // Accès anonyme aux réglages : refusé.
    assert.equal((await req('/api/sso', { auth: false })).status, 401);
  } finally { idp.close(); }
});
