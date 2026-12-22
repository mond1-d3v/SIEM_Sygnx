// Vue prestataire de bout en bout : un serveur réel s'ajoute lui-même comme organisation cliente avec une vraie clé
// API (lecture seule), plus une fausse console hostile (réponse énorme, redirection, format inattendu).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createHmac } from 'node:crypto';

const ROOT = resolve(import.meta.dirname, '..');
const dir = mkdtempSync(join(tmpdir(), 'sygnx-msp-'));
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
    cwd: ROOT, env: { ...process.env, SYGNX_PORT: String(port), SYGNX_DATA: dir, SYGNX_HOST: '127.0.0.1', SYGNX_ADMIN_LOGIN: '', SYGNX_GEOIP: '0', SYGNX_TSA: '0', SYGNX_MSP_ALLOW_HTTP: '1', NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'],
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

test('vue prestataire : résumé par clé API, ajout vérifié, refus, retrait, traçabilité', { timeout: 240_000 }, async () => {
  // Résumé : refusé sans authentification ; lisible avec une clé en lecture seule, sans donnée brute.
  assert.equal((await req('/api/summary', { auth: false, csrf: false })).status, 401);
  const k = await req('/api/apikeys', { body: { name: 'Prestataire', scope: 'read', days: 30, otp: await freshOtp() } });
  assert.equal(k.status, 200, k.text);
  const key = String(k.json.key);
  const viaKey = await fetch(base + '/api/summary', { headers: { authorization: `Bearer ${key}` } });
  const sum = await viaKey.json() as Record<string, unknown>;
  assert.equal(viaKey.status, 200);
  assert.equal(sum.format, 'sygnx-summary/1'); assert.equal(sum.org, 'Test SAS');
  assert.deepEqual(sum.key && (sum.key as { scope: string }).scope, 'read');
  assert.ok(!JSON.stringify(sum).includes('admin.test'), 'aucun compte dans le résumé');
  // La clé ne donne accès à rien d'autre qu'aux routes ouvertes.
  assert.equal((await fetch(base + '/api/msp', { headers: { authorization: `Bearer ${key}` } })).status, 403);

  // Validation avant le code (un refus prévisible ne consomme pas le code).
  assert.equal((await req('/api/msp/orgs', { body: {} })).status, 400);
  assert.equal((await req('/api/msp/orgs', { body: { name: 'Client', url: 'http://exemple.fr', key } })).json.error, 'https_obligatoire');
  assert.equal((await req('/api/msp/orgs', { body: { name: 'Client', url: 'https://u:p@exemple.fr', key } })).status, 400);
  assert.equal((await req('/api/msp/orgs', { body: { name: 'Client', url: base, key: 'pas-une-cle' } })).status, 400);
  assert.equal((await req('/api/msp/orgs', { body: { name: 'Client', url: base, key, otp: '000000' } })).status, 401);

  // Fausses consoles : redirection, réponse énorme, format inattendu, clé refusée.
  const { createServer } = await import('node:http');
  const evil = createServer((q, r) => {
    if (q.url === '/redir/api/summary') { r.writeHead(302, { location: 'http://169.254.169.254/' }); r.end(); return; }
    if (q.url === '/big/api/summary') { r.writeHead(200, { 'content-type': 'application/json' }); r.end('{"x":"' + 'a'.repeat(200_000) + '"}'); return; }
    if (q.url === '/denied/api/summary') { r.writeHead(401); r.end(); return; }
    r.writeHead(200, { 'content-type': 'application/json' }); r.end('{"hello":"world"}');
  });
  await new Promise<void>(ok => evil.listen(0, '127.0.0.1', ok));
  const ev = `http://127.0.0.1:${(evil.address() as { port: number }).port}`;
  try {
    for (const [path, re] of [['/redir', /redirection refusée/], ['/big', /trop volumineuse/], ['/other', /réponse inattendue/], ['/denied', /clé API refusée/]] as const) {
      const r = await req('/api/msp/orgs', { body: { name: 'Hostile', url: ev + path, key, otp: await freshOtp() } });
      assert.equal(r.status, 422, path); assert.match(String(r.json.detail ?? r.json.message ?? r.text), re);
    }
  } finally { evil.close(); }

  // Ajout réel : la console s'ajoute elle-même.
  const add = await req('/api/msp/orgs', { body: { name: 'Client Alpha', url: base + '/', key, otp: await freshOtp() } });
  assert.equal(add.status, 200, add.text);
  const org = add.json.org as { id: number; url: string; summary: { org: string } };
  assert.equal(org.url, base); assert.equal(org.summary.org, 'Test SAS');
  assert.ok(!JSON.stringify(add.json).includes(key), 'clé jamais renvoyée');
  assert.equal((await req('/api/msp/orgs', { body: { name: 'Doublon', url: base, key } })).status, 409);
  const list = await req('/api/msp/refresh', { body: {} });
  assert.equal((list.json.orgs as { lastError: string | null }[])[0].lastError, null);

  // Retrait (code exigé), tracé avec rappel de révoquer la clé.
  assert.equal((await req(`/api/msp/orgs/${org.id}/delete`, { body: { otp: '000000' } })).status, 401);
  assert.equal((await req(`/api/msp/orgs/${org.id}/delete`, { body: { otp: await freshOtp() } })).status, 200);
  assert.equal(((await req('/api/msp')).json.orgs as unknown[]).length, 0);
  const audit = await req('/api/audit?limit=50');
  const actions = JSON.stringify(audit.json);
  assert.match(actions, /Organisation cliente ajoutée : Client Alpha/);
  assert.match(actions, /Organisation cliente refusée : Hostile/);
  assert.match(actions, /Organisation cliente retirée : Client Alpha/);
});
