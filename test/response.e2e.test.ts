// Réponse active CrowdSec de bout en bout : serveur réel (base jetable) et fausse API locale CrowdSec (LAPI) qui
// applique le schéma de l'API v1 (champs obligatoires des alertes, jeton de machine, identifiants de décisions).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createHmac } from 'node:crypto';

const ROOT = resolve(import.meta.dirname, '..');
const dir = mkdtempSync(join(tmpdir(), 'sygnx-resp-'));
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

test('réponse active CrowdSec : réglage, blocage, rejeu, plafond, levée ciblée, traçabilité', { timeout: 240_000 }, async () => {
  const { createServer } = await import('node:http');
  const decisions = new Map<number, { id: number; value: string; type: string; duration: string; origin: string }>();
  const alerts = new Map<number, number[]>();
  let nextAlert = 1, nextDecision = 100, logins = 0; let down = false;
  // Décision étrangère (posée par CrowdSec lui-même) sur une adresse que Sygnx bloquera aussi : ne doit jamais être supprimée.
  decisions.set(99, { id: 99, value: '203.0.113.50', type: 'ban', duration: '4h', origin: 'crowdsec' });
  const lapi = createServer((q, r) => {
    let raw = ''; q.on('data', d => raw += d); q.on('end', () => {
      const json = (code: number, o: unknown) => { r.writeHead(code, { 'content-type': 'application/json' }); r.end(JSON.stringify(o)); };
      if (down) return json(500, { message: 'panne' });
      const u = new URL(q.url!, 'http://x');
      if (q.method === 'POST' && u.pathname === '/v1/watchers/login') {
        const b = JSON.parse(raw) as { machine_id: string; password: string };
        if (b.machine_id !== 'sygnx' || b.password !== 'mdp-machine') return json(401, { code: 401, message: 'incorrect Username or Password' });
        logins++; return json(200, { code: 200, expire: new Date(Date.now() + 3_600_000).toISOString(), token: 'jwt-ok' });
      }
      if (q.headers.authorization !== 'Bearer jwt-ok') return json(401, { message: 'cookie token is empty' });
      if (q.method === 'POST' && u.pathname === '/v1/alerts') {
        const list = JSON.parse(raw) as Record<string, unknown>[];
        for (const a of list) {
          for (const k of ['scenario', 'scenario_hash', 'scenario_version', 'message', 'events_count', 'start_at', 'stop_at', 'capacity', 'leakspeed', 'simulated', 'events', 'source']) if (!(k in a)) return json(422, { message: `${k} in body is required` });
          const ids: number[] = [];
          for (const d of a.decisions as { value: string; type: string; duration: string; origin: string; scope: string }[]) {
            if (d.scope !== 'Ip' || !/^\d+h$/.test(d.duration)) return json(422, { message: 'invalid decision' });
            const id = nextDecision++; decisions.set(id, { id, value: d.value, type: d.type, duration: d.duration, origin: d.origin }); ids.push(id);
          }
          alerts.set(nextAlert, ids);
        }
        return json(201, [String(nextAlert++)]);
      }
      const ga = /^\/v1\/alerts\/(\d+)$/.exec(u.pathname);
      if (q.method === 'GET' && ga) return json(200, { id: Number(ga[1]), decisions: (alerts.get(Number(ga[1])) ?? []).map(id => decisions.get(id)) });
      const dd = /^\/v1\/decisions\/(\d+)$/.exec(u.pathname);
      if (q.method === 'DELETE' && dd) { const ok = decisions.delete(Number(dd[1])); return json(200, { nbDeleted: ok ? '1' : '0' }); }
      json(404, { message: 'not found' });
    });
  });
  await new Promise<void>(ok => lapi.listen(0, '127.0.0.1', ok));
  const url = `http://127.0.0.1:${(lapi.address() as { port: number }).port}`;
  try {
    // Non configurée : action refusée.
    assert.equal((await req('/api/response/block', { body: { ip: '203.0.113.50', duration: '4h', reason: 'scan agressif', otp: '000000' } })).status, 409);
    // Réglage : champs validés avant le code, mauvais mot de passe refusé (422), HTTP public refusé.
    assert.equal((await req('/api/response/settings', { body: { url: 'http://203.0.113.9:8080', machineId: 'sygnx', password: 'x', otp: '000000' } })).status, 400, 'HTTP vers une adresse publique');
    assert.equal((await req('/api/response/settings', { body: { url, machineId: 'sygnx', password: 'x', protected: ['pas-une-ip'], otp: '000000' } })).status, 400);
    assert.equal((await req('/api/response/settings', { body: { url, machineId: 'sygnx', password: 'mauvais', otp: await freshOtp() } })).status, 422);
    const ok = await req('/api/response/settings', { body: { url, machineId: 'sygnx', password: 'mdp-machine', protected: ['198.51.100.0/24'], otp: await freshOtp() } });
    assert.equal(ok.status, 200, ok.text);
    const st = await req('/api/response');
    assert.equal(st.json.configured, true);
    assert.equal(JSON.stringify(st.json).includes('mdp-machine'), false, 'mot de passe jamais renvoyé');
    // Garde-fous côté serveur, même si l'interface est contournée.
    for (const [ip, re] of [['127.0.0.1', /réservée/], ['10.0.0.5', /réseau interne/], ['198.51.100.7', /liste protégée/]] as [string, RegExp][]) {
      const r = await req('/api/response/block', { body: { ip, duration: '4h', reason: 'essai garde-fou', otp: '000000' } });
      assert.equal(r.status, 422, ip); assert.match(r.text, re);
    }
    for (const body of [{ ip: '203.0.113.50', duration: '30d', reason: 'durée hors liste' }, { ip: '203.0.113.50', duration: '4h', reason: 'ok' }, { ip: '203.0.113.050', duration: '4h', reason: 'zéro de tête' }])
      assert.equal((await req('/api/response/block', { body: { ...body, otp: '000000' } })).status, 400, JSON.stringify(body));
    assert.deepEqual((await req('/api/response/check', { body: { ip: '203.0.113.50' } })).json, { ok: true, ip: '203.0.113.50' });
    // Blocage réel.
    const b = await req('/api/response/block', { body: { ip: '203.0.113.50', duration: '4h', reason: 'Force brute SSH depuis cette adresse', otp: await freshOtp() } });
    assert.equal(b.status, 200, b.text);
    assert.equal(b.json.status, 'active');
    const ours = [...decisions.values()].filter(d => d.value === '203.0.113.50' && d.origin === 'cscli');
    assert.equal(ours.length, 1); assert.equal(ours[0].type, 'ban'); assert.equal(ours[0].duration, '4h');
    assert.equal((await req('/api/response/block', { body: { ip: '203.0.113.50', duration: '1h', reason: 'deuxième fois', otp: await freshOtp() } })).status, 409, 'déjà bloquée');
    // Panne de CrowdSec : échec signalé et tracé, rien n'est marqué actif.
    down = true;
    const fail = await req('/api/response/block', { body: { ip: '203.0.113.51', duration: '1h', reason: 'pendant la panne', otp: await freshOtp() } });
    assert.equal(fail.status, 502); down = false;
    // Levée : seule la décision de Sygnx disparaît, celle de CrowdSec sur la même adresse reste.
    const list = await req('/api/response');
    const blk = (list.json.blocks as { id: number; ip: string; status: string }[]).find(x => x.ip === '203.0.113.50' && x.status === 'active')!;
    const rv = await req(`/api/response/${blk.id}/revoke`, { body: { otp: await freshOtp() } });
    assert.equal(rv.status, 200, rv.text);
    assert.equal(decisions.has(ours[0].id), false); assert.equal(decisions.has(99), true, 'décision étrangère préservée');
    assert.equal((await req(`/api/response/${blk.id}/revoke`, { body: { otp: '000000' } })).status, 409);
    assert.equal(logins, 1, 'jeton de machine réutilisé');
    const audit = await req('/api/audit/search?q=CrowdSec');
    assert.match(audit.text, /Adresse 203\.0\.113\.50 bloquée par CrowdSec \(4 h\)/);
    assert.match(audit.text, /Échec du blocage CrowdSec de 203\.0\.113\.51/);
    assert.match((await req('/api/audit/search?q=garde-fous')).text, /Blocage refusé par les garde-fous : 127\.0\.0\.1/);
    // Lecture seule pour un compte non administrateur : vérifié dans le test des rôles ; anonyme : 401.
    assert.equal((await req('/api/response', { auth: false })).status, 401);
    // Désactivation.
    assert.equal((await req('/api/response/settings', { body: { disable: true, otp: await freshOtp() } })).status, 200);
    assert.equal((await req('/api/response')).json.configured, false);
  } finally { lapi.close(); }
});
