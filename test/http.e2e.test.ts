// Tests de bout en bout du serveur réel (processus séparé, base jetable) : on l'attaque comme le ferait un intrus,
// puis on déroule le mode crise NIS2 et le dossier de preuves signé.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createHmac } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const ROOT = resolve(import.meta.dirname, '..');
const dir = mkdtempSync(join(tmpdir(), 'sygnx-e2e-'));
const port = 20000 + Math.floor(Math.random() * 20000);
const base = `http://127.0.0.1:${port}`;
let srv: ChildProcess;
let code = '';
let cookie = '', csrf = '';
let adminSecret = '';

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

async function req(path: string, o: { method?: string; body?: unknown; raw?: string; type?: string; auth?: boolean; csrf?: boolean; origin?: string; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { ...o.headers };
  if (o.body !== undefined || o.raw !== undefined) headers['content-type'] = o.type ?? 'application/json';
  if (o.auth !== false && cookie) headers.cookie = cookie;
  if (o.csrf !== false && csrf) headers['x-csrf-token'] = csrf;
  if (o.origin) headers.origin = o.origin;
  const r = await fetch(base + path, { method: o.method ?? (o.body !== undefined || o.raw !== undefined ? 'POST' : 'GET'), headers, body: o.raw ?? (o.body !== undefined ? JSON.stringify(o.body) : undefined), redirect: 'manual' });
  const text = await r.text();
  let json: Record<string, unknown> = {};
  try { json = JSON.parse(text) as Record<string, unknown>; } catch { /* pas du JSON */ }
  return { status: r.status, headers: r.headers, text, json };
}

before(async () => {
  srv = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'server/main.ts'], {
    cwd: ROOT, env: { ...process.env, SYGNX_PORT: String(port), SYGNX_DATA: dir, SYGNX_HOST: '127.0.0.1', SYGNX_ADMIN_LOGIN: '', SYGNX_GEOIP: '0', SYGNX_TSA: '0', SYGNX_OIDC_ALLOW_HTTP: '1', NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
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
});
after(() => { srv?.kill(); setTimeout(() => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* Windows */ } }, 500); });

// ---------------------------------------------------------------- Sans compte
const PUBLIC = /^\/api\/(auth\/(state|login|mfa|logout|activate\/begin|activate\/finish|oidc\/start|oidc\/callback)|agent\/|ingest\/elastic|hooks\/)/;
const routes = () => {
  const out: [string, string][] = [];
  const walk = (d: string) => { for (const f of readdirSync(d, { withFileTypes: true })) { const p = join(d, f.name); if (f.isDirectory()) walk(p); else if (p.endsWith('.ts')) for (const m of readFileSync(p, 'utf8').matchAll(/route\('(GET|POST)', '([^']+)'/g)) out.push([m[1], m[2]]); } };
  walk(join(ROOT, 'server'));
  return out;
};

test('toutes les routes privées refusent une requête sans session (401)', async () => {
  const list = routes().filter(([, p]) => !PUBLIC.test(p));
  assert.ok(list.length > 80, `routes trouvées : ${list.length}`);
  const bad: string[] = [];
  for (const [m, p] of list) {
    const path = p.replace(/:[a-z]+/gi, '1');
    const r = await req(path, { method: m, auth: false, csrf: false, ...(m === 'POST' ? { body: {} } : {}) });
    if (r.status !== 401) bad.push(`${m} ${path} → ${r.status}`);
  }
  assert.deepEqual(bad, []);
});

test('en-têtes de sécurité sur la console et l\'API', async () => {
  for (const p of ['/', '/api/auth/state']) {
    const r = await req(p, { auth: false });
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
    assert.ok(r.headers.get('referrer-policy'));
    if (p === '/' && r.status === 200) assert.match(r.headers.get('content-security-policy') ?? '', /default-src 'self'|default-src 'none'/);
  }
});

test('traversée de chemins : aucun fichier hors de la console n\'est servi', async () => {
  for (const p of ['/../package.json', '/%2e%2e/package.json', '/..%2fpackage.json', '/%2e%2e%2f%2e%2e%2fserver-data/master.key', '/agent/../package.json', '/assets/..%5c..%5cpackage.json', '/.env', '/server/auth.ts']) {
    const r = await req(p, { auth: false });
    assert.ok(!r.text.includes('"devDependencies"') && !r.text.includes('requireUser') && !r.text.includes('SYGNX_ADMIN'), `${p} a renvoyé un fichier interne`);
  }
});

test('corps : type JSON exigé (415), taille bornée (413), JSON invalide (400)', async () => {
  assert.equal((await req('/api/auth/login', { raw: 'login=a', type: 'text/plain', auth: false })).status, 415);
  assert.equal((await req('/api/auth/login', { raw: '{"login":"' + 'a'.repeat(10_000) + '"}', auth: false })).status, 413);
  assert.equal((await req('/api/auth/login', { raw: '{oops', auth: false })).status, 400);
  assert.equal((await req('/api/auth/login', { raw: '[1,2]', auth: false })).status, 400);
});

test('webhooks entrants : connecteur inconnu 404, sans jeton 401 sans lire le corps', async () => {
  assert.equal((await req('/api/hooks/inconnu', { body: {}, auth: false })).status, 404);
  for (const id of ['github', 'gitlab', 'stripe']) {
    const r = await req(`/api/hooks/${id}`, { body: { a: 1 }, auth: false });
    assert.ok(r.status === 401 || r.status === 404, `${id} → ${r.status}`);
  }
});

test('méthodes inattendues refusées', async () => {
  assert.equal((await req('/api/auth/state', { method: 'DELETE', auth: false })).status, 405);
  assert.equal((await req('/', { method: 'PUT', auth: false })).status, 405);
});

test('code d\'activation erroné refusé', async () => {
  const r = await req('/api/auth/activate/begin', { body: { code: 'AAAA-BBBB-CCCC' }, auth: false });
  assert.ok(r.status >= 400 && r.status < 500);
});

// ---------------------------------------------------------------- Avec compte
test('activation du premier administrateur (mot de passe + TOTP)', async () => {
  const b = await req('/api/auth/activate/begin', { body: { code }, auth: false });
  assert.equal(b.status, 200, b.text);
  const secret = String(b.json.secret);
  adminSecret = secret;
  const weak = await req('/api/auth/activate/finish', { body: { code, login: 'admin.test', name: 'Admin Test', password: 'court', otp: totp(secret, Math.floor(Date.now() / 30_000)) }, auth: false });
  assert.equal(weak.status, 400);
  const f = await fetch(base + '/api/auth/activate/finish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code, login: 'admin.test', name: 'Admin Test', org: 'Test SAS', password: 'Tr3s-Long-Mot-De-Passe!', otp: totp(secret, Math.floor(Date.now() / 30_000)) }) });
  const j = await f.json() as { csrf: string };
  assert.equal(f.status, 200, JSON.stringify(j));
  const set = f.headers.get('set-cookie') ?? '';
  assert.match(set, /HttpOnly/i); assert.match(set, /SameSite=Strict/i);
  cookie = set.split(';')[0]; csrf = j.csrf;
  // Le code d'activation ne sert qu'une fois.
  assert.ok((await req('/api/auth/activate/begin', { body: { code }, auth: false })).status >= 400);
});

test('anti-CSRF : jeton manquant ou faux refusé, origine étrangère refusée', async () => {
  assert.equal((await req('/api/incidents/1/comments', { body: { text: 'x' }, csrf: false })).status, 403);
  assert.equal((await req('/api/incidents/1/comments', { body: { text: 'x' }, headers: { 'x-csrf-token': 'faux' }, csrf: false })).status, 403);
  assert.equal((await req('/api/incidents/1/comments', { body: { text: 'x' }, origin: 'https://evil.example' })).status, 403);
});

test('session falsifiée ou inconnue refusée', async () => {
  const name = cookie.split('=')[0];
  const r = await fetch(base + '/api/incidents', { headers: { cookie: `${name}=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` } });
  assert.equal(r.status, 401);
});

test('injections : recherche et identifiants malformés ne cassent rien (jamais de 500)', async () => {
  const payloads = ["' OR 1=1 --", '"; DROP TABLE users; --', 'host:*', 'NEAR(a b', ')))(((', 'msg:"unterminated', '\u0000', 'a'.repeat(5000), '*', 'rule:SX-* AND level>=99999999999999999999'];
  for (const q of payloads) {
    const r = await req(`/api/events?q=${encodeURIComponent(q)}`);
    assert.ok(r.status < 500, `recherche « ${q.slice(0, 30)} » → ${r.status} ${r.text.slice(0, 200)}`);
  }
  for (const id of ['abc', '-1', '1.5', '99999999999999999999', '1%27%20OR%201%3D1']) {
    const r = await req(`/api/incidents/${id}`);
    assert.ok(r.status === 404 || r.status === 400, `incident ${id} → ${r.status}`);
    const n = await req(`/api/incidents/${id}/nis2`);
    assert.ok(n.status === 404 || n.status === 400, `nis2 ${id} → ${n.status}`);
  }
  // La table des comptes est toujours là.
  assert.equal((await req('/api/users')).status, 200);
});

// ---------------------------------------------------------------- Mode crise NIS2
let incId = 0;
test('NIS2 : déclaration, validation des champs, échéances légales', async () => {
  const db = new DatabaseSync(join(dir, readdirSync(dir).find(f => f.endsWith('.db') || f.endsWith('.sqlite'))!));
  const now = Date.now();
  const r = db.prepare("INSERT INTO incidents (gkey, title, host, technique, rule, level, users, ips, first_ts, last_ts, count, created_at, updated_at) VALUES ('h|T1486', 'Chiffrement massif de fichiers — srv-fichiers', 'srv-fichiers', 'T1486', 'SX-61002', 15, '[\"c.rousseau\"]', '[\"185.220.101.4\"]', ?, ?, 1, ?, ?)").run(now - 3_600_000, now, now, now);
  incId = Number(r.lastInsertRowid);
  db.close();

  assert.equal((await req(`/api/incidents/${incId}/nis2`)).json.state, null);
  assert.equal((await req(`/api/incidents/${incId}/nis2`, { body: { info: { malicious: 'peut-être' } } })).status, 400);
  assert.equal((await req(`/api/incidents/${incId}/nis2`, { body: { info: { inconnu: 'x' } } })).status, 400);
  assert.equal((await req(`/api/incidents/${incId}/nis2`, { body: { awareAt: Date.now() + 86_400_000 } })).status, 400);
  assert.equal((await req(`/api/incidents/${incId}/nis2`, { body: { criteria: { disruption: 'oui' } } })).status, 400);

  const aware = Date.now() - 2 * 3_600_000;
  const d = await req(`/api/incidents/${incId}/nis2`, { body: { awareAt: aware, criteria: { disruption: true, harm: false }, info: { malicious: 'oui', summary: 'Fichiers chiffrés sur le serveur de fichiers <script>alert(1)</script>' } } });
  assert.equal(d.status, 200, d.text);
  const st = d.json.state as { awareAt: number; stages: { id: string; dueAt: number }[] };
  assert.equal(st.awareAt, aware);
  assert.equal(st.stages[0].dueAt, aware + 24 * 3_600_000);
  assert.equal(st.stages[1].dueAt, aware + 72 * 3_600_000);
  assert.ok(st.stages[2].dueAt >= aware + 72 * 3_600_000 + 28 * 86_400_000);

  // La prise de connaissance ne peut plus être modifiée (les échéances légales en dépendent).
  const again = await req(`/api/incidents/${incId}/nis2`, { body: { awareAt: Date.now(), info: { measures: 'Serveur isolé' } } });
  assert.equal((again.json.state as { awareAt: number }).awareAt, aware);
  assert.equal((again.json.state as { info: Record<string, string> }).info.measures, 'Serveur isolé');
  assert.equal((again.json.state as { info: Record<string, string> }).info.malicious, 'oui');
});

test('NIS2 : étapes dans l\'ordre, rapports pré-remplis', async () => {
  assert.equal((await req(`/api/incidents/${incId}/nis2/stage`, { body: { stage: 'final' } })).status, 409);
  assert.equal((await req(`/api/incidents/${incId}/nis2/stage`, { body: { stage: 'autre' } })).status, 400);
  const e = await req(`/api/incidents/${incId}/nis2/stage`, { body: { stage: 'early', ref: 'CERTFR-2026-123' } });
  assert.equal(e.status, 200, e.text);
  const dr = await req(`/api/incidents/${incId}/nis2/draft?stage=notification`);
  assert.equal(dr.status, 200);
  const md = String(dr.json.markdown);
  assert.match(md, /Notification d'incident/); assert.match(md, /185\.220\.101\.4/); assert.match(md, /Serveur isolé/); assert.match(md, /Test SAS/);
  assert.equal((await req(`/api/incidents/${incId}/nis2/draft?stage=x`)).status, 400);
  const list = await req('/api/nis2/declarations');
  assert.equal((list.json.items as unknown[]).length, 1);
});

test('dossier de preuves : signature Ed25519 vérifiée hors ligne, toute altération détectée', async () => {
  const r = await req(`/api/incidents/${incId}/evidence`);
  assert.equal(r.status, 200, r.text);
  const pack = r.json.pack as { payload: string; fingerprint: string };
  const payload = JSON.parse(pack.payload) as { incident: { id: number }; audit: { entries: unknown[]; chain: { intact: boolean } }; nis2: unknown };
  assert.equal(payload.incident.id, incId);
  assert.ok(payload.audit.entries.length >= 2);
  assert.equal(payload.audit.chain.intact, true);
  assert.ok(payload.nis2);

  const f = join(dir, 'pack.json');
  const run = (file: string, ...args: string[]) => spawnSync(process.execPath, [join(ROOT, 'scripts', 'verify-evidence.mjs'), file, ...args], { encoding: 'utf8' });
  writeFileSync(f, JSON.stringify(r.json));
  const ok = run(f, pack.fingerprint);
  assert.equal(ok.status, 0, ok.stderr + ok.stdout);
  assert.match(ok.stdout, /AUTHENTIQUE/);
  // Mauvaise empreinte attendue.
  assert.equal(run(f, '0000-0000-0000-0000-0000-0000-0000-0000').status, 1);
  // Contenu modifié (empreinte non recalculée), puis modifié avec empreinte recalculée : les deux refusés.
  const t1 = structuredClone(r.json) as { pack: { payload: string; payloadSha256: string } };
  t1.pack.payload = t1.pack.payload.replace('srv-fichiers', 'srv-autre');
  writeFileSync(f, JSON.stringify(t1)); assert.equal(run(f).status, 1);
  const { createHash } = await import('node:crypto');
  t1.pack.payloadSha256 = createHash('sha256').update(t1.pack.payload).digest('hex');
  writeFileSync(f, JSON.stringify(t1)); assert.equal(run(f).status, 1);
  // Vérification côté serveur.
  const v = await req('/api/evidence/verify', { body: { pack } });
  assert.equal(v.json.ok, true); assert.equal(v.json.ours, true);
  const bad = await req('/api/evidence/verify', { body: { pack: t1.pack } });
  assert.equal(bad.json.ok, false);
  assert.equal((await req('/api/evidence/verify', { body: { pack: 'nimporte' } })).json.ok, false);
  const k = await req('/api/evidence/key');
  assert.equal(k.json.fingerprint, pack.fingerprint);
  assert.ok(existsSync(f));
  assert.equal(r.json.timestampError, 'horodatage désactivé', 'SYGNX_TSA=0 : aucun appel réseau');
});

test('horodatage RFC 3161 : réglage confirmé par un essai réel, rejeu refusé, vérification serveur', async () => {
  const fx = JSON.parse(readFileSync(join(ROOT, 'test', 'fixtures', 'rfc3161.json'), 'utf8')) as { pack: Record<string, unknown>; tokens: Record<string, { token: string }> };
  // Fausse autorité locale : rejoue toujours le même jeton (nonce différent), ou refuse.
  const { createServer } = await import('node:http');
  let mode: 'replay' | 'refuse' = 'replay';
  const tok = Buffer.from(fx.tokens.digicert.token, 'base64');
  const resp = () => { const st = Buffer.from('3003020100', 'hex'); const inner = Buffer.concat([st, tok]); const len = inner.length; return Buffer.concat([Buffer.from([0x30, 0x82, len >> 8, len & 255]), inner]); };
  const fake = createServer((q, res) => { q.resume(); q.on('end', () => { res.writeHead(200, { 'content-type': 'application/timestamp-reply' }); res.end(mode === 'replay' ? resp() : Buffer.from('30053003020102', 'hex')); }); });
  await new Promise<void>(ok => fake.listen(0, '127.0.0.1', ok));
  const url = `http://127.0.0.1:${(fake.address() as { port: number }).port}/tsa`;
  try {
    assert.equal((await req('/api/evidence/tsa')).json.url, '');
    const replay = await req('/api/evidence/tsa', { body: { url } });
    assert.equal(replay.status, 422); assert.match(replay.text, /autre empreinte|nonce/);
    mode = 'refuse';
    const refused = await req('/api/evidence/tsa', { body: { url } });
    assert.equal(refused.status, 422); assert.match(refused.text, /statut 2/);
    for (const bad of ['ftp://x', 'javascript:alert(1)', 'http://user:pass@tsa.example', 'pas une adresse']) assert.equal((await req('/api/evidence/tsa', { body: { url: bad } })).status, 400, bad);
    assert.equal((await req('/api/evidence/tsa', { body: { url: '', rootsPem: '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----' } })).status, 400);
    assert.equal((await req('/api/evidence/tsa', { body: { url: '' } })).status, 200, 'désactivation sans essai');
    assert.equal((await req('/api/evidence/tsa')).json.url, '');
  } finally { fake.close(); }
  // Dossier horodaté (jeton réel) : vérifié côté serveur, clé étrangère signalée.
  const v = await req('/api/evidence/verify', { body: { pack: fx.pack } });
  assert.equal(v.json.ok, true); assert.equal(v.json.ours, false);
  const ts = v.json.timestamp as { ok: boolean; trusted: boolean; signerSubject: string };
  assert.equal(ts.ok, true); assert.equal(ts.trusted, true); assert.match(ts.signerSubject, /DigiCert/);
  const lied = await req('/api/evidence/verify', { body: { pack: { ...fx.pack, timestamp: { ...(fx.pack.timestamp as object), genTime: '2020-01-01T00:00:00.000Z' } } } });
  assert.equal((lied.json.timestamp as { ok: boolean }).ok, false);
  const audit = await req('/api/audit/search?q=horodatage');
  assert.match(audit.text, /Horodatage des preuves désactivé/);
});

test('NIS2 : clôture après le rapport final, plus de modification possible', async () => {
  assert.equal((await req(`/api/incidents/${incId}/nis2/stage`, { body: { stage: 'notification' } })).status, 200);
  assert.equal((await req(`/api/incidents/${incId}/nis2/stage`, { body: { stage: 'final', ref: 'RF-1' } })).status, 200);
  assert.equal((await req(`/api/incidents/${incId}/nis2`, { body: { info: { measures: 'x' } } })).status, 409);
  assert.equal((await req(`/api/incidents/${incId}/nis2/stage`, { body: { stage: 'early', undo: true } })).status, 409);
});

// ---------------------------------------------------------------- Agent : revérification après correctif, changement d'identité
async function agentReq(auth: string, body: unknown) {
  const r = await fetch(base + '/api/agent/report', { method: 'POST', headers: { 'content-type': 'application/json', authorization: auth }, body: JSON.stringify(body) });
  return { status: r.status, json: await r.json() as { jobs?: { id: string; action: string }[] } };
}
const HOST = { hostname: 'srv-e2e', platform: 'linux', osName: 'Debian 12', kind: 'vm', ip: '10.9.0.10' };
let agentAuth = '';

test('revérification : demande aux agents, suivi jusqu\'au verdict (corrigé / toujours ouvert)', async () => {
  const t = await req('/api/enroll-tokens', { body: { label: 'e2e', hours: 1, maxUses: 1 } });
  assert.equal(t.status, 200, t.text);
  const e = await fetch(base + '/api/agent/enroll', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: t.json.token, host: HOST, agent: { version: '1.3.0' } }) });
  const ej = await e.json() as { agentId: string; secret: string };
  assert.equal(e.status, 200, JSON.stringify(ej));
  agentAuth = `Bearer ${ej.agentId}.${ej.secret}`;
  const fail = [{ id: 'lnx.ssh.root', status: 'fail', detail: 'PermitRootLogin yes' }];
  assert.equal((await agentReq(agentAuth, { agent: { version: '1.3.0' }, host: HOST, checks: fail })).status, 200);

  // Entrées refusées.
  assert.equal((await req('/api/verify', { body: { kind: 'check', key: 'lnx.ssh.root', assets: ['inconnue'] } })).status, 404);
  assert.equal((await req('/api/verify', { body: { kind: 'check', key: 'controle.inexistant', assets: ['srv-e2e'] } })).status, 400);
  assert.equal((await req('/api/verify', { body: { kind: 'shell', key: 'x', assets: ['srv-e2e'] } })).status, 400);
  assert.equal((await req('/api/verify', { body: { kind: 'cve', key: '../../etc', assets: ['srv-e2e'] } })).status, 400);
  assert.equal((await req('/api/verify/vf_inexistant')).status, 404);

  // 1) L'administrateur a corrigé : l'agent confirme.
  const v = await req('/api/verify', { body: { kind: 'check', key: 'lnx.ssh.root', assets: ['srv-e2e'] } });
  assert.equal(v.status, 200, v.text);
  let st = await req(`/api/verify/${String(v.json.id)}`);
  assert.equal(st.json.state, 'pending');
  const r1 = await agentReq(agentAuth, { agent: { version: '1.3.0' } });
  const job = r1.json.jobs?.find(j => j.action === 'refresh');
  assert.ok(job, 'tâche de revérification transmise à l\'agent');
  await agentReq(agentAuth, { agent: { version: '1.3.0' }, host: HOST, checks: [{ id: 'lnx.ssh.root', status: 'pass' }], jobResults: [{ id: job.id, exitCode: 0, output: 'ok' }] });
  st = await req(`/api/verify/${String(v.json.id)}`);
  assert.equal(st.json.state, 'done'); assert.equal(st.json.ok, true);
  assert.equal((st.json.machines as { state: string }[])[0].state, 'fixed');

  // 2) Correctif mal appliqué : verdict négatif, commandes de vérification et causes fréquentes.
  await agentReq(agentAuth, { agent: { version: '1.3.0' }, host: HOST, checks: fail });
  const v2 = await req('/api/verify', { body: { kind: 'check', key: 'lnx.ssh.root', assets: ['srv-e2e'] } });
  const r2 = await agentReq(agentAuth, { agent: { version: '1.3.0' } });
  const job2 = r2.json.jobs!.find(j => j.action === 'refresh')!;
  await agentReq(agentAuth, { agent: { version: '1.3.0' }, host: HOST, checks: fail, jobResults: [{ id: job2.id, exitCode: 0, output: 'ok' }] });
  const st2 = await req(`/api/verify/${String(v2.json.id)}`);
  assert.equal(st2.json.state, 'done'); assert.equal(st2.json.ok, false);
  const m2 = (st2.json.machines as { state: string; detail: string }[])[0];
  assert.equal(m2.state, 'open'); assert.match(m2.detail, /PermitRootLogin/);
  assert.match(JSON.stringify(st2.json.verify), /sshd -T/);
  assert.ok((st2.json.hints as string[]).length >= 2);

  // 3) L'agent signale un échec d'exécution.
  const v3 = await req('/api/verify', { body: { kind: 'check', key: 'lnx.ssh.root', assets: ['srv-e2e'] } });
  const job3 = (await agentReq(agentAuth, { agent: { version: '1.3.0' } })).json.jobs!.find(j => j.action === 'refresh')!;
  await agentReq(agentAuth, { agent: { version: '1.3.0' }, jobResults: [{ id: job3.id, exitCode: 1, output: 'erreur de collecte' }] });
  const st3 = await req(`/api/verify/${String(v3.json.id)}`);
  assert.equal((st3.json.machines as { state: string }[])[0].state, 'failed');
  assert.ok((st3.json.agentCommands as string[]).some(c => /systemctl status sygnx-agent/.test(c)));
});

test('température : alerte au franchissement des seuils, pas à chaque remontée', async () => {
  const send = async (temp: number | null) => assert.equal((await agentReq(agentAuth, { agent: { version: '1.3.0' }, metrics: { cpu: 10, ram: 20, disk: 30, temp } })).status, 200);
  for (const t of [60, 88, 90, 89, 96, 97, 70, null, 87, 200]) await send(t); // 200 °C : hors bornes, ignoré
  const r = await req(`/api/events?q=${encodeURIComponent('source:sygnx-health')}&limit=50`);
  assert.equal(r.status, 200, r.text);
  const msgs = [...r.text.matchAll(/Température élevée : (\d+) °C \(seuil (\d+) °C\)/g)].map(m => `${m[1]}/${m[2]}`).sort();
  assert.deepEqual(msgs, ['87/85', '88/85', '96/95'], 'une alerte par franchissement : 88 (alerte), 96 (critique), 87 après refroidissement');
  assert.match(r.text, /SX-1011/); assert.match(r.text, /SX-1010/);
  const m = await req('/api/console/snapshot');
  assert.equal(m.status, 200);
});

test('changement de nom et d\'adresse IP : validé, confirmé par TOTP, appliqué par l\'agent un changement à la fois', async () => {
  const id = /Bearer (ag_[^.]+)\./.exec(agentAuth)![1];
  const step = Math.floor(Date.now() / 30_000);
  for (const [body, status] of [
    [{ hostname: 'Avec Espace', otp: '000000' }, 400], [{ hostname: '-tiret', otp: '000000' }, 400], [{ hostname: 'a'.repeat(64), otp: '000000' }, 400],
    [{ ip: '10.9.0.256', otp: '000000' }, 400], [{ ip: '10.9.0.010', otp: '000000' }, 400], [{ ip: '10.9.0.10; reboot', otp: '000000' }, 400],
    [{ hostname: 'srv-e2e', ip: '10.9.0.10', otp: '000000' }, 400],
  ] as const) assert.equal((await req(`/api/agents/${id}/identity`, { body })).status, status, JSON.stringify(body));
  assert.equal((await req(`/api/agents/${id}/identity`, { body: { hostname: 'srv-e2e-2', otp: '123456' } })).status, 401, 'code TOTP faux');
  assert.equal((await req('/api/agents/ag_inexistant/identity', { body: { hostname: 'x', otp: '000000' } })).status, 404);
  // Agent trop ancien pour appliquer le changement.
  await agentReq(agentAuth, { agent: { version: '1.2.1' } });
  assert.equal((await req(`/api/agents/${id}/identity`, { body: { hostname: 'srv-e2e-2', otp: totp(adminSecret, step + 1) } })).status, 409);
  await agentReq(agentAuth, { agent: { version: '1.3.0' } });
  const ok = await req(`/api/agents/${id}/identity`, { body: { hostname: 'srv-e2e-2', ip: '10.9.0.42', otp: totp(adminSecret, step + 1) } });
  assert.equal(ok.status, 200, ok.text);
  const jobs = ok.json.jobs as { id: string; action: string }[];
  assert.deepEqual(jobs.map(j => j.action), ['hostname', 'ip']);
  // Le même code ne peut pas resservir.
  assert.equal((await req(`/api/agents/${id}/identity`, { body: { hostname: 'srv-e2e-3', otp: totp(adminSecret, step + 1) } })).status, 409, 'changement déjà en cours');
  // Un seul changement d'identité transmis à la fois.
  const r1 = await agentReq(agentAuth, { agent: { version: '1.3.0' } });
  assert.deepEqual(r1.json.jobs!.filter(j => j.action.startsWith('set-')).map(j => j.action), ['set-hostname:srv-e2e-2']);
  assert.equal((await agentReq(agentAuth, { agent: { version: '1.3.0' } })).json.jobs!.filter(j => j.action.startsWith('set-')).length, 0);
  // Dès que l'agent a rendu compte du nom, la réponse lui transmet le changement d'adresse.
  const r2 = await agentReq(agentAuth, { agent: { version: '1.3.0' }, host: { ...HOST, hostname: 'srv-e2e-2' }, jobResults: [{ id: jobs[0].id, exitCode: 0, output: 'Nom de la machine : srv-e2e → srv-e2e-2.' }] });
  assert.deepEqual(r2.json.jobs!.map(j => j.action), ['set-ip:10.9.0.42']);
  await agentReq(agentAuth, { agent: { version: '1.3.0' }, host: { ...HOST, hostname: 'srv-e2e-2', ip: '10.9.0.42' }, jobResults: [{ id: jobs[1].id, exitCode: 0, output: 'Adresse appliquée et vérifiée.' }] });
  const j = await req(`/api/jobs/${jobs[1].id}`);
  assert.equal(j.json.status, 'done'); assert.equal(j.json.hostname, 'srv-e2e-2'); assert.equal(j.json.ip, '10.9.0.42');
  const audit = await req('/api/audit/search?q=srv-e2e');
  assert.match(audit.text, /Nom de machine changé : srv-e2e → srv-e2e-2/);
});

/** Code TOTP jamais encore servi (le serveur refuse le rejeu) : attend la fenêtre suivante si besoin. */
let lastStep = 0;
async function freshOtp() {
  for (;;) {
    const now = Math.floor(Date.now() / 30_000), s = Math.max(now - 1, lastStep + 1);
    if (s <= now + 1) { lastStep = s; return totp(adminSecret, s); }
    await new Promise(r => setTimeout(r, 1000));
  }
}

test('clés API : création confirmée par TOTP, routes fermées, lecture seule, révocation, expiration', { timeout: 90_000 }, async () => {
  lastStep = Math.floor(Date.now() / 30_000) + 1; // le test précédent a consommé jusqu'à la fenêtre suivante
  for (const [body, status] of [
    [{ name: 'x', scope: 'read', days: 30, otp: '000000' }, 400], [{ name: 'Outil <script>', scope: 'read', days: 30, otp: '000000' }, 400],
    [{ name: 'Outil', scope: 'admin', days: 30, otp: '000000' }, 400], [{ name: 'Outil', scope: 'read', days: 0, otp: '000000' }, 400],
    [{ name: 'Outil', scope: 'read', days: 366, otp: '000000' }, 400], [{ name: 'Outil', scope: 'read', days: 1.5, otp: '000000' }, 400],
    [{ name: 'Outil', scope: 'read', days: 30, otp: '123456' }, 401],
  ] as const) assert.equal((await req('/api/apikeys', { body })).status, status, JSON.stringify(body));
  const ro = await req('/api/apikeys', { body: { name: 'Grafana e2e', scope: 'read', days: 30, otp: await freshOtp() } });
  assert.equal(ro.status, 200, ro.text);
  const roKey = String(ro.json.key);
  assert.match(roKey, /^sgx_[A-Za-z0-9_-]{48}$/);
  assert.equal((await req('/api/apikeys', { body: { name: 'Grafana e2e', scope: 'read', days: 30, otp: '000000' } })).status, 409, 'nom déjà utilisé (vérifié avant le code)');
  // La clé n'est jamais renvoyée ensuite, seul le préfixe l'est.
  const list = await req('/api/apikeys');
  assert.ok(!list.text.includes(roKey)); assert.match(list.text, new RegExp(roKey.slice(0, 12)));

  const as = (key: string, path: string, o: { method?: string; body?: unknown } = {}) => fetch(base + path, {
    method: o.method ?? (o.body ? 'POST' : 'GET'), headers: { authorization: `Bearer ${key}`, ...(o.body ? { 'content-type': 'application/json' } : {}) }, body: o.body ? JSON.stringify(o.body) : undefined,
  }).then(async r => ({ status: r.status, text: await r.text() }));
  assert.equal((await as(roKey, '/api/incidents')).status, 200);
  assert.equal((await as(roKey, '/api/events?q=*')).status, 200);
  const spec = await as(roKey, '/api/openapi.json');
  assert.equal(spec.status, 200); assert.match(spec.text, /"openapi":"3\.1\.0"/); assert.match(spec.text, /\/api\/incidents\/\{id\}/);
  // Routes non ouvertes, administration, écriture : refusées.
  for (const [path, o, status] of [
    ['/api/users', {}, 403], ['/api/apikeys', {}, 403], ['/api/audit', {}, 403], ['/api/platform/settings', {}, 403],
    ['/api/apikeys', { body: { name: 'Pirate', scope: 'write', days: 30, otp: '000000' } }, 403],
    [`/api/incidents/${incId}/comments`, { body: { text: 'écriture interdite' } }, 403],
  ] as const) assert.equal((await as(roKey, path, o)).status, status, path);
  // Clé forgée, tronquée ou inconnue.
  for (const k of ['sgx_' + 'A'.repeat(48), roKey.slice(0, -1) + (roKey.endsWith('A') ? 'B' : 'A'), 'sgx_court', 'autre-chose']) assert.equal((await as(k, '/api/incidents')).status, 401, k);

  // Clé « lecture + incidents » : commente un incident, mais n'administre toujours rien.
  const rw = await req('/api/apikeys', { body: { name: 'GLPI e2e', scope: 'write', days: 7, otp: await freshOtp() } });
  assert.equal(rw.status, 200, rw.text);
  const rwKey = String(rw.json.key);
  const com = await as(rwKey, `/api/incidents/${incId}/comments`, { body: { text: 'Ticket GLPI #4521 ouvert' } });
  assert.ok(com.status === 200 || com.status === 409, com.text);
  assert.equal((await as(rwKey, '/api/users', { body: { login: 'pirate', name: 'Pirate', role: 'admin' } })).status, 403);
  assert.equal((await as(rwKey, '/api/kv/inventory', { body: { value: {} } })).status, 403);

  // Export ECS (NDJSON) par clé API.
  const ecs = await as(rwKey, '/api/events/export?limit=5');
  assert.equal(ecs.status, 200, ecs.text);
  const lines = ecs.text.trim().split('\n').filter(Boolean);
  assert.ok(lines.length <= 5, String(lines.length));
  for (const l of lines) { const d = JSON.parse(l) as Record<string, Record<string, unknown>>; assert.equal(d.ecs.version, '8.17.0'); assert.ok(d['@timestamp'] && d.event.id && d.host.name); }
  assert.equal((await as(rwKey, '/api/events/export?q=' + encodeURIComponent('level:99'))).status, 400, 'requête invalide refusée avant tout envoi');

  // Révocation : refus immédiat ; expiration : refus.
  const id = (list.json.keys as { id: number; name: string }[]).find(k => k.name === 'Grafana e2e')!.id;
  assert.equal((await req(`/api/apikeys/${id}/revoke`, { body: {} })).status, 200);
  assert.equal((await as(roKey, '/api/incidents')).status, 401);
  assert.equal((await req('/api/apikeys/999999/revoke', { body: {} })).status, 404);
  const audit = await req('/api/audit/search?q=Clé API');
  assert.match(audit.text, /Clé API créée : « Grafana e2e »/); assert.match(audit.text, /Clé API révoquée : « Grafana e2e »/);
});

test('règles Sigma : essai, import, détection réelle, activation, suppression, droits', async () => {
  const yaml = `title: Connexion e2e Sigma
id: 5f0c2a8e-1d2b-4c3d-8e9f-a0b1c2d3e4f5
status: test
author: Équipe e2e
logsource:
    product: linux
    service: auth
detection:
    keywords:
        - 'e2esigma-marqueur'
    condition: keywords
level: critical
tags:
    - attack.t1078
---
title: Règle AWS non applicable
logsource:
    product: aws
    service: cloudtrail
detection:
    s:
        eventName: x
    condition: s
level: high`;
  const pv = await req('/api/sigma/preview', { body: { yaml } });
  assert.equal(pv.status, 200, pv.text);
  assert.deepEqual((pv.json.rules as { ok: boolean }[]).map(r => r.ok), [true, false]);
  assert.match(pv.text, /non collectée/);
  assert.equal((await req('/api/sigma/preview', { body: { yaml: 'a: [' } })).status, 400);
  assert.equal((await req('/api/sigma/preview', { body: { yaml: 'x'.repeat(1100 * 1024) } })).status, 413);
  const imp = await req('/api/sigma/import', { body: { yaml } });
  assert.equal(imp.status, 200, imp.text);
  assert.equal(imp.json.imported, 1); assert.equal((imp.json.rejected as unknown[]).length, 1);
  const again = await req('/api/sigma/import', { body: { yaml } });
  assert.equal(again.json.updated, 1, 'réimport = mise à jour, pas de doublon');

  // Un journal correspondant devient une alerte portée par la règle Sigma.
  assert.equal((await agentReq(agentAuth, { agent: { version: '1.3.0' }, host: HOST, events: [{ ts: new Date().toISOString(), source: 'sshd', level: 'info', msg: 'Accepted publickey for deploy e2esigma-marqueur from 10.9.0.99 port 50000 ssh2', fields: {} }] })).status, 200);
  const found = await req('/api/events?q=e2esigma');
  assert.equal(found.status, 200, found.text);
  const ev = (found.json.items as { rule: string; rlevel: number; mitre?: string }[])[0];
  assert.equal(ev.rule, 'SIGMA-5F0C2A8E1D'); assert.equal(ev.rlevel, 13); assert.equal(ev.mitre, 'T1078');
  const ex = await req('/api/events/export?q=e2esigma');
  assert.equal(ex.status, 200);
  const doc = JSON.parse(ex.text.trim().split('\n')[0]) as Record<string, Record<string, unknown>>;
  assert.equal(doc.rule.ruleset, 'sigma'); assert.match(String(doc.host.name), /^srv-e2e/); assert.deepEqual(doc.threat.technique, { id: ['T1078'] });

  const list = await req('/api/sigma');
  const r = (list.json.rules as { id: string; author: string; enabled: boolean; logsource: string }[]).find(x => x.id === 'SIGMA-5F0C2A8E1D')!;
  assert.equal(r.author, 'Équipe e2e'); assert.equal(r.logsource, 'linux / auth');
  assert.match((await req(`/api/sigma/${r.id}/yaml`)).text, /e2esigma-marqueur/);
  assert.equal((await req(`/api/sigma/${r.id}`, { body: { enabled: false } })).status, 200);
  assert.equal(((await req('/api/sigma')).json.active), 0, 'désactivée = retirée du moteur');
  assert.equal((await req('/api/sigma/SIGMA-INCONNU', { body: { enabled: true } })).status, 404);
  assert.equal((await req(`/api/sigma/${r.id}`, { body: { enabled: 'oui' } })).status, 400);
  assert.equal((await req('/api/sigma/bulk', { body: { action: 'enable' } })).json.changed, 1);
  assert.equal((await req(`/api/sigma/${r.id}`, { body: { delete: true } })).status, 200);
  assert.equal(((await req('/api/sigma')).json.rules as unknown[]).length, 0);
  assert.equal((await req('/api/sigma/bulk', { body: { action: 'drop table' } })).status, 400);
  // Sans session ou sans jeton CSRF : refusé.
  assert.equal((await req('/api/sigma/import', { body: { yaml }, auth: false })).status, 401);
  assert.equal((await req('/api/sigma/import', { body: { yaml }, csrf: false })).status, 403);
  const audit = await req('/api/audit/search?q=Sigma');
  assert.match(audit.text, /Règles Sigma importées : 1 ajoutée/); assert.match(audit.text, /Règle Sigma supprimée : Connexion e2e Sigma/);
});

test('rapport hebdomadaire : aperçu isolé, envoi refusé sans canal abonné', async () => {
  const p = await req('/api/notify/digest/preview', { body: {} });
  assert.equal(p.status, 200, p.text);
  assert.match(String(p.json.subject), /^Sygnx · semaine du/);
  const html = await fetch(`${base}/api/notify/preview/${p.json.id}`, { headers: { cookie } });
  assert.equal(html.status, 200);
  assert.match(html.headers.get('content-security-policy') ?? '', /sandbox/);
  assert.match(await html.text(), /Rapport hebdomadaire de sécurité/);
  const s = await req('/api/notify/digest/send', { body: {} });
  assert.equal(s.status, 409); assert.match(s.text, /aucun_canal_rapport/);
  assert.equal((await req('/api/notify/channels/inconnu/update', { body: { digest: true } })).status, 404);
});

test('force brute sur la connexion : limitée (429)', async () => {
  let limited = false;
  for (let i = 0; i < 14; i++) {
    const r = await req('/api/auth/login', { body: { login: 'admin.test', password: 'mauvais-' + i }, auth: false });
    assert.ok(r.status === 401 || r.status === 429);
    if (r.status === 429) { limited = true; break; }
  }
  assert.ok(limited);
});

test('le journal d\'audit reste intact après toute la séquence', async () => {
  const r = await req('/api/audit/verify');
  if (r.status === 404) return; // route absente : vérifiée par le dossier de preuves
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.ok, true);
});

// ---------------------------------------------------------------- Fuzzing : aucune route ne doit planter (500) sur une entrée hostile
test('fuzzing de toutes les routes authentifiées : jamais d\'erreur interne', { timeout: 240_000 }, async () => {
  // Exclues : déconnexion (on garde la session) et routes qui joignent Internet (résultat dépendant du réseau de la CI).
  const SKIP = /^\/api\/(auth\/logout|sessions|users\/:[a-z]+\/(disable|delete|reset)|access\/sessions)|\/(check|refresh|sync|update|run|apply|scan|test|send|install)$|^\/api\/(webscan|exposure|trivy|vulns|updates|probes|nvd)/;
  const bodies: unknown[] = [
    {}, { a: null }, { id: [1, 2], name: { x: 1 }, value: Number.MAX_VALUE }, JSON.parse('{"__proto__":{"admin":true,"role":"admin"}}'),
    { constructor: { prototype: { polluted: 1 } } }, { text: '\u0000\u202e<img src=x onerror=alert(1)>', name: 'a'.repeat(70_000).slice(0, 60_000) },
    { stage: ['early'], awareAt: '1e999', info: 'x', criteria: [true], status: { $ne: 1 }, assignee: 42, enabled: 'true', url: 'file:///etc/passwd' },
    { url: 'http://169.254.169.254/latest/meta-data/', host: '127.0.0.1', domain: '../../etc', path: '..\\..\\windows\\win.ini' },
  ];
  const failures: string[] = [];
  let sent = 0, unauth = 0;
  for (const [m, p] of routes()) {
    if (PUBLIC.test(p) || SKIP.test(p)) continue;
    const path = p.replace(/:[a-z]+/gi, '1');
    const tries = m === 'GET' ? [undefined] : bodies;
    for (const b of tries) {
      const ctl = AbortSignal.timeout(20_000);
      try {
        const r = await fetch(base + path + (m === 'GET' ? '?q=%00&limit=-1&from=abc&status=%27&stage=final&format=json&dim=host&hours=1e9' : ''), { method: m, signal: ctl, headers: { cookie, 'x-csrf-token': csrf, ...(b !== undefined ? { 'content-type': 'application/json' } : {}) }, body: b !== undefined ? JSON.stringify(b) : undefined });
        const t = await r.text();
        sent++; if (r.status === 401) unauth++;
        if (r.status >= 500 && r.status !== 502 && r.status !== 503 && r.status !== 504) failures.push(`${m} ${path} ${JSON.stringify(b)?.slice(0, 80)} → ${r.status} ${t.slice(0, 120)}`);
      } catch (e) { failures.push(`${m} ${path} → ${(e as Error).message}`); }
    }
  }
  // Aucune pollution de prototype côté serveur : la session est toujours celle d'un compte normal et le serveur répond.
  assert.equal((await req('/api/auth/state')).status, 200);
  assert.deepEqual(failures, []);
  assert.ok(sent > 300 && unauth / sent < 0.05, `requêtes : ${sent}, refusées faute de session : ${unauth}`);
});

// ---------------------------------------------------------------- Séparation des rôles
test('un compte « utilisateur » n\'atteint aucune route d\'administration (403)', async () => {
  const inv = await req('/api/users', { body: { login: 'lecteur.test', name: 'Lecteur Test', role: 'user' } });
  assert.equal(inv.status, 200, inv.text);
  const ucode = String(inv.json.code);
  const b = await req('/api/auth/activate/begin', { body: { code: ucode }, auth: false, csrf: false });
  assert.equal(b.status, 200, b.text);
  const f = await fetch(base + '/api/auth/activate/finish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: ucode, password: 'Lecteur-Tres-Long-42!', otp: totp(String(b.json.secret), Math.floor(Date.now() / 30_000)) }) });
  assert.equal(f.status, 200, await f.clone().text());
  const ucookie = (f.headers.get('set-cookie') ?? '').split(';')[0], ucsrf = (await f.json() as { csrf: string }).csrf;
  // Routes d'administration, repérées dans le code : le gestionnaire commence par requireUser(c, 'admin').
  const admin: [string, string][] = [];
  const walk = (d: string) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith('.ts')) { const src = readFileSync(p, 'utf8'); for (const m of src.matchAll(/route\('(GET|POST)', '([^']+)',((?:(?!route\()[\s\S]){0,260})/g)) if (/requireUser\(c, 'admin'\)/.test(m[0])) admin.push([m[1], m[2]]); } } };
  walk(join(ROOT, 'server'));
  assert.ok(admin.length > 40, `routes d'administration repérées : ${admin.length}`);
  const leaks: string[] = [];
  for (const [m, p] of admin) {
    const r = await fetch(base + p.replace(/:[a-z]+/gi, '1'), { method: m, headers: { cookie: ucookie, 'x-csrf-token': ucsrf, ...(m === 'POST' ? { 'content-type': 'application/json' } : {}) }, body: m === 'POST' ? JSON.stringify({ role: 'admin', login: 'pirate', name: 'Pirate' }) : undefined });
    if (r.status !== 403) leaks.push(`${m} ${p} → ${r.status}`);
  }
  assert.deepEqual(leaks, []);
  // Le lecteur ne peut pas s'octroyer le rôle administrateur.
  const me = await fetch(base + '/api/auth/state', { headers: { cookie: ucookie } });
  assert.equal(((await me.json()) as { user: { role: string } }).user.role, 'user');
});

// ---------------------------------------------------------------- Rôles délégués : chaque droit est vérifié par le serveur
async function account(login: string, role: string) {
  const inv = await req('/api/users', { body: { login, name: `Compte ${role}`, role } });
  assert.equal(inv.status, 200, inv.text);
  const ucode = String(inv.json.code);
  // Activation limitée à 10 essais par minute et par adresse : on attend la fenêtre suivante plutôt que d'assouplir la limite.
  let b = await req('/api/auth/activate/begin', { body: { code: ucode }, auth: false, csrf: false });
  if (b.status === 429) { await new Promise(r => setTimeout(r, 61_000)); b = await req('/api/auth/activate/begin', { body: { code: ucode }, auth: false, csrf: false }); }
  assert.equal(b.status, 200, b.text);
  const finish = () => fetch(base + '/api/auth/activate/finish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: ucode, password: 'Role-Tres-Long-Mot-42!', otp: totp(String(b.json.secret), Math.floor(Date.now() / 30_000)) }) });
  let f = await finish();
  if (f.status === 429) { await new Promise(r => setTimeout(r, 61_000)); f = await finish(); }
  assert.equal(f.status, 200, await f.clone().text());
  const j = await f.json() as { csrf: string; user: { roleId: string; roleLabel: string; perms: string[] } };
  const ck = (f.headers.get('set-cookie') ?? '').split(';')[0];
  const as = async (path: string, body?: unknown) => {
    const r = await fetch(base + path, { method: body === undefined ? 'GET' : 'POST', headers: { cookie: ck, 'x-csrf-token': j.csrf, ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await r.text(); let json: Record<string, unknown> = {}; try { json = JSON.parse(text) as Record<string, unknown>; } catch { /* vide */ }
    return { status: r.status, json, text };
  };
  return { user: j.user, as };
}

test('rôles délégués : chaque route à droit refuse les rôles qui ne l\'ont pas, accepte ceux qui l\'ont', { timeout: 300_000 }, async () => {
  const { ROLES } = await import('../server/roles.ts');
  // Routes à droit délégué, repérées dans le code : requireUser(c, '<droit>').
  const gated: [string, string, string][] = [];
  const walk = (d: string) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith('.ts')) { const src = readFileSync(p, 'utf8'); for (const m of src.matchAll(/route\('(GET|POST)', '([^']+)',((?:(?!route\()[\s\S]){0,300})/g)) { const g = /requireUser\(c, '([a-z]+\.[a-z]+)'\)/.exec(m[0]); if (g) gated.push([m[1], m[2], g[1]]); } } } };
  walk(join(ROOT, 'server'));
  assert.ok(gated.length >= 30, `routes à droit délégué repérées : ${gated.length}`);
  const accounts = {} as Record<string, Awaited<ReturnType<typeof account>>>;
  for (const r of ['security', 'infra', 'auditor', 'viewer'] as const) {
    accounts[r] = await account(`role.${r}`, r);
    assert.equal(accounts[r].user.roleId, r);
    assert.equal(accounts[r].user.roleLabel, ROLES[r].label);
  }
  const wrong: string[] = [];
  for (const [role, a] of Object.entries(accounts)) {
    const perms = ROLES[role as keyof typeof ROLES].perms as readonly string[];
    for (const [m, p, perm] of gated) {
      const r = await a.as(p.replace(/:[a-z]+/gi, '1'), m === 'POST' ? {} : undefined);
      // Sans le droit : 403. Avec : le contrôle d'accès passe (la requête vide peut être refusée plus loin, jamais en 403 de droits).
      if (!perms.includes(perm) && r.status !== 403) wrong.push(`${role} ${m} ${p} → ${r.status} (attendu 403)`);
      if (perms.includes(perm) && r.json.error === 'droits_insuffisants') wrong.push(`${role} ${m} ${p} → refusé alors que le rôle a « ${perm} »`);
    }
    // Aucun rôle délégué n'atteint l'administration.
    for (const p of ['/api/apikeys', '/api/platform/https', '/api/sso']) if ((await a.as(p)).status !== 403) wrong.push(`${role} GET ${p} non refusé`);
    if ((await a.as('/api/users', { login: 'pirate', name: 'Pirate', role: 'admin' })).status !== 403) wrong.push(`${role} crée un compte`);
  }
  assert.deepEqual(wrong, []);

  // Journal : l'auditeur voit l'activité de tous, la direction seulement la sienne.
  const all = await accounts.auditor.as('/api/audit/search?limit=200');
  assert.equal(all.status, 200, all.text);
  assert.ok((all.json.logins as string[]).includes('admin.test'));
  const own = await accounts.viewer.as('/api/audit/search?limit=200');
  assert.deepEqual(own.json.logins, ['role.viewer']);
  assert.equal((await accounts.auditor.as('/api/access/users')).status, 200);
  assert.equal((await accounts.viewer.as('/api/access/users')).status, 403);

  // Photo de profil : chacun la sienne, parmi les photos fournies seulement.
  assert.equal((await accounts.viewer.as('/api/me/avatar', { avatar: '../../etc/passwd' })).status, 400);
  assert.equal((await accounts.viewer.as('/api/me/avatar', { avatar: 'direction' })).status, 200);
  const users = await req('/api/users');
  assert.equal((users.json as unknown as { login: string; avatar: string | null; roleLabel: string }[]).find(u => u.login === 'role.viewer')?.avatar, 'direction');

  // Changement de rôle par un administrateur : appliqué tout de suite (sessions fermées), tracé, rôle inconnu refusé.
  assert.equal((await req('/api/users/role.viewer/role', { body: { role: 'root' } })).status, 400);
  assert.equal((await req('/api/users/role.viewer/role', { body: { role: 'security' } })).status, 200);
  assert.equal((await accounts.viewer.as('/api/auth/state')).json.user, null, 'session fermée au changement de rôle');
  const list = await req('/api/access/users');
  assert.equal((list.json.users as { login: string; roleId: string }[]).find(u => u.login === 'role.viewer')?.roleId, 'security');
  // Le dernier administrateur ne peut pas être rétrogradé.
  assert.equal((await req('/api/users/admin.test/role', { body: { role: 'viewer' } })).status, 400);
});

// ---------------------------------------------------------------- Sauvegarde et restauration (en dernier : redémarre le serveur)
test('sauvegarde chiffrée téléchargée une fois, restauration vérifiée puis appliquée au redémarrage', { timeout: 180_000 }, async () => {
  assert.equal((await req('/api/backup', { body: { passphrase: 'court', otp: '000000' } })).status, 400, 'phrase trop courte, refusée avant le code');
  const PASS = 'Phrase de passe e2e assez longue';
  const mk = await req('/api/backup', { body: { passphrase: PASS, otp: await freshOtp() } });
  assert.equal(mk.status, 200, mk.text);
  assert.equal((await req('/api/backup/zzzz')).status, 404);
  const dl = await fetch(`${base}/api/backup/${mk.json.id}`, { headers: { cookie } });
  assert.equal(dl.status, 200);
  assert.match(dl.headers.get('content-disposition') ?? '', /attachment; filename="sygnx-sauvegarde-\d{4}-\d{2}-\d{2}\.sygnx-backup"/);
  const file = Buffer.from(await dl.arrayBuffer());
  assert.equal(file.subarray(0, 8).toString(), 'SYGNXBK1');
  assert.equal((await fetch(`${base}/api/backup/${mk.json.id}`, { headers: { cookie } })).status, 404, 'téléchargement unique');

  // Après la sauvegarde : une invitation qui doit disparaître à la restauration.
  assert.equal((await req('/api/users', { body: { login: 'apres.sauvegarde', name: 'Après Sauvegarde', role: 'user' } })).status, 200);
  const up = (body: Buffer, pass: string, otp: string, type = 'application/octet-stream') => fetch(`${base}/api/restore`, {
    method: 'POST', body, headers: { cookie, 'x-csrf-token': csrf, 'content-type': type, 'x-sygnx-passphrase': encodeURIComponent(pass), 'x-sygnx-otp': otp },
  }).then(async r => ({ status: r.status, text: await r.text() }));
  assert.equal((await up(file, PASS, '000000', 'application/json')).status, 415);
  assert.equal((await up(file, 'court', '000000')).status, 400);
  const bad = await up(file, 'Phrase de passe fausse mais longue', await freshOtp());
  assert.equal(bad.status, 400); assert.match(bad.text, /phrase_ou_fichier_invalide/);
  const tampered = Buffer.from(file); tampered[tampered.length >> 1] ^= 0x40;
  assert.equal((await up(tampered, PASS, await freshOtp())).status, 400, 'fichier altéré');
  assert.equal((await req('/api/auth/state')).status, 200, 'le serveur tourne toujours');

  const exited = new Promise<number | null>(ok => srv.once('exit', c => ok(c)));
  const ok = await up(file, PASS, await freshOtp());
  assert.equal(ok.status, 200, ok.text);
  assert.equal(await exited, 75, 'arrêt volontaire pour appliquer la restauration');

  // Redémarrage (rôle de Docker / systemd) : la restauration est appliquée avant l'ouverture de la base.
  srv = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'server/main.ts'], {
    cwd: ROOT, env: { ...process.env, SYGNX_PORT: String(port), SYGNX_DATA: dir, SYGNX_HOST: '127.0.0.1', SYGNX_ADMIN_LOGIN: '', SYGNX_GEOIP: '0', SYGNX_TSA: '0', SYGNX_OIDC_ALLOW_HTTP: '1', NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  for (let i = 0; i < 100; i++) { try { if ((await fetch(base + '/healthz')).ok) break; } catch { /* pas encore prêt */ } await new Promise(r => setTimeout(r, 200)); }
  const access = await req('/api/access/users');
  assert.equal(access.status, 200, access.text);
  assert.doesNotMatch(access.text, /apres\.sauvegarde/, 'données postérieures à la sauvegarde remplacées');
  assert.match((await req('/api/audit/search?q=restaurée')).text, /Sauvegarde restaurée au démarrage/);
  assert.equal((await req('/api/audit/verify')).json.ok, true, 'journal d\'audit toujours chaîné');
  assert.ok(readdirSync(dir).some(f => f.startsWith('avant-restauration-')), 'état précédent conservé');
});
