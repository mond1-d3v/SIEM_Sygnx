// Primitives de sécurité et journal d'audit : mots de passe, TOTP, limitation de débit, chiffrement au repos, chaîne SHA-256.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';

const sec = await import('../server/security.ts');
const { audit, verifyAudit } = await import('../server/audit.ts');
const { db } = await import('../server/db.ts');

test('mot de passe : scrypt salé, vérification, refus', () => {
  const h = sec.hashPassword('Correct-Horse-42!');
  assert.notEqual(h, sec.hashPassword('Correct-Horse-42!')); // sel aléatoire
  assert.ok(sec.verifyPassword('Correct-Horse-42!', h));
  assert.ok(!sec.verifyPassword('correct-horse-42!', h));
});

test('politique de mot de passe', () => {
  assert.ok(sec.passwordProblem('court', 'alice'));
  assert.ok(sec.passwordProblem('alice-alice-alice-1A!', 'alice'));
});

test('TOTP RFC 6238 : code valide accepté une seule fois', () => {
  const secret = sec.newTotpSecret();
  const now = Date.parse('2026-12-17T10:00:00Z');
  const code = totp(secret, Math.floor(now / 30_000));
  const step = sec.verifyTotp(secret, code, 0, now);
  assert.ok(step);
  assert.equal(sec.verifyTotp(secret, code, step!, now), null); // rejeu refusé
  const wrong = code === '123456' ? '654321' : '123456';
  assert.equal(sec.verifyTotp(secret, wrong, 0, now), null);
});

test('limitation de débit', () => {
  const t = 1_000_000;
  for (let i = 0; i < 3; i++) assert.ok(sec.allow('k', 3, 60_000, t));
  assert.ok(!sec.allow('k', 3, 60_000, t));
  assert.ok(sec.allow('k', 3, 60_000, t + 61_000));
});

test('chiffrement au repos AES-256-GCM : aller-retour et intégrité', () => {
  const s = sec.seal('secret-totp');
  assert.notEqual(s, 'secret-totp');
  assert.equal(sec.unseal(s), 'secret-totp');
  const parts = s.split('.'); parts[2] = parts[2].slice(0, -2) + (parts[2].endsWith('AA') ? 'AB' : 'AA');
  assert.throws(() => sec.unseal(parts.join('.')));
});

test('journal d\'audit : chaîne vérifiable, modification et suppression refusées par la base', () => {
  for (let i = 0; i < 5; i++) audit({ login: 'alice', category: 'config', action: `Action ${i}`, result: 'success' });
  assert.deepEqual(verifyAudit(), { ok: true, count: 5, brokenAt: null });
  assert.throws(() => db.prepare("UPDATE audit SET action = 'falsifié' WHERE seq = 2").run(), /ajout seul/);
  assert.throws(() => db.prepare('DELETE FROM audit WHERE seq = 2').run(), /ajout seul/);
});

test('journal d\'audit : une altération contournant les déclencheurs est détectée', () => {
  db.exec('DROP TRIGGER audit_no_update');
  db.prepare("UPDATE audit SET action = 'falsifié' WHERE seq = 3").run();
  const v = verifyAudit();
  assert.equal(v.ok, false);
  assert.equal(v.brokenAt, 3);
});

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
