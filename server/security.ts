// Primitives de sécurité : mots de passe (scrypt), TOTP (RFC 6238), jetons aléatoires, limitation de débit.
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { config } from './config.ts';

export const sha256 = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');
export const token = (bytes = 32) => randomBytes(bytes).toString('base64url');

/** Comparaison en temps constant de deux chaînes (pas de fuite par le temps de réponse). */
export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

// ---------------------------------------------------------------- Mots de passe
// scrypt (N = 2^15, r = 8, p = 1) : ~64 Mo et ~100 ms par essai, ce qui rend l'attaque hors ligne coûteuse.
const N = 1 << 15, R = 8, P = 1, KEYLEN = 32;
export function hashPassword(pwd: string): string {
  const salt = randomBytes(16);
  const h = scryptSync(pwd.normalize('NFKC'), salt, KEYLEN, { N, r: R, p: P, maxmem: 128 * N * R * 2 });
  return `scrypt$${N}$${R}$${P}$${salt.toString('base64url')}$${h.toString('base64url')}`;
}
export function verifyPassword(pwd: string, stored: string): boolean {
  const [alg, n, r, p, salt, hash] = stored.split('$');
  if (alg !== 'scrypt' || !salt || !hash) return false;
  const nn = Number(n), rr = Number(r), pp = Number(p);
  const h = scryptSync(pwd.normalize('NFKC'), Buffer.from(salt, 'base64url'), KEYLEN, { N: nn, r: rr, p: pp, maxmem: 128 * nn * rr * 2 });
  return timingSafeEqual(h, Buffer.from(hash, 'base64url'));
}
/** Empreinte factice : vérifiée quand le compte n'existe pas, pour que le temps de réponse ne révèle rien. */
export const DUMMY_HASH = hashPassword(token());

/** Politique de mot de passe (ANSSI / NIST 800-63B) : longueur avant tout, pas de règles de composition absurdes. */
export function passwordProblem(pwd: string, login: string): string | null {
  if (pwd.length < 12) return 'Au moins 12 caractères.';
  if (pwd.length > 256) return 'Au plus 256 caractères.';
  if (pwd.toLowerCase().includes(login.toLowerCase())) return 'Le mot de passe ne doit pas contenir l\'identifiant.';
  if (new Set(pwd).size < 6) return 'Mot de passe trop répétitif.';
  if (/^(?:password|motdepasse|azerty|qwerty|123456|sygnx|admin)/i.test(pwd)) return 'Mot de passe trop courant.';
  return null;
}

// ---------------------------------------------------------------- TOTP
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(buf: Buffer): string {
  let bits = 0, val = 0, out = '';
  for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function unbase32(s: string): Buffer {
  let bits = 0, val = 0; const out: number[] = [];
  for (const c of s.replace(/=+$/, '').toUpperCase()) {
    const i = B32.indexOf(c); if (i < 0) continue;
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
export const newTotpSecret = () => base32(randomBytes(20));
function hotp(secret: string, counter: number): string {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac('sha1', unbase32(secret)).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
/** Vérifie un code TOTP (fenêtre ±30 s). Retourne le pas utilisé, pour refuser le rejeu du même code. */
export function verifyTotp(secret: string, code: string, lastStep: number, now = Date.now()): number | null {
  if (!/^\d{6}$/.test(code)) return null;
  const step = Math.floor(now / 30_000);
  for (const s of [step, step - 1, step + 1]) if (s > lastStep && safeEqual(hotp(secret, s), code)) return s;
  return null;
}
export const otpauthUri = (secret: string, login: string, issuer = 'Sygnx') =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(login)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;

// ---------------------------------------------------------------- Limitation de débit (fenêtre glissante en mémoire)
const buckets = new Map<string, number[]>();
/** true si l'action est autorisée : au plus `max` fois par `windowMs` pour cette clé. */
export function allow(key: string, max: number, windowMs: number, now = Date.now()): boolean {
  const list = (buckets.get(key) ?? []).filter(t => now - t < windowMs);
  if (list.length >= max) { buckets.set(key, list); return false; }
  list.push(now); buckets.set(key, list); return true;
}
/** Comme allow(), sans consommer : true s'il reste de la marge (pour ne compter que les échecs). */
export function under(key: string, max: number, windowMs: number, now = Date.now()): boolean {
  return (buckets.get(key) ?? []).filter(t => now - t < windowMs).length < max;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of buckets) if (!v.some(t => now - t < 3_600_000)) buckets.delete(k); }, 600_000).unref();

// ---------------------------------------------------------------- Chiffrement des secrets au repos (AES-256-GCM)
// Clé maîtresse : variable SYGNX_MASTER_KEY (base64, 32 octets) ou fichier server-data/master.key créé au premier lancement.
// Une copie de la base seule ne suffit donc pas à récupérer les secrets TOTP.

function masterKey(): Buffer {
  const env = process.env.SYGNX_MASTER_KEY;
  if (env) { const k = Buffer.from(env, 'base64'); if (k.length === 32) return k; throw new Error('SYGNX_MASTER_KEY doit faire 32 octets en base64'); }
  const f = join(config.dataDir, 'master.key');
  mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  if (!existsSync(f)) writeFileSync(f, randomBytes(32).toString('base64'), { mode: 0o600, flag: 'wx' });
  return Buffer.from(readFileSync(f, 'utf8').trim(), 'base64');
}
let KEY: Buffer | null = null;
/** Clé maîtresse en cours (pour la sauvegarde complète : sans elle, les secrets scellés d'une base restaurée sont illisibles). */
export const currentMasterKey = (): Buffer => (KEY ??= masterKey());
export function seal(plain: string): string {
  KEY ??= masterKey();
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', KEY, iv);
  const data = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return `v1.${iv.toString('base64url')}.${data.toString('base64url')}.${c.getAuthTag().toString('base64url')}`;
}
export function unseal(sealed: string): string {
  if (!sealed.startsWith('v1.')) return sealed;
  KEY ??= masterKey();
  const [, iv, data, tag] = sealed.split('.');
  const d = createDecipheriv('aes-256-gcm', KEY, Buffer.from(iv, 'base64url'));
  d.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([d.update(Buffer.from(data, 'base64url')), d.final()]).toString('utf8');
}
