// Format des sauvegardes Sygnx (.sygnx-backup) : un conteneur (manifeste + fichiers) compressé puis chiffré.
//   « SYGNXBK1 » | sel (16) | IV (12) | log2 N de scrypt (1) | AES-256-GCM( gzip( conteneur ) ) | étiquette GCM (16)
//   conteneur = « SGXC » | longueur du manifeste (u32 BE) | manifeste JSON | contenu des fichiers, dans l'ordre
// La clé vient de la phrase de passe (scrypt) : sans elle, rien n'est lisible, et toute altération est détectée.
// Module sans état ni base : utilisé par le serveur (sauvegarde, restauration) et par l'outil en ligne de commande.
import { createCipheriv, createDecipheriv, randomBytes, scrypt as scryptCb } from 'node:crypto';
import { createReadStream, createWriteStream, openSync, readSync, closeSync, statSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createGzip, createGunzip } from 'node:zlib';
import { pipeline } from 'node:stream/promises';
import { Readable, Transform } from 'node:stream';
import { join } from 'node:path';

const MAGIC = Buffer.from('SYGNXBK1'), CMAGIC = Buffer.from('SGXC');
const HEAD = MAGIC.length + 16 + 12 + 1, TAG = 16;
const LOG_N = 15; // scrypt N = 32768 (≈ 32 Mo de mémoire, ≈ 0,1 s) : coûteux pour qui devine la phrase
export const MIN_PASSPHRASE = 12;

export interface BackupFile { name: 'sygnx.db' | 'master.key'; size: number }
export interface Manifest { format: 'sygnx-backup/1'; version: string; createdAt: string; createdBy: string; files: BackupFile[]; masterKeyFromEnv: boolean }
export class BackupError extends Error { code: string; constructor(code: string) { super(code); this.code = code; } }

function deriveKey(pass: string, salt: Buffer, logN: number): Promise<Buffer> {
  if (logN < 14 || logN > 20) throw new BackupError('sauvegarde_invalide');
  return new Promise((ok, ko) => scryptCb(pass.normalize('NFC'), salt, 32, { N: 2 ** logN, r: 8, p: 1, maxmem: 256 * 2 ** logN * 8 + 1024 * 1024 }, (e, k) => (e ? ko(e) : ok(k))));
}

/** Écrit une sauvegarde chiffrée : `files` = chemins sources (même ordre que le manifeste). */
export async function writeBackup(out: string, pass: string, manifest: Manifest, sources: Record<BackupFile['name'], string | Buffer>) {
  if (pass.length < MIN_PASSPHRASE) throw new BackupError('phrase_trop_courte');
  const salt = randomBytes(16), iv = randomBytes(12);
  const key = await deriveKey(pass, salt, LOG_N);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const m = Buffer.from(JSON.stringify(manifest));
  const len = Buffer.alloc(4); len.writeUInt32BE(m.length);
  async function* container() {
    yield CMAGIC; yield len; yield m;
    for (const f of manifest.files) {
      const src = sources[f.name];
      if (Buffer.isBuffer(src)) yield src; else for await (const chunk of createReadStream(src)) yield chunk as Buffer;
    }
  }
  const ws = createWriteStream(out, { mode: 0o600 });
  ws.write(Buffer.concat([MAGIC, salt, iv, Buffer.from([LOG_N])]));
  await pipeline(Readable.from(container()), createGzip({ level: 6 }), cipher, ws, { end: false });
  await new Promise<void>((ok, ko) => ws.end(cipher.getAuthTag(), (e?: Error | null) => (e ? ko(e) : ok())));
}

/** Lit l'en-tête sans déchiffrer : vrai fichier de sauvegarde Sygnx ? */
export function looksLikeBackup(file: string): boolean {
  const fd = openSync(file, 'r');
  try { const b = Buffer.alloc(MAGIC.length); readSync(fd, b, 0, b.length, 0); return b.equals(MAGIC); } finally { closeSync(fd); }
}

/**
 * Déchiffre et vérifie une sauvegarde, puis extrait ses fichiers dans `dir`. Rien n'est extrait si la phrase de
 * passe est fausse ou si un seul octet a changé (l'étiquette GCM est vérifiée avant toute extraction).
 */
export async function readBackup(file: string, pass: string, dir: string, maxPlain = 64 * 2 ** 30): Promise<Manifest> {
  const size = statSync(file).size;
  if (size < HEAD + TAG + 20 || !looksLikeBackup(file)) throw new BackupError('sauvegarde_invalide');
  const fd = openSync(file, 'r');
  const head = Buffer.alloc(HEAD), tag = Buffer.alloc(TAG);
  try { readSync(fd, head, 0, HEAD, 0); readSync(fd, tag, 0, TAG, size - TAG); } finally { closeSync(fd); }
  const salt = head.subarray(MAGIC.length, MAGIC.length + 16), iv = head.subarray(MAGIC.length + 16, MAGIC.length + 28), logN = head[HEAD - 1];
  const key = await deriveKey(pass, salt, logN);
  const decipher = createDecipheriv('aes-256-gcm', key, iv); decipher.setAuthTag(tag);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const plain = join(dir, 'container.tmp');
  let total = 0;
  const cap = new Transform({ transform(chunk: Buffer, _e, cb) { total += chunk.length; cb(total > maxPlain ? new BackupError('sauvegarde_trop_volumineuse') : null, chunk); } });
  try {
    await pipeline(createReadStream(file, { start: HEAD, end: size - TAG - 1 }), decipher, createGunzip(), cap, createWriteStream(plain, { mode: 0o600 }));
  } catch (e) {
    rmSync(plain, { force: true });
    if (e instanceof BackupError) throw e;
    // Étiquette GCM fausse = phrase de passe fausse ou fichier modifié (on ne peut pas distinguer, et c'est voulu).
    throw new BackupError('phrase_ou_fichier_invalide');
  }
  try {
    const cfd = openSync(plain, 'r');
    let manifest: Manifest;
    try {
      const h = Buffer.alloc(8); readSync(cfd, h, 0, 8, 0);
      if (!h.subarray(0, 4).equals(CMAGIC)) throw new BackupError('sauvegarde_invalide');
      const mlen = h.readUInt32BE(4);
      if (mlen > 1_000_000) throw new BackupError('sauvegarde_invalide');
      const mb = Buffer.alloc(mlen); readSync(cfd, mb, 0, mlen, 8);
      manifest = JSON.parse(mb.toString('utf8')) as Manifest;
      if (manifest.format !== 'sygnx-backup/1' || !Array.isArray(manifest.files)) throw new BackupError('sauvegarde_invalide');
      let pos = 8 + mlen;
      const csize = statSync(plain).size;
      for (const f of manifest.files) {
        if ((f.name !== 'sygnx.db' && f.name !== 'master.key') || !Number.isSafeInteger(f.size) || f.size < 0 || pos + f.size > csize) throw new BackupError('sauvegarde_invalide');
        if (f.size === 0) writeFileSync(join(dir, f.name), '', { mode: 0o600 });
        else await pipeline(createReadStream(plain, { start: pos, end: pos + f.size - 1 }), createWriteStream(join(dir, f.name), { mode: 0o600 }));
        pos += f.size;
      }
      if (pos !== csize) throw new BackupError('sauvegarde_invalide');
      if (!manifest.files.some(f => f.name === 'sygnx.db')) throw new BackupError('sauvegarde_invalide');
    } finally { closeSync(cfd); }
    return manifest;
  } catch (e) {
    if (e instanceof BackupError) throw e;
    throw new BackupError('sauvegarde_invalide');
  } finally { rmSync(plain, { force: true }); }
}
