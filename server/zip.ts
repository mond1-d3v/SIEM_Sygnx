// Lecture d'une archive ZIP en mémoire, sans dépendance (méthodes « stockée » et « deflate »).
// Utilisée pour le paquet de règles SigmaHQ : rien n'est écrit sur le disque, les noms ne servent que d'étiquettes.
// Bornes : nombre d'entrées, taille décompressée par entrée et totale (protection contre les bombes de décompression).
import { crc32, inflateRawSync } from 'node:zlib';

export class ZipError extends Error {}
export interface ZipEntry { name: string; data: Buffer }

export function readZip(buf: Buffer, opts: { maxEntries?: number; maxEntryBytes?: number; maxTotalBytes?: number; filter?: (name: string) => boolean } = {}): ZipEntry[] {
  const { maxEntries = 20_000, maxEntryBytes = 8 * 2 ** 20, maxTotalBytes = 200 * 2 ** 20, filter = () => true } = opts;
  // Fin du répertoire central : signature 0x06054b50, dans les 64 Ko + 22 derniers octets.
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65_557); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new ZipError('archive ZIP invalide (fin de répertoire introuvable)');
  const count = buf.readUInt16LE(eocd + 10), cdSize = buf.readUInt32LE(eocd + 12), cdOff = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || cdOff === 0xffffffff) throw new ZipError('archive ZIP64 non prise en charge');
  if (count > maxEntries) throw new ZipError('archive : trop d\'entrées');
  if (cdOff + cdSize > buf.length) throw new ZipError('archive tronquée');
  const out: ZipEntry[] = []; let total = 0, p = cdOff;
  for (let k = 0; k < count; k++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new ZipError('répertoire central corrompu');
    const flags = buf.readUInt16LE(p + 8), method = buf.readUInt16LE(p + 10), crc = buf.readUInt32LE(p + 16), csize = buf.readUInt32LE(p + 20), usize = buf.readUInt32LE(p + 24);
    const nlen = buf.readUInt16LE(p + 28), xlen = buf.readUInt16LE(p + 30), clen = buf.readUInt16LE(p + 32), local = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nlen);
    p += 46 + nlen + xlen + clen;
    if (name.endsWith('/') || !filter(name)) continue;
    if (flags & 1) throw new ZipError('archive chiffrée non prise en charge');
    if (usize > maxEntryBytes) throw new ZipError(`fichier trop volumineux dans l'archive : ${name.slice(0, 80)}`);
    if ((total += usize) > maxTotalBytes) throw new ZipError('archive trop volumineuse une fois décompressée');
    if (local + 30 > buf.length || buf.readUInt32LE(local) !== 0x04034b50) throw new ZipError('entrée locale corrompue');
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    if (start + csize > buf.length) throw new ZipError('archive tronquée');
    const raw = buf.subarray(start, start + csize);
    let data: Buffer;
    if (method === 0) data = Buffer.from(raw);
    else if (method === 8) { try { data = inflateRawSync(raw, { maxOutputLength: maxEntryBytes }); } catch { throw new ZipError(`entrée illisible : ${name.slice(0, 80)}`); } }
    else throw new ZipError(`méthode de compression ${method} non prise en charge`);
    if (data.length !== usize || crc32(data) !== crc) throw new ZipError(`entrée altérée (taille ou CRC) : ${name.slice(0, 80)}`);
    out.push({ name, data });
  }
  return out;
}
