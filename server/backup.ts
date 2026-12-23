// Sauvegarde et restauration en un clic : toute la plateforme (base, comptes, réglages, secrets scellés, journal
// d'audit) et la clé maîtresse, dans un fichier chiffré par une phrase de passe que Sygnx ne conserve pas.
// Restaurer = préparer les fichiers, puis redémarrer : l'échange se fait au démarrage (restore-apply.ts), avant
// l'ouverture de la base, et l'état précédent est conservé à côté.
import { createReadStream, createWriteStream, existsSync, mkdirSync, readdirSync, renameSync, rmSync, statSync } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { db } from './db.ts';
import { config, VERSION } from './config.ts';
import { HttpError, readJson, route } from './http.ts';
import { currentMasterKey, token } from './security.ts';
import { audit } from './audit.ts';
import { confirmOtp, requireUser } from './auth.ts';
import { BackupError, MIN_PASSPHRASE, writeBackup, type Manifest } from './backup-format.ts';
import { stageRestore } from './restore-stage.ts';

const DIR = join(config.dataDir, 'sauvegardes');
const TTL = 3_600_000; // une sauvegarde préparée se télécharge dans l'heure, puis elle est effacée
const MAX_UPLOAD = Math.max(1, Number(process.env.SYGNX_BACKUP_MAX_GB ?? 8)) * 2 ** 30;
const ID_RE = /^[a-f0-9]{16}$/;
let busy = false;

function cleanup() {
  mkdirSync(DIR, { recursive: true, mode: 0o700 });
  for (const f of readdirSync(DIR)) { const p = join(DIR, f); try { if (Date.now() - statSync(p).mtimeMs > TTL) rmSync(p, { recursive: true, force: true }); } catch { /* déjà parti */ } }
}

/** Crée le fichier chiffré ; retourne son identifiant de téléchargement. */
export async function createBackup(pass: string, by: string): Promise<{ id: string; size: number; createdAt: string }> {
  cleanup();
  const id = randomBytes(8).toString('hex');
  const snap = join(DIR, `${id}.db`);
  // Copie cohérente de la base, même pendant l'écriture des agents (VACUUM INTO = instantané transactionnel).
  db.exec(`VACUUM INTO '${snap.replace(/'/g, "''")}'`);
  try {
    const key = Buffer.from(currentMasterKey().toString('base64'));
    const createdAt = new Date().toISOString();
    const manifest: Manifest = { format: 'sygnx-backup/1', version: VERSION, createdAt, createdBy: by, masterKeyFromEnv: !!process.env.SYGNX_MASTER_KEY,
      files: [{ name: 'sygnx.db', size: statSync(snap).size }, { name: 'master.key', size: key.length }] };
    const out = join(DIR, `${id}.sygnx-backup`);
    await writeBackup(out, pass, manifest, { 'sygnx.db': snap, 'master.key': key });
    return { id, size: statSync(out).size, createdAt };
  } finally { rmSync(snap, { force: true }); }
}

const passOf = (v: unknown) => {
  if (typeof v !== 'string' || v.length < MIN_PASSPHRASE || v.length > 1024) throw new HttpError(400, 'phrase_trop_courte');
  return v;
};
const asHttp = (e: unknown) => {
  if (e instanceof BackupError) return new HttpError(e.code === 'sauvegarde_trop_volumineuse' ? 413 : e.code === 'version_plus_recente' || e.code === 'cle_maitresse_differente' ? 409 : 400, e.code);
  return e;
};

export function registerBackupRoutes() {
  route('POST', '/api/backup', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c);
    const pass = passOf(b.passphrase);
    if (busy) throw new HttpError(409, 'operation_en_cours');
    confirmOtp(c, s, b.otp, 'sauvegarde complète de la plateforme');
    busy = true;
    try {
      const r = await createBackup(pass, s.user.login);
      audit({ login: s.user.login, ip: c.ip, category: 'export', action: 'Sauvegarde complète créée (chiffrée par phrase de passe)', changes: [`Taille : ${(r.size / 2 ** 20).toFixed(1)} Mo`], result: 'success' });
      return r;
    } catch (e) { throw asHttp(e); } finally { busy = false; }
  });

  route('GET', '/api/backup/:id', async c => {
    const s = requireUser(c, 'admin');
    if (!ID_RE.test(c.params.id)) throw new HttpError(404, 'introuvable');
    const f = join(DIR, `${c.params.id}.sygnx-backup`);
    if (!existsSync(f) || Date.now() - statSync(f).mtimeMs > TTL) throw new HttpError(404, 'introuvable');
    // Téléchargement unique : le fichier est réservé (renommé) AVANT l'envoi, si bien qu'une seconde demande, même
    // simultanée, ne le trouve plus ; puis il est effacé, envoi réussi ou non.
    const claimed = `${f}.${token(6)}.envoi`;
    try { renameSync(f, claimed); } catch { throw new HttpError(404, 'introuvable'); }
    try {
      c.res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(statSync(claimed).size), 'Cache-Control': 'no-store',
        'Content-Disposition': `attachment; filename="sygnx-sauvegarde-${new Date().toISOString().slice(0, 10)}.sygnx-backup"` });
      await pipeline(createReadStream(claimed), c.res);
    } finally { rmSync(claimed, { force: true }); }
    audit({ login: s.user.login, ip: c.ip, category: 'export', action: 'Sauvegarde complète téléchargée', result: 'success' });
  });

  route('POST', '/api/restore', async c => {
    const s = requireUser(c, 'admin');
    if (!/^application\/octet-stream\b/i.test(c.req.headers['content-type'] ?? '')) throw new HttpError(415, 'fichier_requis');
    const len = Number(c.req.headers['content-length'] ?? NaN);
    if (!Number.isFinite(len) || len <= 0) throw new HttpError(411, 'longueur_requise');
    if (len > MAX_UPLOAD) throw new HttpError(413, 'trop_volumineux');
    let pass: string;
    try { pass = passOf(decodeURIComponent(String(c.req.headers['x-sygnx-passphrase'] ?? ''))); } catch { throw new HttpError(400, 'phrase_trop_courte'); }
    if (busy) throw new HttpError(409, 'operation_en_cours');
    confirmOtp(c, s, c.req.headers['x-sygnx-otp'], 'restauration d\'une sauvegarde (remplace toutes les données)');
    busy = true;
    cleanup();
    const up = join(DIR, `envoi-${randomBytes(6).toString('hex')}.sygnx-backup`);
    try {
      let n = 0;
      const cap = new Transform({ transform(chunk: Buffer, _e, cb) { n += chunk.length; cb(n > len || n > MAX_UPLOAD ? new HttpError(413, 'trop_volumineux') : null, chunk); } });
      await pipeline(c.req, cap, createWriteStream(up, { mode: 0o600 }));
      const m = await stageRestore(up, pass, s.user.login);
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Restauration préparée : redémarrage de Sygnx', changes: [`Sauvegarde du ${m.createdAt} (v${m.version}, par ${m.createdBy})`], result: 'success' });
      // Redémarrage : Docker (restart: unless-stopped) et systemd (Restart=on-failure) relancent le service,
      // qui applique la restauration avant d'ouvrir la base.
      c.res.on('finish', () => setTimeout(() => { console.log('Sygnx : redémarrage pour appliquer la restauration.'); process.exit(75); }, 300));
      return { ok: true, createdAt: m.createdAt, createdBy: m.createdBy, version: m.version };
    } catch (e) {
      const err = asHttp(e);
      if (err instanceof HttpError && err.status === 400) audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Restauration refusée', changes: [err.code], result: 'failed' });
      throw err;
    } finally { rmSync(up, { force: true }); busy = false; }
  });
}
