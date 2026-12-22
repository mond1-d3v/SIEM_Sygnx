// Préparation d'une restauration : déchiffre, vérifie (intégrité GCM, base SQLite saine, version, clé maîtresse) et
// dépose les fichiers dans server-data/restauration-en-attente/, appliqués au prochain démarrage. N'ouvre pas la
// base en cours : utilisable par la console comme par l'outil en ligne de commande (restore-cli.ts).
import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { config, VERSION } from './config.ts';
import { safeEqual } from './security.ts';
import { BackupError, readBackup, type Manifest } from './backup-format.ts';
import { PENDING, type Pending } from './restore-apply.ts';

/** « 1.3.0 » > « 1.2.9 » ? (une base d'une version plus récente ne se restaure pas dans une plus ancienne). */
function newer(a: string, b: string) {
  const p = (x: string) => x.split('.').map(n => Number.parseInt(n, 10) || 0);
  const x = p(a), y = p(b);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return false;
}
/** Vérifie une sauvegarde et la prépare pour le prochain démarrage. Ne touche pas aux données en cours. */
export async function stageRestore(file: string, pass: string, by: string): Promise<Manifest> {
  const tmp = join(config.dataDir, `${PENDING}.tmp`);
  rmSync(tmp, { recursive: true, force: true });
  try {
    const m = await readBackup(file, pass, tmp);
    if (newer(m.version, VERSION)) throw new BackupError('version_plus_recente');
    // La base extraite doit être une base Sygnx saine.
    const check = new DatabaseSync(join(tmp, 'sygnx.db'), { readOnly: true });
    try {
      const ok = (check.prepare('PRAGMA integrity_check').get() as Record<string, string>)?.integrity_check;
      const tables = new Set((check.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map(t => t.name));
      if (ok !== 'ok' || !['users', 'audit', 'settings', 'agents'].every(t => tables.has(t))) throw new BackupError('base_invalide');
    } finally { check.close(); }
    // Clé maîtresse : imposée par l'environnement ici ? Elle doit alors être la même que celle de la sauvegarde.
    let masterKey = false;
    if (existsSync(join(tmp, 'master.key'))) {
      const k = readFileSync(join(tmp, 'master.key'), 'utf8').trim();
      if (Buffer.from(k, 'base64').length !== 32) throw new BackupError('sauvegarde_invalide');
      if (process.env.SYGNX_MASTER_KEY) {
        if (!safeEqual(k, process.env.SYGNX_MASTER_KEY.trim())) throw new BackupError('cle_maitresse_differente');
        rmSync(join(tmp, 'master.key'));
      } else masterKey = true;
    }
    const p: Pending = { createdAt: m.createdAt, createdBy: m.createdBy, version: m.version, stagedAt: new Date().toISOString(), stagedBy: by, masterKey };
    writeFileSync(join(tmp, 'restauration.json'), JSON.stringify(p), { mode: 0o600 });
    rmSync(join(config.dataDir, PENDING), { recursive: true, force: true });
    renameSync(tmp, join(config.dataDir, PENDING));
    return m;
  } catch (e) {
    rmSync(tmp, { recursive: true, force: true });
    throw e;
  }
}

