// Application d'une restauration préparée (console ou ligne de commande), AU DÉMARRAGE, avant l'ouverture de la
// base et la lecture de la clé maîtresse : appelée par restore-boot.ts, premier import de main.ts. Les fichiers remplacés sont
// conservés dans server-data/avant-restauration-<date>/ : une restauration se défait en les remettant en place.
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { config } from './config.ts';

export const PENDING = 'restauration-en-attente';
export interface Pending { createdAt: string; createdBy: string; version: string; stagedAt: string; stagedBy: string; masterKey: boolean }

/** Ce qui a été restauré à ce démarrage (pour l'écrire au journal d'audit une fois la base ouverte). */
export let restored: (Pending & { previous: string }) | null = null;

export function applyPendingRestore() {
  const dir = join(config.dataDir, PENDING);
  const info = join(dir, 'restauration.json');
  if (!existsSync(info)) return;
  const p = JSON.parse(readFileSync(info, 'utf8')) as Pending;
  if (!existsSync(join(dir, 'sygnx.db'))) { rmSync(dir, { recursive: true, force: true }); return; }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const prev = join(config.dataDir, `avant-restauration-${stamp}`);
  mkdirSync(prev, { recursive: true, mode: 0o700 });
  for (const f of ['sygnx.db', 'sygnx.db-wal', 'sygnx.db-shm', ...(p.masterKey ? ['master.key'] : [])]) {
    const cur = join(config.dataDir, f);
    if (existsSync(cur)) renameSync(cur, join(prev, f));
  }
  renameSync(join(dir, 'sygnx.db'), join(config.dataDir, 'sygnx.db'));
  if (p.masterKey && existsSync(join(dir, 'master.key'))) renameSync(join(dir, 'master.key'), join(config.dataDir, 'master.key'));
  rmSync(dir, { recursive: true, force: true });
  writeFileSync(join(prev, 'LISEZMOI.txt'), `Fichiers remplacés par la restauration du ${new Date().toLocaleString('fr-FR')}.\r\n`
    + `Pour revenir en arrière : arrêtez Sygnx, remettez ces fichiers dans ${config.dataDir}, puis redémarrez.\r\n`);
  restored = { ...p, previous: prev };
  console.log(`Sygnx : sauvegarde du ${p.createdAt} restaurée ; anciennes données conservées dans ${prev}`);
}
