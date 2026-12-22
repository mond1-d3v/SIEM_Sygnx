// Sauvegarde et restauration : aller-retour exact, refus d'une phrase fausse, de toute altération, d'un fichier
// tronqué ou étranger, d'une version plus récente ; application au démarrage avec conservation de l'état précédent.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const { writeBackup, readBackup, BackupError } = await import('../server/backup-format.ts');
const { db } = await import('../server/db.ts');
const { createBackup } = await import('../server/backup.ts');
const { stageRestore } = await import('../server/restore-stage.ts');
const { applyPendingRestore, PENDING } = await import('../server/restore-apply.ts');
const { config, VERSION } = await import('../server/config.ts');

const work = mkdtempSync(join(tmpdir(), 'sygnx-bk-'));
const PASS = 'correct horse battery staple';
const manifest = (version = VERSION) => ({ format: 'sygnx-backup/1' as const, version, createdAt: new Date().toISOString(), createdBy: 'test', masterKeyFromEnv: false, files: [] as { name: 'sygnx.db' | 'master.key'; size: number }[] });

async function sample(name: string, dbBytes: Buffer, version = VERSION) {
  const key = Buffer.from(Buffer.alloc(32, 7).toString('base64'));
  const m = manifest(version); m.files = [{ name: 'sygnx.db', size: dbBytes.length }, { name: 'master.key', size: key.length }];
  const out = join(work, name);
  await writeBackup(out, PASS, m, { 'sygnx.db': dbBytes, 'master.key': key });
  return out;
}
const code = async (p: Promise<unknown>) => { try { await p; return 'ok'; } catch (e) { return e instanceof BackupError ? e.code : String(e); } };

test('aller-retour : contenu identique octet pour octet', async () => {
  const data = Buffer.from(Array.from({ length: 300_000 }, (_, i) => (i * 7919) & 255));
  const f = await sample('a.sygnx-backup', data);
  const out = join(work, 'a-out');
  const m = await readBackup(f, PASS, out);
  assert.equal(m.version, VERSION);
  assert.ok(readFileSync(join(out, 'sygnx.db')).equals(data));
  assert.equal(Buffer.from(readFileSync(join(out, 'master.key'), 'utf8'), 'base64').length, 32);
  assert.ok(!readFileSync(f).includes(data.subarray(1000, 1064)), 'le contenu est chiffré');
});

test('phrase fausse, octet modifié, fichier tronqué ou étranger : rien n\'est extrait', async () => {
  const f = await sample('b.sygnx-backup', Buffer.from('base factice'.repeat(1000)));
  assert.equal(await code(readBackup(f, 'mauvaise phrase de passe', join(work, 'b1'))), 'phrase_ou_fichier_invalide');
  assert.ok(!existsSync(join(work, 'b1', 'sygnx.db')));
  const bytes = readFileSync(f);
  for (const pos of [60, Math.floor(bytes.length / 2), bytes.length - 3]) {
    const t = Buffer.from(bytes); t[pos] ^= 1;
    const tf = join(work, `b-alt-${pos}`); writeFileSync(tf, t);
    assert.equal(await code(readBackup(tf, PASS, join(work, `b2-${pos}`))), 'phrase_ou_fichier_invalide', `octet ${pos}`);
    assert.ok(!existsSync(join(work, `b2-${pos}`, 'sygnx.db')));
  }
  const cut = join(work, 'b-cut'); writeFileSync(cut, bytes.subarray(0, bytes.length - 100));
  assert.equal(await code(readBackup(cut, PASS, join(work, 'b3'))), 'phrase_ou_fichier_invalide');
  const alien = join(work, 'alien'); writeFileSync(alien, Buffer.alloc(5000, 1));
  assert.equal(await code(readBackup(alien, PASS, join(work, 'b4'))), 'sauvegarde_invalide');
  // En-tête qui réclame un scrypt démesuré (déni de service) : refusé avant tout calcul.
  const dos = Buffer.from(bytes); dos[36] = 30; const df = join(work, 'b-dos'); writeFileSync(df, dos);
  assert.equal(await code(readBackup(df, PASS, join(work, 'b5'))), 'sauvegarde_invalide');
  assert.equal(await code(writeBackup(join(work, 'x'), 'court', manifest(), { 'sygnx.db': Buffer.alloc(1), 'master.key': Buffer.alloc(1) })), 'phrase_trop_courte');
});

test('sauvegarde réelle de la base, restauration préparée puis appliquée au démarrage', async () => {
  db.prepare("INSERT INTO settings (k, v) VALUES ('test.marqueur', 'avant') ON CONFLICT(k) DO UPDATE SET v = excluded.v").run();
  const { id } = await createBackup(PASS, 'admin.test');
  const file = join(config.dataDir, 'sauvegardes', `${id}.sygnx-backup`);
  assert.ok(existsSync(file));
  assert.ok(!readdirSync(join(config.dataDir, 'sauvegardes')).some(f => f.endsWith('.db')), 'instantané temporaire effacé');
  db.prepare("UPDATE settings SET v = 'après' WHERE k = 'test.marqueur'").run();

  // Une sauvegarde d'une version plus récente est refusée ; une base qui n'est pas Sygnx aussi.
  assert.equal(await code(stageRestore(await sample('future.sygnx-backup', Buffer.alloc(10), '99.0.0'), PASS, 't')), 'version_plus_recente');
  const other = join(work, 'autre.db'); const o = new DatabaseSync(other); o.exec('CREATE TABLE t (x)'); o.close();
  assert.equal(await code(stageRestore(await sample('autre.sygnx-backup', readFileSync(other)), PASS, 't')), 'base_invalide');
  assert.ok(!existsSync(join(config.dataDir, PENDING)));

  const m = await stageRestore(file, PASS, 'admin.test');
  assert.equal(m.createdBy, 'admin.test');
  assert.ok(existsSync(join(config.dataDir, PENDING, 'restauration.json')));
  // Les données en cours ne bougent pas tant que Sygnx n'a pas redémarré.
  assert.equal((db.prepare("SELECT v FROM settings WHERE k = 'test.marqueur'").get() as { v: string }).v, 'après');

  // Redémarrage simulé : base fermée, restauration appliquée, ancien état conservé à côté.
  db.close();
  applyPendingRestore();
  const back = new DatabaseSync(join(config.dataDir, 'sygnx.db'), { readOnly: true });
  assert.equal((back.prepare("SELECT v FROM settings WHERE k = 'test.marqueur'").get() as { v: string }).v, 'avant');
  back.close();
  const prev = readdirSync(config.dataDir).find(f => f.startsWith('avant-restauration-'));
  assert.ok(prev, 'ancien état conservé');
  assert.ok(existsSync(join(config.dataDir, prev!, 'sygnx.db')) && existsSync(join(config.dataDir, prev!, 'LISEZMOI.txt')));
  assert.ok(!existsSync(join(config.dataDir, PENDING)));
});
