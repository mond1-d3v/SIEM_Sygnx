// Restauration en ligne de commande (installation neuve, console inaccessible) :
//   node server/restore-cli.ts chemin/vers/fichier.sygnx-backup
//   Docker : docker compose run --rm -v "$PWD/f.sygnx-backup:/tmp/f:ro" sygnx node server/restore-cli.ts /tmp/f
// Phrase de passe : demandée au clavier (masquée), ou variable SYGNX_RESTORE_PASSPHRASE. Les données en cours ne
// sont pas touchées : la restauration s'applique au prochain démarrage de Sygnx, l'état précédent est conservé.
import { existsSync } from 'node:fs';
import { stageRestore } from './restore-stage.ts';
import { BackupError } from './backup-format.ts';

const MESSAGES: Record<string, string> = {
  phrase_ou_fichier_invalide: 'Phrase de passe incorrecte, ou fichier modifié ou incomplet.',
  sauvegarde_invalide: 'Ce fichier n\'est pas une sauvegarde Sygnx valide.',
  base_invalide: 'La base contenue dans la sauvegarde est endommagée.',
  version_plus_recente: 'Cette sauvegarde vient d\'une version plus récente de Sygnx : mettez Sygnx à jour d\'abord.',
  cle_maitresse_differente: 'SYGNX_MASTER_KEY est définie ici et diffère de la clé de la sauvegarde : mettez la même clé, ou retirez la variable.',
  phrase_trop_courte: 'Phrase de passe trop courte (12 caractères au moins).',
  sauvegarde_trop_volumineuse: 'Sauvegarde trop volumineuse.',
};

function ask(prompt: string): Promise<string> {
  return new Promise(resolve => {
    const input = process.stdin;
    process.stdout.write(prompt);
    let value = '';
    if (input.isTTY) input.setRawMode(true);
    input.resume(); input.setEncoding('utf8');
    const on = (ch: string) => {
      for (const c of ch) {
        if (c === '\r' || c === '\n') { input.off('data', on); if (input.isTTY) input.setRawMode(false); input.pause(); process.stdout.write('\n'); resolve(value); return; }
        if (c === '\u0003') { process.stdout.write('\n'); process.exit(130); }
        if (c === '\u007f' || c === '\b') value = value.slice(0, -1); else value += c;
      }
    };
    input.on('data', on);
  });
}

const file = process.argv[2];
if (!file || !existsSync(file)) { console.error('Usage : node server/restore-cli.ts <fichier .sygnx-backup>'); process.exit(2); }
const pass = process.env.SYGNX_RESTORE_PASSPHRASE ?? await ask('Phrase de passe de la sauvegarde : ');
try {
  const m = await stageRestore(file, pass, 'ligne de commande');
  console.log(`Sauvegarde du ${m.createdAt} (Sygnx v${m.version}, par ${m.createdBy}) vérifiée et prête.`);
  console.log('Redémarrez Sygnx pour l\'appliquer (Docker : docker compose restart sygnx). Les données actuelles seront conservées à côté.');
} catch (e) {
  console.error(e instanceof BackupError ? (MESSAGES[e.code] ?? e.code) : e);
  process.exit(1);
}
