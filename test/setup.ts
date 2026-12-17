// Prépare un dossier de données jetable avant le chargement des modules serveur (db.ts ouvre la base à l'import).
// Chaque fichier de test tourne dans son propre processus (node --test) : chacun a sa base vierge.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after } from 'node:test';

const dir = mkdtempSync(join(tmpdir(), 'sygnx-test-'));
process.env.SYGNX_DATA = dir;
after(() => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* Windows : base encore ouverte */ } });
