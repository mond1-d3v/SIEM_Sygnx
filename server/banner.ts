// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Écran de démarrage affiché dans le terminal (ou dans « docker compose up ») : nom du produit en matrice de points,
// puis les informations de première connexion. S'adapte à la largeur du terminal pour ne jamais couper le nom.
import { config, VERSION } from './config.ts';
import { bootstrap } from './auth.ts';

// Police matricielle 5 × 7 : chaque lettre est une grille de 7 lignes de 5 points.
const FONT: Record<string, string[]> = {
  S: ['.####', '#....', '#....', '.###.', '....#', '....#', '####.'],
  Y: ['#...#', '#...#', '.#.#.', '..#..', '..#..', '..#..', '..#..'],
  G: ['.####', '#....', '#....', '#.###', '#...#', '#...#', '.####'],
  N: ['#...#', '##..#', '#.#.#', '#..##', '#...#', '#...#', '#...#'],
  X: ['#...#', '#...#', '.#.#.', '..#..', '.#.#.', '#...#', '#...#'],
};
const WORD = 'SYGNX';

/** Rend le mot avec une cellule de `cell` caractères par point ; renvoie les lignes et leur largeur. */
function render(on: string, off: string, gap: string): string[] {
  return Array.from({ length: 7 }, (_, row) => [...WORD].map(ch => [...FONT[ch][row]].map(p => (p === '#' ? on : off)).join('')).join(gap).replace(/\s+$/, ''));
}

/** Largeur disponible : terminal réel, sinon COLUMNS, sinon prudence (journaux Docker préfixés par le nom du service). */
function columns(): number {
  const tty = process.stdout.isTTY ? process.stdout.columns : 0;
  const env = Number(process.env.COLUMNS);
  return tty || (Number.isFinite(env) && env > 0 ? env : 0);
}

export function banner(info: { urls: string[]; envAdmin: boolean; setupCode: string | null; accountExists: boolean; https: boolean }) {
  if (process.env.SYGNX_BANNER === '0') return;
  const cols = columns();
  // Docker ajoute « sygnx-1  | » (≈ 12 caractères) devant chaque ligne quand la largeur n'est pas connue.
  const room = cols ? cols - 2 : 66;
  const color = process.stdout.isTTY || process.env.SYGNX_BANNER_COLOR === '1';
  const blue = (s: string) => (color ? `\x1b[38;5;33m${s}\x1b[0m` : s);
  const dim = (s: string) => (color ? `\x1b[2m${s}\x1b[0m` : s);
  const bold = (s: string) => (color ? `\x1b[1m${s}\x1b[0m` : s);
  const warn = (s: string) => (color ? `\x1b[33m${s}\x1b[0m` : s);

  // Trois tailles : points espacés (58 colonnes), points serrés (33), puis le nom en une ligne.
  const art = room >= 62 ? render('● ', '  ', '  ') : room >= 36 ? render('●', ' ', '  ') : room >= 29 ? render('█', ' ', ' ') : ['S · Y · G · N · X'];

  const width = Math.min(Math.max(...art.map(l => l.length + 2), 40), Math.max(room, 20));
  const rule = dim('─'.repeat(width));
  const wrap = (label: string, value: string) => {
    const head = `  ${label.padEnd(16)}`;
    if (head.length + value.length <= width) return [head + bold(value)];
    return [`  ${label}`, `    ${bold(value)}`];
  };
  const lines: string[] = ['', ...art.map(l => blue('  ' + l)), '', `  ${dim(`Security Operations · v${VERSION}`)}`, rule];
  for (const u of info.urls) lines.push(...wrap('Console', u));
  if (info.accountExists) lines.push(...wrap('Compte admin', 'déjà activé'));
  else if (info.envAdmin && config.admin) {
    lines.push(...wrap('Identifiant', config.admin.login), ...wrap('Mot de passe', bootstrap.generated ? bootstrap.password : 'celui de SYGNX_ADMIN_PASSWORD (.env)'));
    lines.push(dim('  À la première connexion : nouveau mot de passe'), dim('  et double authentification (TOTP) obligatoires.'));
  } else if (info.setupCode) {
    lines.push(...wrap('Code d\'activation', info.setupCode), dim('  Console › « J\'ai un code d\'activation » (24 h).'));
  }
  const e = process.env;
  const syslog = e.SYGNX_SYSLOG_HINT || [e.SYGNX_SYSLOG_UDP && `UDP ${e.SYGNX_SYSLOG_UDP}`, e.SYGNX_SYSLOG_TCP && `TCP ${e.SYGNX_SYSLOG_TCP}`, e.SYGNX_SYSLOG_TLS && `TLS ${e.SYGNX_SYSLOG_TLS}`].filter(Boolean).join(' · ') || 'à activer (Sources de journaux)';
  if (info.envAdmin && bootstrap.generated) lines.push(dim('  Mot de passe aléatoire à usage unique, généré pour ce serveur.'));
  if (info.envAdmin && bootstrap.rejected) lines.push(warn(`  ⚠ SYGNX_ADMIN_PASSWORD refusé (${bootstrap.rejected}) : remplacé.`));
  if (!info.https && !config.publicUrl.startsWith('https://') && config.host !== '127.0.0.1')
    lines.push(warn('  ⚠ Console en HTTP : activez le HTTPS (profil « https » ou'), warn('    Paramètres › Domaine & HTTPS) avant un usage en réseau.'));
  lines.push(...wrap('Syslog', syslog), ...wrap('Données', config.dataDir), rule, '');
  console.log(lines.join('\n'));
}
