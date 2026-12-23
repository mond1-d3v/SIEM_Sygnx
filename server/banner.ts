// Écran de démarrage affiché dans le terminal (ou dans « docker compose up ») : le logo Sygnx en demi-blocs
// (█ ▀ ▄ sur trame ░, généré depuis les images officielles par scripts/banner-art.py), puis les informations de
// première connexion. S'adapte à la largeur du terminal pour ne jamais couper le logo.
import { config, VERSION } from './config.ts';
import { bootstrap } from './auth.ts';
import { WIDE, MEDIUM, NARROW } from './banner-art.ts';

type Ink = (s: string) => string;
/** Colore l'art case par case : b = bleu Sygnx, w = clair, . = trame (codes regroupés par plage de même couleur). */
export function paintArt(a: { text: string[]; color: string[] }, blue: Ink, white: Ink, grain: Ink): string[] {
  return a.text.map((line, r) => {
    let out = '', run = '', cur = '';
    const flush = () => { if (run) out += cur === 'b' ? blue(run) : cur === 'w' ? white(run) : grain(run); run = ''; };
    for (let i = 0; i < line.length; i++) {
      const k = a.color[r][i] ?? '.';
      if (k !== cur) { flush(); cur = k; }
      run += line[i];
    }
    flush();
    return out;
  });
}

// Grande police 7 × 9 à traits doubles : chaque lettre est une grille de 9 lignes de 7 points.
const BIG: Record<string, string[]> = {
  S: ['.#####.', '##...##', '##.....', '##.....', '.#####.', '.....##', '.....##', '##...##', '.#####.'],
  Y: ['##...##', '##...##', '.##.##.', '..###..', '..###..', '..###..', '..###..', '..###..', '..###..'],
  G: ['.#####.', '##...##', '##.....', '##.....', '##..###', '##...##', '##...##', '##...##', '.#####.'],
  N: ['##...##', '###..##', '###..##', '####.##', '##.####', '##..###', '##..###', '##...##', '##...##'],
  X: ['##...##', '##...##', '.##.##.', '..###..', '...#...', '..###..', '.##.##.', '##...##', '##...##'],
};
// Petite police 5 × 7 pour les terminaux étroits.
const SMALL: Record<string, string[]> = {
  S: ['.####', '#....', '#....', '.###.', '....#', '....#', '####.'],
  Y: ['#...#', '#...#', '.#.#.', '..#..', '..#..', '..#..', '..#..'],
  G: ['.####', '#....', '#....', '#.###', '#...#', '#...#', '.####'],
  N: ['#...#', '##..#', '#.#.#', '#..##', '#...#', '#...#', '#...#'],
  X: ['#...#', '#...#', '.#.#.', '..#..', '.#.#.', '#...#', '#...#'],
};
const WORD = 'SYGNX';

type Paint = (s: string, letter: string) => string;
interface Style { on: string; shade: string; off: string; gap: number; shadow: boolean }

/**
 * Compose le mot en matrice de points : un point plein par case allumée et, si demandé, une ombre portée
 * en pointillés décalée d'une ligne et d'une colonne, qui donne du relief au logo.
 */
function render(font: Record<string, string[]>, st: Style, paint: Paint, dim: (s: string) => string): string[] {
  const h = font[WORD[0]].length;
  // Grille du mot entier : lettre propriétaire de chaque case allumée (ou '').
  const grid: string[][] = Array.from({ length: h + 1 }, () => []);
  for (const [i, ch] of [...WORD].entries()) {
    for (let r = 0; r < h; r++) {
      if (i) grid[r].push(...Array<string>(st.gap).fill(''));
      for (const p of font[ch][r]) grid[r].push(p === '#' ? ch : '');
    }
  }
  const w = Math.max(...grid.map(r => r.length)) + 1;
  const lines: string[] = [];
  for (let r = 0; r < (st.shadow ? h + 1 : h); r++) {
    let line = '';
    for (let c = 0; c < w; c++) {
      const ch = grid[r]?.[c] ?? '';
      if (ch) line += paint(st.on, ch);
      else if (st.shadow && r > 0 && c > 0 && grid[r - 1]?.[c - 1]) line += dim(st.shade);
      else line += st.off;
    }
    lines.push(line.replace(/\s+$/, ''));
  }
  return lines;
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

  const white = (s: string) => (color ? `\x1b[1;97m${s}\x1b[0m` : s);
  const shade = (s: string) => (color ? `\x1b[38;5;25m${s}\x1b[0m` : s);
  const grain = (s: string) => (color ? `\x1b[38;5;236m${s}\x1b[0m` : s); // trame ░ discrète (gris très sombre)
  // Couleurs du logotype : « SYGN » en clair, « X » en bleu Sygnx.
  const paint: Paint = (s, letter) => (letter === 'X' ? blue(s) : white(s));
  // Selon la largeur : logo en demi-blocs (symbole à côté du nom, puis au-dessus en deux tailles), puis matrice
  // de points, puis le nom sur une ligne.
  const fits = (a: { text: string[] }) => room >= a.text[0].length + 2;
  const art = fits(WIDE) ? paintArt(WIDE, blue, white, grain)
    : fits(MEDIUM) ? paintArt(MEDIUM, blue, white, grain)
    : fits(NARROW) ? paintArt(NARROW, blue, white, grain)
    : room >= 46 ? render(BIG, { on: '●', shade: '·', off: ' ', gap: 2, shadow: true }, paint, shade)
    : room >= 29 ? render(SMALL, { on: '●', shade: '·', off: ' ', gap: 1, shadow: false }, paint, shade)
    : [`${white('S · Y · G · N ·')} ${blue('X')}`];
  // Largeur visible (sans les codes couleur) pour dimensionner le cadre.
  const visible = (l: string) => l.split('\x1b').map((part, i) => (i ? part.slice(part.indexOf('m') + 1) : part)).join('').length;

  const width = Math.min(Math.max(...art.map(l => visible(l) + 2), 40), Math.max(room, 20));
  const rule = dim('─'.repeat(width));
  const wrap = (label: string, value: string) => {
    const head = `  ${label.padEnd(19)}`;
    if (head.length + value.length <= width) return [head + bold(value)];
    return [`  ${label}`, `    ${bold(value)}`];
  };
  const lines: string[] = ['', ...art.map(l => (l.trim() ? '  ' + l : '')), '', `  ${dim(`Security Operations · v${VERSION}`)}`, rule];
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
