// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { readRaw, writeRaw } from './security/storage';

/** Thème réellement affiché. */
export type Theme = 'light' | 'dark';
/** Choix de l'utilisateur : clair, sombre, ou celui du système d'exploitation. Clair par défaut. */
export type ThemePref = Theme | 'system';

const mq = matchMedia('(prefers-color-scheme: dark)');
const notify = () => window.dispatchEvent(new Event('vigilo-theme'));
const resolve = (p: ThemePref): Theme => (p === 'system' ? (mq.matches ? 'dark' : 'light') : p);

export function getTheme(): Theme { return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'; }
/** Seules trois valeurs sont acceptées : une valeur modifiée à la main dans le stockage est ignorée. */
export function getThemePref(): ThemePref { const s = readRaw('vigilo-theme'); return s === 'dark' || s === 'light' || s === 'system' ? s : 'light'; }
export function applyTheme() { document.documentElement.dataset.theme = resolve(getThemePref()); }
export function setTheme(t: ThemePref) {
  writeRaw('vigilo-theme', t);
  applyTheme();
  notify();
}
// En mode « système », le thème suit le changement clair / sombre de l'OS sans recharger la page.
mq.addEventListener('change', () => { if (getThemePref() === 'system') { applyTheme(); notify(); } });
export const THEME_LABEL: Record<ThemePref, string> = { light: 'Clair', dark: 'Sombre', system: 'Système' };
