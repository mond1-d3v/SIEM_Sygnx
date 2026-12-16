// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Navigation interne : ouvrir un onglet précis des paramètres, même si la page est déjà affichée.
import { writeRaw } from '../security/storage';

export function openSettings(tab: string) {
  writeRaw('vigilo-settings-tab', tab, 'session');
  location.hash = 'settings';
  window.dispatchEvent(new CustomEvent('sygnx:settings-tab', { detail: tab }));
}
