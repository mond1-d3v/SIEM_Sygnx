// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import './styles.css';
import App from './App';
import { consoleSignature } from './lib/credits';
import { applyTheme } from './theme';
import { installInsecureFallbacks } from './lib/insecure';

installInsecureFallbacks();

// Anti-clickjacking, en complément de l'en-tête CSP `frame-ancestors 'none'` posé par le serveur :
// si la console est chargée dans un cadre (iframe), on refuse de l'afficher.
let framed = true;
try { framed = window.self !== window.top; } catch { /* accès refusé = cadre d'une autre origine */ }

const root = document.getElementById('root')!;
if (framed) {
  root.textContent = 'Pour votre sécurité, Sygnx ne peut pas être affiché dans un cadre.';
} else {
  applyTheme(); // clair par défaut, sinon le choix mémorisé (clair, sombre ou système)

  consoleSignature();
  createRoot(root).render(<StrictMode><App /></StrictMode>);
}
