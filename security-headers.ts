// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Source unique des en-têtes de sécurité HTTP de la console.
// Utilisée par vite.config.ts (serveur de dev, `vite preview`, fichier `_headers` généré au build).
// deploy/nginx.conf en reprend les valeurs : toute modification ici doit y être reportée.

/** Content-Security-Policy stricte : tout est servi par la même origine, aucun script ni style en ligne. */
export const CSP_DIRECTIVES: Record<string, string> = {
  'default-src': "'none'",
  'script-src': "'self'",
  // React applique les styles via le CSSOM (element.style), ce qui n'exige pas 'unsafe-inline'.
  'style-src': "'self'",
  // data: uniquement pour les logos SVG embarqués (src/assets/logos.ts).
  'img-src': "'self' data:",
  'font-src': "'self'",
  // Phase 2 : ajouter ici l'origine de l'API et du flux temps réel (wss://…).
  'connect-src': "'self'",
  'manifest-src': "'self'",
  'base-uri': "'none'",
  'form-action': "'self'",
  'object-src': "'none'",
  // Uniquement l'aperçu des modèles d'e-mail (/api/notify/preview/…), servi avec sa propre CSP « sandbox ».
  'frame-src': "'self'",
  'worker-src': "'self'",
  'frame-ancestors': "'none'",
  // Aucun code de l'application n'écrit de HTML brut : on interdit les puits DOM dangereux (innerHTML, eval…).
  'require-trusted-types-for': "'script'",
  'trusted-types': "'none'",
  'upgrade-insecure-requests': '',
};

/** Directives ignorées (avec avertissement) lorsqu'elles sont livrées par une balise <meta>. */
const HEADER_ONLY = new Set(['frame-ancestors', 'report-uri', 'report-to', 'sandbox']);

/** `https: false` retire upgrade-insecure-requests (sinon `vite preview` en HTTP sur localhost casserait le chargement). */
export const cspString = ({ meta = false, https = true } = {}) =>
  Object.entries(CSP_DIRECTIVES)
    .filter(([k]) => !(meta && HEADER_ONLY.has(k)) && (https || k !== 'upgrade-insecure-requests'))
    .map(([k, v]) => (v ? `${k} ${v}` : k))
    .join('; ');

/** En-têtes communs à tous les environnements (y compris le serveur de dev). */
export const BASE_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=(), browsing-topics=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Permitted-Cross-Domain-Policies': 'none',
  'Origin-Agent-Cluster': '?1',
};

/** En-têtes de production. `https` : déploiement réel (ajoute HSTS et upgrade-insecure-requests). */
export const prodHeaders = (https: boolean): Record<string, string> => ({
  ...BASE_HEADERS,
  'Content-Security-Policy': cspString({ https }),
  'Cross-Origin-Embedder-Policy': 'require-corp',
  // HSTS : seulement derrière HTTPS (jamais sur localhost en HTTP).
  ...(https ? { 'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload' } : {}),
});
