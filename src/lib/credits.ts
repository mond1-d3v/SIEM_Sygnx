// Crédits et mentions de propriété affichés dans l'application (connexion, menu, page Confiance, console du navigateur).
export const CREDITS = {
  product: 'Sygnx',
  author: 'Mondi XHARDA',
  handle: 'mond1-d3v',
  year: 2026,
  repo: 'https://github.com/mond1-d3v/SIEM_Sygnx',
  license: 'Licence FSL-1.1-ALv2 (Apache 2.0 au bout de 2 ans)',
} as const;
export const copyright = `© ${CREDITS.year} ${CREDITS.author} (${CREDITS.handle})`;

/** Signature visible dans la console des outils de développement. */
export function consoleSignature() {
  console.info(`%c${CREDITS.product}%c conçu et développé par ${CREDITS.author} (${CREDITS.handle}) — ${CREDITS.license}. ${CREDITS.repo}`,
    'font-weight:800;color:#2563EB;font-size:14px', 'color:inherit');
}
