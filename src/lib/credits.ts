// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Voir LICENSE et AUTHENTICITY.md.
// Crédits et mentions de propriété affichés dans l'application (connexion, menu, page Confiance, console du navigateur).
export const CREDITS = {
  product: 'Sygnx',
  author: 'Mondi XHARDA',
  handle: 'mond1-d3v',
  year: 2026,
  repo: 'https://github.com/mond1-d3v/SIEM_Sygnx',
  license: 'Logiciel propriétaire — tous droits réservés',
} as const;
export const copyright = `© ${CREDITS.year} ${CREDITS.author} (${CREDITS.handle})`;

/** Signature visible dans la console des outils de développement. */
export function consoleSignature() {
  console.info(`%c${CREDITS.product}%c conçu et développé par ${CREDITS.author} (${CREDITS.handle}) — ${CREDITS.license}. ${CREDITS.repo}`,
    'font-weight:800;color:#2563EB;font-size:14px', 'color:inherit');
}
