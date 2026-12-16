// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Version du produit, injectée à la compilation depuis package.json (voir vite.config.ts).
// Numérotation : vX.Y.Z — Z = mise à jour mineure, Y = mise à jour majeure, X = refonte complète.
declare const __SYGNX_VERSION__: string;
export const VERSION: string = __SYGNX_VERSION__;

export type ReleaseKind = 'mineure' | 'majeure' | 'refonte';
const parse = (v: string) => (/^v?(\d+)\.(\d+)\.(\d+)/.exec(v.trim()) ?? []).slice(1, 4).map(Number);
/** Compare deux versions : > 0 si a est plus récente que b. */
export function cmpVersion(a: string, b: string) { const x = parse(a), y = parse(b); for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0); return 0; }
export function releaseKind(from: string, to: string): ReleaseKind { const x = parse(from), y = parse(to); return y[0] !== x[0] ? 'refonte' : y[1] !== x[1] ? 'majeure' : 'mineure'; }
