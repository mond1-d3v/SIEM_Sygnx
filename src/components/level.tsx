// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { lvlColor } from './meta';

/** Niveau de règle de détection (0-15), code couleur par gravité. */
export function Level({ l }: { l: number }) {
  const c = lvlColor(l);
  return <span className="lvl" title={`Niveau ${l}`} style={{ background: `color-mix(in srgb, ${c} 16%, transparent)`, color: l >= 7 && l < 12 ? 'var(--warn-ink)' : l >= 12 && l < 15 ? 'var(--serious-ink)' : l >= 15 ? 'var(--crit-ink)' : 'var(--info-ink)' }}>{l}</span>;
}
