// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import type { Machine } from '../data/mock';
import { BrandIcon } from './ui';
import { KIND } from './meta';


/** Logo officiel du système + pastille du type d'actif. */
export function MachineAvatar({ m, size = 40, badge = true }: { m: Machine; size?: number; badge?: boolean }) {
  const k = KIND[m.kind]; const b = Math.max(16, Math.round(size * 0.44));
  return (
    <div style={{ position: 'relative', width: size, height: size, flex: 'none' }} title={`${m.osLabel} · ${k.label}`}>
      <BrandIcon name={m.os} size={size} title={m.osLabel} />
      {badge && (
        <div style={{ position: 'absolute', right: -4, bottom: -4, width: b, height: b, borderRadius: b * 0.32, display: 'grid', placeItems: 'center', background: k.color, color: '#fff', boxShadow: '0 0 0 2px var(--card)' }}>
          <k.Icon size={b * 0.6} strokeWidth={2.2} />
        </div>
      )}
    </div>
  );
}

export function StatusLabel({ s }: { s: Machine['status'] }) {
  const map = { online: ['good', 'Actif'], warning: ['warn', 'Dégradé'], offline: ['off', 'Déconnecté'] } as const;
  return <span className="row" style={{ gap: 7, fontSize: 12.5, fontWeight: 550 }}><span className={`status-dot ${map[s][0]}`} />{map[s][1]}</span>;
}
