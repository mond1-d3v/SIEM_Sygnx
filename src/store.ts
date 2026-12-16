// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { createContext, useContext } from 'react';
export const RANGES = [
  { id: '15m', label: '15 dernières minutes' }, { id: '1h', label: 'Dernière heure' }, { id: '24h', label: '24 dernières heures' },
  { id: '7d', label: '7 derniers jours' }, { id: '30d', label: '30 derniers jours' },
] as const;
export type RangeId = typeof RANGES[number]['id'];
export const RangeCtx = createContext<{ range: RangeId; setRange: (r: RangeId) => void }>({ range: '24h', setRange: () => {} });
export const useRange = () => useContext(RangeCtx);
export const go = (h: string) => () => { location.hash = h; };
