// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// État de la clé API NVD (jamais la clé elle-même : le serveur ne renvoie que ses 4 derniers caractères).
import { useEffect, useState } from 'react';
import { api } from './api';
import { DEMO } from './mock';

export interface NvdState { set: boolean; source: 'env' | 'console' | null; hint: string }
export const NVD_SIGNUP = 'https://nvd.nist.gov/developers/request-an-api-key';

export function useNvdKey() {
  const [st, setSt] = useState<NvdState | null>(DEMO ? { set: false, source: null, hint: '' } : null);
  useEffect(() => { if (!DEMO) void api<NvdState>('/api/vulns/nvd-key').then(setSt, () => setSt({ set: false, source: null, hint: '' })); }, []);
  return [st, setSt] as const;
}
