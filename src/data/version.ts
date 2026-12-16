// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Version publiée de Sygnx (vérifiée par le serveur) : partagée par le bandeau et la page Services & mises à jour.
import { useCallback, useEffect, useState } from 'react';
import { api } from './api';
import { DEMO } from './mock';
import type { ReleaseKind } from '../lib/version';

export interface VersionInfo {
  current: string; latest: { version: string; name: string; date: string; notes: string; url: string } | null;
  updateAvailable: boolean; kind: ReleaseKind | null; checkedAt: number | null; error: string | null; docker: boolean; source: string;
}
export const KIND_LABEL: Record<ReleaseKind, string> = { mineure: 'mineure', majeure: 'majeure', refonte: 'refonte complète' };

let cache: VersionInfo | null = null;
const subs = new Set<(v: VersionInfo) => void>();
const publish = (v: VersionInfo) => { cache = v; subs.forEach(f => f(v)); };

/** Démo : jamais d'appel au serveur (aucune information de version réelle). */
export function useVersionInfo() {
  const [v, setV] = useState<VersionInfo | null>(cache);
  useEffect(() => {
    if (DEMO) return;
    subs.add(setV);
    if (!cache) void api<VersionInfo>('/api/version').then(publish, () => undefined);
    const t = setInterval(() => void api<VersionInfo>('/api/version').then(publish, () => undefined), 30 * 60_000);
    return () => { subs.delete(setV); clearInterval(t); };
  }, []);
  const recheck = useCallback(() => api<VersionInfo>('/api/version/check', { method: 'POST', body: {} }).then(publish), []);
  return [v, recheck] as const;
}
