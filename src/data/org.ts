// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Identité de l'organisation (en-tête des documents officiels) et référentiels de conformité suivis.
// Espace réel : conservés par le serveur (/api/kv, réservé aux administrateurs, tracé). Démo : valeurs fictives locales.
import { useSyncExternalStore } from 'react';
import { api } from './api';
import { DEMO, org } from './mock';
import { readJson, writeJson, isPlainObject } from '../security/storage';
import type { Fw } from './compliance';

export const CLASSIFICATIONS = ['Diffusion restreinte', 'Confidentiel', 'Interne', 'Public'] as const;
export type Classification = typeof CLASSIFICATIONS[number];
export interface OrgProfile {
  legalName: string; address: string; siret: string; sector: string;
  contactName: string; contactTitle: string; contactEmail: string; contactPhone: string;
  classification: Classification;
}
const KEYS: (keyof OrgProfile)[] = ['legalName', 'address', 'siret', 'sector', 'contactName', 'contactTitle', 'contactEmail', 'contactPhone', 'classification'];
const isProfile = (v: unknown): v is OrgProfile => isPlainObject(v) && KEYS.every(k => typeof v[k] === 'string' && (v[k] as string).length <= 300) && (CLASSIFICATIONS as readonly string[]).includes(v.classification as string);
const FWS: Fw[] = ['nis2', 'anssi', 'iso', 'dora'];
const isFws = (v: unknown): v is Fw[] => Array.isArray(v) && v.length <= 10 && v.every(x => (FWS as string[]).includes(x as string));

const DEMO_PROFILE: OrgProfile = {
  legalName: 'Groupe Horizon SAS', address: '12 quai Saint-Antoine, 69002 Lyon', siret: '000 000 000 00000 (fictif)', sector: 'Industrie manufacturière',
  contactName: 'Camille Martin', contactTitle: 'Responsable de la sécurité des systèmes d\'information (RSSI)', contactEmail: 'rssi@groupe-horizon.example', contactPhone: '04 00 00 00 00',
  classification: 'Diffusion restreinte',
};
const EMPTY_PROFILE: OrgProfile = { legalName: '', address: '', siret: '', sector: '', contactName: '', contactTitle: '', contactEmail: '', contactPhone: '', classification: 'Diffusion restreinte' };

/** Document de l'organisation : `undefined` tant qu'il n'est pas chargé (pour ne pas afficher un état vide trompeur). */
function kv<T>(key: string, isValid: (v: unknown) => v is T, demo: T, real: () => T) {
  let value: T | undefined = DEMO ? readJson(`vigilo-${key}`, isValid, demo) : undefined;
  let loading = false;
  const listeners = new Set<() => void>();
  const emit = () => listeners.forEach(l => l());
  const load = () => {
    if (DEMO || loading) return;
    loading = true;
    void api<{ value: unknown }>(`/api/kv/${key}`).then(r => { value = isValid(r.value) ? r.value : real(); emit(); }, () => { value ??= real(); emit(); }).finally(() => { loading = false; });
  };
  return {
    get: () => value,
    subscribe: (l: () => void) => { if (value === undefined && !listeners.size) load(); listeners.add(l); return () => { listeners.delete(l); }; },
    /** Enregistre (serveur dans l'espace réel ; l'écriture est réservée aux administrateurs et tracée). */
    async set(next: T): Promise<void> {
      if (DEMO) { writeJson(`vigilo-${key}`, next); value = next; emit(); return; }
      await api(`/api/kv/${key}`, { body: { value: next } });
      value = next; emit();
    },
    reload: load,
  };
}

export const orgProfileStore = kv<OrgProfile>('org.profile', isProfile, DEMO_PROFILE, () => ({ ...EMPTY_PROFILE, legalName: org.name === 'Mon organisation' ? '' : org.name }));
export const frameworksStore = kv<Fw[]>('compliance.frameworks', isFws, FWS, () => []);
export const useOrgProfile = () => useSyncExternalStore(orgProfileStore.subscribe, orgProfileStore.get);
export const useFrameworks = () => useSyncExternalStore(frameworksStore.subscribe, frameworksStore.get);

/** Profil à utiliser maintenant (génération d'un document) : valeur chargée, sinon nom connu de l'organisation. */
export function profileNow(): OrgProfile {
  const p = orgProfileStore.get();
  if (p) return { ...p, legalName: p.legalName || org.name };
  orgProfileStore.reload();
  return { ...EMPTY_PROFILE, legalName: org.name };
}
