// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Progression de l'assistant de démarrage (persistée, validée à la relecture).
import { persisted, useStore } from '../lib/persisted';
import { isPlainObject } from '../security/storage';

export interface Onb { agent: string | null; idp: string | null; scan: boolean; seen: boolean; token: string }
const isOnb = (v: unknown): v is Onb => isPlainObject(v) && (v.agent === null || typeof v.agent === 'string') && (v.idp === null || (typeof v.idp === 'string' && /^(m365|ad|google|aws)$/.test(v.idp)))
  && typeof v.scan === 'boolean' && typeof v.seen === 'boolean' && typeof v.token === 'string' && /^[0-9a-f]{24}$/.test(v.token);
const tok = () => [...crypto.getRandomValues(new Uint8Array(12))].map(b => b.toString(16).padStart(2, '0')).join('');
export const onboarding = persisted<Onb>('vigilo-onboarding', isOnb, () => ({ agent: null, idp: null, scan: false, seen: false, token: tok() }));
export const useOnboarding = () => useStore(onboarding);
export const onboardingDone = (o: Onb) => [!!o.agent, !!o.idp, o.scan, o.seen].filter(Boolean).length;
// Le jeton d'enrôlement est figé dès le premier chargement (sinon il changerait à chaque visite).
onboarding.set(o => o);

/* ------------------------------------------------------------------ Assistant de première connexion */
export const SETUP_STEPS = ['theme', 'agent', 'idp', 'nvd', 'scan', 'score'] as const;
export type SetupStep = typeof SETUP_STEPS[number];
export interface SetupState { done: boolean; step: number; skipped: SetupStep[] }
const isSetup = (v: unknown): v is SetupState => isPlainObject(v) && typeof v.done === 'boolean'
  && Number.isInteger(v.step) && (v.step as number) >= 0 && (v.step as number) < SETUP_STEPS.length
  && Array.isArray(v.skipped) && v.skipped.length <= SETUP_STEPS.length && v.skipped.every(s => (SETUP_STEPS as readonly unknown[]).includes(s));
/** Tant que `done` est faux, l'assistant s'affiche en plein écran à la connexion. */
export const setup = persisted<SetupState>('vigilo-setup', isSetup, () => ({ done: false, step: 0, skipped: [] }));
export const useSetup = () => useStore(setup);
