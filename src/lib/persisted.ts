// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Petit magasin d'état partagé, persistant dans localStorage et synchronisé entre onglets.
// Toute valeur relue est validée (le stockage est une entrée non fiable).
import { useSyncExternalStore } from 'react';
import { readJson, writeJson, isDemo } from '../security/storage';
import { api } from '../data/api';

export interface Persisted<T> {
  get: () => T;
  set: (next: T | ((prev: T) => T)) => void;
  subscribe: (l: () => void) => () => void;
  /** Recharge depuis le stockage (changement fait dans un autre onglet). */
  reload: () => void;
}

export function persisted<T>(key: string, isValid: (v: unknown) => v is T, initial: () => T): Persisted<T> {
  let value = readJson(key, isValid, initial());
  const listeners = new Set<() => void>();
  const emit = () => listeners.forEach(l => l());
  const store: Persisted<T> = {
    get: () => value,
    set: next => {
      value = typeof next === 'function' ? (next as (p: T) => T)(value) : next;
      writeJson(key, value);
      emit();
    },
    subscribe: l => { listeners.add(l); return () => { listeners.delete(l); }; },
    reload: () => { value = readJson(key, isValid, initial()); emit(); },
  };
  window.addEventListener('storage', e => { if (e.key === key) store.reload(); });
  return store;
}

export function useStore<T>(s: Persisted<T>): T {
  return useSyncExternalStore(s.subscribe, s.get, s.get);
}

/**
 * Document partagé par l'équipe : dans l'espace réel, conservé par le serveur (/api/kv) au lieu du navigateur.
 * Même interface que `persisted` ; dans la démo, reste dans le stockage local. Toute valeur reçue est validée.
 */
export function shared<T>(key: string, isValid: (v: unknown) => v is T, initial: () => T): Persisted<T> {
  if (isDemo()) return persisted(`demo-shared:${key}`, isValid, initial);
  let value = initial(), loaded = false, timer: ReturnType<typeof setTimeout> | undefined;
  const listeners = new Set<() => void>();
  const emit = () => listeners.forEach(l => l());
  const load = () => {
    void api<{ value: unknown }>(`/api/kv/${key}`).then(r => {
      loaded = true;
      if (r.value !== null && isValid(r.value)) { value = r.value; emit(); }
    }, () => undefined);
  };
  const save = () => {
    void api(`/api/kv/${key}`, { body: { value } }).catch((e: unknown) => window.dispatchEvent(new CustomEvent('sygnx:kv-error', { detail: e })));
  };
  const store: Persisted<T> = {
    get: () => value,
    set: next => {
      value = typeof next === 'function' ? (next as (p: T) => T)(value) : next;
      emit();
      clearTimeout(timer); timer = setTimeout(save, 300);
    },
    subscribe: l => { if (!loaded && !listeners.size) load(); listeners.add(l); return () => { listeners.delete(l); }; },
    reload: load,
  };
  window.addEventListener('focus', () => { if (listeners.size) load(); });
  return store;
}
