// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Accès au stockage du navigateur sans jamais faire planter l'application.
// Le contenu de localStorage / sessionStorage est contrôlable par l'utilisateur (ou par une extension) :
// il est traité comme une entrée non fiable, analysé sans exception et validé avant usage.
// Règle : aucun secret (mot de passe, jeton, code MFA) ne doit être écrit ici.
//
// Mode démo : les données « locales » sont redirigées vers sessionStorage sous le préfixe « demo: ».
// Elles restent dans l'onglet, ne touchent jamais aux données réelles et disparaissent en quittant la démo.

type Store = 'local' | 'session';
const st = (s: Store): Storage | null => { try { return s === 'local' ? window.localStorage : window.sessionStorage; } catch { return null; } };

export const DEMO_FLAG = 'vigilo-demo';
/** Préférences d'affichage : partagées entre la démo et l'espace réel. */
const PREFS = new Set(['vigilo-theme', 'vigilo-collapsed', 'vigilo-nav-closed']);
// L'espace (réel ou démo) est figé au chargement de la page : entrer ou sortir de la démo recharge la page.
// Ainsi, une écriture asynchrone qui se termine pendant le basculement ne peut jamais atterrir dans l'autre espace.
const DEMO_AT_LOAD = (() => { try { return window.sessionStorage.getItem(DEMO_FLAG) === '1'; } catch { return false; } })();
export const isDemo = () => DEMO_AT_LOAD;
const route = (key: string, s: Store): [Storage | null, string] =>
  s === 'local' && !PREFS.has(key) && DEMO_AT_LOAD ? [st('session'), 'demo:' + key] : [st(s), key];

export function readRaw(key: string, s: Store = 'local'): string | null {
  const [store, k] = route(key, s);
  try { return store?.getItem(k) ?? null; } catch { return null; }
}
export function writeRaw(key: string, value: string, s: Store = 'local') {
  const [store, k] = route(key, s);
  try { store?.setItem(k, value); } catch { /* quota dépassé ou stockage désactivé : on ignore */ }
}
export function remove(key: string, s: Store = 'local') {
  const [store, k] = route(key, s);
  try { store?.removeItem(k); } catch { /* ignore */ }
}

/** Lit une valeur JSON et la valide ; renvoie `fallback` si elle est absente, illisible ou invalide. */
export function readJson<T>(key: string, isValid: (v: unknown) => v is T, fallback: T, s: Store = 'local'): T {
  const raw = readRaw(key, s);
  if (raw === null || raw.length > 4_500_000) return fallback;
  try { const v: unknown = JSON.parse(raw); return isValid(v) ? v : fallback; } catch { return fallback; }
}
export function writeJson(key: string, value: unknown, s: Store = 'local') { writeRaw(key, JSON.stringify(value), s); }

export const isStringArray = (v: unknown): v is string[] => Array.isArray(v) && v.length < 1000 && v.every(x => typeof x === 'string' && x.length < 400);
export const isPlainObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;

/**
 * Déconnexion : efface tout ce qui est propre à la session (sessionStorage), y compris les données de démo.
 * Les données de l'organisation (inventaire, journal, correctifs, paramètres…) restent dans localStorage :
 * en phase 2 elles seront sur le serveur.
 */
export function purgeAppStorage() {
  const store = st('session'); if (!store) return;
  try { Object.keys(store).filter(k => k.startsWith('vigilo-') || k.startsWith('demo:')).forEach(k => store.removeItem(k)); } catch { /* ignore */ }
}
