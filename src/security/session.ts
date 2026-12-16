// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Session de la maquette (phase 1).
// Aucun secret n'est stocké : seulement un identifiant aléatoire et des horodatages, dans sessionStorage
// (propre à l'onglet, effacé à sa fermeture). L'expiration suit les réglages « Sécurité & accès » :
// inactivité (idle, en minutes) et durée maximale (maxSess, en heures).
//
// En phase 2, la session réelle sera un cookie HttpOnly + Secure + SameSite=Strict posé par le serveur,
// invisible pour JavaScript ; ce module ne servira plus qu'à l'affichage (minuteur, déconnexion).
import { isPlainObject, readJson, remove, writeJson, purgeAppStorage } from './storage';
import { record } from '../activity/journal';

const KEY = 'vigilo-session';
const SETTINGS = 'vigilo-settings';
const CHANNEL = 'vigilo-auth';

export type Session = { id: string; user: string; createdAt: number; lastActivity: number };

const isSession = (v: unknown): v is Session =>
  isPlainObject(v) && typeof v.id === 'string' && /^[0-9a-f-]{36}$/.test(v.id) && typeof v.user === 'string' && v.user.length <= 64
  && typeof v.createdAt === 'number' && typeof v.lastActivity === 'number';

const clamp = (v: unknown, min: number, max: number, def: number) => (typeof v === 'number' && Number.isFinite(v) ? Math.min(max, Math.max(min, v)) : def);

/** Limites lues dans les paramètres, bornées aux mêmes valeurs que le formulaire (5-240 min, 1-24 h). */
export function sessionLimits() {
  const s = readJson(SETTINGS, isPlainObject, {});
  return { idleMs: clamp(s.idle, 5, 240, 30) * 60_000, maxMs: clamp(s.maxSess, 1, 24, 12) * 3_600_000 };
}

export function getSession(now = Date.now()): Session | null {
  const s = readJson<Session | null>(KEY, (v): v is Session | null => isSession(v), null, 'session');
  if (!s) return null;
  const { idleMs, maxMs } = sessionLimits();
  if (s.createdAt > now + 60_000 || now - s.lastActivity > idleMs || now - s.createdAt > maxMs) {
    endSession('expired'); // d'abord : record() relit la session, qui doit déjà être fermée
    record({ category: 'auth', action: now - s.createdAt > maxMs ? 'Session expirée (durée maximale atteinte)' : 'Session expirée (inactivité)', result: 'info', login: s.user });
    return null;
  }
  return s;
}

/** UUID v4 cryptographique ; `randomUUID` n'existe qu'en contexte sécurisé (HTTPS ou localhost). */
function uuid(): string {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map(x => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function startSession(user: string): Session {
  // Nouvel identifiant à chaque connexion (protection contre la fixation de session).
  const now = Date.now();
  const s: Session = { id: uuid(),user: user.slice(0, 64), createdAt: now, lastActivity: now };
  writeJson(KEY, s, 'session');
  return s;
}

/** Met à jour l'horodatage d'activité (appelé au plus toutes les quelques secondes). */
export function touchSession() {
  const s = getSession(); if (s) writeJson(KEY, { ...s, lastActivity: Date.now() }, 'session');
}

let bc: BroadcastChannel | null = null;
const channel = () => { try { return (bc ??= new BroadcastChannel(CHANNEL)); } catch { return null; } };

export type EndReason = 'logout' | 'expired';
/** Termine la session, purge les données de l'application et prévient les autres onglets. */
export function endSession(reason: EndReason, broadcast = true) {
  remove(KEY, 'session');
  purgeAppStorage();
  if (broadcast) channel()?.postMessage({ type: 'logout', reason });
}

/** Déconnexion depuis un autre onglet : chaque onglet ferme sa propre session. */
export function onRemoteLogout(cb: (reason: EndReason) => void) {
  const c = channel(); if (!c) return () => {};
  const h = (e: MessageEvent) => {
    const d: unknown = e.data;
    if (isPlainObject(d) && d.type === 'logout') { endSession(d.reason === 'expired' ? 'expired' : 'logout', false); cb(d.reason === 'expired' ? 'expired' : 'logout'); }
  };
  c.addEventListener('message', h);
  return () => c.removeEventListener('message', h);
}
