// Rôles et droits. Les rôles sont définis une seule fois (server/roles.ts) et appliqués par le serveur sur chaque
// appel d'API ; l'interface en déduit la navigation (pages visibles) et l'aperçu « voir en tant que ».
import { ROLES, ROLE_IDS, type RoleId } from '../../server/roles.ts';
import { remoteState } from './remote';
import { readRaw, writeRaw, remove, isDemo } from '../security/storage';

export { ROLES, ROLE_IDS, type RoleId };

/** Compte connecté : visiteur en démo, sinon l'identifiant de la session ouverte sur le serveur. */
export const currentLogin = () => (isDemo() ? 'visiteur-demo' : remoteState().me?.login ?? '');

/** Capacités affichées dans la matrice des rôles : ce que chaque rôle peut voir et faire, tel que le serveur l'applique. */
export interface Cap { id: string; label: string; desc: string; roles: readonly RoleId[] }
export const CAPS: Cap[] = [
  { id: 'read', label: 'Consulter la supervision', desc: 'Vue d\'ensemble, alertes, journaux, machines, vulnérabilités, rapports', roles: ROLE_IDS },
  { id: 'incidents', label: 'Traiter les incidents', desc: 'Statut, commentaires, déclaration NIS2, revérification', roles: ['admin', 'security', 'infra', 'operator'] },
  { id: 'security', label: 'Piloter la détection et la réponse', desc: 'Règles, Sigma, blocages, exposition externe, scans web et images', roles: ['admin', 'security'] },
  { id: 'agents', label: 'Gérer les agents et les sources', desc: 'Inscription et révocation, actions à distance (actualiser, mises à jour), sources de journaux, catalogue, API surveillées', roles: ['admin', 'infra'] },
  { id: 'audit', label: 'Voir l\'activité de tous', desc: 'Journal d\'audit complet et revue des accès', roles: ['admin', 'security', 'auditor'] },
  { id: 'admin', label: 'Administrer la plateforme', desc: 'Comptes, réglages, connecteurs, clés API, sauvegardes, HTTPS', roles: ['admin'] },
];

/** Pages réservées à une capacité : les autres sont visibles par tous les rôles (en lecture). Les Paramètres restent
 * ouverts à tous pour « Mon profil » ; leurs autres onglets sont réservés aux administrateurs (Settings.tsx). */
export const ROUTE_PERM: Record<string, string> = {
  msp: 'admin', connectors: 'admin', services: 'admin',
  sources: 'agents', catalog: 'agents', pentest: 'security',
};
export const can = (r: RoleId, cap: string | undefined) => !cap || CAPS.find(c => c.id === cap)?.roles.includes(r) === true;

// ---------------------------------------------------------------- Aperçu « voir en tant que » (session uniquement)
const PREVIEW_KEY = 'vigilo-role-preview';
const isRoleId = (v: string | null): v is RoleId => !!v && (ROLE_IDS as readonly string[]).includes(v);
export const getPreview = (): RoleId | null => { const v = readRaw(PREVIEW_KEY, 'session'); return isRoleId(v) && v !== 'admin' ? v : null; };
export function setPreview(id: RoleId | null) {
  if (id && id !== 'admin') writeRaw(PREVIEW_KEY, id, 'session'); else remove(PREVIEW_KEY, 'session');
  window.dispatchEvent(new Event('sygnx:role-preview'));
}

/** Rôle du compte connecté (sans aperçu). */
export function ownRole(): RoleId {
  if (isDemo()) return 'admin';
  const me = remoteState().me;
  return me?.roleId ?? (me?.role === 'admin' ? 'admin' : 'operator');
}
/** Rôle appliqué à l'interface : l'aperçu choisi par un administrateur, sinon son propre rôle. */
export function effectiveRole(): RoleId {
  const own = ownRole();
  return own === 'admin' ? getPreview() ?? own : own;
}
