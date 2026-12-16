// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Rôles délégués (option, désactivée par défaut) : un super administrateur crée des rôles d'administration
// par domaine (RH, sécurité, infrastructure…) avec des permissions précises, et les attribue aux comptes.
// Phase 1 : appliqué à l'interface (menus, pages). Phase 2 : appliqué côté serveur sur chaque appel d'API.
import { persisted, useStore } from '../lib/persisted';
import { remoteState } from './remote';
import { isPlainObject, readRaw, writeRaw, remove, isDemo } from '../security/storage';

/** Compte connecté : visiteur en démo, sinon l'identifiant de la session ouverte sur le serveur. */
export const currentLogin = () => (isDemo() ? 'visiteur-demo' : remoteState().me?.login ?? '');

export interface Perm { id: string; label: string; desc: string; group: string }
export const PERMS: Perm[] = [
  { id: 'security.read', group: 'Sécurité', label: 'Consulter la sécurité', desc: 'Posture, vulnérabilités, exposition, scans, journaux' },
  { id: 'security.act', group: 'Sécurité', label: 'Agir sur la sécurité', desc: 'Lancer des scans et des pentests, appliquer des correctifs' },
  { id: 'infra.read', group: 'Infrastructure', label: 'Consulter l\'infrastructure', desc: 'Machines, cartographie, santé des API' },
  { id: 'infra.manage', group: 'Infrastructure', label: 'Gérer l\'infrastructure', desc: 'Catalogue, connecteurs, modification des machines' },
  { id: 'identity.read', group: 'Identités & RH', label: 'Consulter les identités', desc: 'Active Directory, comptes et groupes' },
  { id: 'identity.manage', group: 'Identités & RH', label: 'Gérer les comptes', desc: 'Arrivées, départs, réinitialisations, photos de profil' },
  { id: 'compliance.read', group: 'Gouvernance', label: 'Conformité et rapports', desc: 'NIS2, assurance cyber, rapport de direction, exports' },
  { id: 'audit.self', group: 'Traçabilité', label: 'Voir sa propre activité', desc: 'Toujours accordé' },
  { id: 'audit.all', group: 'Traçabilité', label: 'Voir l\'activité de tous', desc: 'Journal détaillé de chaque utilisateur, commandes lancées' },
  { id: 'settings.manage', group: 'Administration', label: 'Paramètres de la plateforme', desc: 'Sécurité de la console, rétention, notifications, API' },
  { id: 'access.manage', group: 'Administration', label: 'Gérer les rôles', desc: 'Réservé au super administrateur' },
];

export interface Role { id: string; name: string; desc: string; color: string; perms: string[]; fixed?: boolean }
export const DEFAULT_ROLES: Role[] = [
  { id: 'super', name: 'Super administrateur', desc: 'Tous les droits, y compris la délégation', color: 'var(--crit)', perms: PERMS.map(p => p.id), fixed: true },
  { id: 'sec', name: 'Admin sécurité', desc: 'Équipe sécurité / SOC', color: 'var(--accent)', perms: ['security.read', 'security.act', 'infra.read', 'audit.self', 'audit.all', 'compliance.read'] },
  { id: 'hr', name: 'Admin RH', desc: 'Arrivées et départs des collaborateurs', color: 'var(--s5)', perms: ['identity.read', 'identity.manage', 'audit.self'] },
  { id: 'infra', name: 'Admin infrastructure', desc: 'Équipe systèmes et réseau', color: 'var(--s3)', perms: ['infra.read', 'infra.manage', 'security.read', 'audit.self'] },
  { id: 'auditor', name: 'Auditeur', desc: 'Lecture seule, pour un audit ou un assureur', color: 'var(--s7)', perms: ['security.read', 'infra.read', 'compliance.read', 'audit.self', 'audit.all'] },
  { id: 'user', name: 'Utilisateur', desc: 'Consultation de base', color: 'var(--muted)', perms: ['security.read', 'audit.self'] },
];

export interface AccessState { enabled: boolean; roles: Role[]; assign: Record<string, string> }
const isRole = (v: unknown): v is Role => isPlainObject(v) && typeof v.id === 'string' && /^[a-z0-9-]{1,24}$/.test(v.id) && typeof v.name === 'string' && v.name.length <= 60
  && typeof v.desc === 'string' && v.desc.length <= 200 && typeof v.color === 'string' && /^var\(--[a-z0-9-]+\)$/.test(v.color)
  && Array.isArray(v.perms) && v.perms.every(p => typeof p === 'string' && PERMS.some(x => x.id === p));
const isState = (v: unknown): v is AccessState => isPlainObject(v) && typeof v.enabled === 'boolean' && Array.isArray(v.roles) && v.roles.length <= 30 && v.roles.every(isRole)
  && v.roles.some(r => r.id === 'super') && isPlainObject(v.assign) && Object.values(v.assign).every(x => typeof x === 'string');

/** Démo : attributions des comptes fictifs. Espace réel : aucune attribution au départ (les administrateurs du serveur sont super administrateurs). */
export const DEFAULT_ASSIGN: Record<string, string> = isDemo() ? { 't.lefevre': 'super', 'c.rousseau': 'sec', 'l.moreau': 'hr', 'n.garnier': 'infra', 'e.lambert': 'auditor' } : {};
export const accessStore = persisted<AccessState>('vigilo-access', isState, () => ({ enabled: false, roles: DEFAULT_ROLES, assign: DEFAULT_ASSIGN }));
export const useAccess = () => useStore(accessStore);

/** Permission requise pour chaque page (les pages absentes sont accessibles à tous). */
export const ROUTE_PERM: Record<string, string> = {
  machines: 'infra.read', topology: 'infra.read', apis: 'infra.read', logs: 'security.read', dashboards: 'security.read',
  posture: 'security.read', exposure: 'security.read', cves: 'security.read', resilience: 'security.read', scans: 'security.read',
  pentest: 'security.act', hardening: 'security.read', ad: 'identity.read', compliance: 'compliance.read', insurance: 'compliance.read',
  report: 'compliance.read', catalog: 'infra.manage', connectors: 'infra.manage', sources: 'infra.manage', services: 'infra.manage', settings: 'settings.manage',
};

// ---------------------------------------------------------------- Aperçu « voir en tant que » (session uniquement)
const PREVIEW_KEY = 'vigilo-role-preview';
export const getPreview = () => readRaw(PREVIEW_KEY, 'session');
export function setPreview(roleId: string | null) {
  if (roleId) writeRaw(PREVIEW_KEY, roleId, 'session'); else remove(PREVIEW_KEY, 'session');
  window.dispatchEvent(new Event('sygnx:role-preview'));
}

/** Rôle effectif de l'utilisateur courant : aperçu en cours, sinon son rôle attribué (super admin si l'option est désactivée). */
export function effectiveRole(s: AccessState, login: string): Role {
  const sup = s.roles.find(r => r.id === 'super')!;
  if (!s.enabled) return sup;
  const prev = getPreview();
  // Sans attribution explicite : un administrateur du serveur est super administrateur, les autres comptes « Utilisateur ».
  const serverAdmin = !isDemo() && remoteState().me?.login === login && remoteState().me?.role === 'admin';
  const id = prev ?? s.assign[login] ?? (serverAdmin ? 'super' : 'user');
  return s.roles.find(r => r.id === id) ?? sup;
}
export const can = (r: Role, perm: string | undefined) => !perm || perm === 'audit.self' || r.perms.includes(perm);
