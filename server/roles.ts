// Rôles et droits, appliqués par le serveur sur chaque appel d'API.
//
// La colonne users.role garde deux niveaux : « admin » (toute la plateforme) et « user » (tous les autres). Pour un
// compte « user », la colonne users.profile précise son rôle délégué. Tout ce qui est réservé aux administrateurs le
// reste par défaut (requireUser(c, 'admin')) ; une route s'ouvre à un rôle délégué en demandant un droit précis.

/** Rôles délégués (comptes « user »). Un ancien compte sans profil est « Opérateur » : ses droits ne changent pas. */
export const PROFILES = ['security', 'infra', 'operator', 'auditor', 'viewer'] as const;
export type Profile = typeof PROFILES[number];
export type RoleId = 'admin' | Profile;
export const ROLE_IDS: readonly RoleId[] = ['admin', ...PROFILES];

/** Droits délégables. Les réglages de la plateforme, les comptes, les clés API et les sauvegardes restent aux administrateurs. */
export type Perm = 'incidents.write' | 'security.manage' | 'agents.manage' | 'audit.all';

export const ROLES: Record<RoleId, { label: string; desc: string; perms: readonly Perm[] }> = {
  admin: { label: 'Administrateur', desc: 'Toute la plateforme : comptes, réglages, clés API, sauvegardes.', perms: ['incidents.write', 'security.manage', 'agents.manage', 'audit.all'] },
  security: { label: 'Analyste sécurité', desc: 'Incidents, règles de détection, réponse active, exposition externe ; journal d\'activité de tous.', perms: ['incidents.write', 'security.manage', 'audit.all'] },
  infra: { label: 'Administrateur systèmes', desc: 'Agents et machines, sources de journaux, connecteurs, catalogue ; traitement des incidents.', perms: ['incidents.write', 'agents.manage'] },
  operator: { label: 'Opérateur', desc: 'Consulte tout et traite les incidents (commentaires, statut, déclaration NIS2, revérification).', perms: ['incidents.write'] },
  auditor: { label: 'Auditeur', desc: 'Lecture seule, avec le journal d\'activité de tous et la liste des comptes (audit, assureur).', perms: ['audit.all'] },
  viewer: { label: 'Direction (lecture seule)', desc: 'Consulte les tableaux de bord, la conformité et les rapports, sans rien modifier.', perms: [] },
};

const isProfile = (v: unknown): v is Profile => typeof v === 'string' && (PROFILES as readonly string[]).includes(v);

/** Rôle effectif d'un compte à partir de ses deux colonnes. */
export function roleId(role: string, profile: string | null | undefined): RoleId {
  return role === 'admin' ? 'admin' : isProfile(profile) ? profile : 'operator';
}
/** Rôle effectif → colonnes users.role et users.profile. */
export function toColumns(id: RoleId): { role: 'admin' | 'user'; profile: Profile | null } {
  return id === 'admin' ? { role: 'admin', profile: null } : { role: 'user', profile: id };
}
/** Valeur reçue d'un formulaire → rôle connu, sinon null. */
export const parseRole = (v: unknown): RoleId | null => (typeof v === 'string' && (ROLE_IDS as readonly string[]).includes(v) ? v as RoleId : null);
export const hasPerm = (id: RoleId, p: Perm) => ROLES[id].perms.includes(p);

/** Photos de profil fournies (public/avatars/<id>.webp), suggérées selon le rôle. */
export const AVATARS = [
  { id: 'dirigeant', label: 'Dirigeant' }, { id: 'analyste-soc', label: 'Analyste SOC' }, { id: 'chasseur', label: 'Chasse aux menaces' },
  { id: 'reponse-incident', label: 'Réponse à incident' }, { id: 'ingenieur-securite', label: 'Ingénieur sécurité' }, { id: 'reseau', label: 'Réseau' },
  { id: 'cloud', label: 'Cloud' }, { id: 'devops', label: 'DevOps' }, { id: 'admin-systeme', label: 'Administrateur systèmes' },
  { id: 'red-team', label: 'Red team' }, { id: 'renseignement', label: 'Renseignement' }, { id: 'conformite', label: 'Conformité' },
  { id: 'collaborateur', label: 'Collaborateur' }, { id: 'support', label: 'Support' }, { id: 'analyste-donnees', label: 'Reporting' },
  { id: 'donnees', label: 'Bases de données' }, { id: 'identites', label: 'Identités et accès' }, { id: 'industriel', label: 'Industriel (OT)' },
  { id: 'direction', label: 'Direction' }, { id: 'juridique', label: 'Juridique / DPO' },
] as const;
export type AvatarId = typeof AVATARS[number]['id'];
export const isAvatarId = (v: unknown): v is AvatarId => typeof v === 'string' && AVATARS.some(a => a.id === v);
/** Photo proposée par défaut pour un rôle. */
export const ROLE_AVATAR: Record<RoleId, AvatarId> = { admin: 'ingenieur-securite', security: 'analyste-soc', infra: 'admin-systeme', operator: 'reponse-incident', auditor: 'conformite', viewer: 'direction' };
