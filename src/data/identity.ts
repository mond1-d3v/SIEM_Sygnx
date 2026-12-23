// Identité des utilisateurs : état des connecteurs, avatar choisi et synchronisation des photos de profil.
import { persisted, useStore } from '../lib/persisted';
import { isPlainObject, isDemo } from '../security/storage';
import { connectors as SEED, type Connector } from './mock';
import { isAvatarId, type AvatarId } from '../../server/roles.ts';
import { useRemote, patchMe } from './remote';
import { api } from './api';

/* ------------------------------------------------------------------ Connecteurs (état persistant) */
type ConnState = Pick<Connector, 'status' | 'detail'>;
const STATUSES = new Set<Connector['status']>(['connected', 'error', 'available']);
const KNOWN = new Set(SEED.map(c => c.id));
const isConnStates = (v: unknown): v is Record<string, ConnState> =>
  isPlainObject(v) && Object.keys(v).length <= 64 && Object.entries(v).every(([k, s]) =>
    KNOWN.has(k) && isPlainObject(s) && STATUSES.has(s.status as Connector['status']) && (s.detail === undefined || (typeof s.detail === 'string' && s.detail.length < 300)));

/** Seuls les changements par rapport à l'état initial sont stockés. */
const connStates = persisted('vigilo-connectors', isConnStates, () => ({}));
// Espace réel : l'état vient du serveur (canaux d'alerte, page Connecteurs) ; aucun état local « connecté » n'est cru.
const merge = (o: Record<string, ConnState>) => (isDemo() ? SEED.map(c => (o[c.id] ? { ...c, ...o[c.id] } : c)) : SEED);
export const useConnectors = () => merge(useStore(connStates));
export function setConnector(id: string, s: ConnState) { connStates.set(p => ({ ...p, [id]: s })); }

/* ------------------------------------------------------------------ Sources de photos de profil */
export type PhotoSource = 'ad' | 'azure' | 'aws' | 'gcp';
export const PHOTO_SOURCES: { id: PhotoSource; connector: string; icon: string; label: string; how: string }[] = [
  { id: 'azure', connector: 'k5', icon: 'azure', label: 'Microsoft Entra ID (Azure)', how: 'Photo du compte, lue via Microsoft Graph (/users/{id}/photo).' },
  { id: 'ad', connector: 'k1', icon: 'ad', label: 'Active Directory', how: 'Attribut thumbnailPhoto des comptes, lu en LDAP par le compte de service en lecture seule.' },
  { id: 'gcp', connector: 'k6', icon: 'gcp', label: 'Google Workspace', how: 'Photo du profil, lue via l’API Admin SDK Directory.' },
  { id: 'aws', connector: 'k4', icon: 'aws', label: 'AWS (Amazon Cognito)', how: 'Attribut standard « picture » des comptes Cognito. Les comptes IAM, eux, n’ont pas de photo.' },
];
const SOURCE_IDS = new Set<string>(PHOTO_SOURCES.map(s => s.id));

type PhotoSync = { source: PhotoSource | 'none' };
const isPhotoSync = (v: unknown): v is PhotoSync => isPlainObject(v) && (v.source === 'none' || SOURCE_IDS.has(v.source as string));
const photoSync = persisted<PhotoSync>('vigilo-photo-sync', isPhotoSync, () => ({ source: 'none' }));
export const usePhotoSync = () => useStore(photoSync);
export const setPhotoSync = (source: PhotoSync['source']) => photoSync.set({ source });

/** Source de photos réellement utilisable : choisie ET connecteur connecté. */
export function useActivePhotoSource() {
  const { source } = usePhotoSync();
  const conns = useConnectors();
  const s = PHOTO_SOURCES.find(p => p.id === source);
  if (!s) return null;
  return conns.find(c => c.id === s.connector)?.status === 'connected' ? s : null;
}

/* ------------------------------------------------------------------ Photo de profil de l'utilisateur connecté */
// Photos fournies (public/avatars) : enregistrées sur le serveur et vues par tous. Initiales ou photo de l'annuaire :
// préférence locale. En démo, tout reste dans cet onglet.
export { AVATARS, type AvatarId } from '../../server/roles.ts';
export const avatarUrl = (id: string) => `/avatars/${id}.webp`;
export const initialsOf = (name: string) => name.split(/[\s.\-_]+/).filter(Boolean).map(w => w[0]!.toUpperCase()).join('').slice(0, 2) || '?';
export type AvatarChoice = { kind: 'initials' } | { kind: 'pic'; id: AvatarId } | { kind: 'photo' };
const isAvatar = (v: unknown): v is AvatarChoice => isPlainObject(v) && (
  v.kind === 'initials' || v.kind === 'photo' || (v.kind === 'pic' && isAvatarId(v.id)));
const avatar = persisted<AvatarChoice>('vigilo-avatar', isAvatar, () => ({ kind: 'initials' }));
/** Choix courant : la photo enregistrée sur le serveur l'emporte (espace réel). */
export function useMyAvatar(): AvatarChoice {
  const local = useStore(avatar);
  const { me } = useRemote();
  if (!isDemo() && isAvatarId(me?.avatar)) return { kind: 'pic', id: me.avatar };
  return local.kind === 'pic' && !isDemo() ? { kind: 'initials' } : local;
}
export async function setMyAvatar(a: AvatarChoice) {
  if (!isDemo()) {
    const r = await api<{ avatar: string | null }>('/api/me/avatar', { body: { avatar: a.kind === 'pic' ? a.id : null } });
    patchMe({ avatar: r.avatar });
  }
  avatar.set(a);
}
