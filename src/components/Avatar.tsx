// Avatars : 20 photos de profil fournies (choisies par chacun, vues par tous), photos reprises de l'annuaire / du
// fournisseur d'identité, initiales sinon.
import { useActivePhotoSource, useMyAvatar, initialsOf, avatarUrl, AVATARS } from '../data/identity';

/* ------------------------------------------------------------------ Photos de profil fournies */
export function Pic({ id, size = 32, label }: { id: string; size?: number; label?: string }) {
  return <img src={avatarUrl(id)} width={size} height={size} alt={label ?? ''} loading="lazy" decoding="async" style={{ display: 'block', borderRadius: '50%' }} />;
}

/* ------------------------------------------------------------------ Photo de profil synchronisée (simulée en phase 1) */
const hash = (s: string) => { let h = 2166136261; for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return h >>> 0; };
const BG = ['#dbeafe', '#e0e7ff', '#ccfbf1', '#fef3c7', '#fce7f3', '#e2e8f0', '#dcfce7'];
const SKIN = ['#f5d0b5', '#e8b796', '#c98e6b', '#a86d4c', '#7a4a32', '#f1c9a5'];
const HAIR = ['#2b1d16', '#4a3122', '#7b5134', '#c19a6b', '#1f2937', '#9a3412', '#d6d3d1'];
const SHIRT = ['#1e3a8a', '#334155', '#0f766e', '#7c2d12', '#4c1d95', '#0b1226', '#9f1239'];

/** Portrait illustré, stable pour un même compte : remplace la vraie photo tant que les connecteurs sont simulés. */
export function Portrait({ seed, size = 32 }: { seed: string; size?: number }) {
  const h = hash(seed); const pick = <T,>(a: T[], k: number) => a[(h >>> k) % a.length];
  const skin = pick(SKIN, 3), hair = pick(HAIR, 7), style = (h >>> 11) % 4;
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" role="img" aria-label="Photo de profil" style={{ display: 'block' }}>
      <rect width="40" height="40" fill={pick(BG, 0)} />
      {style === 1 && <path d="M11.5 18c0-7.5 3.8-10.8 8.5-10.8s8.5 3.3 8.5 10.8v10h-3.2V19h-10.6v9h-3.2z" fill={hair} />}
      <path d="M5 41c0-8.2 6.6-12.6 15-12.6S35 32.8 35 41z" fill={pick(SHIRT, 15)} />
      <path d="M17.2 27h5.6v3.4c0 1.6-5.6 1.6-5.6 0z" fill={skin} />
      <circle cx="20" cy="18.5" r="7.2" fill={skin} />
      {style !== 3 && <path d="M12.8 18.2c0-6.4 3.4-9.4 7.2-9.4s7.2 3 7.2 9.4c-1.6-3.2-4.2-4.4-7.2-4.4s-5.6 1.2-7.2 4.4z" fill={hair} />}
      {style === 3 && <path d="M12.8 17.4c.4-5.6 3.6-8.2 7.2-8.2s6.8 2.6 7.2 8.2c-2.2-1.9-4.6-2.6-7.2-2.6s-5 .7-7.2 2.6z" fill={hair} />}
      {style === 2 && <circle cx="20" cy="8.6" r="3.6" fill={hair} />}
      <circle cx="17.4" cy="19.4" r=".9" fill="#1f2937" /><circle cx="22.6" cy="19.4" r=".9" fill="#1f2937" />
      <path d="M18.2 22.6c1.1.8 2.5.8 3.6 0" fill="none" stroke="#7c2d12" strokeWidth=".9" strokeLinecap="round" opacity=".7" />
    </svg>
  );
}

/* ------------------------------------------------------------------ Avatar d'un utilisateur */
/**
 * Avatar d'un compte. `me` : l'utilisateur connecté, qui suit son propre choix (avatar par défaut, photo ou initiales).
 * Pour les autres comptes, la photo vient de la source d'identité activée dans Paramètres › Utilisateurs & rôles.
 */
export function UserAvatar({ login, name, size = 32, me = false, avatar, className = '', style }: { login: string; name: string; size?: number; me?: boolean; avatar?: string | null; className?: string; style?: React.CSSProperties }) {
  const mine = useMyAvatar();
  const source = useActivePhotoSource();
  const box: React.CSSProperties = { width: size, height: size, fontSize: Math.round(size * 0.37), ...style };
  const pic = me ? (mine.kind === 'pic' ? mine.id : null) : avatar && AVATARS.some(a => a.id === avatar) ? avatar : null;
  if (pic) return <div className={`avatar art ${className}`} style={box} title={name}><Pic id={pic} size={size} /></div>;
  const usePhoto = source && (me ? mine.kind === 'photo' : true);
  if (usePhoto) return <div className={`avatar art ${className}`} style={box} title={`${name} · photo issue de ${source.label}`}><Portrait seed={login} size={size} /></div>;
  return <div className={`avatar ${className}`} style={box} title={name}>{initialsOf(name)}</div>;
}
