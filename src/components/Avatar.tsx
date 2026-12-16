// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Avatars : 7 avatars par défaut dessinés pour Sygnx, photos reprises de l'annuaire / du fournisseur d'identité, initiales sinon.
import { useId, type ReactNode } from 'react';
import { useActivePhotoSource, useMyAvatar, initialsOf, PRESET_NAMES, type PresetId } from '../data/identity';

/* ------------------------------------------------------------------ Avatars par défaut */
const PRESETS: Record<PresetId, { from: string; to: string; art: ReactNode }> = {
  bouclier: { from: '#3b82f6', to: '#1d4ed8', art: <>
    <path d="M20 8.5l9.5 3.6v7.4c0 6.2-4.1 10-9.5 12-5.4-2-9.5-5.8-9.5-12v-7.4z" fill="#fff" />
    <path d="M15.8 20.2l3 3 5.6-6" fill="none" stroke="#1d4ed8" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" /></> },
  radar: { from: '#16224a', to: '#0b1226', art: <>
    {[11, 7, 3].map(r => <circle key={r} cx="20" cy="20" r={r} fill="none" stroke="#3b82f6" strokeWidth="1.6" opacity={r === 3 ? 1 : 0.7} />)}
    <path d="M20 20L28.5 13" stroke="#fff" strokeWidth="2" strokeLinecap="round" />
    <circle cx="25.5" cy="24" r="1.8" fill="#60a5fa" /><circle cx="20" cy="20" r="1.6" fill="#fff" /></> },
  cle: { from: '#8b5cf6', to: '#5b21b6', art: <>
    <circle cx="15" cy="20" r="5" fill="none" stroke="#fff" strokeWidth="3" />
    <path d="M20 20h11M26.5 20v4M30 20v3" fill="none" stroke="#fff" strokeWidth="3" strokeLinecap="round" /></> },
  reseau: { from: '#14b8a6', to: '#0f766e', art: <>
    <path d="M20 11L11.5 26M20 11l8.5 15M11.5 26h17M20 11v8M11.5 26l8.5-7M28.5 26l-8.5-7" stroke="#fff" strokeWidth="1.8" opacity=".75" />
    {[[20, 11], [11.5, 26], [28.5, 26]].map(([x, y]) => <circle key={x} cx={x} cy={y} r="3.2" fill="#fff" />)}
    <circle cx="20" cy="19" r="2.4" fill="#ccfbf1" /></> },
  eclair: { from: '#fbbf24', to: '#ea580c', art:
    <path d="M22.5 8L12 22.5h7.2L17 32l11-15h-7.4z" fill="#fff" strokeLinejoin="round" /> },
  vigie: { from: '#38bdf8', to: '#2563eb', art: <>
    <path d="M8.5 20c3-5.2 7-7.8 11.5-7.8s8.5 2.6 11.5 7.8c-3 5.2-7 7.8-11.5 7.8S11.5 25.2 8.5 20z" fill="#fff" />
    <circle cx="20" cy="20" r="4.6" fill="#1e40af" /><circle cx="21.6" cy="18.4" r="1.4" fill="#fff" /></> },
  orbite: { from: '#ec4899', to: '#7e22ce', art: <>
    <circle cx="20" cy="20" r="6.5" fill="#fff" />
    <ellipse cx="20" cy="20" rx="13" ry="4.6" fill="none" stroke="#fff" strokeWidth="1.8" transform="rotate(-24 20 20)" opacity=".85" />
    <circle cx="31" cy="15" r="1.6" fill="#fde68a" /></> },
};

export function PresetArt({ id, size = 32 }: { id: PresetId; size?: number }) {
  const g = useId(); const p = PRESETS[id]; const name = PRESET_NAMES[id];
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" role="img" aria-label={`Avatar ${name}`} style={{ display: 'block' }}>
      <defs><linearGradient id={g} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor={p.from} /><stop offset="1" stopColor={p.to} /></linearGradient></defs>
      <circle cx="20" cy="20" r="20" fill={`url(#${g})`} />
      {p.art}
    </svg>
  );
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
export function UserAvatar({ login, name, size = 32, me = false, className = '', style }: { login: string; name: string; size?: number; me?: boolean; className?: string; style?: React.CSSProperties }) {
  const mine = useMyAvatar();
  const source = useActivePhotoSource();
  const box: React.CSSProperties = { width: size, height: size, fontSize: Math.round(size * 0.37), ...style };
  if (me && mine.kind === 'preset') return <div className={`avatar art ${className}`} style={box} title={name}><PresetArt id={mine.id} size={size} /></div>;
  const usePhoto = source && (me ? mine.kind === 'photo' : true);
  if (usePhoto) return <div className={`avatar art ${className}`} style={box} title={`${name} · photo issue de ${source.label}`}><Portrait seed={login} size={size} /></div>;
  return <div className={`avatar ${className}`} style={box} title={name}>{initialsOf(name)}</div>;
}
