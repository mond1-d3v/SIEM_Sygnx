// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Paramètres › Mon profil : choix de l'avatar, et source des photos de profil (annuaire / fournisseur d'identité).
import { Check, ImageOff, Plug } from 'lucide-react';
import { Card, BrandIcon, Help } from './ui';
import { PresetArt, Portrait, UserAvatar } from './Avatar';
import { toast } from './toast';
import { record } from '../activity/journal';
import { currentUser } from '../data/remote';
import { TERM_HELP } from '../data/help';
import {
  PHOTO_SOURCES, PRESET_IDS, PRESET_NAMES, initialsOf, setMyAvatar, setPhotoSync, useActivePhotoSource, useConnectors, useMyAvatar, usePhotoSync,
  type AvatarChoice,
} from '../data/identity';

const ME = () => currentUser();
const same = (a: AvatarChoice, b: AvatarChoice) => a.kind === b.kind && (a.kind !== 'preset' || (b.kind === 'preset' && a.id === b.id));

function Tile({ a, label, children, disabled, hint, mine, onPick }: { a: AvatarChoice; label: string; children: React.ReactNode; disabled?: boolean; hint?: string; mine: AvatarChoice; onPick: (a: AvatarChoice, label: string) => void }) {
  const on = same(a, mine);
  return (
    <button className={`avatar-pick ${on ? 'on' : ''}`} disabled={disabled} aria-pressed={on} title={hint ?? label} onClick={() => onPick(a, label)}>
      <span className="ap-art">{children}{on && <span className="ap-check"><Check size={11} strokeWidth={3.2} /></span>}</span>
      <span className="ap-name">{label}</span>
    </button>
  );
}

export function ProfileSettings() {
  const me = ME();
  const mine = useMyAvatar();
  const source = useActivePhotoSource();
  const choose = (a: AvatarChoice, label: string) => {
    if (same(a, mine)) return;
    setMyAvatar(a);
    record({ category: 'config', action: `Changement d'avatar : ${label}`, target: me.login });
    toast(`Avatar mis à jour : ${label}`);
  };
  return (
    <>
      <Card className="set-group">
        <div className="gh row" style={{ gap: 14 }}>
          <UserAvatar me login={me.login} name={me.name} size={56} />
          <div><b style={{ fontSize: 15 }}>{me.name}</b><div>{me.login} · avatar affiché dans la console, le journal d'activité et les rapports</div></div>
        </div>
        <div style={{ padding: '4px 18px 18px' }}>
          <div className="faint" style={{ fontSize: 12, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.06em', margin: '6px 0 10px' }}>Avatars Sygnx</div>
          <div className="avatar-grid">
            {PRESET_IDS.map(id => <Tile mine={mine} onPick={choose} key={id} a={{ kind: 'preset', id }} label={PRESET_NAMES[id]}><PresetArt id={id} size={56} /></Tile>)}
          </div>
          <div className="faint" style={{ fontSize: 12, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.06em', margin: '18px 0 10px' }}>Autres options</div>
          <div className="avatar-grid">
            <Tile mine={mine} onPick={choose} a={{ kind: 'initials' }} label="Initiales"><span className="avatar" style={{ width: 56, height: 56, fontSize: 20 }}>{initialsOf(me.name)}</span></Tile>
            <Tile mine={mine} onPick={choose} a={{ kind: 'photo' }} label={source ? 'Ma photo' : 'Photo (aucune source)'} disabled={!source}
              hint={source ? `Photo reprise depuis ${source.label}` : 'Activez une source de photos ci-dessous'}>
              {source ? <span className="avatar art" style={{ width: 56, height: 56 }}><Portrait seed={me.login} size={56} /></span>
                : <span className="avatar" style={{ width: 56, height: 56, background: 'var(--fill)', color: 'var(--text-3)' }}><ImageOff size={22} /></span>}
            </Tile>
          </div>
        </div>
      </Card>
      <PhotoSyncCard />
    </>
  );
}

/** Choix de la source des photos de profil : seuls les connecteurs connectés sont sélectionnables. */
export function PhotoSyncCard() {
  const { source } = usePhotoSync();
  const conns = useConnectors();
  const pick = (id: typeof source, label: string) => {
    if (id === source) return;
    setPhotoSync(id);
    record({ category: 'config', action: id === 'none' ? 'Photos de profil : synchronisation désactivée' : `Photos de profil reprises depuis ${label}` });
    toast(id === 'none' ? 'Photos de profil désactivées' : `Photos reprises depuis ${label}`);
  };
  return (
    <Card className="set-group">
      <div className="gh"><b>Photos de profil<Help label="Photos de profil" text={TERM_HELP.photoSync} /></b><div>Reprendre automatiquement la photo de chaque compte depuis votre annuaire ou votre fournisseur d'identité</div></div>
      <div className="photo-src">
        <label className={`ps-row ${source === 'none' ? 'on' : ''}`}>
          <input type="radio" name="photo-src" checked={source === 'none'} onChange={() => pick('none', 'aucune source')} />
          <span className="ps-ico"><ImageOff size={18} /></span>
          <span><b>Ne pas synchroniser</b><span className="faint">Initiales ou avatar Sygnx pour tout le monde</span></span>
        </label>
        {PHOTO_SOURCES.map(s => {
          const c = conns.find(x => x.id === s.connector); const ok = c?.status === 'connected';
          return (
            <label key={s.id} className={`ps-row ${source === s.id ? 'on' : ''} ${ok ? '' : 'off'}`}>
              <input type="radio" name="photo-src" disabled={!ok} checked={source === s.id} onChange={() => pick(s.id, s.label)} />
              <BrandIcon name={s.icon} size={34} />
              <span><b>{s.label}</b><span className="faint">{s.how}</span></span>
              <span style={{ marginLeft: 'auto', flex: 'none' }}>
                {ok ? <span className="badge good">Connecté</span>
                  : <a className="btn sm" href="#connectors"><Plug size={13} />{c?.status === 'error' ? 'À corriger' : 'Connecter'}</a>}
              </span>
            </label>
          );
        })}
      </div>
      <div className="faint" style={{ fontSize: 12, padding: '0 18px 16px' }}>Maquette : les photos affichées sont des illustrations générées ; avec un vrai connecteur, ce sont les photos de l'annuaire, lues en lecture seule et rafraîchies à chaque synchronisation.</div>
    </Card>
  );
}
