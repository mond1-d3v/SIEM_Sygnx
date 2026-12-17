import { currentUser } from '../data/remote';
import { Delegation } from '../components/Delegation';
import { PAGE_HELP } from '../data/help';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Search, Lock, RotateCcw, Check, Sun, Moon, Database, Copy, Plus, X, Info, Monitor, Clock3, ShieldCheck, Users } from 'lucide-react';
import { Card, Toggle, Segmented, Help } from '../components/ui';
import { toast } from '../components/toast';
import { record, diff } from '../activity/journal';
import { ProfileSettings, PhotoSyncCard } from '../components/ProfileSettings';
import { UserAvatar } from '../components/Avatar';
import { readRaw, remove, readJson, writeJson, isPlainObject, isStringArray, isDemo } from '../security/storage';
import { retentionOptions, users } from '../data/mock';
import { SECTIONS, ALL, FIELDS, DAYS, ROADMAP, type V, type Field } from '../components/settings/schema';
import { getThemePref, setTheme, THEME_LABEL, type ThemePref } from '../theme';
import { ThemePreview } from '../components/ThemePreview';
import { HttpsSettings } from '../components/settings/HttpsSettings';
import { NotifySettings } from '../components/settings/NotifySettings';
import { ComplianceSettings } from '../components/settings/ComplianceSettings';
import { PlatformSection } from '../components/settings/PlatformSettings';

/** Espace réel : ces onglets sont servis par le serveur (réglages réellement appliqués). */
const SERVER_SECS = ['rules', 'retention', 'scans', 'pentest'] as const;
const serverSec = (id: string): id is typeof SERVER_SECS[number] => !isDemo() && (SERVER_SECS as readonly string[]).includes(id);

const RET_KINDS = [['security', 'Journaux de sécurité', 'IDS, EDR, authentifications'], ['system', 'Journaux système', 'syslog, services, applications'], ['debug', 'Debug & métriques brutes', 'Données à forte volumétrie'], ['audit', 'Traçabilité de la plateforme', 'Connexions et actions des utilisateurs Sygnx']] as const;
const ROLES = ['Administrateur', 'Analyste', 'Utilisateur', 'Lecture seule'];
const PERMS: [string, boolean[]][] = [['Voir les tableaux de bord et les alertes', [true, true, true, true]], ['Threat hunting et export', [true, true, false, false]], ['Créer et lancer des scans', [true, true, false, false]], ['Correctifs en tant qu’utilisateur', [true, true, true, false]], ['Correctifs root (avec MFA)', [true, false, false, false]], ['Lancer un pentest (avec MFA)', [true, false, false, false]], ['Gérer les connecteurs et le catalogue', [true, false, false, false]], ['Voir la traçabilité de tous les comptes', [true, false, false, false]]];

function defaults(): Record<string, V> {
  const d: Record<string, V> = Object.fromEntries(FIELDS.map(f => [f.k, f.def]));
  RET_KINDS.forEach(([k], i) => { d['ret.' + k] = ['1y', '90d', '7d', '3y'][i]; });
  users.forEach(u => { d['role.' + u.login] = u.role === 'admin' ? 'Administrateur' : u.role === 'sudoer' ? 'Analyste' : 'Utilisateur'; });
  return d;
}
/** Réglages enregistrés : on ne garde que les clés connues, du même type que leur valeur par défaut, et les nombres dans leurs bornes. */
function loadSettings(): Record<string, V> {
  const d = defaults(); const raw = readJson('vigilo-settings', isPlainObject, {});
  for (const [k, v] of Object.entries(raw)) {
    if (!Object.hasOwn(d, k)) continue;
    const def = d[k]; const f = FIELDS.find(x => x.k === k);
    if (Array.isArray(def)) { if (isStringArray(v)) d[k] = v; continue; }
    if (typeof v !== typeof def) continue;
    if (typeof v === 'number') { if (Number.isFinite(v)) d[k] = Math.min(f?.max ?? Infinity, Math.max(f?.min ?? -Infinity, v)); continue; }
    if (typeof v === 'string') { if (v.length <= 4000 && (!f?.opts || f.opts.includes(v))) d[k] = v; continue; }
    d[k] = v as V;
  }
  return d;
}
const same = (a: V | undefined, b: V | undefined) => JSON.stringify(a) === JSON.stringify(b);
const secOf = (k: string) => FIELDS.find(f => f.k === k)?.sec ?? (k.startsWith('ret.') ? 'retention' : k.startsWith('role.') ? 'users' : 'general');

/* ------------------------------------------------------------------ Page */
export default function SettingsPage() {
  // L'onglet demandé est lu sans être effacé ici (React peut appeler cet initialiseur deux fois) : il l'est dans l'effet ci-dessous.
  const [tab, setTab] = useState(() => { const t = readRaw('vigilo-settings-tab', 'session'); return t && ALL.some(s => s.id === t) ? t : 'general'; });
  useEffect(() => { remove('vigilo-settings-tab', 'session'); }, []);
  useEffect(() => {
    // Ouverture d'un onglet précis depuis le menu du compte alors que la page est déjà affichée.
    const go = (e: Event) => { const t = (e as CustomEvent<string>).detail; if (ALL.some(s => s.id === t)) { remove('vigilo-settings-tab', 'session'); setTab(t); } };
    window.addEventListener('sygnx:settings-tab', go);
    return () => window.removeEventListener('sygnx:settings-tab', go);
  }, []);
  const [saved, setSaved] = useState<Record<string, V>>(loadSettings);
  const [vals, setVals] = useState<Record<string, V>>(saved);
  const [q, setQ] = useState('');
  const dirty = useMemo(() => Object.keys(vals).filter(k => !same(vals[k], saved[k])), [vals, saved]);
  const dirtySecs = new Set(dirty.map(secOf));
  const set = (k: string, v: V) => setVals(x => ({ ...x, [k]: v }));
  const sec = ALL.find(s => s.id === tab)!;
  const ql = q.trim().toLowerCase();
  const hits = ql ? FIELDS.filter(f => !serverSec(f.sec) && `${f.label} ${f.desc ?? ''}`.toLowerCase().includes(ql)) : [];

  const save = () => {
    const label = (k: string) => FIELDS.find(f => f.k === k)?.label ?? k;
    record({ category: 'config', action: `Modification des paramètres (${dirty.length})`, target: [...new Set(dirty.map(k => ALL.find(s => s.id === secOf(k))?.label ?? secOf(k)))].join(', '),
      changes: diff(Object.fromEntries(dirty.map(k => [label(k), saved[k]])), Object.fromEntries(dirty.map(k => [label(k), vals[k]]))) });
    setSaved(vals); writeJson('vigilo-settings', vals); toast(`${dirty.length} paramètre(s) enregistré(s) · modification tracée`); };
  const reset = () => { const d = defaults(); setVals(v => ({ ...v, ...Object.fromEntries(Object.keys(d).filter(k => secOf(k) === tab).map(k => [k, d[k]])) })); };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Paramètres<Help text={PAGE_HELP.settings} label="Paramètres" /></h1><p className="page-sub">Chaque fonctionnalité a son onglet : tout se règle au même endroit</p></div>
        <div className="page-actions"><label className="search" style={{ width: 320 }}><Search size={15} /><input value={q} onChange={e => setQ(e.target.value)} placeholder="Rechercher un paramètre…" />{q && <X size={14} style={{ cursor: 'pointer' }} onClick={() => setQ('')} />}</label></div>
      </div>
      <div className="set-layout">
        <nav className="set-nav">
          {SECTIONS.map(g => (
            <div key={g.grp} style={{ display: 'contents' }}>
              <div className="grp">{g.grp}</div>
              {g.items.map(s => (
                <button key={s.id} className={tab === s.id && !ql ? 'on' : ''} onClick={() => { setTab(s.id); setQ(''); }}>
                  <s.icon size={16} className="si" />{s.label}{dirtySecs.has(s.id) && <span className="mod-dot" title="Modifications non enregistrées" />}
                </button>
              ))}
            </div>
          ))}
        </nav>

        <div style={{ minWidth: 0 }}>
          {ql ? (
            <>
              <div className="set-head"><div><h2 style={{ margin: 0, fontSize: 18 }}>Résultats pour « {q} »</h2><div className="faint">{hits.length} paramètre(s)</div></div></div>
              {hits.length ? <Card className="set-group">{hits.map(f => <Row key={f.k} f={f} v={vals[f.k]} dirty={!same(vals[f.k], saved[f.k])} onChange={v => set(f.k, v)} crumb={ALL.find(s => s.id === f.sec)!.label} onCrumb={() => { setTab(f.sec); setQ(''); }} />)}</Card>
                : <Card><div className="empty">Aucun paramètre ne correspond.</div></Card>}
            </>
          ) : (
            <div key={tab} style={{ animation: 'rise .25s ease both' }}>
              <div className="set-head">
                <div className="icon-tile lg"><sec.icon size={20} /></div>
                <div><h2 style={{ margin: 0, fontSize: 19, letterSpacing: '-.02em' }}>{sec.label}</h2><div className="faint">{sec.desc}</div></div>
                {!['notifs', 'https', 'compliance', 'profile'].includes(sec.id) && !serverSec(sec.id) && <button className="btn sm" style={{ marginLeft: 'auto' }} onClick={reset}><RotateCcw size={13} />Valeurs par défaut</button>}
              </div>
              {sec.extra === 'profile' && <ProfileSettings />}
              {sec.extra === 'general' && <ThemePicker />}
              {serverSec(sec.id) && <PlatformSection sec={sec.id} />}
              {sec.extra === 'retention' && !serverSec(sec.id) && <Retention vals={vals} set={set} saved={saved} />}
              {sec.extra === 'notifs' && <NotifySettings />}
              {sec.extra === 'https' && <HttpsSettings />}
              {sec.extra === 'compliance' && <ComplianceSettings />}
              {sec.extra === 'users' && (isDemo() ? <UsersRoles vals={vals} set={set} saved={saved} /> : <UsersReal />)}
              {sec.extra === 'api' && <ApiKeys />}
              {!serverSec(sec.id) && sec.groups.map(g => ({ ...g, fields: isDemo() ? g.fields : g.fields.filter(f => !f.planned) })).filter(g => g.fields.length).map(g => (
                <Card key={g.title} className="set-group">
                  <div className="gh"><b>{g.title}</b>{g.desc && <div>{g.desc}</div>}</div>
                  {g.fields.map(f => <Row key={f.k} f={f} v={vals[f.k]} dirty={!same(vals[f.k], saved[f.k])} onChange={v => set(f.k, v)} />)}
                </Card>
              ))}
              {sec.id === 'general' && <Card className="set-group">
                <div className="gh"><b>Feuille de route</b><div>Fonctionnalités prévues, pas encore disponibles. Elles ne sont pas présentées comme des réglages tant qu'elles n'ont pas d'effet réel.</div></div>
                {ROADMAP.map(r => <div key={r.t} className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto', opacity: .75 }}>
                  <div><div className="lb">{r.t}</div><div className="ds">{r.d}</div></div>
                  <div className="ctl"><span className="badge info"><Clock3 size={11} />Prévu</span></div>
                </div>)}
              </Card>}
            </div>
          )}
          {dirty.length > 0 && (
            <div className="set-save">
              <Info size={17} color="var(--warn)" /><div><b>{dirty.length} modification(s) non enregistrée(s)</b><div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>Dans : {[...dirtySecs].map(id => ALL.find(s => s.id === id)?.label).join(', ')}</div></div>
              <div className="row" style={{ marginLeft: 'auto', gap: 8 }}><button className="btn" onClick={() => setVals(saved)}>Annuler</button><button className="btn primary" onClick={save}><Check size={15} />Enregistrer</button></div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}

/* ------------------------------------------------------------------ Ligne de réglage */
function Row({ f, v, dirty, onChange, crumb, onCrumb }: { f: Field; v: V; dirty: boolean; onChange: (v: V) => void; crumb?: string; onCrumb?: () => void }) {
  if (f.planned) return (
    <div className="set-row" style={{ opacity: .55 }} title="Fonctionnalité prévue, pas encore disponible : ce réglage n'a aucun effet.">
      <div><div className="lb">{f.label}<span className="badge info"><Clock3 size={10} />Prévu</span>{crumb && <span className="badge outline">{crumb}</span>}</div>{f.desc && <div className="ds">{f.desc}</div>}</div>
      <div className="ctl"><span className="faint" style={{ fontSize: 12 }}>Non disponible</span></div>
    </div>
  );
  const dis = !!f.locked;
  let ctl: ReactNode = null;
  if (f.type === 'toggle') ctl = dis ? <span className="row" style={{ gap: 8, opacity: .7 }} title={f.locked}><Lock size={13} className="faint" /><Toggle on={!!v} onChange={() => toast(f.locked!, 'info')} /></span> : <Toggle on={!!v} onChange={onChange} />;
  if (f.type === 'select') ctl = <select className="select" value={String(v)} onChange={e => onChange(e.target.value)} disabled={dis}>{f.opts!.map(o => <option key={o}>{o}</option>)}</select>;
  if (f.type === 'seg') ctl = <Segmented value={String(v)} onChange={onChange} options={f.opts!.map(o => ({ v: o, l: o }))} />;
  if (f.type === 'number') ctl = <div className="unit-input"><input type="number" value={Number(v)} min={f.min} max={f.max} step={f.step ?? 1} onChange={e => onChange(Math.max(f.min ?? -Infinity, Math.min(f.max ?? Infinity, Number(e.target.value))))} />{f.unit && <span>{f.unit}</span>}</div>;
  if (f.type === 'text') ctl = <input className="input" value={String(v)} onChange={e => onChange(e.target.value)} />;
  if (f.type === 'time') ctl = <input className="input" type="time" value={String(v)} onChange={e => onChange(e.target.value)} style={{ width: 130 }} />;
  if (f.type === 'textarea') ctl = <textarea className="input mono" rows={3} value={String(v)} onChange={e => onChange(e.target.value)} style={{ fontSize: 12 }} />;
  if (f.type === 'days') { const a = v as string[]; ctl = <div className="chips" style={{ justifyContent: 'flex-end' }}>{DAYS.map(d => <button key={d} className={`chip ${a.includes(d) ? 'on' : ''}`} onClick={() => onChange(a.includes(d) ? a.filter(x => x !== d) : [...a, d])}>{d}</button>)}</div>; }
  return (
    <div className={`set-row ${dirty ? 'dirty' : ''}`}>
      <div>
        <div className="lb">{f.label}{f.rec && <span className="badge good">{f.rec}</span>}{f.pro && <span className="badge accent">Pro</span>}{f.locked && <span className="lock-note"><Lock size={10} />{f.locked}</span>}{crumb && <button className="badge outline" style={{ cursor: 'pointer' }} onClick={onCrumb}>{crumb}</button>}</div>
        {f.desc && <div className="ds">{f.desc}</div>}
      </div>
      <div className="ctl">{ctl}</div>
    </div>
  );
}

/* ------------------------------------------------------------------ Blocs spécifiques */
function ThemePicker() {
  const [pref, setP] = useState<ThemePref>(getThemePref());
  useEffect(() => { const f = () => setP(getThemePref()); window.addEventListener('vigilo-theme', f); return () => window.removeEventListener('vigilo-theme', f); }, []);
  const pick = (t: ThemePref) => { if (t === pref) return; setTheme(t); record({ category: 'config', action: `Thème : ${THEME_LABEL[t].toLowerCase()}` }); };
  return (
    <Card className="set-group">
      <div className="gh"><b>Thème</b><div>Appliqué immédiatement, mémorisé sur ce navigateur. « Système » suit le réglage clair / sombre de votre ordinateur.</div></div>
      <div className="grid" style={{ gridTemplateColumns: 'repeat(3, 1fr)', gap: 14, padding: 18 }}>
        {(['light', 'dark', 'system'] as ThemePref[]).map(t => (
          <button key={t} onClick={() => pick(t)} className={`choice ${pref === t ? 'on' : ''}`}>
            <span className="ck">{pref === t && <Check size={11} strokeWidth={3} />}</span>
            <ThemePreview t={t} />
            <div className="row" style={{ marginTop: 8, fontWeight: 650 }}>{t === 'light' ? <Sun size={16} /> : t === 'dark' ? <Moon size={16} /> : <Monitor size={16} />}{THEME_LABEL[t]}</div>
          </button>
        ))}
      </div>
    </Card>
  );
}

function Retention({ vals, set, saved }: { vals: Record<string, V>; set: (k: string, v: V) => void; saved: Record<string, V> }) {
  return (
    <Card className="set-group">
      <div className="gh"><b>Durée de conservation</b><div>Au-delà, les données sont supprimées ou archivées à froid</div></div>
      {RET_KINDS.map(([k, t, s]) => (
        <div key={k} className={`set-row ${vals['ret.' + k] !== saved['ret.' + k] ? 'dirty' : ''}`} style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">{t}</div><div className="ds">{s} · {retentionOptions.find(o => o.id === vals['ret.' + k])!.note}</div></div>
          <div className="ctl"><Segmented value={String(vals['ret.' + k])} onChange={v => set('ret.' + k, v)} options={retentionOptions.map(o => ({ v: o.id, l: o.label }))} /></div>
        </div>
      ))}
      <div className="row" style={{ gap: 10, padding: '12px 20px', background: 'var(--card-2)', fontSize: 13, borderTop: '1px solid var(--border)' }}><Database size={16} className="faint" />Stockage estimé : <b>≈ 3,6 To</b> (chaud 1,1 To · froid compressé 2,5 To)</div>
    </Card>
  );
}

function UsersRoles({ vals, set, saved }: { vals: Record<string, V>; set: (k: string, v: V) => void; saved: Record<string, V> }) {
  return (
    <>
      <Card className="set-group">
        <div className="gh row"><div><b>Comptes</b><div>{users.length} comptes · synchronisés depuis Active Directory</div></div><button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => toast('Invitation : phase 2', 'info')}><Plus size={13} />Inviter</button></div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>Utilisateur</th><th>Rôle</th><th>MFA</th><th>Dernière connexion</th></tr></thead>
          <tbody>{users.map(u => (
            <tr key={u.login} style={vals['role.' + u.login] !== saved['role.' + u.login] ? { boxShadow: 'inset 3px 0 0 var(--warn)' } : undefined}>
              <td><div className="row"><UserAvatar login={u.login} name={u.name} size={30} me={u.login === currentUser().login} /><div><b>{u.name}</b><div className="faint mono" style={{ fontSize: 11 }}>{u.login}</div></div></div></td>
              <td><select className="select" style={{ width: 170, height: 32 }} value={String(vals['role.' + u.login])} onChange={e => set('role.' + u.login, e.target.value)}>{ROLES.map(r => <option key={r}>{r}</option>)}</select></td>
              <td>{u.mfa ? <span className="badge good"><ShieldCheck size={12} />Activé</span> : <span className="badge crit">Non configuré</span>}</td>
              <td className="mono faint">{u.last}</td>
            </tr>))}</tbody>
        </table></div>
      </Card>
      <Delegation />
      <PhotoSyncCard />
      <Card className="set-group">
        <div className="gh"><b>Matrice des droits</b><div>Un utilisateur ne voit que sa propre traçabilité ; un administrateur voit celle de tous les comptes</div></div>
        <div className="table-wrap"><table className="matrix">
          <thead><tr><th>Permission</th>{ROLES.map(r => <th key={r}>{r}</th>)}</tr></thead>
          <tbody>{PERMS.map(([p, a]) => <tr key={p}><td>{p}</td>{a.map((x, i) => <td key={i}>{x ? <Check size={16} color="var(--good)" strokeWidth={2.6} /> : <span className="faint">—</span>}</td>)}</tr>)}</tbody>
        </table></div>
      </Card>
    </>
  );
}

function UsersReal() {
  return (
    <Card className="set-group">
      <div className="gh"><b>Comptes et rôles</b><div>La gestion des comptes (invitation, rôle, désactivation, réinitialisation, sessions, revue des accès) se fait dans Accès &amp; traçabilité, où chaque action est tracée.</div></div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
        <div><div className="lb">Deux rôles</div><div className="ds">Administrateur : gestion complète (comptes, sources, canaux, réglages). Utilisateur : consultation et actions courantes ; ne voit que sa propre traçabilité. Double authentification (TOTP) obligatoire pour tous.</div></div>
        <div className="ctl"><button className="btn primary" onClick={() => { location.hash = 'audit'; }}><Users size={14} />Gérer les comptes</button></div>
      </div>
    </Card>
  );
}

function ApiKeys() {
  return (
    <Card className="set-group">
      <div className="gh row"><div><b>Clés actives</b><div>Une clé n’est affichée qu’une seule fois, à sa création</div></div><button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => toast('Création de clé : phase 2', 'info')}><Plus size={13} />Nouvelle clé</button></div>
      {[['Intégration GitLab CI', 'vgl_••••••••3f9a', 'lecture + scans', '12/03/2027'], ['Tableau de bord Grafana (lecture)', 'vgl_••••••••a71c', 'lecture seule', '02/06/2027']].map(([n, k, s, e]) => (
        <div className="set-row" key={n} style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">{n}</div><div className="ds"><span className="mono">{k}</span> · {s} · expire le {e}</div></div>
          <div className="ctl"><button className="icon-btn" aria-label="Copier l’identifiant" onClick={() => toast('Identifiant copié', 'info')}><Copy size={15} /></button><button className="btn sm danger" onClick={() => toast('Révocation : phase 2', 'info')}>Révoquer</button></div>
        </div>
      ))}
    </Card>
  );
}


