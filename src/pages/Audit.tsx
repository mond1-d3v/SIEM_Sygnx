// Accès & traçabilité : gestion des comptes (cycle de vie complet), sessions, invitations, revue périodique des accès
// et journal d'audit infalsifiable (chaîne SHA-256) avec recherche, filtres, export et contrôle d'intégrité.
// Conçu pour répondre aux exigences ISO/IEC 27001:2022 A.5.15 à A.5.18 (contrôle d'accès, identités, droits)
// et A.8.15 / A.8.16 (journalisation, surveillance).
import { UserAvatar } from '../components/Avatar';
import { ROLES, ROLE_IDS, type RoleId } from '../data/access';
import { ROLE_AVATAR } from '../../server/roles.ts';
import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import {
  LogIn, XCircle, Info, ShieldCheck, Eye, Download, Search, ChevronDown, ChevronRight, Fingerprint, ShieldAlert, Terminal, Monitor, MapPin,
  UserPlus, Users, KeyRound, Ban, RotateCcw, LogOut, Pencil, ClipboardCheck, Loader2, Copy, History, UserCheck, Clock,
} from 'lucide-react';
import { Card, Segmented, Help, Modal } from '../components/ui';
import { DemoNotice } from '../components/DemoNotice';
import { toast } from '../components/toast';
import { users as demoUsers, audit as history, DEMO } from '../data/mock';
import { useJournal, verifyJournal, record, toCsv, download, fmtTs, CATEGORY_LABEL, type Category, type Entry } from '../activity/journal';
import { api, errorText } from '../data/api';
import { currentUser, ago } from '../data/remote';
import { PAGE_HELP } from '../data/help';

// ---------------------------------------------------------------- Types
interface Account { login: string; name: string; role: 'admin' | 'user'; roleId?: RoleId; avatar?: string | null; roleLabel: string; email: string | null; title: string | null; createdAt: number | null; createdBy: string | null; lastLogin: number | null; lastIp: string | null; disabled: boolean; disabledAt: number | null; disabledBy: string | null; mfa: boolean; sessions: number; lastSeen: number | null; failed30d: number; inactiveDays: number | null }
interface Invite { id: string; login: string; name: string; role: string; roleLabel?: string; expires: number; createdBy: string | null; createdAt: number | null; reset: boolean }
interface Sess { id: string; login: string; createdAt: number; lastSeen: number; ip: string | null; client: string | null }
interface Review { at: number; by: string; count: number; note: string; dueAt: number }
interface AccessData { users: Account[]; invites: Invite[]; sessions: Sess[]; review: Review | null; reviewDays: number }
type Row = Entry & { past?: boolean; ip?: string };

const DAY = 86_400_000;
const fmtDate = (t: number | null) => (t ? new Date(t).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }) : '—');
const client = (ua: string | null | undefined) => { if (!ua) return '—'; const b = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Navigateur'; const o = /Windows/.test(ua) ? 'Windows' : /Mac OS/.test(ua) ? 'macOS' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : ''; return o ? `${b} · ${o}` : b; };

// ---------------------------------------------------------------- Démo (données fictives, aucun appel serveur)
const NOW = Date.now();
const DEMO_ROLES: RoleId[] = ['admin', 'infra', 'security', 'operator', 'auditor'];
const DEMO_ACCESS: AccessData = {
  users: demoUsers.map((u, i): Account => ({
    login: u.login, name: u.name, role: u.role === 'admin' ? 'admin' : 'user', roleId: DEMO_ROLES[i] ?? 'operator', roleLabel: ROLES[DEMO_ROLES[i] ?? 'operator'].label, avatar: u.avatar ?? null,
    email: `${u.login}@groupe-horizon.example`, title: ['RSSI', 'Administratrice systèmes', 'Analyste SOC', 'Technicien réseau', 'Chargée de conformité'][i] ?? null,
    createdAt: NOW - (400 - i * 40) * DAY, createdBy: i ? 't.lefevre' : 'installation', lastLogin: i === 4 ? NOW - 104 * DAY : NOW - (i + 1) * 3_600_000, lastIp: `10.8.0.${14 + i}`,
    disabled: false, disabledAt: null, disabledBy: null, mfa: true, sessions: i < 2 ? 1 : 0, lastSeen: NOW - (i + 1) * 600_000, failed30d: i === 2 ? 3 : 0, inactiveDays: i === 4 ? 104 : 0,
  })),
  invites: [{ id: 'demo0001', login: 'p.martin', name: 'Paul Martin', role: 'user', expires: NOW + 50 * 3_600_000, createdBy: 't.lefevre', createdAt: NOW - 22 * 3_600_000, reset: false }],
  sessions: [{ id: 'demo-s1', login: 't.lefevre', createdAt: NOW - 3_600_000, lastSeen: NOW - 60_000, ip: '10.8.0.14', client: 'Mozilla/5.0 (Windows NT 10.0) Chrome/131' }, { id: 'demo-s2', login: 'c.rousseau', createdAt: NOW - 7_200_000, lastSeen: NOW - 900_000, ip: '10.8.0.22', client: 'Mozilla/5.0 (Macintosh; Mac OS X) Safari/605' }],
  review: { at: NOW - 61 * DAY, by: 't.lefevre', count: 5, note: 'Revue trimestrielle Q3', dueAt: NOW + 29 * DAY }, reviewDays: 90,
};
const toIso = (s: string) => { const [d, t] = s.split(' '); const [dd, mm, yy] = d.split('/'); return new Date(`${yy}-${mm}-${dd}T${t}`).toISOString(); };
const PAST: Row[] = history.map((a, i) => ({
  seq: -i, ts: toIso(a.ts), login: a.login, session: a.ip, ip: a.ip, category: a.action === 'Connexion' ? 'auth' : a.action.startsWith('Correctif') || a.action.startsWith('Tentative') ? 'remediation' : a.action.startsWith('Export') ? 'export' : a.action.startsWith('Installation') ? 'integration' : a.action.includes('scan') ? 'scan' : a.action.includes('tableau') ? 'dashboard' : 'navigation',
  action: a.action === 'Connexion' ? (a.result === 'failed' ? 'Échec de connexion' : 'Connexion réussie') : a.action, target: a.target, result: a.result, prev: '', hash: '', past: true,
}));

// ---------------------------------------------------------------- Page
export default function AuditPage() {
  const me = currentUser();
  const admin = me.role === 'admin';
  const [tab, setTab] = useState<'accounts' | 'journal'>(admin ? 'accounts' : 'journal');
  const [focus, setFocus] = useState('');
  const [check, setCheck] = useState<null | { ok: boolean; count: number; brokenAt?: number; at: string }>(null);
  const verify = async () => {
    const r = DEMO ? await verifyJournal() : await api<{ ok: boolean; count: number; brokenAt: number | null }>('/api/audit/verify').then(x => ({ ok: x.ok, count: x.count, brokenAt: x.brokenAt ?? undefined }), () => null);
    if (!r) { toast('La vérification de la chaîne complète est réservée aux administrateurs.', 'info'); return; }
    setCheck({ ...r, at: new Date().toLocaleTimeString('fr-FR') });
    if (DEMO) record({ category: 'export', action: 'Vérification de l\'intégrité du journal', result: r.ok ? 'success' : 'failed', changes: [`${r.count} entrée(s) contrôlée(s)`] });
    toast(r.ok ? `Journal intègre : ${r.count} entrée(s) vérifiée(s)` : `Journal altéré à partir de l'entrée n° ${r.brokenAt}`, r.ok ? 'good' : 'crit');
  };
  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Accès & traçabilité<Help text={PAGE_HELP.audit} label="Accès & traçabilité" /></h1>
          <p className="page-sub">Comptes, droits, sessions et revue des accès ; journal d'audit horodaté par le serveur et chaîné (SHA-256) : aucune entrée ne peut être modifiée ni supprimée</p></div>
        <div className="page-actions"><button className="btn" onClick={() => void verify()}><Fingerprint size={15} />Vérifier l'intégrité</button></div>
      </div>
      {DEMO && <DemoNotice what="Comptes, sessions et historique fictifs ; aucune action n'est envoyée à un serveur." />}
      {check && <div className="row" style={{ gap: 10, padding: 12, borderRadius: 14, marginBottom: 16, fontSize: 13, background: check.ok ? 'color-mix(in srgb, var(--good) 12%, transparent)' : 'color-mix(in srgb, var(--crit) 12%, transparent)', color: check.ok ? 'var(--good)' : 'var(--crit-ink)' }}>
        {check.ok ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
        {check.ok ? `Chaîne d'empreintes SHA-256 intacte : ${check.count} entrée(s) vérifiée(s) à ${check.at}. Aucune entrée n'a été modifiée, supprimée ou réordonnée.` : `Altération détectée à l'entrée n° ${check.brokenAt} (vérification de ${check.at}).`}
      </div>}
      {admin ? <div className="row" style={{ marginBottom: 16 }}><Segmented value={tab} onChange={setTab} options={[{ v: 'accounts', l: <><Users size={14} />Comptes & accès</> }, { v: 'journal', l: <><History size={14} />Journal d'audit</> }]} /></div>
        : <div className="row" style={{ gap: 10, padding: 12, borderRadius: 14, background: 'var(--info-soft)', color: 'var(--info-ink)', marginBottom: 16, fontSize: 13 }}><Eye size={16} />Vous voyez votre propre activité. La gestion des comptes et le journal de tous les utilisateurs sont réservés aux administrateurs.</div>}
      {tab === 'accounts' && admin ? <Accounts me={me.login} onJournal={l => { setFocus(l); setTab('journal'); }} /> : <Journal key={focus} admin={admin} me={me.login} focus={focus} />}
    </>
  );
}

// ---------------------------------------------------------------- Comptes & accès
type Act = { kind: 'invite' } | { kind: 'code'; login: string; code: string; reset: boolean } | { kind: 'edit'; u: Account } | { kind: 'role'; u: Account } | { kind: 'disable'; u: Account } | { kind: 'reset'; u: Account } | { kind: 'review' };
function Accounts({ me, onJournal }: { me: string; onJournal: (login: string) => void }) {
  const [d, setD] = useState<AccessData | null>(DEMO ? DEMO_ACCESS : null);
  const [act, setAct] = useState<Act | null>(null);
  const [q, setQ] = useState('');
  const [filter, setFilter] = useState<'all' | 'active' | 'disabled' | 'inactive'>('all');
  const [now] = useState(() => Date.now());
  const load = useCallback(() => { if (!DEMO) void api<AccessData>('/api/access/users').then(setD, e => toast(errorText(e), 'crit')); }, []);
  useEffect(() => { load(); if (DEMO) return; const t = setInterval(() => { if (!document.hidden) load(); }, 20_000); return () => clearInterval(t); }, [load]);
  if (!d) return <Card><div className="empty"><Loader2 size={15} className="spin" /> Chargement…</div></Card>;

  const post = (path: string, body: unknown, ok: string, after?: (r: Record<string, unknown>) => void) => {
    if (DEMO) { toast('Démo : action non exécutée (aucun compte réel).', 'info'); setAct(null); return; }
    void api<Record<string, unknown>>(path, { body }).then(r => { toast(ok); setAct(null); after?.(r); load(); }, e => toast(errorText(e), 'crit'));
  };
  const active = d.users.filter(u => !u.disabled);
  const inactive = active.filter(u => (u.inactiveDays ?? 0) >= 90 || (!u.lastLogin && !!u.createdAt && now - u.createdAt > 30 * DAY));
  const ql = q.trim().toLowerCase();
  const shown = d.users.filter(u => (filter === 'all' || (filter === 'active' && !u.disabled) || (filter === 'disabled' && u.disabled) || (filter === 'inactive' && inactive.includes(u)))
    && (!ql || `${u.login} ${u.name} ${u.email ?? ''} ${u.title ?? ''}`.toLowerCase().includes(ql)));
  const overdue = !d.review || d.review.dueAt < now;
  const kpi = (label: string, v: number, tone?: string) => <Card className="c-2"><div className="faint" style={{ fontSize: 12 }}>{label}</div><b style={{ fontSize: 24, color: tone }}>{v}</b></Card>;
  return (
    <div className="grid g-12">
      {kpi('Comptes actifs', active.length)}
      {kpi('Administrateurs', active.filter(u => u.role === 'admin').length)}
      {kpi('Désactivés', d.users.length - active.length)}
      {kpi('Inactifs (≥ 90 j)', inactive.length, inactive.length ? 'var(--warn)' : undefined)}
      {kpi('Sessions ouvertes', d.sessions.length)}
      {kpi('Invitations en attente', d.invites.length)}

      <Card className="c-12">
        <div className="row wrap" style={{ gap: 14 }}>
          <div className="icon-tile"><ClipboardCheck size={18} /></div>
          <div style={{ flex: 1, minWidth: 260 }}><b>Revue périodique des accès</b> <span className="faint">· tous les {d.reviewDays} jours (ISO 27001 A.5.18)</span>
            <div className="faint" style={{ fontSize: 13 }}>{d.review ? <>Dernière revue le {fmtDate(d.review.at)} par {d.review.by} ({d.review.count} comptes){d.review.note ? ` · « ${d.review.note} »` : ''} · prochaine avant le <b style={{ color: overdue ? 'var(--crit-ink)' : undefined }}>{new Date(d.review.dueAt).toLocaleDateString('fr-FR')}</b></> : 'Aucune revue enregistrée : vérifiez la liste ci-dessous puis validez-la.'}</div></div>
          <button className={`btn ${overdue ? 'primary' : ''}`} onClick={() => setAct({ kind: 'review' })}><ClipboardCheck size={15} />Valider la revue</button>
        </div>
      </Card>

      <Card className="c-12 flush" style={{ padding: 0 }}>
        <div className="row wrap" style={{ gap: 10, padding: 14, borderBottom: '1px solid var(--border)' }}>
          <b style={{ fontSize: 15 }}>Comptes · {d.users.length}</b>
          <Segmented value={filter} onChange={setFilter} options={[{ v: 'all', l: 'Tous' }, { v: 'active', l: 'Actifs' }, { v: 'inactive', l: 'Inactifs' }, { v: 'disabled', l: 'Désactivés' }]} />
          <label className="search" style={{ flex: 1, minWidth: 200, maxWidth: 320 }}><Search size={15} /><input value={q} maxLength={80} onChange={e => setQ(e.target.value)} placeholder="Nom, identifiant, e-mail…" /></label>
          <button className="btn primary" style={{ marginLeft: 'auto' }} onClick={() => setAct({ kind: 'invite' })}><UserPlus size={15} />Inviter un utilisateur</button>
        </div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>Utilisateur</th><th>Rôle</th><th>État</th><th>MFA</th><th>Dernière connexion</th><th>Sessions</th><th>Échecs 30 j</th><th>Créé</th><th style={{ textAlign: 'right' }}>Actions</th></tr></thead>
          <tbody>{shown.map(u => { const self = u.login === me; const idle = inactive.includes(u); return (
            <tr key={u.login} style={u.disabled ? { opacity: .62 } : undefined}>
              <td><div className="row" style={{ gap: 10, flexWrap: 'nowrap' }}><UserAvatar login={u.login} name={u.name} size={32} me={self} avatar={u.avatar} />
                <div style={{ minWidth: 0 }}><b>{u.name}</b>{self && <span className="faint"> · vous</span>}<div className="faint mono" style={{ fontSize: 11.5 }}>{u.login}{u.email ? ` · ${u.email}` : ''}</div>{u.title && <div className="faint" style={{ fontSize: 11.5 }}>{u.title}</div>}</div></div></td>
              <td><span className={`badge ${u.role === 'admin' ? 'crit' : ''}`}>{u.roleLabel}</span></td>
              <td>{u.disabled ? <span className="badge" title={u.disabledBy ? `par ${u.disabledBy}` : undefined}><Ban size={11} />désactivé{u.disabledAt ? ` le ${new Date(u.disabledAt).toLocaleDateString('fr-FR')}` : ''}</span> : idle ? <span className="badge warn"><Clock size={11} />inactif{u.inactiveDays ? ` ${u.inactiveDays} j` : ''}</span> : <span className="badge good">actif</span>}</td>
              <td>{u.mfa ? <span className="badge good"><ShieldCheck size={11} />TOTP</span> : <span className="badge crit">absent</span>}</td>
              <td style={{ whiteSpace: 'nowrap' }}>{u.lastLogin ? <>{fmtDate(u.lastLogin)}<div className="faint mono" style={{ fontSize: 11 }}>{u.lastIp ?? ''}</div></> : <span className="faint">jamais</span>}</td>
              <td>{u.sessions || <span className="faint">0</span>}</td>
              <td>{u.failed30d ? <b style={{ color: 'var(--warn)' }}>{u.failed30d}</b> : <span className="faint">0</span>}</td>
              <td className="faint" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{u.createdAt ? new Date(u.createdAt).toLocaleDateString('fr-FR') : '—'}<div style={{ fontSize: 11 }}>{u.createdBy ? `par ${u.createdBy}` : ''}</div></td>
              <td><div className="row-actions">
                <button className="icon-btn" title="Modifier la fiche" aria-label="Modifier la fiche" onClick={() => setAct({ kind: 'edit', u })}><Pencil size={15} /></button>
                <button className="icon-btn" title={self ? 'Impossible sur votre propre compte' : 'Changer le rôle'} aria-label="Changer le rôle" disabled={self || u.disabled} onClick={() => setAct({ kind: 'role', u })}><UserCheck size={15} /></button>
                <button className="icon-btn" title={self ? 'Impossible sur votre propre compte' : 'Réinitialiser mot de passe et MFA'} aria-label="Réinitialiser" disabled={self} onClick={() => setAct({ kind: 'reset', u })}><KeyRound size={15} /></button>
                <button className="icon-btn" title="Fermer ses sessions" aria-label="Fermer ses sessions" disabled={!u.sessions} onClick={() => post(`/api/users/${u.login}/sessions/revoke`, {}, `Sessions de ${u.login} fermées · action tracée`)}><LogOut size={15} /></button>
                {u.disabled ? <button className="icon-btn" title="Réactiver" aria-label="Réactiver" onClick={() => post(`/api/users/${u.login}/enable`, {}, `${u.login} réactivé · action tracée`)}><RotateCcw size={15} /></button>
                  : <button className="icon-btn" title={self ? 'Impossible sur votre propre compte' : 'Désactiver'} aria-label="Désactiver" disabled={self} onClick={() => setAct({ kind: 'disable', u })}><Ban size={15} /></button>}
                <button className="icon-btn" title="Voir son journal" aria-label="Voir son journal" onClick={() => onJournal(u.login)}><History size={15} /></button>
              </div></td>
            </tr>); })}
            {!shown.length && <tr><td colSpan={9} className="empty">Aucun compte ne correspond.</td></tr>}
          </tbody>
        </table></div>
        <div className="faint" style={{ fontSize: 12, padding: '10px 14px', borderTop: '1px solid var(--border)' }}>Un compte n'est jamais supprimé : il est désactivé, pour que son historique reste rattaché à une identité. Changer le rôle, désactiver ou réinitialiser ferme immédiatement les sessions du compte.</div>
      </Card>

      <Card className="c-7 flush" title={`Sessions ouvertes · ${d.sessions.length}`} icon={<Monitor size={18} className="faint" />} style={{ padding: 0 }}>
        <div className="table-wrap"><table className="table"><thead><tr><th>Compte</th><th>Ouverte</th><th>Dernière activité</th><th>Adresse IP</th><th>Client</th><th /></tr></thead>
          <tbody>{d.sessions.map(s => <tr key={s.id}><td><b>{s.login}</b></td><td className="faint">{fmtDate(s.createdAt)}</td><td className="faint">{ago(s.lastSeen)}</td><td className="mono">{s.ip ?? '—'}</td><td className="faint">{client(s.client)}</td>
            <td style={{ textAlign: 'right' }}><button className="btn sm" onClick={() => post(`/api/sessions/${s.id}/revoke`, {}, 'Session fermée · action tracée')}><LogOut size={13} />Fermer</button></td></tr>)}
            {!d.sessions.length && <tr><td colSpan={6} className="empty">Aucune session ouverte.</td></tr>}</tbody></table></div>
      </Card>
      <Card className="c-5 flush" title={`Invitations en attente · ${d.invites.length}`} icon={<UserPlus size={18} className="faint" />} style={{ padding: 0 }}>
        <div className="table-wrap"><table className="table"><thead><tr><th>Compte</th><th>Type</th><th>Expire</th><th /></tr></thead>
          <tbody>{d.invites.map(i => <tr key={i.id}><td><b>{i.login}</b><div className="faint" style={{ fontSize: 11.5 }}>{i.name} · {(i.roleLabel ?? (i.role === 'admin' ? 'Administrateur' : 'Utilisateur')).toLowerCase()}{i.createdBy ? ` · par ${i.createdBy}` : ''}</div></td>
            <td>{i.reset ? <span className="badge warn">réinitialisation</span> : <span className="badge">nouveau compte</span>}</td><td className="faint" style={{ whiteSpace: 'nowrap' }}>{fmtDate(i.expires)}</td>
            <td style={{ textAlign: 'right' }}><button className="btn sm" onClick={() => post(`/api/invites/${i.id}/revoke`, {}, 'Invitation révoquée · action tracée')}><XCircle size={13} />Révoquer</button></td></tr>)}
            {!d.invites.length && <tr><td colSpan={4} className="empty">Aucune invitation en attente.</td></tr>}</tbody></table></div>
      </Card>

      {act?.kind === 'invite' && <InviteModal onClose={() => setAct(null)} onCode={(login, code) => { setAct({ kind: 'code', login, code, reset: false }); load(); }} />}
      {act?.kind === 'code' && <Modal title={act.reset ? `Code de réinitialisation · ${act.login}` : `Invitation créée · ${act.login}`} icon={<KeyRound size={18} />} onClose={() => setAct(null)} footer={<button className="btn primary" onClick={() => setAct(null)}>J'ai transmis le code</button>}>
        <p style={{ marginTop: 0 }}>Transmettez ce code à la personne par un canal sûr (en main propre, téléphone, messagerie interne). Il est valable 72 heures, une seule fois, et n'est plus jamais affiché.</p>
        <div className="row" style={{ gap: 10, justifyContent: 'center', margin: '14px 0' }}><code className="mono" style={{ fontSize: 22, letterSpacing: '.08em', fontWeight: 700 }}>{act.code}</code><button className="icon-btn" aria-label="Copier le code" onClick={() => { void navigator.clipboard.writeText(act.code); toast('Code copié', 'info'); }}><Copy size={15} /></button></div>
        <p className="faint" style={{ fontSize: 12.5, marginBottom: 0 }}>Sur la page de connexion, la personne choisit « J'ai un code d'activation », saisit {act.login} et ce code, puis définit {act.reset ? 'un nouveau' : 'son'} mot de passe et {act.reset ? 'une nouvelle' : 'sa'} double authentification (TOTP).</p>
      </Modal>}
      {act?.kind === 'edit' && <EditModal u={act.u} onClose={() => setAct(null)} onSave={b => post(`/api/users/${act.u.login}/profile`, b, 'Fiche enregistrée · modification tracée')} />}
      {act?.kind === 'role' && <RoleModal u={act.u} onClose={() => setAct(null)} onSave={role => post(`/api/users/${act.u.login}/role`, { role }, 'Rôle modifié · sessions du compte fermées · action tracée')} />}
      {act?.kind === 'disable' && <Modal title={`Désactiver ${act.u.name} ?`} icon={<Ban size={18} />} critical onClose={() => setAct(null)}
        footer={<><button className="btn" onClick={() => setAct(null)}>Annuler</button><button className="btn danger" onClick={() => post(`/api/users/${act.u.login}/disable`, {}, `${act.u.login} désactivé · action tracée`)}><Ban size={14} />Désactiver</button></>}>
        <p style={{ margin: 0 }}>Le compte ne pourra plus se connecter et ses sessions sont fermées immédiatement. Son historique est conservé. Il peut être réactivé à tout moment. À faire dès le départ d'un collaborateur (ISO 27001 A.5.18, A.6.5).</p>
      </Modal>}
      {act?.kind === 'reset' && <Modal title={`Réinitialiser l'accès de ${act.u.name} ?`} icon={<KeyRound size={18} />} onClose={() => setAct(null)}
        footer={<><button className="btn" onClick={() => setAct(null)}>Annuler</button><button className="btn primary" onClick={() => { const u = act.u; post(`/api/users/${u.login}/reset`, {}, 'Code de réinitialisation créé · action tracée', r => setAct({ kind: 'code', login: u.login, code: String(r.code), reset: true })); }}><KeyRound size={14} />Générer un code</button></>}>
        <p style={{ margin: 0 }}>Pour un mot de passe oublié ou un téléphone perdu. Un code à usage unique (72 h) est généré et les sessions du compte sont fermées. Le compte définira un nouveau mot de passe et une nouvelle double authentification avec ce code.</p>
      </Modal>}
      {act?.kind === 'review' && <ReviewModal d={d} onClose={() => setAct(null)} onSave={note => post('/api/access/review', { note }, 'Revue des accès enregistrée dans le journal d\'audit')} />}
    </div>
  );
}

/** Choix d'un rôle : les 6 rôles avec ce qu'ils permettent. */
function RolePicker({ value, onChange }: { value: RoleId; onChange: (r: RoleId) => void }) {
  return (
    <div className="role-pick" role="radiogroup" aria-label="Rôle">{ROLE_IDS.map(id => (
      <label key={id} className={value === id ? 'on' : ''}>
        <input type="radio" name="role" checked={value === id} onChange={() => onChange(id)} />
        <img src={`/avatars/${ROLE_AVATAR[id]}.webp`} alt="" width="34" height="34" />
        <div><b>{ROLES[id].label}</b><span>{ROLES[id].desc}</span></div>
      </label>))}
    </div>
  );
}

function RoleModal({ u, onClose, onSave }: { u: Account; onClose: () => void; onSave: (r: RoleId) => void }) {
  const cur: RoleId = u.roleId ?? (u.role === 'admin' ? 'admin' : 'operator');
  const [r, setR] = useState<RoleId>(cur);
  return (
    <Modal title={`Rôle de ${u.name}`} icon={<UserCheck size={18} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={r === cur} onClick={() => onSave(r)}>Appliquer « {ROLES[r].label} »</button></>}>
      <p style={{ marginTop: 0 }}>Rôle actuel : <b>{ROLES[cur].label}</b>.</p>
      <RolePicker value={r} onChange={setR} />
      <p className="faint" style={{ fontSize: 12.5, marginBottom: 0 }}>Les sessions ouvertes du compte sont fermées pour que le nouveau rôle s'applique immédiatement. Au moins un administrateur actif est toujours conservé.</p>
    </Modal>
  );
}

function InviteModal({ onClose, onCode }: { onClose: () => void; onCode: (login: string, code: string) => void }) {
  const [f, setF] = useState<{ login: string; name: string; role: RoleId }>({ login: '', name: '', role: 'operator' });
  const [busy, setBusy] = useState(false);
  const ok = /^[a-z0-9][a-z0-9._-]{1,63}$/.test(f.login) && f.name.trim().length >= 2;
  const submit = () => {
    if (DEMO) { toast('Démo : aucune invitation n\'est créée.', 'info'); onClose(); return; }
    setBusy(true);
    void api<{ code: string }>('/api/users', { body: { login: f.login, name: f.name.trim(), role: f.role } }).then(r => onCode(f.login, r.code), e => toast(errorText(e), 'crit')).finally(() => setBusy(false));
  };
  return (
    <Modal title="Inviter un utilisateur" icon={<UserPlus size={18} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!ok || busy} onClick={submit}>{busy ? <Loader2 size={14} className="spin" /> : <UserPlus size={14} />}Créer l'invitation</button></>}>
      <div className="field"><label htmlFor="inv-name">Nom complet</label><input id="inv-name" className="input" maxLength={80} value={f.name} onChange={e => setF({ ...f, name: e.target.value })} placeholder="Prénom Nom" /></div>
      <div className="field"><label htmlFor="inv-login">Identifiant</label><input id="inv-login" className="input mono" maxLength={64} value={f.login} onChange={e => setF({ ...f, login: e.target.value.toLowerCase().replace(/[^a-z0-9._-]/g, '') })} placeholder="p.nom" />
        <span className="faint" style={{ fontSize: 12 }}>Minuscules, chiffres, point, tiret. Un identifiant nominatif par personne : pas de compte partagé.</span></div>
      <div className="field"><label>Rôle</label><RolePicker value={f.role} onChange={role => setF({ ...f, role })} /></div>
      <p className="faint" style={{ fontSize: 12.5, margin: 0 }}>Un code d'activation à usage unique, valable 72 h, est généré. La personne définit elle-même son mot de passe et sa double authentification : personne d'autre ne les connaît.</p>
    </Modal>
  );
}
function EditModal({ u, onClose, onSave }: { u: Account; onClose: () => void; onSave: (b: { name: string; email: string; title: string }) => void }) {
  const [f, setF] = useState({ name: u.name, email: u.email ?? '', title: u.title ?? '' });
  return (
    <Modal title={`Fiche de ${u.login}`} icon={<Pencil size={18} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={f.name.trim().length < 2} onClick={() => onSave({ name: f.name.trim(), email: f.email.trim(), title: f.title.trim() })}>Enregistrer</button></>}>
      <div className="field"><label htmlFor="ed-n">Nom complet</label><input id="ed-n" className="input" maxLength={80} value={f.name} onChange={e => setF({ ...f, name: e.target.value })} /></div>
      <div className="field"><label htmlFor="ed-e">E-mail professionnel</label><input id="ed-e" className="input" maxLength={254} value={f.email} onChange={e => setF({ ...f, email: e.target.value })} /></div>
      <div className="field"><label htmlFor="ed-t">Fonction</label><input id="ed-t" className="input" maxLength={80} value={f.title} onChange={e => setF({ ...f, title: e.target.value })} /></div>
    </Modal>
  );
}
function ReviewModal({ d, onClose, onSave }: { d: AccessData; onClose: () => void; onSave: (note: string) => void }) {
  const [note, setNote] = useState('');
  const [ok, setOk] = useState(false);
  return (
    <Modal wide title="Valider la revue des accès" icon={<ClipboardCheck size={18} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!ok} onClick={() => onSave(note.trim())}><ClipboardCheck size={14} />Valider et tracer</button></>}>
      <p style={{ marginTop: 0 }}>Vérifiez que chaque compte correspond à une personne présente dans l'organisation et que son rôle est justifié. L'état de tous les comptes est figé dans le journal d'audit avec votre identifiant : c'est la preuve présentée à l'auditeur.</p>
      <div className="table-wrap" style={{ maxHeight: 260, overflow: 'auto' }}><table className="table"><thead><tr><th>Compte</th><th>Rôle</th><th>État</th><th>Dernière connexion</th></tr></thead>
        <tbody>{d.users.map(u => <tr key={u.login}><td><b>{u.login}</b> <span className="faint">{u.name}</span></td><td>{u.roleLabel}</td><td>{u.disabled ? 'désactivé' : 'actif'}</td><td className="faint">{u.lastLogin ? fmtDate(u.lastLogin) : 'jamais'}</td></tr>)}</tbody></table></div>
      <div className="field" style={{ marginTop: 12 }}><label htmlFor="rv-note">Commentaire (actions décidées, comptes à désactiver…)</label><textarea id="rv-note" className="input" rows={3} maxLength={1000} value={note} onChange={e => setNote(e.target.value)} /></div>
      <label className="row" style={{ gap: 8, fontSize: 13 }}><input type="checkbox" checked={ok} onChange={e => setOk(e.target.checked)} />J'ai vérifié chaque compte et chaque rôle listés ci-dessus.</label>
    </Modal>
  );
}

// ---------------------------------------------------------------- Journal d'audit
interface ServerRow { seq: number; ts: string; login: string; ip?: string; category: string; action: string; target?: string; changes?: string[]; command?: string; result: 'success' | 'failed' | 'info'; route?: string; client?: string; prev: string; hash: string }
const fromServer = (r: ServerRow): Row => ({ seq: r.seq, ts: r.ts, login: r.login, session: r.ip ?? '—', ip: r.ip, category: (r.category in CATEGORY_LABEL ? r.category : 'navigation') as Category, action: r.action, target: r.target, changes: r.changes, command: r.command, result: r.result, route: r.route, client: r.client, prev: r.prev, hash: r.hash });

function Journal({ admin, me, focus }: { admin: boolean; me: string; focus: string }) {
  const local = useJournal();
  const [login, setLogin] = useState(admin ? focus : me);
  const [q, setQ] = useState(''); const [qd, setQd] = useState('');
  const [cat, setCat] = useState<Category | 'all'>('all');
  const [res, setRes] = useState<'all' | 'success' | 'failed' | 'info'>('all');
  const [from, setFrom] = useState(''); const [to, setTo] = useState('');
  const [hideNav, setHideNav] = useState(true);
  const [open, setOpen] = useState<number | null>(null);
  const [srv, setSrv] = useState<{ rows: Row[]; total: number; logins: string[] } | null>(null);
  useEffect(() => { const t = setTimeout(() => setQd(q.trim()), 300); return () => clearTimeout(t); }, [q]);
  const params = useMemo(() => {
    const p = new URLSearchParams();
    if (login) p.set('login', login);
    if (cat !== 'all') p.set('category', cat);
    if (res !== 'all') p.set('result', res);
    if (from) p.set('from', from);
    if (to) p.set('to', to);
    if (qd) p.set('q', qd);
    if (hideNav) p.set('hideNav', '1');
    return p.toString();
  }, [login, cat, res, from, to, qd, hideNav]);
  useEffect(() => {
    if (DEMO) return;
    const load = () => void api<{ rows: ServerRow[]; total: number; logins: string[] }>(`/api/audit/search?${params}${params ? '&' : ''}limit=500`).then(r => setSrv({ rows: r.rows.map(fromServer), total: r.total, logins: r.logins }), e => toast(errorText(e), 'crit'));
    load(); const t = setInterval(() => { if (!document.hidden) load(); }, 15_000);
    return () => clearInterval(t);
  }, [params]);

  const demoRows = useMemo(() => {
    if (!DEMO) return [];
    const all: Row[] = [...local].reverse().concat([...PAST].sort((a, b) => b.ts.localeCompare(a.ts)));
    const ql = qd.toLowerCase();
    return all.filter(r => (!login || r.login === login) && (cat === 'all' || r.category === cat) && (res === 'all' || r.result === res) && !(hideNav && r.category === 'navigation')
      && (!from || r.ts >= new Date(from).toISOString()) && (!to || r.ts < new Date(new Date(to).getTime() + DAY).toISOString())
      && (!ql || `${r.action} ${r.target ?? ''} ${r.command ?? ''} ${(r.changes ?? []).join(' ')}`.toLowerCase().includes(ql)));
  }, [local, login, cat, res, hideNav, from, to, qd]);
  const rows = DEMO ? demoRows : srv?.rows ?? [];
  const total = DEMO ? demoRows.length : srv?.total ?? 0;
  const logins = DEMO ? [...new Set([...demoUsers.map(u => u.login), ...local.map(e => e.login)])] : srv?.logins ?? [me];

  const exportCsv = async () => {
    if (DEMO) {
      const list = demoRows.filter(r => !r.past);
      download(`sygnx-journal-audit-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(list));
      record({ category: 'export', action: `Export CSV du journal d'audit (${list.length} entrée(s))` });
      toast(`Journal exporté : ${list.length} entrée(s) avec leurs empreintes`, 'info'); return;
    }
    try {
      const r = await fetch(`/api/audit/export?${params}`, { credentials: 'same-origin', cache: 'no-store', redirect: 'error' });
      if (!r.ok) throw new Error(String(r.status));
      const url = URL.createObjectURL(await r.blob()); const a = document.createElement('a');
      a.href = url; a.download = `sygnx-journal-audit-${new Date().toISOString().slice(0, 10)}.csv`; a.rel = 'noopener';
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast('Journal exporté (CSV avec empreintes) · export tracé', 'info');
    } catch { toast('Export impossible : réessayez.', 'crit'); }
  };
  const reset = () => { setLogin(admin ? '' : me); setQ(''); setCat('all'); setRes('all'); setFrom(''); setTo(''); setHideNav(true); };
  return (
    <Card className="flush" style={{ padding: 0 }}>
      <div className="row wrap" style={{ gap: 10, padding: 14, borderBottom: '1px solid var(--border)' }}>
        <label className="search" style={{ flex: 1, minWidth: 220, maxWidth: 'none' }}><Search size={15} /><input value={q} onChange={e => setQ(e.target.value)} placeholder="Rechercher une action, une cible, une valeur modifiée…" maxLength={100} /></label>
        {admin && <select className="select" style={{ width: 'auto' }} value={login} onChange={e => setLogin(e.target.value)} aria-label="Compte"><option value="">Tous les comptes</option>{logins.map(l => <option key={l} value={l}>{l}</option>)}</select>}
        <select className="select" style={{ width: 'auto' }} value={cat} onChange={e => setCat(e.target.value as Category | 'all')} aria-label="Catégorie">
          <option value="all">Toutes les catégories</option>{(Object.keys(CATEGORY_LABEL) as Category[]).filter(c => c !== 'demo' || DEMO).map(c => <option key={c} value={c}>{CATEGORY_LABEL[c]}</option>)}</select>
        <Segmented value={res} onChange={setRes} options={[{ v: 'all', l: 'Tout' }, { v: 'success', l: 'Succès' }, { v: 'failed', l: 'Échecs' }, { v: 'info', l: 'Info' }]} />
      </div>
      <div className="row wrap" style={{ gap: 10, padding: '10px 14px', borderBottom: '1px solid var(--border)', fontSize: 13 }}>
        <label className="row" style={{ gap: 6 }}>Du <input type="date" className="input" style={{ width: 150, height: 32 }} value={from} max={to || undefined} onChange={e => setFrom(e.target.value)} /></label>
        <label className="row" style={{ gap: 6 }}>au <input type="date" className="input" style={{ width: 150, height: 32 }} value={to} min={from || undefined} onChange={e => setTo(e.target.value)} /></label>
        <label className="row" style={{ gap: 6 }}><input type="checkbox" checked={hideNav} onChange={e => setHideNav(e.target.checked)} />Masquer la navigation</label>
        <button className="btn sm" onClick={reset}><RotateCcw size={13} />Réinitialiser</button>
        <span className="faint" style={{ marginLeft: 'auto' }}>{total.toLocaleString('fr-FR')} entrée(s){total > rows.length ? ` · ${rows.length} affichées` : ''}</span>
        <button className="btn sm" onClick={() => void exportCsv()}><Download size={13} />Exporter (CSV)</button>
      </div>
      <div className="table-wrap"><table className="table">
        <thead><tr><th style={{ width: 28 }} /><th>Date et heure</th><th>Compte</th><th>Catégorie</th><th>Action</th><th>Cible</th><th>Adresse IP</th><th>Résultat</th></tr></thead>
        <tbody>{rows.slice(0, 500).map(r => { const can = !r.past && !!(r.changes?.length || r.hash); const isOpen = open === r.seq; return (
          <Fragment key={(r.past ? 'p' : 'j') + r.seq}>
            <tr className={can ? 'clickable' : ''} onClick={() => can && setOpen(isOpen ? null : r.seq)}>
              <td className="faint">{can ? (isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />) : null}</td>
              <td className="mono" style={{ whiteSpace: 'nowrap' }}>{fmtTs(r.ts).replace(' ', ' à ')}</td>
              <td><b>{r.login}</b></td>
              <td><span className="badge">{CATEGORY_LABEL[r.category]}</span></td>
              <td>{r.command && <Terminal size={13} className="cmd-ico" aria-label="Commande exécutée" />}{r.action}{r.changes?.length ? <span className="faint" style={{ fontSize: 12 }}> · {r.changes.length} détail(s)</span> : null}</td>
              <td className="muted" style={{ maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={r.target}>{r.target ?? '—'}</td>
              <td className="mono faint">{r.ip ?? r.session}</td>
              <td>{r.result === 'success' ? <span className="badge good"><LogIn size={12} />succès</span> : r.result === 'failed' ? <span className="badge crit"><XCircle size={12} />échec</span> : <span className="badge info"><Info size={12} />info</span>}</td>
            </tr>
            {isOpen && <tr className="detail-row"><td /><td colSpan={7}>
              {r.changes?.length ? <ul className="audit-changes">{r.changes.map((c, i) => <li key={i}>{c}</li>)}</ul> : null}
              {r.command && <div className="cmd-block"><span className="cmd-prompt">$</span>{r.command}</div>}
              {(r.route || r.client) && <div className="row faint" style={{ gap: 14, fontSize: 12, marginBottom: 6 }}>{r.route && <span className="row" style={{ gap: 4 }}><MapPin size={12} />page « {r.route} »</span>}{r.client && <span className="row" style={{ gap: 4 }}><Monitor size={12} />{client(r.client)}</span>}</div>}
              <div className="mono faint" style={{ fontSize: 11, wordBreak: 'break-all' }}>n° {r.seq} · empreinte {r.hash} · précédente {r.prev.slice(0, 16)}…</div>
            </td></tr>}
          </Fragment>); })}
          {!rows.length && <tr><td colSpan={8} className="empty">{!DEMO && !srv ? <><Loader2 size={14} className="spin" /> Chargement…</> : 'Aucune entrée ne correspond aux filtres.'}</td></tr>}
        </tbody>
      </table></div>
    </Card>
  );
}
