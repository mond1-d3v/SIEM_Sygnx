// Espace réel : charge l'instantané de l'API et remplace SUR PLACE le contenu des tableaux de src/data/mock.ts
// (vides au chargement). Les pages lisent toujours les mêmes exports ; l'application se redessine à chaque mise à jour.
// En mode démo, rien n'est chargé : les données fictives restent en place.
import type { Facts } from './exposure';
import { useSyncExternalStore } from 'react';
import { api, ApiError } from './api';
import { getSession } from '../security/session';
import {
  DEMO, machines, findings, logs, ruleMeta, events24h, alertLevels24h, mitreTop, agentStats, scoreHistory, users, org, notifications, cves,
  type Machine, type Cve, type Finding, type LogLine, type Sev, type User,
} from './mock';

import type { RoleId } from '../../server/roles.ts';

interface EventOut { id: number; at: number; host: string; source: string; level: LogLine['level']; msg: string; fields: Record<string, string>; rule: string; rlevel: number; mitre?: string }
/** Compte connecté tel que le serveur le décrit (rôle effectif, droits, photo de profil). */
export interface Me { login: string; name: string; role: 'admin' | 'user'; roleId?: RoleId; roleLabel?: string; perms?: readonly string[]; avatar?: string | null }
export interface Snapshot {
  serverTime: number; interval: number; publicUrl?: string;
  me: Me;
  org: typeof org;
  machines: Machine[];
  hist: Record<string, { ts: number[]; cpu: number[]; ram: number[]; disk: number[]; netIn: number[]; netOut: number[] }>;
  findings: Finding[]; logs: EventOut[]; alerts: EventOut[];
  events24h: typeof events24h; alertLevels24h: typeof alertLevels24h; mitreTop: typeof mitreTop; agentStats: typeof agentStats;
  scoreHistory: number[];
  users: { login: string; name: string; role: 'admin' | 'user'; roleLabel?: string; avatar?: string | null; lastLogin: number | null; disabled: number }[];
  ad: AdFacts | null;
  cves: (Cve & { estimated?: boolean; kevDue?: string; vector?: string; epssPct?: number | null; ransomware?: boolean })[];
  feeds: { kev: number; kevAt: number | null; epss: number; epssAt?: number | null; epssDate?: string; cvss?: number; kevWithCvss?: number; cvssQueue?: number; nvdKey?: boolean };
  expo: Facts | null;
  logins: { ts: string; login: string; ip: string | null; action: string; result: string }[];
}

/** Faits d'audit Active Directory remontés par l'agent d'un contrôleur de domaine. */
export interface AdFacts {
  collectedAt: string; receivedAt: number; host: string; error: string | null; domain: string | null; forest: string | null; netbios: string | null; dcs: string[];
  users: number | null; krbtgtAgeDays: number | null; domainAdmins: string[]; domainAdminsCount: number | null; kerberoastableAdmins: string[]; kerberoastable: number | null;
  asrep: string[]; inactive180: number | null; neverExpires: number | null; unconstrained: string[]; laps: boolean | null; spoolerOnDc: boolean | null; lmCompat: number | null; gppPasswords: string[];
}
export const adState: { facts: AdFacts | null; expo: Facts | null; feeds: Snapshot['feeds'] | null } = { facts: null, expo: null, feeds: null };

/** Dernières connexions à la console, issues du journal serveur. */
export const logins: { ts: string; login: string; ip: string; action: string; result: 'success' | 'failed' }[] = [];

export type RemoteStatus = 'idle' | 'loading' | 'ready' | 'error';
interface State { status: RemoteStatus; version: number; updatedAt: number; error: string; hist: Snapshot['hist']; interval: number; me: Snapshot['me'] | null; publicUrl: string }
let state: State = { status: 'idle', version: 0, updatedAt: 0, error: '', hist: {}, interval: 30, me: null, publicUrl: '' };
const listeners = new Set<() => void>();
const emit = () => listeners.forEach(l => l());
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };

/** Version des données réelles : à utiliser dans un composant pour se redessiner à chaque actualisation. */
export const useRemote = () => useSyncExternalStore(subscribe, () => state);
export const remoteState = () => state;

/** Compte réellement connecté (espace réel) : session serveur, sinon identifiant de la session locale. Démo : visiteur. */
export function currentUser(): Me {
  if (DEMO) return { login: 'visiteur-demo', name: 'Visiteur', role: 'admin' };
  if (state.me) return state.me;
  const login = getSession()?.user ?? '';
  return { login, name: login, role: 'user' };
}
export const onRemote = subscribe;
/** Photo de profil changée : appliquée tout de suite, sans attendre la prochaine actualisation. */
export function patchMe(p: Partial<Me>) { if (state.me) { state = { ...state, me: { ...state.me, ...p }, version: state.version + 1 }; emit(); } }

const replace = <T,>(arr: T[], next: T[]) => { arr.splice(0, arr.length, ...next); };
const sevOf = (lvl: number): Sev => (lvl >= 12 ? 'critical' : lvl >= 8 ? 'high' : lvl >= 5 ? 'medium' : 'low');
export function ago(ts: number, now = Date.now()) {
  const s = Math.max(0, Math.round((now - ts) / 1000));
  if (s < 60) return 'à l\'instant';
  if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
  if (s < 86_400) return `il y a ${Math.floor(s / 3600)} h`;
  return `il y a ${Math.floor(s / 86_400)} j`;
}
const fmtTime = { format: (t: number) => { const d = new Date(t); return `${d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' })} ${d.toLocaleTimeString('fr-FR')}`; } };
const fmtDate = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short', timeStyle: 'short' });

const pad = (n: number) => String(n).padStart(2, '0');
const localStamp = (iso: string) => { const d = new Date(iso); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };

function apply(s: Snapshot) {
  adState.facts = s.ad ?? null;
  adState.expo = s.expo ?? null;
  adState.feeds = s.feeds ?? null;
  replace(cves, s.cves ?? []);
  replace(logins, (s.logins ?? []).map(l => ({ ts: localStamp(l.ts), login: l.login, ip: l.ip ?? '—', action: l.action, result: l.result === 'success' ? 'success' : 'failed' })));
  replace(machines, s.machines);
  replace(findings, s.findings);
  replace(logs, s.logs.map((e): LogLine => ({ id: e.id, ts: fmtTime.format(e.at), host: e.host, source: e.source, level: e.level, msg: e.msg, fields: e.fields })));
  for (const k of Object.keys(ruleMeta)) delete ruleMeta[Number(k)];
  for (const e of s.logs) ruleMeta[e.id] = { level: e.rlevel, rule: e.rule, mitre: e.mitre };
  replace(events24h, s.events24h);
  Object.assign(alertLevels24h, s.alertLevels24h);
  replace(mitreTop, s.mitreTop);
  Object.assign(agentStats, s.agentStats);
  replace(scoreHistory, s.scoreHistory);
  replace(users, s.users.filter(u => !u.disabled).map((u): User => ({
    login: u.login, name: u.name, role: u.role === 'admin' ? 'admin' : 'user', roleLabel: u.roleLabel ?? (u.role === 'admin' ? 'Administrateur' : 'Utilisateur'), avatar: u.avatar ?? null,
    mfa: true, last: u.lastLogin ? fmtDate.format(u.lastLogin) : 'jamais',
  })));
  Object.assign(org, s.org);
  const offline = s.machines.filter(m => m.status === 'offline' && m.agent?.lastSeen);
  replace(notifications, [
    ...s.alerts.map(a => ({ t: ago(a.at, s.serverTime), sev: sevOf(a.rlevel), title: a.msg.slice(0, 120), body: `${a.host} · règle ${a.rule} · niveau ${a.rlevel}` })),
    ...offline.map(m => ({ t: ago(m.agent!.lastSeen!, s.serverTime), sev: 'high' as Sev, title: `Agent hors ligne : ${m.name}`, body: 'Aucune remontée depuis plus de 3 intervalles.' })),
  ].slice(0, 12));
}

let inflight: Promise<void> | null = null;
/** Recharge l'instantané (une seule requête à la fois). */
export function refresh(): Promise<void> {
  if (DEMO) return Promise.resolve();
  inflight ??= (async () => {
    if (state.status !== 'ready') { state = { ...state, status: 'loading' }; emit(); }
    try {
      const s = await api<Snapshot>('/api/console/snapshot');
      apply(s);
      state = { status: 'ready', version: state.version + 1, updatedAt: Date.now(), error: '', hist: s.hist, interval: s.interval, me: s.me, publicUrl: s.publicUrl ?? '' };
    } catch (e) {
      state = { ...state, status: state.status === 'ready' ? 'ready' : 'error', error: e instanceof ApiError ? e.code : 'erreur' };
    } finally { inflight = null; emit(); }
  })();
  return inflight;
}

let timer: number | undefined;
const onVisible = () => { if (!document.hidden) void refresh(); };
/** Actualisation périodique (15 s), suspendue quand l'onglet est caché. */
export function startRemote() {
  if (DEMO || timer !== undefined) return;
  void refresh();
  timer = window.setInterval(() => { if (!document.hidden) void refresh(); }, 15_000);
  document.addEventListener('visibilitychange', onVisible);
}
export function stopRemote() {
  if (timer !== undefined) { clearInterval(timer); timer = undefined; }
  document.removeEventListener('visibilitychange', onVisible);
}
