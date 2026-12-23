import { lazy, startTransition, Suspense, useEffect, useRef, useState, type ComponentType } from 'react';
import {
  LayoutDashboard, Server, ScrollText, LayoutGrid, Radar, Network, ShieldCheck, Bug, Activity, Swords, FileCode2,
  Store, Plug, UserCheck, Settings, Search, Bell, Sun, Moon, Menu, ChevronDown, ChevronRight, Clock, RefreshCw, HelpCircle,
  LogOut, User, KeyRound, AlarmClock, Check, Building2, CornerDownLeft, Bug as BugIcon,
  Rocket, Globe, Siren, Users, PackageCheck, Radio, LifeBuoy, Scale, Umbrella, FileText, BadgeCheck, Compass, Sparkles, X, Smile, Eye, Lock,
} from 'lucide-react';
import { Toaster, SygnxLogo, SevBadge } from './components/ui';
import { toast } from './components/toast';
import { getTheme, setTheme, type Theme } from './theme';
import { RANGES, RangeCtx, type RangeId } from './store';
import { org, cves, notifications, machines as fleet, findings, alertLevels24h } from './data/mock';
import { MachineAvatar } from './components/machine';
import { UserAvatar } from './components/Avatar';
import { Sidebar, type NavItem } from './components/Sidebar';
import { getSession, startSession, touchSession, endSession, onRemoteLogout, sessionLimits, type EndReason } from './security/session';
import { readRaw, writeRaw, remove, isDemo, DEMO_FLAG } from './security/storage';
import { Tour } from './components/Tour';
import { setup, useSetup } from './data/onboarding';
import { Setup } from './components/Setup';
import { UpdateBanner } from './components/UpdateBanner';
import { PageBoundary } from './components/ErrorBoundary';
import { effectiveRole, getPreview, setPreview, can, ROUTE_PERM, ROLES } from './data/access';
import { record, flushJournal } from './activity/journal';
import { useAssets } from './data/inventory';
import Login from './pages/Login';
import { api, setCsrf } from './data/api';
import { startRemote, stopRemote, useRemote, refresh } from './data/remote';
import { Nis2Chip } from './components/Nis2Chip';
import { InstallModal } from './components/InstallModal';
// Modules des pages : chargés à la demande, puis préchargés en arrière-plan une fois la console affichée,
// pour que chaque navigation soit instantanée.
const TotpEnrol = lazy(() => import('./components/settings/SsoSettings').then(m => ({ default: m.TotpEnrol })));
const PAGES = {
  Dashboard: () => import('./pages/Dashboard'),
  Machines: () => import('./pages/Machines'),
  Logs: () => import('./pages/Logs'),
  Dashboards: () => import('./pages/Dashboards'),
  Scans: () => import('./pages/Scans'),
  Topology: () => import('./pages/Topology'),
  Posture: () => import('./pages/Posture'),
  Cves: () => import('./pages/Cves'),
  Apis: () => import('./pages/Apis'),
  Pentest: () => import('./pages/Pentest'),
  Hardening: () => import('./pages/Hardening'),
  Catalog: () => import('./pages/Catalog'),
  Connectors: () => import('./pages/Connectors'),
  AuditPage: () => import('./pages/Audit'),
  SettingsPage: () => import('./pages/Settings'),
  Exposure: () => import('./pages/Exposure'),
  ActiveDirectory: () => import('./pages/ActiveDirectory'),
  Resilience: () => import('./pages/Resilience'),
  Compliance: () => import('./pages/Compliance'),
  Insurance: () => import('./pages/Insurance'),
  Report: () => import('./pages/Report'),
  Trust: () => import('./pages/Trust'),
  Services: () => import('./pages/Services'),
  Msp: () => import('./pages/Msp'),
  LogSources: () => import('./pages/LogSources'),
  Incidents: () => import('./pages/Incidents'),
  Nis2: () => import('./pages/Nis2'),
};
const Dashboard = lazy(PAGES.Dashboard);
const Machines = lazy(PAGES.Machines);
const Logs = lazy(PAGES.Logs);
const Dashboards = lazy(PAGES.Dashboards);
const Scans = lazy(PAGES.Scans);
const Topology = lazy(PAGES.Topology);
const Posture = lazy(PAGES.Posture);
const Cves = lazy(PAGES.Cves);
const Apis = lazy(PAGES.Apis);
const Pentest = lazy(PAGES.Pentest);
const Hardening = lazy(PAGES.Hardening);
const Catalog = lazy(PAGES.Catalog);
const Connectors = lazy(PAGES.Connectors);
const AuditPage = lazy(PAGES.AuditPage);
const Services = lazy(PAGES.Services);
const Msp = lazy(PAGES.Msp);
const LogSources = lazy(PAGES.LogSources);
const SettingsPage = lazy(PAGES.SettingsPage);
const Exposure = lazy(PAGES.Exposure);
const ActiveDirectory = lazy(PAGES.ActiveDirectory);
const Resilience = lazy(PAGES.Resilience);
const Compliance = lazy(PAGES.Compliance);
const Insurance = lazy(PAGES.Insurance);
const Report = lazy(PAGES.Report);
const Trust = lazy(PAGES.Trust);
const Incidents = lazy(PAGES.Incidents);
const Nis2 = lazy(PAGES.Nis2);

// demo : page visible uniquement dans la démo. L'espace réel se limite aux pages entièrement alimentées par le serveur et les agents :
// une page réelle est réelle ou masquée, jamais à moitié factice.
type Route = NavItem & { el: ComponentType; demo?: true };
const allGroups: { name: string; items: Route[] }[] = [
  { name: 'Supervision', items: [
    { id: 'overview', label: "Vue d'ensemble", icon: LayoutDashboard, el: Dashboard },
    { id: 'machines', label: 'Agents & actifs', icon: Server, el: Machines, badge: { n: fleet.length } },
    { id: 'incidents', label: 'Incidents', icon: Siren, el: Incidents, badge: { n: 2, tone: 'crit' } },
    { id: 'logs', label: 'Recherche', icon: ScrollText, el: Logs },
    { id: 'dashboards', label: 'Tableaux de bord', icon: LayoutGrid, el: Dashboards, demo: true },
    { id: 'topology', label: 'Cartographie', icon: Network, el: Topology },
  ] },
  { name: 'Sécurité', items: [
    { id: 'posture', label: 'Score & correctifs', icon: ShieldCheck, el: Posture, badge: { n: 2, tone: 'crit' } },
    { id: 'cves', label: 'Vulnérabilités', icon: Bug, el: Cves, badge: { n: 'KEV 2', tone: 'warn' } },
    { id: 'exposure', label: 'Exposition externe', icon: Globe, el: Exposure },
    { id: 'ad', label: 'Active Directory', icon: Users, el: ActiveDirectory },
    { id: 'resilience', label: 'Résilience rançongiciel', icon: LifeBuoy, el: Resilience, demo: true },
    { id: 'scans', label: 'Scans', icon: Radar, el: Scans, demo: true },
    { id: 'pentest', label: 'Contrôle de configuration web', icon: Swords, el: Pentest, demo: true },
    { id: 'hardening', label: 'Hardening & IaC', icon: FileCode2, el: Hardening, demo: true },
    { id: 'apis', label: 'Santé des API', icon: Activity, el: Apis, demo: true },
  ] },
  { name: 'Conformité', items: [
    { id: 'compliance', label: 'Conformité NIS2', icon: Scale, el: Compliance },
    { id: 'nis2', label: 'Crise NIS2 · art. 23', icon: AlarmClock, el: Nis2 },
    { id: 'report', label: 'Rapport de direction', icon: FileText, el: Report },
    { id: 'insurance', label: 'Assurance cyber', icon: Umbrella, el: Insurance, demo: true },
  ] },
  { name: 'Plateforme', items: [
    { id: 'sources', label: 'Sources de journaux', icon: Radio, el: LogSources },
    { id: 'connectors', label: 'Connecteurs', icon: Plug, el: Connectors },
    { id: 'catalog', label: 'Catalogue', icon: Store, el: Catalog, demo: true },
    { id: 'services', label: 'Services & mises à jour', icon: PackageCheck, el: Services },
    { id: 'msp', label: 'Organisations clientes', icon: Building2, el: Msp },
    { id: 'audit', label: 'Accès & traçabilité', icon: UserCheck, el: AuditPage },
    { id: 'settings', label: 'Paramètres', icon: Settings, el: SettingsPage },
    { id: 'trust', label: 'Programme pilote', icon: BadgeCheck, el: Trust },
  ] },
];
const groups = isDemo() ? allGroups : allGroups.map(g => ({ ...g, items: g.items.filter(i => !i.demo) })).filter(g => g.items.length);
const all = groups.flatMap(g => g.items.map(i => ({ ...i, group: g.name })));

export default function App() {
  const [authed, setAuthed] = useState(() => getSession() !== null);
  // Espace réel : la session de référence est le cookie HttpOnly posé par le serveur. Au chargement, on vérifie
  // qu'elle est toujours valide et on récupère le jeton anti-CSRF ; sinon, retour à l'écran de connexion.
  const [server, setServer] = useState<'checking' | 'up' | 'down'>(() => (isDemo() ? 'up' : 'checking'));
  const [serverMe, setServerMe] = useState<{ login: string; name: string } | null>(null);
  const remote = useRemote();
  const [route, setRoute] = useState(() => location.hash.slice(1) || 'overview');
  const [install, setInstall] = useState(false);
  const [theme, setT] = useState<Theme>(getTheme());
  const [menu, setMenu] = useState(false);
  const [collapsed, setCollapsed] = useState(() => readRaw('vigilo-collapsed') === '1');
  const [range, setRange] = useState<RangeId>('24h');
  const [pop, setPop] = useState<'' | 'time' | 'notif' | 'user' | 'org'>('');
  const [cmdk, setCmdk] = useState(false);
  const [enrol, setEnrol] = useState(false);
  const [updated, setUpdated] = useState(() => new Date());
  const demo = isDemo();
  const me = demo ? { login: 'visiteur-demo', name: 'Visiteur' } : serverMe ?? remote.me ?? { login: getSession()?.user ?? '', name: getSession()?.user ?? '' };
  const [tour, setTour] = useState<number | null>(() => { const v = Number(readRaw('vigilo-tour', 'session')); return demo && Number.isInteger(v) && v >= 0 ? v : null; });
  // Rôles délégués (option) : la navigation se limite au périmètre du rôle effectif (ou de l'aperçu « voir en tant que »).
  const [, setPreviewTick] = useState(0);
  useEffect(() => { const f = () => setPreviewTick(n => n + 1); window.addEventListener('sygnx:role-preview', f); return () => window.removeEventListener('sygnx:role-preview', f); }, []);
  const roleId = effectiveRole(); const role = { id: roleId, name: ROLES[roleId].label };
  const previewing = getPreview();
  // Tant que le serveur n'a pas décrit le compte, rien n'est masqué (le serveur refuse de toute façon ce qui n'est pas permis).
  const known = demo || !!remote.me;
  const navGroups0 = known ? groups.map(g => ({ ...g, items: g.items.filter(i => can(roleId, ROUTE_PERM[i.id])) })).filter(g => g.items.length) : groups;
  // Espace réel : pastilles calculées sur les vraies données (rien quand il n'y a rien).
  const realBadge = (id: string): NavItem['badge'] => {
    const kev = cves.filter(c => c.kev).length, crit = findings.filter(f => f.sev === 'critical').length;
    if (id === 'machines') return fleet.length ? { n: fleet.length } : undefined;
    if (id === 'incidents') return alertLevels24h.critical ? { n: alertLevels24h.critical, tone: 'crit' } : undefined;
    if (id === 'posture') return crit ? { n: crit, tone: 'crit' } : undefined;
    if (id === 'cves') return kev ? { n: `KEV ${kev}`, tone: 'warn' } : undefined;
    return undefined;
  };
  const navGroups = demo ? navGroups0 : navGroups0.map(g => ({ ...g, items: g.items.map(i => ({ ...i, badge: realBadge(i.id) })) }));
  // Assistant de première connexion : plein écran tant qu'il n'est ni terminé ni reporté (hors démo, où il s'ouvre à la demande).
  const setupState = useSetup();
  const [setupOpen, setSetupOpen] = useState(false);
  const showSetup = setupOpen || (!demo && !setupState.done);
  const openSetup = () => { setPop(''); setup.set(s => ({ ...s, done: false })); setSetupOpen(true); record({ category: 'onboarding', action: 'Assistant de configuration rouvert', result: 'info' }); };
  const goTour = (n: number | null) => { setTour(n); if (n === null) remove('vigilo-tour', 'session'); else writeRaw('vigilo-tour', String(n), 'session'); };
  const leaveDemo = () => { record({ category: 'demo', action: 'Sortie de la démo' }); void flushJournal().then(() => { endSession('logout', false); history.replaceState(null, '', location.pathname); location.reload(); }); };

  useEffect(() => {
    const h = () => {
      const id = location.hash.slice(1) || 'overview'; const r = all.find(x => x.id === id);
      if (r && getSession()) record({ category: 'navigation', action: `Consultation : ${r.label}`, result: 'info' });
      startTransition(() => setRoute(id)); setMenu(false); window.scrollTo({ top: 0 }); };
    const t = () => setT(getTheme());
    const k = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setCmdk(c => !c); } };
    const c = () => setPop('');
    window.addEventListener('hashchange', h); window.addEventListener('vigilo-theme', t); window.addEventListener('keydown', k); window.addEventListener('click', c);
    const iv = setInterval(() => setUpdated(new Date()), 30000);
    return () => { window.removeEventListener('hashchange', h); window.removeEventListener('vigilo-theme', t); window.removeEventListener('keydown', k); window.removeEventListener('click', c); clearInterval(iv); };
  }, []);
  useEffect(() => { writeRaw('vigilo-collapsed', collapsed ? '1' : '0'); }, [collapsed]);
  // Espace réel : état de la session serveur au chargement.
  useEffect(() => {
    if (demo) return;
    api<{ user: { login: string; name: string; totp?: boolean } | null; csrf: string | null }>('/api/auth/state')
      .then(st => {
        setServer('up'); setCsrf(st.csrf);
        // Retour de l'annuaire (SSO) : la session serveur est ouverte, on ouvre la session de la console.
        if (st.user && location.hash === '#sso-ok') {
          history.replaceState(null, '', location.pathname + location.search);
          if (!getSession()) { startSession(st.user.login); record({ category: 'auth', action: 'Connexion réussie (authentification unique)' }); setAuthed(true); }
        }
        if (st.user) { setServerMe(st.user); if (st.user.totp === false && !readRaw('sygnx-totp-later', 'session')) setEnrol(true); }
        else if (getSession()) { endSession('expired', false); setAuthed(false); }
      })
      .catch(() => { setServer('down'); if (getSession()) { endSession('expired', false); setAuthed(false); } });
  }, [demo]);
  // Données réelles : actualisation périodique tant que la console est ouverte ; session serveur expirée → déconnexion.
  useEffect(() => {
    if (demo || !authed || server !== 'up') return;
    startRemote();
    const unauth = () => { endSession('expired', false); setAuthed(false); setServerMe(null); setTimeout(() => toast('Session expirée : reconnectez-vous.', 'info'), 50); };
    const mfa = () => setEnrol(true);
    window.addEventListener('sygnx:unauth', unauth); window.addEventListener('sygnx:mfa-required', mfa);
    return () => { stopRemote(); window.removeEventListener('sygnx:unauth', unauth); window.removeEventListener('sygnx:mfa-required', mfa); };
  }, [demo, authed, server]);
  // Préchargement des pages pendant les temps morts du navigateur, une fois connecté.
  useEffect(() => {
    if (!authed) return;
    const run = () => { for (const load of Object.values(PAGES)) void load(); };
    if ('requestIdleCallback' in window) { const id = requestIdleCallback(run, { timeout: 4000 }); return () => cancelIdleCallback(id); }
    const t = setTimeout(run, 2000); return () => clearTimeout(t);
  }, [authed]);
  // Première arrivée dans la démo (après le rechargement) : on l'inscrit dans le journal de la démo.
  useEffect(() => {
    const t = readRaw('vigilo-demo-start', 'session');
    if (demo && t) { remove('vigilo-demo-start', 'session'); record({ category: 'demo', action: t === 'exposure' ? 'Démo lancée : diagnostic gratuit de domaine' : 'Démo lancée sans inscription' }); }
  }, [demo]);

  // Expiration de session : inactivité, durée maximale, déconnexion depuis un autre onglet.
  useEffect(() => {
    if (!authed) return;
    const out = (reason: EndReason) => { setAuthed(false); setPop(''); setCmdk(false); setTimeout(() => toast(reason === 'expired' ? 'Session expirée : reconnectez-vous.' : 'Vous avez été déconnecté.', 'info'), 50); };
    let lastTouch = 0; let warned = false;
    const activity = () => { const n = Date.now(); if (n - lastTouch > 10_000) { lastTouch = n; warned = false; touchSession(); } };
    const evs = ['pointerdown', 'keydown', 'wheel', 'touchstart'] as const;
    evs.forEach(e => window.addEventListener(e, activity, { passive: true }));
    const check = setInterval(() => {
      const s = getSession(); if (!s) { out('expired'); return; }
      const left = sessionLimits().idleMs - (Date.now() - s.lastActivity);
      if (left < 60_000 && !warned) { warned = true; toast('Votre session expire dans 1 minute sans activité.', 'info'); }
    }, 10_000);
    // La démo et l'espace réel sont indépendants : une déconnexion dans l'un ne ferme pas l'autre.
    const offRemote = demo ? () => {} : onRemoteLogout(out);
    return () => { evs.forEach(e => window.removeEventListener(e, activity)); clearInterval(check); offRemote(); };
  }, [authed, demo]);

  if (server === 'checking') return <div className="boot" role="status" aria-label="Chargement" />;
  if (!authed) {
    if (route === 'trust') return <><Suspense fallback={null}><Trust standalone onBack={() => (location.hash = '')} /></Suspense><Toaster /></>;
    return <><Login serverDown={server === 'down'} onLogin={(user, method) => { startSession(user); record({ category: 'auth', action: `Connexion réussie (${method})` }); setServerMe(null); setAuthed(true); void api<{ user: { login: string; name: string } | null }>('/api/auth/state').then(st => setServerMe(st.user)); }}
      onDemo={target => {
        // La démo tourne dans un espace isolé (sessionStorage, préfixe « demo: ») : on recharge pour que
        // tous les magasins de données relisent cet espace vide au lieu des données réelles.
        writeRaw(DEMO_FLAG, '1', 'session'); startSession('visiteur-demo');
        if (target === 'overview') writeRaw('vigilo-tour', '0', 'session');
        writeRaw('vigilo-demo-start', target, 'session');
        // replaceState : pas d'événement hashchange, donc aucune écriture du journal pendant le basculement.
        history.replaceState(null, '', '#' + target); location.reload();
      }} /><Toaster /></>;
  }

  if (showSetup) return <><Setup onDone={() => { setSetupOpen(false); setRoute(location.hash.slice(1) || 'overview'); window.scrollTo({ top: 0 }); }} /><Toaster /></>;

  const current = all.find(r => r.id === route) ?? all[0];

  const allowed = !known || can(roleId, ROUTE_PERM[current.id]);
  const Page = current.el;
  const toggle = (p: typeof pop) => (e: React.MouseEvent) => { e.stopPropagation(); setPop(x => (x === p ? '' : p)); };

  return (
    <RangeCtx.Provider value={{ range, setRange }}>
      <div className={`app ${collapsed ? 'collapsed' : ''}`}>
        <header className="appbar">
          <button className="ab-btn only-sm" onClick={() => setMenu(m => !m)} aria-label="Menu"><Menu size={18} /></button>
          <div className="brand">
            <SygnxLogo height={34} />
          </div>
          <div style={{ position: 'relative' }} className="hide-sm">
            <button className="ab-btn org-switch" onClick={toggle('org')}>
              <div className="org-logo">{org.short}</div>
              <div style={{ textAlign: 'left' }}><div className="o1">{org.name}</div><div className="o2"><span className="env-dot" />{org.env} · {org.sites} sites</div></div>
              <ChevronDown size={14} color="var(--ink-muted)" />
            </button>
            {pop === 'org' && (
              <div className="popover" style={{ left: 0, right: 'auto', width: 300 }} onClick={e => e.stopPropagation()}>
                <div className="ph"><Building2 size={15} />Organisations</div>
                <div style={{ padding: 6 }}>
                  {(demo ? [[org.name, 'Production', true], [org.name, 'Préproduction', false], ['Filiale Lyon', 'Production', false]] : [[org.name, org.env, true]]).map(([n, e, on], i) => (
                    <button key={i} className="menu-item" onClick={() => { setPop(''); record({ category: 'navigation', action: `Changement d'environnement : ${n} · ${e}`, result: 'info' }); toast(`Environnement « ${n} · ${e} »`, 'info'); }}>
                      <div className="org-logo" style={{ width: 24, height: 24, fontSize: 10, background: i === 2 ? 'var(--s3)' : undefined }}>{i === 2 ? 'FL' : org.short}</div>
                      <div><div style={{ fontWeight: 600 }}>{n as string}</div><div className="faint" style={{ fontSize: 11.5 }}>{e as string}</div></div>
                      {on && <Check size={15} color="var(--accent)" style={{ marginLeft: 'auto' }} />}
                    </button>
                  ))}
                </div>
                <div style={{ padding: '0 6px 6px' }}><button className="menu-item" onClick={() => { setPop(''); location.hash = 'msp'; }}><Building2 size={15} />Vue prestataire : organisations clientes</button></div>
              </div>
            )}
          </div>
          <div className="ab-search" onClick={() => setCmdk(true)}><Search size={15} /><span className="hide-sm">Rechercher un agent, une IP, une CVE, une page…</span><span className="kbd hide-sm">Ctrl K</span></div>
          <div className="row" style={{ marginLeft: 'auto', gap: 6 }}>
            <Nis2Chip />
            <div style={{ position: 'relative' }}>
              <button className="ab-btn outline" onClick={toggle('time')}><Clock size={15} /><span className="hide-sm">{RANGES.find(r => r.id === range)!.label}</span><ChevronDown size={14} /></button>
              {pop === 'time' && (
                <div className="popover" style={{ width: 260 }} onClick={e => e.stopPropagation()}>
                  <div className="ph"><Clock size={15} />Période</div>
                  <div style={{ padding: 6 }}>{RANGES.map(r => <button key={r.id} className="menu-item" onClick={() => { setRange(r.id); setPop(''); }}>{r.label}{range === r.id && <Check size={15} color="var(--accent)" style={{ marginLeft: 'auto' }} />}</button>)}</div>
                </div>
              )}
            </div>
            <button className="ab-btn hide-sm" title="Actualiser" onClick={() => { void refresh().then(() => { setUpdated(new Date()); toast('Données actualisées', 'info'); }); }}><RefreshCw size={16} /></button>
            <div className="ab-sep hide-sm" />
            <button className="ab-btn" onClick={() => { const t = theme === 'dark' ? 'light' : 'dark'; setTheme(t); record({ category: 'config', action: `Thème ${t === 'dark' ? 'sombre' : 'clair'} activé`, result: 'info' }); }} aria-label="Thème">{theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}</button>
            <div style={{ position: 'relative' }}>
              <button className="ab-btn" onClick={toggle('notif')} aria-label="Notifications"><Bell size={17} />{notifications.length > 0 && <span className="dot" />}</button>
              {pop === 'notif' && (
                <div className="popover" onClick={e => e.stopPropagation()}>
                  <div className="ph"><Bell size={15} />Notifications{notifications.some(n => n.sev === 'critical') && <span className="badge crit" style={{ marginLeft: 'auto' }}>{notifications.filter(n => n.sev === 'critical').length} critique(s)</span>}</div>
                  <div style={{ maxHeight: 360, overflow: 'auto', padding: '4px 14px' }}>
                    {!notifications.length && <div className="faint" style={{ padding: '18px 0', textAlign: 'center', fontSize: 13 }}>Aucune alerte pour le moment.</div>}
                    <div className="list">{notifications.map((n, i) => (
                      <div className="list-row" key={i} style={{ alignItems: 'flex-start' }}><SevBadge sev={n.sev} label=" " /><div className="grow"><div className="t" style={{ whiteSpace: 'normal' }}>{n.title}</div><div className="s" style={{ whiteSpace: 'normal' }}>{n.body}</div></div><span className="faint" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>{n.t}</span></div>
                    ))}</div>
                  </div>
                  <div style={{ padding: 10, borderTop: '1px solid var(--border)', textAlign: 'center' }}><button className="btn ghost" onClick={() => { setPop(''); location.hash = 'logs'; }}>Voir toutes les alertes</button></div>
                </div>
              )}
            </div>
            <a className="ab-btn hide-sm" aria-label="Documentation" title="Documentation" href="https://github.com/mond1-d3v/SIEM_Sygnx#readme" target="_blank" rel="noopener noreferrer"><HelpCircle size={17} /></a>
            <div style={{ position: 'relative' }}>
              <button className="ab-btn" style={{ padding: 2 }} onClick={toggle('user')} aria-label="Mon compte"><UserAvatar me login={me.login} name={me.name} size={32} /></button>
              {pop === 'user' && (
                <div className="popover" style={{ width: 260 }} onClick={e => e.stopPropagation()}>
                  <div style={{ padding: 14, display: 'flex', gap: 10, alignItems: 'center', borderBottom: '1px solid var(--border)' }}><UserAvatar me login={me.login} name={me.name} size={40} /><div><div style={{ fontWeight: 650 }}>{me.name}</div><div className="faint" style={{ fontSize: 12 }}>{demo ? 'Démo · données fictives' : `${me.login} · ${remote.me?.roleLabel ?? (remote.me?.role === 'admin' ? 'Administrateur' : 'Utilisateur')}`}</div></div></div>
                  <div style={{ padding: 6 }}>
                    <button className="menu-item" onClick={() => { writeRaw('vigilo-settings-tab', 'profile', 'session'); setPop(''); location.hash = 'settings'; window.dispatchEvent(new CustomEvent('sygnx:settings-tab', { detail: 'profile' })); }}><Smile size={15} />Changer d'avatar</button>
                    <button className="menu-item" onClick={openSetup}><Rocket size={15} />Assistant de configuration</button>
                    <button className="menu-item" onClick={() => (location.hash = 'audit')}><User size={15} />Mon activité</button>
                    <button className="menu-item" onClick={() => { writeRaw('vigilo-settings-tab', 'security', 'session'); location.hash = 'settings'; window.dispatchEvent(new CustomEvent('sygnx:settings-tab', { detail: 'security' })); }}><KeyRound size={15} />Sécurité du compte (MFA)</button>
                    <button className="menu-item" onClick={() => (location.hash = 'settings')}><Settings size={15} />Paramètres</button>
                    <div className="sep" style={{ margin: '6px 0' }} />
                    <button className="menu-item" style={{ color: 'var(--crit-ink)' }} onClick={() => { if (demo) { leaveDemo(); return; } record({ category: 'auth', action: 'Déconnexion' }); void api('/api/auth/logout', { method: 'POST', body: {} }).catch(() => {}); endSession('logout'); setPop(''); setAuthed(false); setServerMe(null); }}><LogOut size={15} />{demo ? 'Quitter la démo' : 'Se déconnecter'}</button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        <div className="body">
          <Sidebar groups={navGroups} current={current.id} collapsed={collapsed} onCollapse={setCollapsed} open={menu} />

          <div className="main">
            {demo && (
              <div className="demo-bar">
                <Sparkles size={15} /><span><b>Mode démo</b> · données fictives, vos actions restent dans cet onglet et sont effacées en quittant.</span>
                <div className="row" style={{ gap: 6, marginLeft: 'auto' }}>
                  {tour === null && <button className="btn sm" onClick={() => { record({ category: 'demo', action: 'Visite guidée lancée', result: 'info' }); goTour(0); }}><Compass size={13} />Visite guidée</button>}
                  <button className="btn sm primary" onClick={() => { record({ category: 'demo', action: "Demande de création d'espace" }); setInstall(true); }}>Créer mon espace</button>
                  <button className="btn sm" onClick={leaveDemo}><X size={13} />Quitter</button>
                </div>
              </div>
            )}
            {install && <InstallModal onClose={() => setInstall(false)} />}
            {!demo && <UpdateBanner />}
            {previewing && (
              <div className="demo-bar preview-bar">
                <Eye size={15} /><span><b>Aperçu en tant que « {role.name} »</b> · vous voyez la console avec les droits de ce rôle.</span>
                <button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => { setPreview(null); record({ category: 'access', action: 'Fin de l\'aperçu par rôle', result: 'info' }); }}><X size={13} />Quitter l'aperçu</button>
              </div>
            )}
            <div className="subbar">
              <div className="crumbs"><span>{org.name}</span><ChevronRight size={13} /><span>{current.group}</span><ChevronRight size={13} /><b>{current.label}</b></div>
              <div className="right hide-sm">
                <span className="faint" style={{ fontSize: 12 }}>Mis à jour à {(demo || !remote.updatedAt ? updated : new Date(remote.updatedAt)).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: demo ? undefined : '2-digit' })}</span>
                <span className="live-tag">Flux en direct</span>
              </div>
            </div>
            <main className="page" key={current.id}>{allowed ? <PageBoundary name={current.label}><Suspense fallback={<div className="faint" role="status" style={{ padding: 24 }}>Chargement…</div>}><Page /></Suspense></PageBoundary> : <div className="page-error" role="alert"><Lock size={22} /><div><b>Accès restreint</b><div className="faint">Votre rôle « {role.name} » ne donne pas accès à « {current.label} ». Demandez ce droit à un administrateur.</div></div></div>}</main>
          </div>
        </div>
        {cmdk && <CommandPalette onClose={() => setCmdk(false)} />}
        {demo && tour !== null && <Tour step={tour} onStep={goTour} onEnd={() => goTour(null)} />}
        {enrol && !demo && <Suspense fallback={null}><TotpEnrol onClose={() => { writeRaw('sygnx-totp-later', '1', 'session'); setEnrol(false); }} onDone={() => setEnrol(false)} /></Suspense>}
        <Toaster />
      </div>
    </RangeCtx.Provider>
  );
}

function CommandPalette({ onClose }: { onClose: () => void }) {
  const machines = useAssets();
  const [q, setQ] = useState(''); const [sel, setSel] = useState(0); const ref = useRef<HTMLInputElement>(null);
  useEffect(() => { ref.current?.focus(); }, []);
  const ql = q.toLowerCase();
  const items = [
    ...all.filter(r => !q || r.label.toLowerCase().includes(ql)).map(r => ({ sec: 'Pages', key: r.id, label: r.label, hint: r.group, icon: <r.icon size={16} />, go: r.id })),
    ...machines.filter(m => !q || `${m.name} ${m.ip} ${m.osLabel}`.toLowerCase().includes(ql)).slice(0, q ? 8 : 4).map(m => ({ sec: 'Agents', key: m.id, label: m.name, hint: m.ip, icon: <MachineAvatar m={m} size={20} badge={false} />, go: 'machines' })),
    ...cves.filter(c => q && `${c.id} ${c.title}`.toLowerCase().includes(ql)).slice(0, 5).map(c => ({ sec: 'Vulnérabilités', key: c.id, label: c.id, hint: c.title, icon: <BugIcon size={16} />, go: 'cves' })),
  ];
  const run = (i: number) => { const it = items[i]; if (it) { location.hash = it.go; onClose(); } };
  let last = '';
  return (
    <div className="overlay" onMouseDown={e => e.target === e.currentTarget && onClose()}>
      <div className="cmdk" onKeyDown={e => {
        if (e.key === 'Escape') onClose();
        if (e.key === 'ArrowDown') { e.preventDefault(); setSel(s => Math.min(items.length - 1, s + 1)); }
        if (e.key === 'ArrowUp') { e.preventDefault(); setSel(s => Math.max(0, s - 1)); }
        if (e.key === 'Enter') run(sel);
      }}>
        <div className="cmdk-input"><Search size={18} className="faint" /><input ref={ref} value={q} onChange={e => { setQ(e.target.value); setSel(0); }} placeholder="Tapez une commande, un agent, une IP, une CVE…" /><span className="kbd faint">Échap</span></div>
        <div className="cmdk-list">
          {items.map((it, i) => { const head = it.sec !== last; last = it.sec; return (
            <div key={it.sec + it.key}>
              {head && <div className="cmdk-sec">{it.sec}</div>}
              <div className={`cmdk-item ${i === sel ? 'sel' : ''}`} onMouseEnter={() => setSel(i)} onClick={() => run(i)}>
                <span className="faint" style={{ display: 'grid' }}>{it.icon}</span><span style={{ fontWeight: 550 }}>{it.label}</span><span className="hint">{it.hint}</span>{i === sel && <CornerDownLeft size={14} className="faint" />}
              </div>
            </div>); })}
          {!items.length && <div className="empty">Aucun résultat pour « {q} »</div>}
        </div>
      </div>
    </div>
  );
}
