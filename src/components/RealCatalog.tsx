// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Catalogue de l'espace réel : uniquement ce qui fonctionne vraiment.
//  1. Outils installés par l'agent Sygnx (paquets officiels de la distribution, téléchargement signé Microsoft) ;
//  2. Fonctions intégrées à Sygnx (pages de la console) ;
//  3. Produits tiers à relier par un connecteur (API, webhook, syslog).
// Rien n'est simulé : l'état affiché est celui des tâches exécutées par les agents.
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Search, Download, CheckCircle2, Loader2, AlertTriangle, Trash2, Server, Plug, ArrowRight, Clock, Terminal } from 'lucide-react';
import { BrandIcon, Modal, Help, Segmented } from './ui';
import { toast } from './toast';
import { api, errorText } from '../data/api';
import { remoteState } from '../data/remote';
import { PAGE_HELP } from '../data/help';

type Platform = 'linux' | 'windows';
interface Recipe { label: string; platforms: Platform[]; removable: boolean; note: string }
interface Agent { id: string; name: string; platform: Platform; os: string | null; version: string | null; online: boolean }
interface JobState { action: 'install' | 'remove'; status: string; at: number; finishedAt: number | null; exitCode: number | null; output: string; by: string }
interface CatalogData { recipes: Record<string, Recipe>; agents: Agent[]; state: Record<string, Record<string, JobState>> }

/** Présentation des outils installables (catégorie, icône, description courte). */
const TOOLS: Record<string, { icon: string; cat: string; desc: string }> = {
  suricata: { icon: 'suricata', cat: 'Réseau', desc: 'IDS réseau : ses alertes deviennent des alertes Sygnx (niveau selon la gravité).' },
  fail2ban: { icon: 'fail2ban', cat: 'Réseau', desc: 'Bannit les IP qui enchaînent les échecs de connexion ; chaque bannissement remonte.' },
  crowdsec: { icon: 'crowdsec', cat: 'Réseau', desc: 'Détection et blocage collaboratifs des IP malveillantes.' },
  lynis: { icon: 'lynis', cat: 'Durcissement', desc: 'Audit de durcissement : l\'indice et les recommandations figurent dans le résultat.' },
  auditd: { icon: 'linux', cat: 'Durcissement', desc: 'Journalisation d\'audit du noyau Linux (exigée par CIS et l\'ANSSI).' },
  rkhunter: { icon: 'linux', cat: 'Durcissement', desc: 'Recherche de rootkits et de binaires système modifiés.' },
  autoupdates: { icon: 'linux', cat: 'Correctifs', desc: 'Installation automatique des mises à jour de sécurité de la distribution.' },
  clamav: { icon: 'clamav', cat: 'Antivirus', desc: 'Antivirus open source avec mise à jour automatique des signatures.' },
  'node-exporter': { icon: 'prometheus', cat: 'Observabilité', desc: 'Métriques système pour Prometheus et Grafana (port 9100).' },
  'zabbix-agent2': { icon: 'zabbix', cat: 'Observabilité', desc: 'Agent de supervision Zabbix, à rattacher à votre serveur Zabbix.' },
  nmap: { icon: 'nmap', cat: 'Réseau', desc: 'Cartographie réseau depuis cette machine, pour vos propres réseaux.' },
  gitleaks: { icon: 'gitleaks', cat: 'Secrets', desc: 'Recherche de mots de passe et clés oubliés dans les dépôts Git.' },
  sysmon: { icon: 'windows', cat: 'Journalisation', desc: 'Journalisation Windows détaillée ; injections et altérations remontent en alerte.' },
  'defender-hardening': { icon: 'microsoft', cat: 'Antivirus', desc: 'Active la protection cloud, PUA, réseau et temps réel de Microsoft Defender.' },
  'audit-policy': { icon: 'windows', cat: 'Journalisation', desc: 'Stratégie d\'audit avancée recommandée (connexions, comptes, processus).' },
};

/** Fonctions réelles intégrées à la console (aucune installation). */
const BUILTIN: { name: string; icon: string; desc: string; page: string }[] = [
  { name: 'Trivy — images de conteneurs', icon: 'trivy', desc: 'Failles des images Docker / OCI, analysées par le serveur Sygnx.', page: 'hardening' },
  { name: 'Diagnostic d\'exposition', icon: 'sygnx', desc: 'DNS, TLS, ports exposés, SPF / DKIM / DMARC de vos domaines vérifiés.', page: 'exposure' },
  { name: 'Test web OWASP Top 10', icon: 'owasp', desc: 'Test non destructif de vos sites, sur domaine vérifié et autorisation attestée.', page: 'pentest' },
  { name: 'Veille vulnérabilités', icon: 'sygnx', desc: 'CISA KEV, CVSS (NVD) et EPSS appliqués aux logiciels de vos machines.', page: 'cves' },
  { name: 'Audit Active Directory', icon: 'windows', desc: 'Comptes à risque, délégations, mots de passe, par l\'agent sur un contrôleur.', page: 'ad' },
  { name: 'Conformité NIS2 / ISO 27001', icon: 'sygnx', desc: 'Référentiels au choix, preuves et documents signés.', page: 'compliance' },
];

/** Produits tiers : ils se relient (aucune installation par Sygnx, licence chez l'éditeur). */
const LINKED: { name: string; icon: string; how: 'API' | 'Webhook' | 'Syslog' | 'Tickets' }[] = [
  { name: 'Microsoft Entra ID / 365', icon: 'azure', how: 'API' }, { name: 'Microsoft Defender', icon: 'microsoft', how: 'API' }, { name: 'Okta', icon: 'okta', how: 'API' },
  { name: 'Auth0', icon: 'auth0', how: 'API' }, { name: 'Keycloak', icon: 'keycloak', how: 'API' }, { name: 'Bitwarden', icon: 'bitwarden', how: 'API' },
  { name: 'CrowdStrike Falcon', icon: 'crowdstrike', how: 'API' }, { name: 'SentinelOne', icon: 'sentinelone', how: 'API' }, { name: 'Cloudflare', icon: 'cloudflare', how: 'API' },
  { name: 'AWS CloudTrail', icon: 'aws', how: 'API' }, { name: 'Azure', icon: 'azure', how: 'API' }, { name: 'Google Cloud', icon: 'gcp', how: 'API' },
  { name: 'GitHub', icon: 'github', how: 'Webhook' }, { name: 'GitLab', icon: 'gitlab', how: 'Webhook' }, { name: 'Tenable', icon: 'tenable', how: 'API' }, { name: 'Qualys', icon: 'qualys', how: 'API' },
  { name: 'FortiGate', icon: 'fortinet', how: 'Syslog' }, { name: 'pfSense / OPNsense', icon: 'pfsense', how: 'Syslog' }, { name: 'Cisco / Meraki', icon: 'cisco', how: 'Syslog' },
  { name: 'MikroTik', icon: 'mikrotik', how: 'Syslog' }, { name: 'UniFi', icon: 'ubiquiti', how: 'Syslog' }, { name: 'Synology', icon: 'synology', how: 'Syslog' }, { name: 'TrueNAS', icon: 'truenas', how: 'Syslog' },
  { name: 'Jira', icon: 'jira', how: 'Tickets' }, { name: 'ServiceNow', icon: 'servicenow', how: 'Tickets' }, { name: 'PagerDuty', icon: 'pagerduty', how: 'Tickets' },
];

const STATUS: Record<string, string> = { queued: 'En attente de l\'agent', sent: 'En cours sur la machine', done: 'Terminé', failed: 'Échec', expired: 'Expiré' };

export default function RealCatalog() {
  const [data, setData] = useState<CatalogData | null>(null);
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  const [view, setView] = useState<'tools' | 'builtin' | 'linked'>('tools');
  const [open, setOpen] = useState<string | null>(null);
  const load = useCallback(() => { api<CatalogData>('/api/catalog').then(d => { setData(d); setErr(''); }, e => setErr(errorText(e))); }, []);
  useEffect(load, [load]);
  // Rafraîchissement tant qu'une installation est en cours.
  const pending = useMemo(() => !!data && Object.values(data.state).some(m => Object.values(m).some(j => j.status === 'queued' || j.status === 'sent')), [data]);
  useEffect(() => { if (!pending) return; const t = setInterval(load, 10_000); return () => clearInterval(t); }, [pending, load]);
  const ql = q.trim().toLowerCase();
  const match = (s: string) => !ql || s.toLowerCase().includes(ql);

  if (err) return <div className="empty">{err}</div>;
  if (!data) return <div className="empty"><Loader2 size={16} className="spin" /> Chargement…</div>;
  const installedOn = (id: string) => Object.values(data.state[id] ?? {}).filter(j => j.action === 'install' && j.status === 'done' && j.exitCode === 0).length;
  const tools = Object.entries(data.recipes).filter(([id, r]) => match(`${r.label} ${TOOLS[id]?.desc ?? ''} ${TOOLS[id]?.cat ?? ''}`));

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Catalogue<Help text={PAGE_HELP.catalog} label="Catalogue" /></h1>
          <p className="page-sub">Outils de sécurité installés par l'agent Sygnx, fonctions intégrées et produits à relier</p></div>
      </div>
      <div className="row wrap" style={{ gap: 10, marginBottom: 16 }}>
        <Segmented value={view} onChange={setView} options={[{ v: 'tools', l: `À installer · ${Object.keys(data.recipes).length}` }, { v: 'builtin', l: `Intégré · ${BUILTIN.length}` }, { v: 'linked', l: `À relier · ${LINKED.length}` }]} />
        <label className="search" style={{ flex: 1, minWidth: 220, maxWidth: 380 }}><Search size={15} /><input value={q} maxLength={100} onChange={e => setQ(e.target.value)} placeholder="Rechercher…" /></label>
      </div>

      {view === 'tools' && <>
        <div className="card" style={{ padding: '12px 16px', marginBottom: 14, fontSize: 13 }}>
          L'installation est exécutée par l'agent : <b>paquets officiels de votre distribution</b> (apt / dnf) sous Linux, <b>binaire signé Microsoft vérifié</b> ou réglages natifs sous Windows. Seuls les outils de cette liste peuvent être demandés ; chaque demande est tracée. {data.agents.length ? `${data.agents.length} machine(s) enrôlée(s).` : <>Aucune machine enrôlée : <a href="#machines">déployez un agent</a>.</>}
        </div>
        <div className="cat-grid">{tools.map(([id, r]) => { const t = TOOLS[id]; const n = installedOn(id); const busy = Object.values(data.state[id] ?? {}).some(j => j.status === 'queued' || j.status === 'sent'); return (
          <article key={id} className={`svc ${n ? 'is-installed' : ''}`}>
            <div className="svc-top"><BrandIcon name={t?.icon ?? id} size={44} title={r.label} />
              <div className="svc-id"><b>{r.label}</b><div className="faint">{t?.cat} · {r.platforms.map(p => (p === 'linux' ? 'Linux' : 'Windows')).join(', ')}</div></div></div>
            <p className="svc-desc">{t?.desc ?? r.note}</p>
            <div className="svc-foot">
              <span className="faint" style={{ fontSize: 12 }}>{busy ? <><Loader2 size={12} className="spin" /> en cours</> : n ? <><CheckCircle2 size={12} color="var(--good)" /> sur {n} machine(s)</> : 'Non installé'}</span>
              <button className="btn sm primary" onClick={() => setOpen(id)}>{n ? 'Gérer' : <><Download size={13} />Installer</>}</button>
            </div>
          </article>); })}
        </div>
      </>}

      {view === 'builtin' && <div className="cat-grid">{BUILTIN.filter(b => match(`${b.name} ${b.desc}`)).map(b => (
        <article key={b.name} className="svc is-installed">
          <div className="svc-top"><BrandIcon name={b.icon} size={44} /><div className="svc-id"><b>{b.name}</b><div className="faint">Inclus dans Sygnx</div></div></div>
          <p className="svc-desc">{b.desc}</p>
          <div className="svc-foot"><span className="faint" style={{ fontSize: 12 }}><CheckCircle2 size={12} color="var(--good)" /> Disponible</span><a className="btn sm" href={`#${b.page}`}>Ouvrir<ArrowRight size={13} /></a></div>
        </article>))}</div>}

      {view === 'linked' && <>
        <div className="card" style={{ padding: '12px 16px', marginBottom: 14, fontSize: 13 }}>Ces produits s'achètent et s'installent chez leur éditeur. Sygnx s'y relie pour collecter leurs journaux ou y ouvrir des tickets : configurez-les dans <a href="#connectors">Connecteurs</a> ou <a href="#sources">Sources de journaux</a> (syslog).</div>
        <div className="cat-grid">{LINKED.filter(l => match(`${l.name} ${l.how}`)).map(l => (
          <article key={l.name} className="svc">
            <div className="svc-top"><BrandIcon name={l.icon} size={44} /><div className="svc-id"><b>{l.name}</b><div className="faint">Relié par {l.how === 'Tickets' ? 'API (tickets)' : l.how}</div></div></div>
            <div className="svc-foot"><span className="badge good">{l.how}</span><a className="btn sm" href={l.how === 'Syslog' ? '#sources' : '#connectors'}><Plug size={13} />Relier</a></div>
          </article>))}</div>
      </>}

      {open && <InstallModal id={open} data={data} onChange={load} onClose={() => setOpen(null)} />}
    </>
  );
}

function InstallModal({ id, data, onChange, onClose }: { id: string; data: CatalogData; onChange: () => void; onClose: () => void }) {
  const r = data.recipes[id]; const t = TOOLS[id];
  const admin = remoteState().me?.role === 'admin';
  const eligible = data.agents.filter(a => r.platforms.includes(a.platform));
  const [sel, setSel] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState<string | null>(null);
  const st = data.state[id] ?? {};
  const send = (action: 'install' | 'remove', agents: string[]) => {
    setBusy(true);
    api<{ created: string[]; skipped: string[] }>('/api/catalog/jobs', { body: { recipe: id, action, agents } })
      .then(x => { toast(`${action === 'install' ? 'Installation' : 'Retrait'} demandé(e) sur ${x.created.length} machine(s)${x.skipped.length ? ` · ignoré : ${x.skipped.join(', ')}` : ''}`, x.created.length ? undefined : 'crit'); setSel([]); onChange(); }, e => toast(errorText(e), 'crit'))
      .finally(() => setBusy(false));
  };
  return (
    <Modal wide title={r.label} icon={<BrandIcon name={t?.icon ?? id} size={36} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Fermer</button>{admin && <button className="btn primary" disabled={busy || !sel.length} onClick={() => send('install', sel)}>{busy ? <Loader2 size={14} className="spin" /> : <Download size={14} />}Installer sur {sel.length} machine(s)</button>}</>}>
      <p style={{ marginTop: 0 }}>{t?.desc} <span className="muted">{r.note}</span></p>
      {!eligible.length ? <div className="empty">Aucune machine {r.platforms.map(p => (p === 'linux' ? 'Linux' : 'Windows')).join(' ou ')} enrôlée. <a href="#machines">Déployer un agent</a>.</div> : (
        <div className="list">{eligible.map(a => { const j = st[a.id]; const ok = j?.status === 'done' && j.exitCode === 0; const live = j && (j.status === 'queued' || j.status === 'sent'); const failed = j && (j.status === 'failed' || (j.status === 'done' && j.exitCode !== 0) || j.status === 'expired'); return (
          <div className="list-row" key={a.id}>
            {admin && !live && <input type="checkbox" aria-label={`Choisir ${a.name}`} checked={sel.includes(a.id)} onChange={e => setSel(s => (e.target.checked ? [...s, a.id] : s.filter(x => x !== a.id)))} />}
            {live ? <Loader2 size={16} className="spin" /> : <Server size={16} className="faint" />}
            <div className="grow"><div className="t">{a.name} {!a.online && <span className="badge">hors ligne</span>}</div>
              <div className="s">{a.os ?? a.platform} · agent {a.version ?? '?'}{j ? ` · ${j.action === 'install' ? 'installation' : 'retrait'} : ${STATUS[j.status] ?? j.status}${failed && j.exitCode ? ` (code ${j.exitCode})` : ''} · ${new Date(j.finishedAt ?? j.at).toLocaleString('fr-FR')} par ${j.by}` : ' · non installé'}</div></div>
            {ok && j.action === 'install' && <CheckCircle2 size={16} color="var(--good)" />}
            {failed && <AlertTriangle size={16} color="var(--crit)" />}
            {j?.output && <button className="btn sm ghost" onClick={() => setLog(`${a.name}\n\n${j.output}`)}><Terminal size={13} />Résultat</button>}
            {admin && ok && j.action === 'install' && r.removable && <button className="icon-btn" aria-label={`Retirer de ${a.name}`} disabled={busy} onClick={() => send('remove', [a.id])}><Trash2 size={14} /></button>}
          </div>); })}</div>)}
      {eligible.some(a => a.version && a.version < '1.1.0') && <p className="faint" style={{ fontSize: 12.5, display: 'flex', gap: 6, alignItems: 'center' }}><Clock size={13} />Les agents antérieurs à la version 1.1.0 ne savent pas installer d'outils : mettez-les à jour (Services &amp; mises à jour).</p>}
      {!admin && <div className="faint" style={{ fontSize: 12.5 }}>Installation réservée aux administrateurs.</div>}
      {log && <Modal title="Résultat de la tâche" icon={<Terminal size={18} />} onClose={() => setLog(null)} footer={<button className="btn" onClick={() => setLog(null)}>Fermer</button>}><pre className="mono" style={{ whiteSpace: 'pre-wrap', fontSize: 12, maxHeight: 420, overflow: 'auto', margin: 0 }}>{log}</pre></Modal>}
    </Modal>
  );
}
