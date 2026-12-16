// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Sources de journaux : tout ce qui alimente le SIEM. Agents Sygnx, équipements réseau en syslog (UDP, TCP, TLS),
// Filebeat et Winlogbeat (point d'entrée compatible Elasticsearch). Seules les sources déclarées ici sont acceptées.
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Radio, Plus, Trash2, Pause, Play, Copy, ShieldCheck, AlertTriangle, Server, KeyRound, Network, Save, Loader2, CircleSlash, CheckCircle2 } from 'lucide-react';
import { Card, Modal, Segmented, Help, Toggle } from '../components/ui';
import { DemoNotice } from '../components/DemoNotice';
import { toast } from '../components/toast';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { remoteState, ago } from '../data/remote';
import { record } from '../activity/journal';

interface Source { id: string; kind: 'syslog' | 'beats'; name: string; device: string; deviceLabel: string; match: string | null; enabled: boolean; createdBy: string; createdAt: number; lastSeen: number | null; received: number; dropped: number; lastHost: string | null }
interface ListenState { port: number; ok: boolean; error?: string }
interface Ingest { sources: Source[]; listen: { udp: number; tcp: number; tls: number; bind: string; state: Record<'udp' | 'tcp' | 'tls', ListenState> }; unknown: { ip: string; proto: string; count: number; last: number; sample: string }[]; devices: Record<string, string>; hasCert: boolean }

const DEVICES: Record<string, string> = {
  pfsense: 'pfSense / OPNsense', fortigate: 'Fortinet FortiGate', cisco: 'Cisco (IOS, ASA, Meraki)', mikrotik: 'MikroTik RouterOS', unifi: 'Ubiquiti UniFi',
  stormshield: 'Stormshield', paloalto: 'Palo Alto', linux: 'Serveur Linux (rsyslog / syslog-ng)', esxi: 'VMware ESXi', nas: 'NAS (Synology, QNAP, TrueNAS)',
  windows: 'Windows (Winlogbeat)', filebeat: 'Serveur (Filebeat)', autre: 'Autre équipement',
};
const now0 = Date.UTC(2026, 11, 16, 9);
const DEMO_DATA: Ingest = {
  sources: [
    { id: 'sl_demo1', kind: 'syslog', name: 'fw-edge-01', device: 'fortigate', deviceLabel: DEVICES.fortigate, match: '10.0.0.1', enabled: true, createdBy: 'visiteur-demo', createdAt: now0 - 9e8, lastSeen: now0 - 40_000, received: 182_404, dropped: 0, lastHost: 'fw-edge-01' },
    { id: 'sl_demo2', kind: 'syslog', name: 'Commutateurs du siège', device: 'cisco', deviceLabel: DEVICES.cisco, match: '10.0.10.0/24', enabled: true, createdBy: 'visiteur-demo', createdAt: now0 - 8e8, lastSeen: now0 - 120_000, received: 20_114, dropped: 0, lastHost: 'sw-core-01' },
    { id: 'bt_demo3', kind: 'beats', name: 'Contrôleurs de domaine', device: 'windows', deviceLabel: DEVICES.windows, match: null, enabled: true, createdBy: 'visiteur-demo', createdAt: now0 - 7e8, lastSeen: now0 - 15_000, received: 512_877, dropped: 0, lastHost: 'SRV-DC01' },
  ],
  listen: { udp: 514, tcp: 514, tls: 6514, bind: '0.0.0.0', state: { udp: { port: 514, ok: true }, tcp: { port: 514, ok: true }, tls: { port: 6514, ok: true } } },
  unknown: [{ ip: '10.0.20.7', proto: 'udp', count: 12, last: now0 - 300_000, sample: '<190>Dec 16 08:55:02 nas-01 kernel: …' }], devices: DEVICES, hasCert: true,
};

/** Consignes de configuration par équipement ({ip} et {port} remplacés). */
const GUIDES: Record<string, { steps: string[]; cmd?: string }> = {
  fortigate: { steps: ['CLI FortiGate (ou Log & Report › Log Settings › Remote Logging). « reliable » = TCP ; remplacez par « udp » pour UDP :'], cmd: 'config log syslogd setting\n    set status enable\n    set server "{ip}"\n    set port {port}\n    set mode reliable\n    set format rfc5424\nend' },
  pfsense: { steps: ['pfSense : Status › System Logs › Settings › Remote Logging Options › « Enable Remote Logging ».', 'Remote log servers : {ip}:{port} · Remote Syslog Contents : Everything (ou Firewall Events + System + Authentication).', 'OPNsense : System › Settings › Logging / targets › + : Transport UDP ou TCP, Hostname {ip}, Port {port}, Applications : toutes.'] },
  cisco: { steps: ['Cisco IOS / IOS-XE (mode configuration) :'], cmd: 'logging host {ip} transport udp port {port}\nlogging trap informational\nlogging source-interface Vlan10\nservice timestamps log datetime msec localtime show-timezone' },
  mikrotik: { steps: ['Terminal RouterOS :'], cmd: '/system logging action add name=sygnx target=remote remote={ip} remote-port={port} syslog-facility=local0\n/system logging add action=sygnx topics=info,warning,error,critical' },
  unifi: { steps: ['UniFi Network › Settings › System › Advanced › Remote Logging (Syslog) : activez, adresse {ip}, port {port}.', 'Pour les journaux de sécurité (IDS/IPS, pare-feu) : cochez « Security & Firewall Logs » sur la passerelle.'] },
  stormshield: { steps: ['Configuration › Notifications › Traces – Syslog – IPFIX › onglet Syslog : activez un profil, serveur {ip}, protocole UDP ou TCP, port {port}, format RFC 5424.'] },
  paloalto: { steps: ['Device › Server Profiles › Syslog › Add : serveur {ip}, transport UDP/TCP/SSL, port {port}, format IETF.', 'Objects › Log Forwarding : envoyez Traffic, Threat, System et Authentication vers ce profil, puis Commit.'] },
  linux: { steps: ['Créez /etc/rsyslog.d/90-sygnx.conf puis : systemctl restart rsyslog'], cmd: '# Tous les journaux, en TCP (« @ » pour UDP)\n*.* @@{ip}:{port}\n\n# Variante chiffrée (récepteur TLS de Sygnx, paquet rsyslog-gnutls)\n# $DefaultNetstreamDriverCAFile /etc/ssl/certs/ca-certificates.crt\n# $DefaultNetstreamDriver gtls\n# $ActionSendStreamDriverMode 1\n# $ActionSendStreamDriverAuthMode x509/name\n# *.* @@{ip}:6514' },
  esxi: { steps: ['Shell ESXi (ou vCenter › Hôte › Configurer › Paramètres système avancés › Syslog.global.logHost) :'], cmd: "esxcli system syslog config set --loghost='udp://{ip}:{port}'\nesxcli system syslog reload\nesxcli network firewall ruleset set --ruleset-id=syslog --enabled=true" },
  nas: { steps: ['Synology : Centre des journaux › Envoi des journaux › serveur {ip}, port {port}, protocole UDP/TCP, format IETF (RFC 5424).', 'QNAP : QuLog Center › Paramètres d\'envoi des journaux › Ajouter une destination.', 'TrueNAS : System › Advanced › Syslog › Syslog Server {ip}:{port}.'] },
  autre: { steps: ['Cherchez « Remote Syslog » ou « Journalisation distante » dans l\'administration de l\'équipement.', 'Serveur : {ip} · Port : {port} · Format : RFC 5424 de préférence (RFC 3164 accepté).'] },
};

function consoleHost() {
  const u = remoteState().publicUrl;
  try { return u ? new URL(u).hostname : location.hostname; } catch { return location.hostname; }
}
const copy = (t: string) => { void navigator.clipboard.writeText(t).then(() => toast('Copié dans le presse-papiers', 'info'), () => toast('Copie impossible : sélectionnez le texte', 'crit')); };
const fmtN = (n: number) => n.toLocaleString('fr-FR');

export default function LogSources() {
  const [data, setData] = useState<Ingest | null>(DEMO ? DEMO_DATA : null);
  const [tab, setTab] = useState<'syslog' | 'beats' | 'agent'>('syslog');
  const admin = DEMO || remoteState().me?.role === 'admin';
  const load = useCallback(() => { if (!DEMO) void api<Ingest>('/api/ingest').then(setData, e => toast(errorText(e), 'crit')); }, []);
  useEffect(() => { load(); if (DEMO) return; const t = setInterval(() => { if (!document.hidden) load(); }, 10_000); return () => clearInterval(t); }, [load]);

  const syslog = data?.sources.filter(s => s.kind === 'syslog') ?? [];
  const beats = data?.sources.filter(s => s.kind === 'beats') ?? [];
  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Sources de journaux<Help text="Tout ce qui envoie des journaux à Sygnx. Les agents Sygnx s'installent depuis Machines. Les équipements qui ne peuvent pas recevoir d'agent (pare-feu, commutateurs, NAS, hyperviseurs) envoient leurs journaux en syslog. Filebeat et Winlogbeat (outils gratuits d'Elastic) peuvent aussi envoyer vers Sygnx. Seules les sources déclarées ici sont acceptées." label="Sources de journaux" /></h1>
          <p className="page-sub">Agents Sygnx, équipements réseau en syslog, Filebeat et Winlogbeat : seules les sources déclarées ici sont acceptées</p></div>
      </div>
      {DEMO && <DemoNotice what="Les sources, compteurs et clés affichés sont fictifs ; aucun récepteur n'est ouvert." />}
      {!admin && <div className="demo-notice" role="note"><ShieldCheck size={16} /><span>La gestion des sources de journaux est réservée aux administrateurs.</span></div>}
      <div className="row" style={{ marginBottom: 16 }}>
        <Segmented value={tab} onChange={setTab} options={[{ v: 'syslog', l: <><Network size={14} />Syslog · {syslog.length}</> }, { v: 'beats', l: <><KeyRound size={14} />Filebeat / Winlogbeat · {beats.length}</> }, { v: 'agent', l: <><Server size={14} />Agents Sygnx</> }]} />
      </div>
      {!data ? <Card><div className="empty"><Loader2 size={16} className="spin" /> Chargement…</div></Card>
        : tab === 'syslog' ? <SyslogTab data={data} reload={load} setData={setData} />
        : tab === 'beats' ? <BeatsTab data={data} reload={load} setData={setData} />
        : <AgentTab />}
    </>
  );
}

// ---------------------------------------------------------------- Liste commune des sources
function SourceTable({ list, kind, reload, setData, data }: { list: Source[]; kind: 'syslog' | 'beats'; reload: () => void; setData: (d: Ingest) => void; data: Ingest }) {
  const [del, setDel] = useState<Source | null>(null);
  const toggle = (s: Source) => {
    if (DEMO) { setData({ ...data, sources: data.sources.map(x => (x.id === s.id ? { ...x, enabled: !x.enabled } : x)) }); toast('Démo : rien n\'est modifié sur un serveur.', 'info'); return; }
    void api(`/api/ingest/sources/${s.id}/toggle`, { method: 'POST', body: {} }).then(() => { reload(); toast(s.enabled ? `${s.name} suspendue` : `${s.name} réactivée`); }, e => toast(errorText(e), 'crit'));
  };
  const remove = () => {
    const s = del!; setDel(null);
    if (DEMO) { setData({ ...data, sources: data.sources.filter(x => x.id !== s.id) }); toast('Démo : source retirée de l\'affichage uniquement.', 'info'); return; }
    void api(`/api/ingest/sources/${s.id}/delete`, { method: 'POST', body: {} }).then(() => { reload(); toast(`${s.name} supprimée · action tracée`); }, e => toast(errorText(e), 'crit'));
  };
  const [now] = useState(() => Date.now());
  return (
    <>
      <div className="table-wrap"><table className="table">
        <thead><tr><th>Source</th><th>Type</th>{kind === 'syslog' && <th>Adresses autorisées</th>}<th style={{ textAlign: 'right' }}>Messages reçus</th><th>Dernier message</th><th>État</th><th /></tr></thead>
        <tbody>{list.map(s => { const live = s.lastSeen && now - s.lastSeen < 15 * 60_000; return (
          <tr key={s.id}>
            <td><b>{s.name}</b><div className="faint mono" style={{ fontSize: 11 }}>{s.kind === 'beats' ? s.id : `ajoutée par ${s.createdBy}`}{s.lastHost && s.kind === 'beats' ? ` · ${s.lastHost}` : ''}</div></td>
            <td className="muted">{s.deviceLabel}</td>
            {kind === 'syslog' && <td className="mono" style={{ fontSize: 12 }}>{s.match}</td>}
            <td style={{ textAlign: 'right' }} className="mono">{fmtN(s.received)}{s.dropped > 0 && <div style={{ fontSize: 11, color: 'var(--warn)' }}>{fmtN(s.dropped)} perdus (débit)</div>}</td>
            <td className="faint">{s.lastSeen ? ago(s.lastSeen) : 'jamais'}</td>
            <td>{!s.enabled ? <span className="badge"><CircleSlash size={12} />suspendue</span> : live ? <span className="badge good"><CheckCircle2 size={12} />reçoit</span> : <span className="badge warn">en attente</span>}</td>
            <td><div className="row-actions">
              <button className="icon-btn" title={s.enabled ? 'Suspendre' : 'Réactiver'} aria-label={s.enabled ? 'Suspendre' : 'Réactiver'} onClick={() => toggle(s)}>{s.enabled ? <Pause size={15} /> : <Play size={15} />}</button>
              <button className="icon-btn" title="Supprimer" aria-label="Supprimer" onClick={() => setDel(s)}><Trash2 size={15} /></button>
            </div></td>
          </tr>); })}
          {!list.length && <tr><td colSpan={7} className="empty">Aucune source déclarée pour le moment.</td></tr>}
        </tbody>
      </table></div>
      {del && <Modal title={`Supprimer « ${del.name} » ?`} icon={<Trash2 size={18} />} critical onClose={() => setDel(null)}
        footer={<><button className="btn" onClick={() => setDel(null)}>Annuler</button><button className="btn danger" onClick={remove}><Trash2 size={14} />Supprimer</button></>}>
        <p style={{ margin: 0 }}>Les messages de cette source seront refusés dès maintenant{del.kind === 'beats' ? ' et sa clé d\'API ne fonctionnera plus' : ''}. Les événements déjà reçus restent consultables. L'action est enregistrée dans le journal d'audit.</p>
      </Modal>}
    </>
  );
}

// ---------------------------------------------------------------- Syslog
function SyslogTab({ data, reload, setData }: { data: Ingest; reload: () => void; setData: (d: Ingest) => void }) {
  const [ports, setPorts] = useState({ udp: data.listen.udp, tcp: data.listen.tcp, tls: data.listen.tls, bind: data.listen.bind });
  const [saving, setSaving] = useState(false);
  const [add, setAdd] = useState<{ name: string; device: string; match: string } | null>(null);
  const [guide, setGuide] = useState('fortigate');
  const dirty = ports.udp !== data.listen.udp || ports.tcp !== data.listen.tcp || ports.tls !== data.listen.tls || ports.bind !== data.listen.bind;
  const saveListen = () => {
    if (DEMO) { setData({ ...data, listen: { ...data.listen, ...ports } }); toast('Démo : aucun port n\'est ouvert.', 'info'); return; }
    setSaving(true);
    void api<{ listen: Ingest['listen'] }>('/api/ingest/listen', { method: 'POST', body: ports }).then(r => {
      setData({ ...data, listen: r.listen });
      const errs = Object.entries(r.listen.state).filter(([, v]) => v.error);
      toast(errs.length ? `Récepteur ${errs[0][0].toUpperCase()} : ${errs[0][1].error}` : 'Récepteurs syslog appliqués · modification tracée', errs.length ? 'crit' : 'good');
    }, e => toast(errorText(e), 'crit')).finally(() => setSaving(false));
  };
  const create = () => {
    const a = add!;
    if (DEMO) { setData({ ...data, sources: [...data.sources, { id: 'sl_' + Math.random().toString(16).slice(2, 8), kind: 'syslog', name: a.name, device: a.device, deviceLabel: DEVICES[a.device], match: a.match, enabled: true, createdBy: 'visiteur-demo', createdAt: Date.now(), lastSeen: null, received: 0, dropped: 0, lastHost: null }] }); setAdd(null); toast('Démo : source ajoutée à l\'affichage uniquement.', 'info'); return; }
    void api('/api/ingest/sources', { method: 'POST', body: { kind: 'syslog', ...a } }).then(() => { setAdd(null); reload(); toast(`${a.name} autorisé · action tracée`); }, e => toast(errorText(e), 'crit'));
  };
  const ip = consoleHost();
  const port = ports.udp || ports.tcp || 514;
  const g = GUIDES[guide] ?? GUIDES.autre;
  const fill = (t: string) => t.replaceAll('{ip}', ip).replaceAll('{port}', String(port));
  const row = (k: 'udp' | 'tcp' | 'tls', label: string, desc: string, def: number) => {
    const st = data.listen.state[k]; const on = ports[k] > 0;
    return (
      <div className="set-row" key={k}>
        <div><div className="lb">{label} {st.ok ? <span className="badge good"><Radio size={11} />à l'écoute sur {st.port}</span> : st.error ? <span className="badge crit"><AlertTriangle size={11} />{st.error}</span> : <span className="badge">désactivé</span>}</div><div className="ds">{desc}</div></div>
        <div className="ctl row" style={{ gap: 10 }}>
          <div className="unit-input"><input type="number" min={1} max={65535} value={on ? ports[k] : def} disabled={!on} aria-label={`Port ${label}`} onChange={e => setPorts(p => ({ ...p, [k]: Math.max(1, Math.min(65535, Number(e.target.value) || def)) }))} /><span>port</span></div>
          <Toggle on={on} onChange={v => setPorts(p => ({ ...p, [k]: v ? def : 0 }))} />
        </div>
      </div>
    );
  };
  return (
    <div className="grid g-12">
      <Card className="c-12 set-group" style={{ padding: 0 }}>
        <div className="gh"><b>Récepteurs syslog</b><div>Ports d'écoute du serveur Sygnx. Sous Linux, les ports inférieurs à 1024 (514) demandent des droits : utilisez 5514 / 6514, ou redirigez 514 → 5514 (Docker : « -p 514:5514/udp »).</div></div>
        {row('udp', 'UDP', 'Le plus répandu (RFC 3164 / 5424). Non chiffré, sans accusé de réception : à réserver au réseau d\'administration.', 5514)}
        {row('tcp', 'TCP', 'Aucune perte si le réseau sature. Découpage par ligne ou par longueur (RFC 6587). Non chiffré.', 5514)}
        {row('tls', 'TCP + TLS', data.hasCert ? 'Chiffré (RFC 5425), recommandé hors du réseau local. Utilise le certificat HTTPS de la console.' : 'Chiffré (RFC 5425). Nécessite un certificat : Paramètres › Domaine & HTTPS.', 6514)}
        <div className="set-row">
          <div><div className="lb">Adresse d'écoute</div><div className="ds">« Toutes les interfaces » pour recevoir depuis le réseau ; une adresse précise pour n'écouter que sur l'interface d'administration.</div></div>
          <div className="ctl"><input className="input mono" style={{ width: 180 }} value={ports.bind} onChange={e => setPorts(p => ({ ...p, bind: e.target.value.trim() }))} aria-label="Adresse d'écoute" placeholder="0.0.0.0" /></div>
        </div>
        <div className="row" style={{ padding: '12px 20px', gap: 8, justifyContent: 'flex-end', borderTop: '1px solid var(--border)' }}>
          <button className="btn primary" disabled={!dirty || saving} onClick={saveListen}>{saving ? <Loader2 size={14} className="spin" /> : <Save size={14} />}Appliquer</button>
        </div>
      </Card>

      <Card className="c-12 flush" title={`Équipements autorisés · ${data.sources.filter(s => s.kind === 'syslog').length}`} sub="Un message venant d'une adresse non listée est refusé (et signalé ci-dessous)" icon={<Network size={18} className="faint" />}
        right={<button className="btn sm primary" onClick={() => setAdd({ name: '', device: 'fortigate', match: '' })}><Plus size={14} />Autoriser un équipement</button>} style={{ padding: 0 }}>
        <SourceTable list={data.sources.filter(s => s.kind === 'syslog')} kind="syslog" reload={reload} setData={setData} data={data} />
      </Card>

      {data.unknown.length > 0 && <Card className="c-12" title="Expéditeurs refusés" sub="Ces adresses envoient des journaux sans être autorisées : rien n'a été enregistré" icon={<AlertTriangle size={18} color="var(--warn)" />}>
        <div className="table-wrap"><table className="table"><thead><tr><th>Adresse</th><th>Protocole</th><th>Messages</th><th>Dernier</th><th>Exemple</th><th /></tr></thead>
          <tbody>{data.unknown.map(u => <tr key={u.ip}><td className="mono">{u.ip}</td><td>{u.proto.toUpperCase()}</td><td>{fmtN(u.count)}</td><td className="faint">{ago(u.last)}</td><td className="mono faint" style={{ fontSize: 11.5, maxWidth: 360, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={u.sample}>{u.sample}</td>
            <td><button className="btn sm" onClick={() => setAdd({ name: '', device: 'autre', match: u.ip })}><Plus size={13} />Autoriser</button></td></tr>)}</tbody></table></div>
      </Card>}

      <Card className="c-12" title="Configurer un équipement" sub={`Adresse à indiquer : ${ip} · port ${port}`} icon={<Server size={18} className="faint" />}>
        <div className="chips" style={{ marginBottom: 12 }}>{Object.keys(GUIDES).map(k => <button key={k} className={`chip ${guide === k ? 'on' : ''}`} onClick={() => setGuide(k)}>{DEVICES[k]}</button>)}</div>
        <ol className="steps-mini">{g.steps.map(s => <li key={s}>{fill(s)}</li>)}</ol>
        {g.cmd && <div style={{ position: 'relative' }}><pre className="cmd-block" style={{ marginTop: 10 }}>{fill(g.cmd)}</pre><button className="icon-btn" style={{ position: 'absolute', top: 8, right: 8, color: '#e2e8f0' }} aria-label="Copier" onClick={() => copy(fill(g.cmd!))}><Copy size={14} /></button></div>}
        <p className="faint" style={{ fontSize: 12.5, marginBottom: 0 }}>Une fois l'équipement configuré, ses messages apparaissent dans Journaux & threat hunting sous le nom donné ici. Les règles de détection (SSH, sudo, comptes, pare-feu…) s'y appliquent comme aux agents.</p>
      </Card>

      {add && <Modal title="Autoriser un équipement" icon={<Plus size={18} />} onClose={() => setAdd(null)}
        footer={<><button className="btn" onClick={() => setAdd(null)}>Annuler</button><button className="btn primary" disabled={add.name.trim().length < 2 || !add.match.trim()} onClick={create}><ShieldCheck size={14} />Autoriser</button></>}>
        <div className="field"><label htmlFor="sl-name">Nom affiché dans la console</label><input id="sl-name" className="input" maxLength={80} value={add.name} onChange={e => setAdd({ ...add, name: e.target.value })} placeholder="fw-edge-01" /></div>
        <div className="field"><label htmlFor="sl-dev">Type d'équipement</label><select id="sl-dev" className="select" value={add.device} onChange={e => setAdd({ ...add, device: e.target.value })}>{Object.entries(DEVICES).filter(([k]) => k !== 'windows' && k !== 'filebeat').map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
        <div className="field"><label htmlFor="sl-ip">Adresses autorisées</label><input id="sl-ip" className="input mono" maxLength={600} value={add.match} onChange={e => setAdd({ ...add, match: e.target.value })} placeholder="10.0.0.1, 10.0.10.0/24" />
          <span className="faint" style={{ fontSize: 12 }}>Adresse IP de l'équipement telle que le serveur Sygnx la voit, ou un réseau en notation CIDR (jusqu'à 20, séparés par des virgules).</span></div>
      </Modal>}
    </div>
  );
}

// ---------------------------------------------------------------- Filebeat / Winlogbeat
function beatYaml(kind: 'winlogbeat' | 'filebeat', apiKey: string) {
  const host = (() => { const u = remoteState().publicUrl; return u || location.origin; })();
  const out = `output.elasticsearch:
  hosts: ["${host}"]
  path: "/api/ingest/elastic"
  api_key: "${apiKey}"
  allow_older_versions: true
  # Autorité de certification interne uniquement (certificat public : rien à ajouter)
  # ssl.certificate_authorities: ["/chemin/vers/ca.pem"]

setup.ilm.enabled: false
setup.template.enabled: false`;
  if (kind === 'winlogbeat') return `# C:\\Program Files\\Winlogbeat\\winlogbeat.yml
winlogbeat.event_logs:
  - name: Security
  - name: System
  - name: Application
  - name: Microsoft-Windows-Windows Defender/Operational
  - name: Microsoft-Windows-Sysmon/Operational
  - name: Microsoft-Windows-PowerShell/Operational
    event_id: 4103, 4104

${out}`;
  return `# /etc/filebeat/filebeat.yml
filebeat.inputs:
  - type: filestream
    id: auth
    paths: [/var/log/auth.log, /var/log/secure]
  - type: filestream
    id: systeme
    paths: [/var/log/syslog, /var/log/messages]
# Journaux applicatifs : ajoutez d'autres entrées (nginx, apache, postgresql…)
# ou activez les modules : filebeat modules enable system nginx

${out}`;
}
function BeatsTab({ data, reload, setData }: { data: Ingest; reload: () => void; setData: (d: Ingest) => void }) {
  const [add, setAdd] = useState<{ name: string; device: 'windows' | 'filebeat' } | null>(null);
  const [created, setCreated] = useState<{ name: string; key: string; kind: 'winlogbeat' | 'filebeat' } | null>(null);
  const [busy, setBusy] = useState(false);
  const create = () => {
    const a = add!; const kind = a.device === 'windows' ? 'winlogbeat' : 'filebeat';
    if (DEMO) { setAdd(null); setCreated({ name: a.name, key: 'bt_demo00:cle-factice-de-demonstration', kind }); toast('Démo : clé factice, inutilisable.', 'info'); return; }
    setBusy(true);
    void api<{ source: Source; apiKey: string }>('/api/ingest/sources', { method: 'POST', body: { kind: 'beats', name: a.name, device: a.device } })
      .then(r => { setAdd(null); setCreated({ name: a.name, key: r.apiKey, kind }); reload(); record({ category: 'integration', action: `Clé ${kind} générée : ${a.name}`, result: 'success' }); }, e => toast(errorText(e), 'crit'))
      .finally(() => setBusy(false));
  };
  const yaml = useMemo(() => (created ? beatYaml(created.kind, created.key) : ''), [created]);
  return (
    <div className="grid g-12">
      <Card className="c-12" title="Comment ça marche" icon={<KeyRound size={18} className="faint" />}>
        <ol className="steps-mini">
          <li>Installez l'outil d'Elastic sur la machine : Winlogbeat pour les journaux Windows (observateur d'événements), Filebeat pour les fichiers de journaux Linux ou applicatifs. Téléchargement gratuit sur elastic.co, versions 7.17 à 9.x.</li>
          <li>Créez ici une source : Sygnx génère une clé d'API propre à cette source (affichée une seule fois, seule son empreinte est conservée).</li>
          <li>Copiez la configuration proposée dans winlogbeat.yml ou filebeat.yml, puis démarrez le service. Sygnx se présente aux Beats comme un serveur Elasticsearch et n'accepte que l'envoi d'événements.</li>
          <li>Les événements arrivent dans Journaux & threat hunting ; les règles Windows (4625, 4740, 4720, 4728/4732/4756, 1102, 7045, Defender) et Linux (SSH, sudo…) s'y appliquent.</li>
        </ol>
        <p className="faint" style={{ fontSize: 12.5, marginBottom: 0 }}>Vous pouvez aussi utiliser l'agent Sygnx (onglet suivant), qui collecte les mêmes journaux sans outil tiers et remonte en plus l'inventaire et les contrôles de sécurité.</p>
      </Card>
      <Card className="c-12 flush" title={`Sources Filebeat / Winlogbeat · ${data.sources.filter(s => s.kind === 'beats').length}`} icon={<Server size={18} className="faint" />}
        right={<button className="btn sm primary" onClick={() => setAdd({ name: '', device: 'windows' })}><Plus size={14} />Nouvelle source</button>} style={{ padding: 0 }}>
        <SourceTable list={data.sources.filter(s => s.kind === 'beats')} kind="beats" reload={reload} setData={setData} data={data} />
      </Card>
      {add && <Modal title="Nouvelle source Filebeat / Winlogbeat" icon={<KeyRound size={18} />} onClose={() => setAdd(null)}
        footer={<><button className="btn" onClick={() => setAdd(null)}>Annuler</button><button className="btn primary" disabled={add.name.trim().length < 2 || busy} onClick={create}>{busy ? <Loader2 size={14} className="spin" /> : <KeyRound size={14} />}Générer la clé</button></>}>
        <div className="field"><label htmlFor="bt-name">Nom de la source</label><input id="bt-name" className="input" maxLength={80} value={add.name} onChange={e => setAdd({ ...add, name: e.target.value })} placeholder="Contrôleurs de domaine" /></div>
        <div className="field"><label>Outil</label><Segmented value={add.device} onChange={v => setAdd({ ...add, device: v })} options={[{ v: 'windows', l: 'Winlogbeat (Windows)' }, { v: 'filebeat', l: 'Filebeat (fichiers de journaux)' }]} /></div>
        <p className="faint" style={{ fontSize: 12.5, margin: 0 }}>Une même clé peut servir à plusieurs machines (le nom de chaque machine est repris de ses événements). Créez une source par groupe pour pouvoir les révoquer séparément.</p>
      </Modal>}
      {created && <Modal wide title={`Clé de « ${created.name} »`} icon={<KeyRound size={18} />} onClose={() => setCreated(null)}
        footer={<button className="btn primary" onClick={() => setCreated(null)}>J'ai copié la configuration</button>}>
        <div className="demo-notice" role="note"><AlertTriangle size={16} /><span><b>Affichée une seule fois.</b> Sygnx n'en garde que l'empreinte : si elle est perdue, supprimez la source et créez-en une nouvelle.</span></div>
        <div className="row" style={{ gap: 8, margin: '12px 0' }}><code className="mono" style={{ flex: 1, wordBreak: 'break-all', fontSize: 12.5 }}>{created.key}</code><button className="btn sm" onClick={() => copy(created.key)}><Copy size={13} />Copier la clé</button></div>
        <div style={{ position: 'relative' }}><pre className="cmd-block" style={{ maxHeight: 360 }}>{yaml}</pre><button className="icon-btn" style={{ position: 'absolute', top: 8, right: 8, color: '#e2e8f0' }} aria-label="Copier la configuration" onClick={() => copy(yaml)}><Copy size={14} /></button></div>
        <p className="faint" style={{ fontSize: 12.5, marginBottom: 0 }}>{created.kind === 'winlogbeat' ? 'Puis, dans PowerShell en administrateur : .\\install-service-winlogbeat.ps1 ; Start-Service winlogbeat' : 'Puis : sudo systemctl enable --now filebeat'} · Vérification : {created.kind} test output</p>
      </Modal>}
    </div>
  );
}

function AgentTab() {
  return (
    <Card title="Agent Sygnx (recommandé pour les serveurs et les postes)" icon={<Server size={18} className="faint" />}>
      <p style={{ marginTop: 0 }}>L'agent Sygnx est un simple script (PowerShell sous Windows, bash sous Linux) qui tourne en service avec des droits limités. Il envoie toutes les 30 secondes, en HTTPS :</p>
      <ul style={{ fontSize: 13.5, lineHeight: 1.7 }}>
        <li><b>les journaux de sécurité</b> : observateur d'événements Windows filtré (échecs de connexion, comptes créés ou verrouillés, ajouts aux groupes d'administration, journal effacé, nouveaux services, détections Defender), journald sous Linux (authentification, sudo, erreurs) ;</li>
        <li><b>l'inventaire</b> : processeur, mémoire, disques, ports ouverts, logiciels, mises à jour en attente ;</li>
        <li><b>les contrôles de sécurité</b> : pare-feu, BitLocker, Defender, SMBv1, RDP/NLA, UAC, configuration SSH, comptes UID 0… ;</li>
        <li><b>l'audit Active Directory</b> quand il est installé sur un contrôleur de domaine.</li>
      </ul>
      <p className="faint" style={{ fontSize: 13 }}>Il ne peut exécuter que trois actions d'une liste blanche (rafraîchir l'inventaire, chercher les mises à jour, envoyer les journaux en attente) : jamais de commande arbitraire depuis la console.</p>
      <button className="btn primary" onClick={() => { location.hash = 'machines'; }}><Plus size={14} />Déployer des agents depuis Machines</button>
    </Card>
  );
}
