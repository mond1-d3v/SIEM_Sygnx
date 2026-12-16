// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useState } from 'react';
import { Plus, Pencil, Trash2, Play, Radar, CheckCircle2, Loader2, XCircle, CalendarClock, Server } from 'lucide-react';
import { Card, Modal, Segmented, SevCounts, IconTile, BrandIcon, Help } from '../components/ui';
import { scoreColor, toolLogo } from '../components/meta';
import { toast } from '../components/toast';
import { record, diff } from '../activity/journal';
import { PAGE_HELP } from '../data/help';

import { MachineAvatar } from '../components/machine';
import { scans as seed, machines, findings, DEMO, type Scan } from '../data/mock';
import { useRemote, refresh } from '../data/remote';
import { api } from '../data/api';
import { EmptyFleet, EmptyState } from '../components/DeployAgents';

const AGENT_TOOL = 'Agent Sygnx (contrôles de configuration)';
const AGENT_SCAN_ID = 'agent-continu';

const statusMeta = {
  success: { label: 'Terminé', cls: 'good', Icon: CheckCircle2 },
  running: { label: 'En cours', cls: 'info', Icon: Loader2 },
  failed: { label: 'Échec', cls: 'crit', Icon: XCircle },
  scheduled: { label: 'Planifié', cls: '', Icon: CalendarClock },
} as const;
const TOOLS = [AGENT_TOOL, 'OpenVAS / Greenbone', 'Nmap', 'Lynis + CIS-CAT', 'Trivy', 'PingCastle', 'Nuclei', 'Gitleaks + agent Sygnx'];

export default function Scans() {
  const remote = useRemote();
  const [userList, setList] = useState<Scan[]>(seed);
  // Espace réel : le contrôle continu des agents est un vrai scan, toujours présent, alimenté par les remontées.
  const count = (names: string[]) => findings.reduce((a, f) => { const n = f.assets.filter(x => names.includes(x)).length; if (n) a[f.sev === 'critical' ? 'c' : f.sev === 'high' ? 'h' : f.sev === 'medium' ? 'm' : 'l'] += 1; return a; }, { c: 0, h: 0, m: 0, l: 0 });
  const builtin: Scan[] = DEMO ? [] : [{ id: AGENT_SCAN_ID, name: 'Contrôle continu des agents', type: 'Configuration', tool: AGENT_TOOL, schedule: 'Toutes les 10 min', targets: machines.map(m => m.name),
    last: remote.updatedAt ? new Date(remote.updatedAt).toLocaleTimeString('fr-FR') : '—', status: machines.length ? 'success' : 'scheduled', findings: count(machines.map(m => m.name)), duration: '—' }];
  const list = [...builtin, ...userList];
  const [view, setView] = useState<'scans' | 'machines'>('scans');
  const [edit, setEdit] = useState<Scan | null>(null);
  const [del, setDel] = useState<Scan | null>(null);
  const [selM, setSelM] = useState(machines[DEMO ? 3 : 0]?.name ?? '');

  const blank: Scan = { id: '', name: '', type: 'Vulnérabilités', tool: TOOLS[0], schedule: 'Quotidien 02:00', targets: [], last: '—', status: 'scheduled', findings: { c: 0, h: 0, m: 0, l: 0 }, duration: '—' };
  const save = (s: Scan) => {
    const old = list.find(x => x.id === s.id);
    record({ category: 'scan', action: s.id ? `Modification du scan « ${old?.name ?? s.name} »` : `Création du scan « ${s.name} »`, target: s.name,
      changes: diff(old ? { name: old.name, type: old.type, tool: old.tool, schedule: old.schedule, targets: old.targets } : {}, { name: s.name, type: s.type, tool: s.tool, schedule: s.schedule, targets: s.targets }, { name: 'Nom', type: 'Type', tool: 'Outil', schedule: 'Planification', targets: 'Cibles' }) });
    setList(l => (s.id ? l.map(x => (x.id === s.id ? s : x)) : [...l, { ...s, id: `s${Date.now()}` }]));
    toast(s.id ? `Scan « ${s.name} » modifié` : `Scan « ${s.name} » créé`); setEdit(null);
  };
  const run = (s: Scan) => {
    if (!DEMO) {
      if (s.tool !== AGENT_TOOL) { toast(`${s.tool} n'est pas encore installé : ajoutez-le depuis le Catalogue.`, 'info'); return; }
      const targets = machines.filter(m => s.targets.includes(m.name));
      if (!targets.length) { toast('Aucune machine connectée dans la cible de ce scan.', 'info'); return; }
      record({ category: 'scan', action: `Lancement manuel du scan « ${s.name} »`, target: `${targets.length} machine(s)`, command: `sygnx scan run --tool agent --targets ${targets.map(m => m.name).join(',')}` });
      setList(l => l.map(x => (x.id === s.id ? { ...x, status: 'running', last: "à l'instant" } : x)));
      toast(`Analyse demandée à ${targets.length} agent(s) : résultats sous une minute.`, 'info');
      void Promise.allSettled(targets.map(m => api(`/api/agents/${m.id}/jobs`, { body: { action: 'refresh' } })))
        .then(() => new Promise(r => setTimeout(r, 40_000))).then(() => refresh())
        .then(() => setList(l => l.map(x => (x.id === s.id ? { ...x, status: 'success', last: new Date().toLocaleTimeString('fr-FR'), findings: count(s.targets) } : x))));
      return;
    } setList(l => l.map(x => (x.id === s.id ? { ...x, status: 'running', last: "à l'instant" } : x))); record({ category: 'scan', action: `Lancement manuel du scan « ${s.name} »`, target: `${s.targets.length} machine(s)`, command: `sygnx scan run --tool ${s.tool.toLowerCase().split(' ')[0]} --targets ${s.targets.join(',')}` }); toast(`Scan lancé sur ${s.targets.length} machine(s)`, 'info'); };
  const totals = list.reduce((a, s) => ({ c: a.c + s.findings.c, h: a.h + s.findings.h, m: a.m + s.findings.m, l: a.l + s.findings.l }), { c: 0, h: 0, m: 0, l: 0 });

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Scans de sécurité<Help text={PAGE_HELP.scans} label="Scans de sécurité" /></h1><p className="page-sub">Créez, planifiez et suivez les scans — par commande ou par machine</p></div>
        <div className="page-actions">
          <Segmented value={view} onChange={setView} options={[{ v: 'scans', l: <><Radar size={14} style={{ verticalAlign: -2 }} /> Par scan</> }, { v: 'machines', l: <><Server size={14} style={{ verticalAlign: -2 }} /> Par machine</> }]} />
          <button className="btn primary" onClick={() => setEdit(blank)}><Plus size={16} />Nouveau scan</button>
        </div>
      </div>

      <div className="grid g-12" style={{ marginBottom: 16 }}>
        {[['Scans configurés', list.length, 'var(--s1)'], ['En cours', list.filter(s => s.status === 'running').length, 'var(--s3)'], ['Machines couvertes', new Set(list.flatMap(s => s.targets)).size, 'var(--s7)']].map(([l, v, c]) => (
          <Card key={l as string} className="c-3"><div className="kpi"><span className="kpi-label">{l}</span><div className="kpi-value" style={{ color: c as string }}>{v}</div></div></Card>
        ))}
        <Card className="c-3"><div className="kpi"><span className="kpi-label">Constats ouverts</span><SevCounts {...totals} /></div></Card>
      </div>

      {view === 'scans' ? (
        <Card className="flush">
          <div className="table-wrap"><table className="table scans-table">
            <thead><tr><th>Scan</th><th>Planification</th><th>Machines</th><th>État</th><th>Constats</th><th aria-label="Actions" /></tr></thead>
            <tbody>{list.map(s => { const st = statusMeta[s.status]; return (
              <tr key={s.id}>
                <td><div className="row" style={{ gap: 10 }}><BrandIcon name={toolLogo(s.tool)} size={30} /><div style={{ minWidth: 0 }}><b>{s.name}</b><div className="faint" style={{ fontSize: 12 }}>{s.type} · {s.tool}</div></div></div></td>
                <td><div>{s.schedule}</div><div className="faint" style={{ fontSize: 11.5 }}>dernier : {s.last}{s.duration !== '—' ? ` · ${s.duration}` : ''}</div></td>
                <td><div className="row" style={{ gap: 0 }} title={s.targets.join(', ')}>
                  {s.targets.slice(0, 3).map((t, i) => { const m = machines.find(x => x.name === t); return m ? <div key={t} style={{ marginLeft: i ? -7 : 0 }}><MachineAvatar m={m} size={26} badge={false} /></div> : <span key={t} className="tag">{t}</span>; })}
                  {!s.targets.length && <span className="faint">—</span>}
                  {s.targets.length > 3 && <span className="more-chip">+{s.targets.length - 3}</span>}</div></td>
                <td><span className={`badge ${st.cls}`}><st.Icon size={12} className={s.status === 'running' ? 'spin' : ''} />{st.label}</span></td>
                <td><SevCounts {...s.findings} /></td>
                <td><div className="row-actions">
                  <button className="icon-btn" title="Lancer" aria-label={`Lancer ${s.name}`} onClick={() => run(s)}><Play size={15} /></button>
                  {s.id !== AGENT_SCAN_ID && <>
                  <button className="icon-btn" title="Modifier" aria-label={`Modifier ${s.name}`} onClick={() => setEdit(s)}><Pencil size={15} /></button>
                  <button className="icon-btn" title="Supprimer" aria-label={`Supprimer ${s.name}`} onClick={() => setDel(s)}><Trash2 size={15} color="var(--crit)" /></button></>}
                </div></td>
              </tr>); })}</tbody>
          </table></div>
          {!DEMO && !machines.length && <EmptyState compact icon={<Radar size={18} />} title="Aucune machine à analyser" text="Le contrôle continu démarre automatiquement dès qu'un agent est installé." />}
        </Card>
      ) : !machines.length ? <Card><EmptyFleet what="scans par machine" /></Card> : (
        <div className="grid g-12">
          <Card className="c-4 flush" style={{ padding: 8, alignSelf: 'start' }}>
            {machines.map(m => { const n = list.filter(s => s.targets.includes(m.name)).length; return (
              <button key={m.id} className={`nav-item ${selM === m.name ? 'active' : ''}`} style={{ padding: 10 }} onClick={() => setSelM(m.name)}>
                <MachineAvatar m={m} size={30} /><span style={{ marginLeft: 6 }}>{m.name}</span><span className="badge" style={{ marginLeft: 'auto' }}>{n} scan{n > 1 ? 's' : ''}</span>
              </button>); })}
          </Card>
          <div className="c-8 col" style={{ gap: 16 }}>
            {(() => { const m = machines.find(x => x.name === selM) ?? machines[0]; const ms = list.filter(s => s.targets.includes(m.name)); return <>
              <Card><div className="row" style={{ gap: 16 }}><MachineAvatar m={m} size={52} /><div style={{ marginLeft: 4 }}><h2 style={{ margin: 0, fontSize: 20 }}>{m.name}</h2><div className="muted">{m.osLabel} · <span className="mono">{m.ip}</span></div></div>
                <div style={{ marginLeft: 'auto', textAlign: 'right' }}><div className="faint" style={{ fontSize: 12 }}>Score</div><div style={{ fontSize: 28, fontWeight: 800, color: scoreColor(m.score) }}>{m.score}</div></div></div></Card>
              <Card title="Historique des scans sur cette machine" sub={`${ms.length} scan(s) actif(s)`}>
                <div style={{ position: 'relative', paddingLeft: 22 }}>
                  <div style={{ position: 'absolute', left: 6, top: 6, bottom: 6, width: 2, background: 'var(--border-strong)', borderRadius: 2 }} />
                  {ms.map(s => { const st = statusMeta[s.status]; return (
                    <div key={s.id} style={{ position: 'relative', paddingBottom: 18 }}>
                      <span className={`status-dot ${st.cls === 'crit' ? 'crit' : st.cls === 'good' ? 'good' : st.cls === 'info' ? 'good' : 'off'}`} style={{ position: 'absolute', left: -20, top: 6 }} />
                      <div className="row wrap"><b>{s.name}</b><span className={`badge ${st.cls}`}><st.Icon size={12} />{st.label}</span><span className="faint" style={{ marginLeft: 'auto', fontSize: 12.5 }}>{s.last}</span></div>
                      <div className="row wrap" style={{ marginTop: 6 }}><span className="faint" style={{ fontSize: 12.5 }}>{s.tool} · {s.schedule}</span><div style={{ marginLeft: 'auto' }}><SevCounts {...s.findings} /></div></div>
                    </div>); })}
                  {!ms.length && <div className="empty">Aucun scan ne cible cette machine.</div>}
                </div>
              </Card></>; })()}
          </div>
        </div>
      )}

      {edit && <ScanEditor scan={edit} onSave={save} onClose={() => setEdit(null)} />}
      {del && <Modal title="Supprimer le scan ?" onClose={() => setDel(null)} footer={<><button className="btn" onClick={() => setDel(null)}>Annuler</button><button className="btn danger" onClick={() => { setList(l => l.filter(x => x.id !== del.id)); record({ category: 'scan', action: `Suppression du scan « ${del.name} »`, target: del.tool }); toast(`Scan « ${del.name} » supprimé`, 'crit'); setDel(null); }}><Trash2 size={15} />Supprimer</button></>}>
        <p className="muted" style={{ margin: 0 }}>« {del.name} » et son historique de résultats seront supprimés. Cette action est tracée dans le journal d'audit.</p>
      </Modal>}
    </>
  );
}

function ScanEditor({ scan, onSave, onClose }: { scan: Scan; onSave: (s: Scan) => void; onClose: () => void }) {
  const [s, setS] = useState(scan);
  const tog = (n: string) => setS(x => ({ ...x, targets: x.targets.includes(n) ? x.targets.filter(t => t !== n) : [...x.targets, n] }));
  return (
    <Modal wide title={scan.id ? 'Modifier le scan' : 'Nouveau scan'} icon={<IconTile><Radar size={17} /></IconTile>} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!s.name || !s.targets.length} onClick={() => onSave(s)}>Enregistrer</button></>}>
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: '0 14px' }}>
        <div className="field"><label>Nom</label><input className="input" value={s.name} onChange={e => setS({ ...s, name: e.target.value })} placeholder="ex : Audit mensuel DMZ" /></div>
        <div className="field"><label>Type</label><select className="select" value={s.type} onChange={e => setS({ ...s, type: e.target.value })}>{['Vulnérabilités', 'Découverte', 'Conformité', 'Conteneurs', 'Identités', 'Données sensibles', 'Web'].map(t => <option key={t}>{t}</option>)}</select></div>
        <div className="field"><label>Outil</label><select className="select" value={s.tool} onChange={e => setS({ ...s, tool: e.target.value })}>{TOOLS.map(t => <option key={t}>{t}</option>)}</select></div>
        <div className="field"><label>Planification</label><select className="select" value={s.schedule} onChange={e => setS({ ...s, schedule: e.target.value })}>{['Manuel', 'Toutes les 6 h', 'Quotidien 02:00', 'Lundi 02:00', 'Mensuel', 'À chaque build'].map(t => <option key={t}>{t}</option>)}</select></div>
      </div>
      <div className="field"><label>Machines ciblées ({s.targets.length})</label>
        <div className="row wrap" style={{ gap: 8 }}>
          <button className="chip" onClick={() => setS({ ...s, targets: machines.map(m => m.name) })}>Tout sélectionner</button>
          {machines.map(m => <button key={m.id} className={`chip ${s.targets.includes(m.name) ? 'on' : ''}`} onClick={() => tog(m.name)}>{m.name}</button>)}
        </div>
      </div>
    </Modal>
  );
}
