import { ago } from '../data/remote';
import { useState } from 'react';
import { Cpu, MemoryStick, HardDrive, Wifi, Thermometer, Gpu, LayoutGrid, List, Bug, Terminal, Power } from 'lucide-react';
import { BrandIcon, Card, Meter, Ring, AnimatedNumber, LineChart, Drawer, SevBadge, Segmented, Sparkline, SevCounts, Help } from '../components/ui';
import { scoreColor, toolLogo, kindMeta } from '../components/meta';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { MachineAvatar, StatusLabel } from '../components/machine';
import { scans, cves, findings, agentId, agentVersion, agentStats, type Machine } from '../data/mock';
import { useAssets } from '../data/inventory';
import { useLive } from '../live';
import { PAGE_HELP } from '../data/help';
import { DeployButton } from '../components/DeployAgents';

export default function Machines() {
  const machines = useAssets(); // inclut les modifications faites dans la cartographie
  const live = useLive();
  const [filter, setFilter] = useState<'all' | 'online' | 'warning' | 'offline'>('all');
  const [view, setView] = useState<'grid' | 'list'>('list');
  const [open, setOpen] = useState<Machine | null>(null);
  const list = machines.filter(m => filter === 'all' || m.status === filter);
  const count = (s: string) => machines.filter(m => m.status === s).length;

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Agents & actifs<Help text={PAGE_HELP.machines} label="Agents & actifs" /></h1><p className="page-sub">Inventaire des machines supervisées, état des agents et métriques en temps réel</p></div>
        <div className="page-actions">
          <Segmented value={view} onChange={setView} options={[{ v: 'grid', l: <LayoutGrid size={15} /> }, { v: 'list', l: <List size={15} /> }]} />
          <DeployButton primary label="Déployer un agent" />
        </div>
      </div>
      <div className="grid g-12" style={{ marginBottom: 16 }}>
        {([['Actifs', agentStats.active, 'var(--good)'], ['Dégradés', agentStats.degraded, 'var(--warn)'], ['Déconnectés', agentStats.disconnected, 'var(--crit)'], ['En attente', agentStats.pending, 'var(--text-3)']] as const).map(([l, v, c]) => (
          <div key={l} className="card c-3" style={{ padding: '14px 16px', display: 'flex', alignItems: 'center', gap: 12 }}>
            <span style={{ width: 4, alignSelf: 'stretch', borderRadius: 4, background: c }} /><div><div className="faint" style={{ fontSize: 12 }}>{l}</div><div style={{ fontSize: 24, fontWeight: 750, letterSpacing: '-.03em' }}>{v}</div></div>
          </div>
        ))}
      </div>
      <div className="chips" style={{ marginBottom: 14 }}>
        {([['all', 'Toutes', machines.length], ['online', 'Actifs', count('online')], ['warning', 'Dégradés', count('warning')], ['offline', 'Déconnectés', count('offline')]] as const).map(([v, l, n]) => (
          <button key={v} className={`chip ${filter === v ? 'on' : ''}`} onClick={() => setFilter(v)}>{l}<span style={{ opacity: .6 }}>{n}</span></button>
        ))}
      </div>

      {view === 'grid' ? (
        <div className="grid auto-fill">
          {list.map(m => {
            const x = live.byId[m.id]; const off = m.status === 'offline';
            return (
              <Card key={m.id} className="hover" onClick={() => setOpen(m)}>
                <div className="row" style={{ alignItems: 'flex-start', marginBottom: 16 }}>
                  <MachineAvatar m={m} />
                  <div style={{ minWidth: 0, marginLeft: 6 }}>
                    <div style={{ fontWeight: 700, fontSize: 15 }}>{m.name}</div>
                    <div className="faint" style={{ fontSize: 12 }}>{m.osLabel}</div>
                  </div>
                  <div style={{ marginLeft: 'auto' }}><StatusLabel s={m.status} /></div>
                </div>
                {off ? <div className="empty" style={{ padding: '26px 0' }}><Power size={22} /><div style={{ marginTop: 6 }}>{m.agent ? (m.agent.lastSeen ? `Dernier contact ${ago(m.agent.lastSeen)}` : 'Jamais connecté') : 'Dernier contact il y a 3 h'}</div></div> : (
                  <div className="col" style={{ gap: 11 }}>
                    <Meter icon={<Cpu size={13} className="faint" />} label="CPU" right={`${x.cpu.toFixed(0)} %`} value={x.cpu} />
                    <Meter icon={<MemoryStick size={13} className="faint" />} label={`RAM · ${m.ramGb} Go`} right={`${x.ram.toFixed(0)} %`} value={x.ram} />
                    {m.gpu && <Meter icon={<Gpu size={13} className="faint" />} label={`GPU · ${m.gpu}`} right={`${x.gpu.toFixed(0)} %`} value={x.gpu} />}
                    <Meter icon={<HardDrive size={13} className="faint" />} label="Disque" right={`${x.disk.toFixed(0)} %`} value={x.disk} />
                  </div>
                )}
                <div className="sep" />
                <div className="row" style={{ fontSize: 12.5 }}>
                  <span className="mono faint">{m.ip}</span>
                  {!off && <span className="row faint" style={{ gap: 4 }}><Wifi size={13} />{x.netIn.toFixed(0)} Mb/s</span>}
                  {!off && x.temp > 0 && <span className="row" style={{ gap: 3, color: tempColor(x.temp) }} title="Température du processeur"><Thermometer size={13} />{x.temp.toFixed(0)} °C</span>}
                  <span style={{ marginLeft: 'auto' }} className="row"><span className="faint">Score</span><b style={{ color: scoreColor(m.score) }}>{m.score}</b></span>
                </div>
              </Card>
            );
          })}
        </div>
      ) : (
        <Card className="flush">
          <div className="table-wrap"><table className="table">
            <thead><tr><th>ID</th><th>Agent</th><th>Adresse IP</th><th>Système</th><th>Version</th><th>Groupes</th><th>État</th><th style={{ width: 130 }}>CPU</th><th style={{ width: 130 }}>RAM</th><th>Temp.</th><th>Score</th></tr></thead>
            <tbody>{list.map(m => { const x = live.byId[m.id]; const off = m.status === 'offline'; return (
              <tr key={m.id} className="clickable" onClick={() => setOpen(m)}>
                <td className="mono faint">{agentId(m)}</td>
                <td><div className="row"><MachineAvatar m={m} size={30} /><div style={{ marginLeft: 4, minWidth: 0 }}><b style={{ whiteSpace: 'nowrap' }}>{m.name}</b><div className="faint" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>{kindMeta(m.kind).label} · {m.site}</div></div></div></td>
                <td className="mono">{m.ip}</td>
                <td style={{ whiteSpace: 'nowrap' }}>{m.osLabel}</td>
                <td><span className={`badge ${agentVersion(m) === 'v2.4.1' ? '' : agentVersion(m) === 'syslog' ? 'info' : 'warn'} mono`}>{agentVersion(m)}</span></td>
                <td><div className="row" style={{ gap: 4 }}>{m.tags.map(t => <span key={t} className="badge outline">{t}</span>)}</div></td>
                <td><StatusLabel s={m.status} /></td>
                <td>{off ? <span className="faint">—</span> : <Meter value={x.cpu} right={`${x.cpu.toFixed(0)} %`} />}</td>
                <td>{off ? <span className="faint">—</span> : <Meter value={x.ram} right={`${x.ram.toFixed(0)} %`} />}</td>
                <td className="num" style={{ whiteSpace: 'nowrap', color: x.temp > 0 && !off ? tempColor(x.temp) : undefined }}>{!off && x.temp > 0 ? `${x.temp.toFixed(0)} °C` : <span className="faint" title={noTemp(m)}>—</span>}</td>
                <td><b style={{ color: scoreColor(m.score) }}>{m.score}</b></td>
              </tr>); })}</tbody>
          </table></div>
        </Card>
      )}
      {open && <MachineDrawer m={open} onClose={() => setOpen(null)} />}
    </>
  );
}

/** Seuils identiques à ceux du serveur (server/agents.ts) : au-delà, une alerte est créée. */
const TEMP_WARN = 85, TEMP_CRIT = 95;
const tempColor = (t: number) => (t >= TEMP_CRIT ? 'var(--crit)' : t >= TEMP_WARN ? 'var(--warn-ink)' : undefined);
/** Pourquoi la température manque : les VM, conteneurs et WSL n'exposent pas les capteurs de l'hôte. */
const noTemp = (m: Machine) => (m.kind === 'vm' || m.kind === 'container' ? 'Machine virtuelle, conteneur ou WSL : les capteurs de l\'hôte ne sont pas visibles.' : 'Aucun capteur de température exposé par cette machine.');

export function MachineDrawer({ m, onClose }: { m: Machine; onClose: () => void }) {
  const live = useLive(); const x = live.byId[m.id]; const h = live.hist[m.id];
  const [tab, setTab] = useState<'perf' | 'scans' | 'vuln'>('perf');
  const labels = Array.from({ length: 60 }, (_, i) => `-${60 - i} s`);
  const ref = (m as Machine & { origName?: string }).origName ?? m.name; // les données de scan référencent le nom d'origine
  const myScans = scans.filter(s => s.targets.includes(ref));
  const myCves = cves.filter(c => c.machines.includes(ref));
  const myFindings = findings.filter(f => f.assets.includes(ref));
  return (
    <Drawer onClose={onClose}>
      <div className="row" style={{ gap: 14, marginBottom: 18 }}>
        <MachineAvatar m={m} size={56} />
        <div style={{ marginLeft: 4 }}><h2 style={{ margin: 0, fontSize: 22, letterSpacing: '-.02em' }}>{m.name}</h2><div className="muted">{m.role} · {m.osLabel}</div></div>
        <button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => { record({ category: 'remediation', action: `Ouverture d'une session console sur ${m.name}`, target: m.ip, result: 'info' }); toast(`Session console ouverte sur ${m.name}`, 'info'); }}><Terminal size={14} />Console</button>
      </div>
      <div className="grid" style={{ gridTemplateColumns: 'repeat(4,1fr)', gap: 10, marginBottom: 18 }}>
        <div className="stat-mini"><span className="l">IP</span><span className="mono" style={{ fontWeight: 600 }}>{m.ip}</span></div>
        <div className="stat-mini"><span className="l">Site</span><b>{m.site}</b></div>
        <div className="stat-mini"><span className="l">Uptime</span><b>{m.uptime}</b></div>
        <div className="stat-mini"><span className="l">Score</span><b style={{ color: scoreColor(m.score) }}>{m.score}/100</b></div>
      </div>
      <div className="tabs">
        <button className={tab === 'perf' ? 'on' : ''} onClick={() => setTab('perf')}>Performances</button>
        <button className={tab === 'scans' ? 'on' : ''} onClick={() => setTab('scans')}>Scans ({myScans.length})</button>
        <button className={tab === 'vuln' ? 'on' : ''} onClick={() => setTab('vuln')}>Vulnérabilités ({myCves.length + myFindings.length})</button>
      </div>
      {tab === 'perf' && (m.status === 'offline' ? <div className="empty">Machine hors ligne — aucune métrique récente.</div> : <div className="col" style={{ gap: 14 }}>
        <div className="grid" style={{ gridTemplateColumns: `repeat(${m.gpu ? 4 : 3},1fr)`, gap: 10 }}>
          {[['CPU', x.cpu, Cpu, `${m.cores} cœurs`], ['RAM', x.ram, MemoryStick, `${(x.ram / 100 * m.ramGb).toFixed(0)} / ${m.ramGb} Go`], ...(m.gpu ? [['GPU', x.gpu, Gpu, m.gpu]] : []), ['Disque', x.disk, HardDrive, 'NVMe']].map(([l, v, I, s]) => {
            const Icon = I as typeof Cpu;
            return <Card key={l as string} style={{ padding: 14, textAlign: 'center' }}>
              <Ring value={v as number} size={84} stroke={8}><b style={{ fontSize: 18 }}><AnimatedNumber value={v as number} />%</b></Ring>
              <div className="row" style={{ justifyContent: 'center', gap: 5, marginTop: 8, fontWeight: 600, fontSize: 13 }}><Icon size={14} />{l as string}</div>
              <div className="faint" style={{ fontSize: 11.5 }}>{s as string}</div>
            </Card>;
          })}
        </div>
        <Card title="Charge — 60 dernières secondes" right={<span className="live-tag">Live</span>}>
          <div className="legend" style={{ marginBottom: 8 }}><span><i style={{ background: 'var(--s1)' }} />CPU</span><span><i style={{ background: 'var(--s2)' }} />RAM</span>{m.gpu && <span><i style={{ background: 'var(--s7)' }} />GPU</span>}</div>
          <LineChart height={180} max={100} unit=" %" labels={labels} area={false} series={[{ name: 'CPU', data: h.cpu, color: 'var(--s1)' }, { name: 'RAM', data: h.ram, color: 'var(--s2)' }, ...(m.gpu ? [{ name: 'GPU', data: h.gpu, color: 'var(--s7)' }] : [])]} />
        </Card>
        <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 10 }}>
          <Card style={{ padding: 14 }}><div className="row faint" style={{ fontSize: 12.5 }}><Wifi size={14} />Réseau entrant</div><div style={{ fontSize: 20, fontWeight: 700 }}><AnimatedNumber value={x.netIn} /> <small className="faint">Mb/s</small></div><Sparkline data={h.netIn} color="var(--s1)" height={34} /></Card>
          <Card style={{ padding: 14 }}><div className="row faint" style={{ fontSize: 12.5 }}><Thermometer size={14} />Température processeur</div><div style={{ fontSize: 20, fontWeight: 700, color: x.temp ? tempColor(x.temp) : undefined }}>{x.temp ? <><AnimatedNumber value={x.temp} /> <small className="faint">°C</small></> : <span className="faint" style={{ fontSize: 14, fontWeight: 500 }}>Non disponible</span>}</div><div className="faint" style={{ fontSize: 12, marginTop: 6 }}>{x.temp ? `Alerte à ${TEMP_WARN} °C, critique à ${TEMP_CRIT} °C` : noTemp(m)}</div></Card>
        </div>
      </div>)}
      {tab === 'scans' && <div className="list">{myScans.map(s => (
        <div className="list-row" key={s.id}><BrandIcon name={toolLogo(s.tool)} size={32} /><div className="grow"><div className="t">{s.name}</div><div className="s">{s.tool} · {s.last}</div></div><SevCounts {...s.findings} /></div>
      ))}{!myScans.length && <div className="empty">Aucun scan ne cible cette machine.</div>}</div>}
      {tab === 'vuln' && <div className="list">
        {myFindings.map(f => <div className="list-row" key={f.id}><SevBadge sev={f.sev} /><div className="grow"><div className="t">{f.title}</div><div className="s">{f.fix}</div></div></div>)}
        {myCves.map(c => <div className="list-row" key={c.id}><div className="icon-tile" style={{ background: 'var(--crit-soft)', color: 'var(--crit-ink)' }}><Bug size={16} /></div><div className="grow"><div className="t mono">{c.id}</div><div className="s">{c.title}</div></div><b>{c.cvss}</b></div>)}
        {!myCves.length && !myFindings.length && <div className="empty">Aucune vulnérabilité connue.</div>}
      </div>}
    </Drawer>
  );
}
