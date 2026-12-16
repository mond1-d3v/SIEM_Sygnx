// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useState } from 'react';
import { Bug, Flame, Search, ExternalLink, Wand2, Target } from 'lucide-react';
import { Card, Donut, Modal, IconTile, Help, Segmented } from '../components/ui';
import { KevCatalog, CveLookup } from '../components/VulnIntel';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { MachineAvatar } from '../components/machine';
import { cves, machines, DEMO, type Cve } from '../data/mock';
import { api, errorText } from '../data/api';
import { adState, refresh, useRemote, remoteState } from '../data/remote';
import { LiveFixModal } from '../components/FixFlow';
import { EmptyState, EmptyFleet } from '../components/DeployAgents';

type LiveCve = Cve & { estimated?: boolean; kevDue?: string; vector?: string; epssPct?: number | null; ransomware?: boolean };
/** Commande de mise à jour adaptée au système des machines concernées. */
function fixCommand(c: LiveCve): string {
  const ms = machines.filter(m => c.machines.includes(m.name));
  const win = ms.some(m => m.os === 'windows'), cve = /^CVE-/.test(c.id);
  if (win) return `# PowerShell administrateur\nInstall-Module PSWindowsUpdate -Scope CurrentUser\nGet-WindowsUpdate -KBArticleID ${c.fixed.replace(/^KB/, '')} -Install -AcceptAll`;
  const rpm = ms.some(m => /rhel|rocky|alma|fedora|centos|suse/i.test(`${m.osLabel}`));
  if (rpm) return cve ? `sudo dnf upgrade --cve ${c.id}` : `sudo dnf upgrade --security`;
  const pkg = c.pkg.split(' ')[0];
  return `sudo apt-get update && sudo apt-get install --only-upgrade ${pkg}`;
}
import { PAGE_HELP } from '../data/help';

const sevOf = (s: number) => (s >= 9 ? ['Critique', 'crit', 'var(--crit)'] : s >= 7 ? ['Élevée', 'serious', 'var(--serious)'] : s >= 4 ? ['Moyenne', 'warn', 'var(--warn)'] : ['Faible', 'info', 'var(--s1)']);

export default function Cves() {
  const [q, setQ] = useState('');
  const [onlyPrio, setOnlyPrio] = useState(false);
  const [sort, setSort] = useState<'cvss' | 'epss'>('epss');
  const [open, setOpen] = useState<LiveCve | null>(null);
  const [fix, setFix] = useState<LiveCve | null>(null);
  const [sync, setSync] = useState(false);
  const [tab, setTab] = useState<'fleet' | 'kev' | 'lookup'>('fleet');
  const [lookupId, setLookupId] = useState<string | undefined>();
  useRemote();
  const feeds = adState.feeds;
  const admin = DEMO || remoteState().me?.role === 'admin';
  const syncFeeds = () => {
    setSync(true);
    api('/api/vulns/refresh', { method: 'POST' }).then(() => refresh()).then(() => { record({ category: 'integration', action: 'Synchronisation des flux CISA KEV / FIRST EPSS', result: 'success' }); toast('Flux KEV, EPSS et NVD synchronisés'); }, e => toast(errorText(e), 'crit')).finally(() => setSync(false));
  };
  const prio = (c: Cve) => c.kev || (c.cvss >= 7 && c.epss >= 0.1);
  const list = cves.filter(c => (!onlyPrio || prio(c)) && (!q || `${c.id} ${c.title} ${c.pkg} ${c.machines.join(' ')}`.toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => b[sort] - a[sort]);
  const by = (lo: number, hi: number) => cves.filter(c => c.cvss >= lo && c.cvss < hi).length;

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Vulnérabilités (CVE)<Help text={PAGE_HELP.cves} label="Vulnérabilités (CVE)" /></h1><p className="page-sub">CVE affectant vos machines, priorisées par CVSS, probabilité d'exploitation (EPSS) et catalogue CISA KEV</p></div>
        <div className="page-actions">{DEMO ? <button className="btn primary" onClick={() => { record({ category: 'integration', action: 'Synchronisation des flux NVD / EPSS / KEV', result: 'info' }); toast('Synchronisation NVD / EPSS / KEV terminée', 'info'); }}>Synchroniser les flux</button> : admin && <button className="btn primary" disabled={sync} onClick={syncFeeds}>{sync ? 'Synchronisation…' : 'Synchroniser KEV / EPSS / NVD'}</button>}</div>
      </div>
      <div style={{ marginBottom: 14 }}><Segmented value={tab} onChange={setTab} options={[{ v: 'fleet', l: <><Target size={13} />Mon parc</> }, { v: 'kev', l: <><Flame size={13} />Catalogue CISA KEV</> }, { v: 'lookup', l: <><Search size={13} />Rechercher une CVE</> }]} /></div>
      {tab === 'kev' && <KevCatalog onOpen={id => { setLookupId(id); setTab('lookup'); }} />}
      {tab === 'lookup' && <CveLookup key={lookupId} initial={lookupId} />}
      {tab === 'fleet' && <>
      {!DEMO && <p className="faint" style={{ margin: '-6px 0 14px', fontSize: 12.5 }}>Source : mises à jour de sécurité en attente remontées par les agents (KB et CVE Windows, paquets Debian/Ubuntu, CVE RHEL). CVSS officiel de la NVD dès qu'il est récupéré (sinon gravité estimée d'après l'éditeur){feeds ? ` · catalogue CISA KEV : ${feeds.kev} failles${feeds.kevAt ? `, mis à jour le ${new Date(feeds.kevAt).toLocaleDateString('fr-FR')}` : ''} · EPSS : ${feeds.epss.toLocaleString('fr-FR')} CVE notées` : ''}.</p>}
      {!DEMO && !machines.length && <Card style={{ marginBottom: 16 }}><EmptyFleet compact what="vulnérabilités de vos machines" /></Card>}
      <div className="grid g-12" style={{ marginBottom: 16 }}>
        <Card className="c-4" title="Répartition par gravité">
          <div className="row" style={{ gap: 20 }}>
            <Donut size={130} stroke={16} parts={[{ label: 'Critique', value: by(9, 11), color: 'var(--crit)' }, { label: 'Élevée', value: by(7, 9), color: 'var(--serious)' }, { label: 'Moyenne', value: by(4, 7), color: 'var(--warn)' }, { label: 'Faible', value: by(0, 4), color: 'var(--s1)' }]}
              center={<div><div style={{ fontSize: 26, fontWeight: 800 }}>{cves.length}</div><div className="faint" style={{ fontSize: 11 }}>CVE</div></div>} />
            <div className="col" style={{ gap: 8, flex: 1, fontSize: 13 }}>
              {[['Critique', by(9, 11), 'var(--crit)'], ['Élevée', by(7, 9), 'var(--serious)'], ['Moyenne', by(4, 7), 'var(--warn)'], ['Faible', by(0, 4), 'var(--s1)']].map(([l, v, c]) => <div className="row" key={l as string}><i style={{ width: 9, height: 9, borderRadius: 3, background: c as string }} />{l}<b style={{ marginLeft: 'auto' }}>{v}</b></div>)}
            </div>
          </div>
        </Card>
        <Card className="c-4"><div className="kpi"><div className="kpi-top"><IconTile color="var(--crit)"><Flame size={18} /></IconTile><span className="kpi-label">Exploitées activement (KEV)</span></div><div className="kpi-value">{cves.filter(c => c.kev).length}</div><div className="faint" style={{ fontSize: 12.5 }}>À corriger en priorité absolue — délai recommandé : 72 h</div></div></Card>
        <Card className="c-4"><div className="kpi"><div className="kpi-top"><IconTile color="var(--s7)"><Target size={18} /></IconTile><span className="kpi-label">Machines exposées</span></div><div className="kpi-value">{new Set(cves.flatMap(c => c.machines)).size}<small>/ {machines.length}</small></div><div className="faint" style={{ fontSize: 12.5 }}>au moins une CVE ouverte de gravité ≥ moyenne</div></div></Card>
      </div>

      <Card className="flush">
        <div className="row wrap" style={{ padding: 16, gap: 12 }}>
          <div className="search" style={{ maxWidth: 380 }}><Search size={15} /><input value={q} onChange={e => setQ(e.target.value)} placeholder="CVE, paquet, machine…" /></div>
          <button className={`chip ${onlyPrio ? 'on' : ''}`} onClick={() => setOnlyPrio(p => !p)}><Flame size={13} />Prioritaires uniquement</button>
          <div className="row" style={{ marginLeft: 'auto', gap: 8 }}><span className="faint" style={{ fontSize: 12.5 }}>Trier par</span>
            <button className={`chip ${sort === 'epss' ? 'on' : ''}`} onClick={() => setSort('epss')}>EPSS</button><button className={`chip ${sort === 'cvss' ? 'on' : ''}`} onClick={() => setSort('cvss')}>CVSS</button></div>
        </div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>CVE</th><th>CVSS</th><th>EPSS</th><th>Paquet</th><th>Machines touchées</th><th>Correctif</th></tr></thead>
          <tbody>{list.map(c => { const [l, cls, col] = sevOf(c.cvss); return (
            <tr key={c.id} className="clickable" onClick={() => setOpen(c)}>
              <td><div className="row" style={{ alignItems: 'flex-start' }}><Bug size={16} color={col} style={{ marginTop: 2 }} /><div><div className="row" style={{ gap: 6 }}><b className="mono">{c.id}</b>{c.kev && <span className="badge crit"><Flame size={11} />KEV</span>}</div><div className="muted" style={{ fontSize: 12.5 }}>{c.title}</div></div></div></td>
              <td><span className={`badge ${cls}`} style={{ minWidth: 78, justifyContent: 'center' }}>{c.cvss.toFixed(1)} · {l}</span></td>
              <td style={{ width: 150 }}><div className="row" style={{ gap: 8 }}><div className="meter" style={{ flex: 1 }}><span style={{ width: `${c.epss * 100}%`, background: c.epss > .3 ? 'var(--crit)' : c.epss > .05 ? 'var(--warn)' : 'var(--s1)' }} /></div><b className="num" style={{ fontSize: 12.5, width: 44, textAlign: 'right' }}>{(c.epss * 100).toFixed(1)} %</b></div></td>
              <td className="mono" style={{ fontSize: 12 }}>{c.pkg}</td>
              <td><div className="row" style={{ gap: 0 }}>{c.machines.slice(0, 4).map((n, i) => { const m = machines.find(x => x.name === n); if (!m) return <span key={n} className="tag">{n}</span>; return <div key={n} title={n} style={{ marginLeft: i ? -6 : 0 }}><MachineAvatar m={m} size={28} badge={false} /></div>; })}<span className="faint" style={{ marginLeft: 12, fontSize: 12.5 }}>{c.machines.length}</span></div></td>
              <td><span className="badge good">{c.fixed}</span></td>
            </tr>); })}</tbody>
        </table></div>
        {!DEMO && machines.length > 0 && !cves.length && <EmptyState compact icon={<Bug size={18} />} title="Aucune vulnérabilité en attente" text="Aucune mise à jour de sécurité n'est en attente sur vos machines." />}
      </Card>
      </>}

      {open && (
        <Modal wide title={<span className="mono">{open.id}</span>} icon={<IconTile color={sevOf(open.cvss)[2]}><Bug size={17} /></IconTile>} onClose={() => setOpen(null)}
          footer={!DEMO ? <>{/^CVE-/.test(open.id) && <button className="btn" onClick={() => { setLookupId(open.id); setTab('lookup'); setOpen(null); }}><Search size={15} />Fiche complète</button>}{/^CVE-/.test(open.id) && <a className="btn" href={`https://nvd.nist.gov/vuln/detail/${open.id}`} target="_blank" rel="noopener noreferrer"><ExternalLink size={15} />Fiche NVD</a>}<button className="btn primary" onClick={() => { setFix(open); setOpen(null); }}><Wand2 size={15} />Corriger</button></> : <><button className="btn"><ExternalLink size={15} />Fiche NVD</button><button className="btn primary" onClick={() => { record({ category: 'remediation', action: `Mise à jour planifiée pour ${open.id} (version ${open.fixed})`, target: open.machines.join(', ') }); toast(`Mise à jour vers ${open.fixed} planifiée sur ${open.machines.length} machine(s)`); setOpen(null); }}><Wand2 size={15} />Appliquer le correctif</button></>}>
          <p style={{ marginTop: 0, fontWeight: 600 }}>{open.title}</p>
          <div className="grid" style={{ gridTemplateColumns: 'repeat(4,1fr)', gap: 10, marginBottom: 16 }}>
            <div className="stat-mini"><span className="l">{(open as LiveCve).estimated ? 'Gravité (estimée)' : 'CVSS (NVD)'}</span><span className="v" style={{ color: sevOf(open.cvss)[2] }}>{open.cvss}</span></div>
            <div className="stat-mini"><span className="l">EPSS (30 j)</span><span className="v">{(open.epss * 100).toFixed(1)} %</span></div>
            <div className="stat-mini"><span className="l">CISA KEV</span><span className="v">{open.kev ? 'Oui' : 'Non'}</span></div>
            <div className="stat-mini"><span className="l">Publiée le</span><span className="v" style={{ fontSize: 16 }}>{open.published || (open.kevDue ? `KEV : corriger avant le ${new Date(open.kevDue).toLocaleDateString('fr-FR')}` : '—')}</span></div>
          </div>
          {(open as LiveCve).vector && <div className="mono faint" style={{ fontSize: 12, margin: '-6px 0 12px', wordBreak: 'break-all' }}>{(open as LiveCve).vector}{(open as LiveCve).epssPct != null ? ` · EPSS au ${Math.round((open as LiveCve).epssPct! * 100)}e centile` : ''}</div>}
          <b style={{ fontSize: 13 }}>Machines concernées</b>
          <div className="list">{open.machines.map(n => { const m = machines.find(x => x.name === n); if (!m) return null; return <div className="list-row" key={n}><MachineAvatar m={m} size={32} /><div className="grow" style={{ marginLeft: 4 }}><div className="t">{m.name}</div><div className="s">{m.osLabel} · {m.ip}</div></div><span className="mono faint" style={{ fontSize: 12 }}>{open.pkg} → {open.fixed}</span></div>; })}</div>
        </Modal>
      )}
      {fix && <LiveFixModal title={`Corriger ${fix.id}`} detail={`${fix.title} — correctif : ${fix.fixed}.`} command={fixCommand(fix)} assets={fix.machines} needsRoot onClose={() => setFix(null)} />}
    </>
  );
}
