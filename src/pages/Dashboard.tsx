import { isDemo } from '../security/storage';
import { UserAvatar } from '../components/Avatar';
import { TERM_HELP } from '../data/help';
import {
  Cpu, MemoryStick, HardDrive, Gpu, ArrowDownToLine, ArrowUpFromLine, ChevronRight, TrendingUp, LogIn, XCircle,
  ShieldCheck, FileSearch, Biohazard, Crosshair, Bug, Target, Radar, Swords, FileCode2, Activity, Fingerprint,
} from 'lucide-react';
import { Card, Ring, AnimatedNumber, LineChart, StackedBars, Donut, Sparkline, BrandIcon, Help } from '../components/ui';
import { levelColor, scoreColor } from '../components/meta';
import { useOpenFindings, scoreOf } from '../data/remediation';
import { MachineAvatar } from '../components/machine';
import { Level } from '../components/level';
import { machines, events24h, cves, audit, logs, ruleMeta, mitreTop, alertLevels24h, agentStats, org, users, scoreHistory, connectors, DEMO } from '../data/mock';
import { useRemote, ago, logins } from '../data/remote';
import { EmptyFleet } from '../components/DeployAgents';
import { useLive, fleetAverage, fleetSeries } from '../live';
import { useRange, RANGES, go } from '../store';
import { VERSION } from '../lib/version';

const modules = [
  { group: 'Sécurité des endpoints', items: [
    { t: 'Évaluation de configuration', s: 'Contrôles CIS sur chaque agent', icon: <ShieldCheck size={18} />, c: 'var(--s1)', to: 'posture' },
    { t: 'Intégrité des fichiers', s: 'Fichiers modifiés, ajoutés, supprimés', icon: <FileSearch size={18} />, c: 'var(--s3)', to: 'logs' },
    { t: 'Détection de malware', s: 'IOC, rootkits, fichiers suspects', icon: <Biohazard size={18} />, c: 'var(--crit)', to: 'logs' },
  ] },
  { group: 'Threat intelligence', items: [
    { t: 'Threat hunting', s: 'Recherche dans tous les événements', icon: <Crosshair size={18} />, c: 'var(--s7)', to: 'logs' },
    { t: 'Vulnérabilités', s: 'CVE, CVSS, EPSS, KEV par agent', icon: <Bug size={18} />, c: 'var(--serious)', to: 'cves' },
    { t: 'MITRE ATT&CK', s: 'Tactiques et techniques observées', icon: <Target size={18} />, c: 'var(--s5)', to: 'logs' },
  ] },
  { group: 'Opérations de sécurité', items: [
    { t: 'Scans & découverte', s: 'OpenVAS, Nmap, Lynis, Trivy', icon: <Radar size={18} />, c: 'var(--s1)', to: 'scans' },
    { t: 'Pentest', s: "Campagnes et chaîne d'attaque", icon: <Swords size={18} />, c: 'var(--crit)', to: 'pentest' },
    { t: 'Hardening & IaC', s: 'Dockerfile, Kubernetes, Terraform', icon: <FileCode2 size={18} />, c: 'var(--s3)', to: 'hardening' },
  ] },
  { group: 'Sécurité cloud & identités', items: [
    { t: 'Amazon Web Services', s: 'CloudTrail, IAM, Security Hub', logo: 'aws', to: 'connectors' },
    { t: 'Microsoft Azure', s: 'Entra ID, Defender for Cloud', logo: 'azure', to: 'connectors' },
    { t: 'Active Directory', s: 'Comptes à privilèges, GPO', logo: 'ad', to: 'connectors' },
  ] },
];

export default function Dashboard() {
  const live = useLive();
  const remote = useRemote();
  const { range } = useRange();
  const rangeLabel = RANGES.find(r => r.id === range)!.label.toLowerCase();
  const avg = fleetAverage(live);
  const open = useOpenFindings();
  const score = scoreOf(open);
  const crit = open.filter(f => f.sev === 'critical').length;
  const totalAgents = agentStats.active + agentStats.degraded + agentStats.disconnected + agentStats.pending;
  const secLabels = Array.from({ length: 60 }, (_, i) => `-${60 - i}s`);
  const kev = cves.filter(c => c.kev).length;
  const hot = [...machines].filter(m => m.status !== 'offline').sort((a, b) => b.base.cpu - a.base.cpu).slice(0, 5);
  const feed = logs.filter(l => ruleMeta[l.id]?.level >= 3).slice(0, 11);
  const unrated = !DEMO && !machines.length;
  const coverage = totalAgents ? Math.round(agentStats.active / totalAgents * 100) : 0;
  // Tendance réelle : écart avec le point le plus ancien des 14 derniers jours (rien tant qu'il n'y a pas d'historique).
  const past = scoreHistory.at(-15) ?? scoreHistory[0];
  const trend = DEMO ? 7 : past !== undefined && scoreHistory.length > 1 ? score - past : null;
  const versions = [...new Set(machines.map(m => m.agent?.version).filter(Boolean))];
  const activeConn = connectors.filter(c => c.status === 'connected').length, errConn = connectors.filter(c => c.status === 'error');

  return (
    <>
      {/* ------------------------------------------------ Bandeau de posture */}
      <section className="ov-hero">
        <img className="ov-mark" src="/logos/sygnx-192.png" alt="" aria-hidden />
        <div className="ov-main">
          <Ring value={unrated ? 0 : score} size={104} stroke={9} color={scoreColor(score)}>
            <div><div className="ov-score">{unrated ? '—' : score}</div><div className="ov-of">/ 100</div></div>
          </Ring>
          <div className="ov-head">
            <div className="k">Posture de sécurité · {org.name}<Help tone="onDark" label="Score de sécurité" text={TERM_HELP.score} /></div>
            <h1>{unrated ? 'Pas encore évalué' : score >= 90 ? 'Excellent' : score >= 80 ? 'Bon niveau' : score >= 60 ? 'À améliorer' : 'Critique'}</h1>
            <div className="ov-sub">{unrated ? 'Déployez un premier agent pour obtenir votre score.' : crit ? `${crit} risque${crit > 1 ? 's' : ''} critique${crit > 1 ? 's' : ''} à traiter en priorité` : 'Aucun risque critique ouvert'}</div>
            <div className="s row wrap" style={{ gap: 8 }}>{trend !== null && <span className="ov-trend" data-down={trend < 0 || undefined}><TrendingUp size={13} />{trend >= 0 ? '+' : ''}{trend} pts en 14 j</span>}<span>{DEMO ? 'Évalué il y a 4 min' : remote.updatedAt ? `Évalué ${ago(remote.updatedAt)}` : 'En attente des premières données'}</span></div>
            <button className="btn primary ov-cta" onClick={go('posture')}><ShieldCheck size={15} />Voir les correctifs</button>
          </div>
        </div>
        <div className="ov-stats">
          <button className="ov-stat" onClick={go('machines')}><div className="k">Agents actifs<Help tone="onDark" label="Agents actifs" text={TERM_HELP.agents} /></div><div className="v num">{agentStats.active}<small> / {totalAgents}</small></div><div className="s">{agentStats.disconnected ? `${agentStats.disconnected} déconnecté${agentStats.disconnected > 1 ? 's' : ''}` : 'tous connectés'}</div></button>
          <button className="ov-stat" onClick={go('logs')}><div className="k">Alertes critiques<Help tone="onDark" label="Alertes critiques" text={TERM_HELP.critAlerts} /></div><div className="v num" data-tone={alertLevels24h.critical ? 'crit' : undefined}>{alertLevels24h.critical}</div><div className="s">{rangeLabel}</div></button>
          <button className="ov-stat" onClick={go('cves')}><div className="k">CVE exploitées<Help tone="onDark" label="KEV" text={TERM_HELP.kev} /></div><div className="v num" data-tone={kev ? 'warn' : undefined}>{kev}</div><div className="s">{kev ? 'liste KEV · sous 72 h' : 'aucune (liste KEV)'}</div></button>
          <div className="ov-stat"><div className="k">Événements / s<Help tone="onDark" label="Événements par seconde" text={TERM_HELP.eps} /></div><div className="v num"><AnimatedNumber value={live.eps} /></div><div className="ov-spark"><Sparkline data={live.events.slice(-30)} color="#6cc7ff" height={22} /></div></div>
        </div>
      </section>

      {!DEMO && !machines.length && <Card style={{ marginBottom: 16 }}><EmptyFleet what="données du tableau de bord" /></Card>}
      <div className="grid g-12">
        {/* ------------------------------------------------ Alerts by severity */}
        <Card className="c-8" title={`Alertes — ${rangeLabel}`} sub={<>Classées par niveau de règle (0 à 15)<Help label="Niveau de règle" text={TERM_HELP.ruleLevel} /></>} right={<button className="btn ghost sm" onClick={go('logs')}>Threat hunting<ChevronRight size={14} /></button>}>
          <div className="sev-grid" style={{ marginBottom: 14 }}>
            {([['Critique', alertLevels24h.critical, 'var(--crit)', 'Niveau 15 et plus'], ['Élevée', alertLevels24h.high, 'var(--serious)', 'Niveaux 12 à 14'], ['Moyenne', alertLevels24h.medium, 'var(--warn)', 'Niveaux 7 à 11'], ['Faible', alertLevels24h.low, 'var(--s1)', 'Niveaux 0 à 6']] as const).map(([l, n, c, d], i) => (
              <button key={l} className="sev-cell" onClick={go('logs')} style={{ background: 'none', border: 0, borderLeft: i ? '1px solid var(--border)' : 0, textAlign: 'left', cursor: 'pointer' }}>
                <div className="l"><i style={{ width: 8, height: 8, borderRadius: 2, background: c }} />{l}</div>
                <div className="n num" style={{ color: i === 3 ? 'var(--text)' : i === 2 ? 'var(--warn-ink)' : c }}>{n.toLocaleString('fr-FR')}</div>
                <div className="d">{d}</div>
              </button>
            ))}
          </div>
          <StackedBars height={132} labels={events24h.map(e => `${String(e.h).padStart(2, '0')}:00`)} data={events24h}
            keys={[{ key: 'info', name: 'Faible', color: 'var(--s1)' }, { key: 'warning', name: 'Moyenne', color: 'var(--warn)' }, { key: 'critical', name: 'Critique', color: 'var(--crit)' }]} />
        </Card>

        {/* ------------------------------------------------ Agents summary */}
        <Card className="c-4" title="Résumé des agents" right={<button className="btn ghost sm" onClick={go('machines')}>Agents<ChevronRight size={14} /></button>}>
          <div className="row" style={{ gap: 22 }}>
            <Donut size={136} stroke={15} parts={[
              { label: 'Actifs', value: agentStats.active, color: 'var(--good)' }, { label: 'Dégradés', value: agentStats.degraded, color: 'var(--warn)' },
              { label: 'Déconnectés', value: agentStats.disconnected, color: 'var(--crit)' }, { label: 'En attente', value: agentStats.pending, color: 'var(--text-3)' }]}
              center={<div><div style={{ fontSize: 26, fontWeight: 800, letterSpacing: '-.03em' }}>{totalAgents}</div><div className="faint" style={{ fontSize: 11 }}>agents</div></div>} />
            <div className="col" style={{ flex: 1, gap: 9, fontSize: 13 }}>
              {[['Actifs', agentStats.active, 'var(--good)'], ['Dégradés', agentStats.degraded, 'var(--warn)'], ['Déconnectés', agentStats.disconnected, 'var(--crit)'], ['En attente', agentStats.pending, 'var(--text-3)']].map(([l, v, c]) => (
                <div className="row" key={l as string}><i style={{ width: 9, height: 9, borderRadius: 3, background: c as string }} /><span className="muted">{l}</span><b className="num" style={{ marginLeft: 'auto' }}>{v}</b></div>
              ))}
              <div className="sep" style={{ margin: '4px 0' }} />
              <div className="faint" style={{ fontSize: 11.5 }}>Connectés : <b style={{ color: 'var(--text)' }}>{coverage} %</b> du parc{DEMO ? ` · agents v${VERSION}` : versions.length ? ` · agents v${versions.join(', v')}` : ''}</div>
            </div>
          </div>
        </Card>

        {/* ------------------------------------------------ Alerts feed */}
        <Card className="c-8 flush">
          <div className="panel-head"><h3 className="card-title">Dernières alertes</h3><span className="badge">niveau ≥ 3</span><button className="btn ghost sm" style={{ marginLeft: 'auto' }} onClick={go('logs')}>Ouvrir dans Threat hunting<ChevronRight size={14} /></button></div>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Heure</th><th>Agent</th><th>Description</th><th>Niv.</th><th>MITRE</th></tr></thead>
            <tbody>{feed.map(l => { const r = ruleMeta[l.id]; const m = machines.find(x => x.name === l.host); return (
              <tr key={l.id} className="clickable" onClick={go('logs')}>
                <td className="mono faint">{l.ts}</td>
                <td><div className="row" style={{ gap: 8 }}>{m && <MachineAvatar m={m} size={22} badge={false} />}<span style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>{l.host}</span></div></td>
                <td style={{ maxWidth: 0, width: '100%' }}><div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={l.msg}>{l.msg}</div></td>
                <td><Level l={r.level} /></td>
                <td>{r.mitre ? <span className="mitre">{r.mitre}</span> : <span className="faint">—</span>}</td>
              </tr>); })}</tbody>
          </table></div>
          {!feed.length && <div className="empty">Aucune alerte de niveau 3 ou plus{DEMO ? '' : ' : elles apparaîtront ici dès que les agents remonteront des événements'}.</div>}
        </Card>

        {/* ------------------------------------------------ Hot agents + access */}
        <div className="c-4 col" style={{ gap: 16 }}>
          <Card title="Agents les plus chargés" right={<span className="live-tag">Live</span>}>
            <div className="list">{hot.map(m => { const x = live.byId[m.id]; return (
              <div className="list-row" key={m.id} style={{ cursor: 'pointer' }} onClick={go('machines')}>
                <MachineAvatar m={m} size={30} badge={false} />
                <div className="grow"><div className="t">{m.name}</div><div style={{ width: '100%', height: 18 }}><Sparkline data={live.hist[m.id].cpu.slice(-30)} color={levelColor(x.cpu)} height={18} max={100} /></div></div>
                <b className="num" style={{ color: levelColor(x.cpu), width: 44, textAlign: 'right' }}>{x.cpu.toFixed(0)} %</b>
              </div>); })}{!hot.length && <div className="empty">Aucun agent actif.</div>}</div>
          </Card>
          <Card title="Connexions à la console" right={<button className="btn ghost sm" onClick={go('audit')}>Traçabilité<ChevronRight size={14} /></button>}>
            <div className="list">{(DEMO ? audit.filter(a => a.action === "Connexion") : logins).slice(0, 3).map((a, i) => (
              <div className="list-row" key={i}>
                <UserAvatar login={a.login} name={users.find(u => u.login === a.login)?.name ?? a.login} size={26} avatar={users.find(u => u.login === a.login)?.avatar} me={!isDemo() && a.login === remote.me?.login} style={a.result === 'success' ? undefined : { boxShadow: '0 0 0 2px var(--crit)' }} />
                <div className="grow"><div className="t">{a.login}</div><div className="s mono">{a.ts.slice(0, 16)} · {a.ip}</div></div>
                {a.result === 'success' ? <span className="badge good"><LogIn size={12} />OK</span> : <span className="badge crit"><XCircle size={12} />Échec</span>}
              </div>))}</div>
          </Card>
        </div>

        {/* ------------------------------------------------ Live resources */}
        <Card className="c-8" title="Ressources du parc" sub="Moyenne des agents actifs · rafraîchie chaque seconde" right={<span className="live-tag">Live</span>}>
          <div className="grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0,1fr))', gap: 10, marginBottom: 16 }}>
            {([['CPU', avg.cpu, Cpu], ['Mémoire', avg.ram, MemoryStick], ['GPU', avg.gpu, Gpu], ['Disque', avg.disk, HardDrive]] as const).map(([l, v, I]) => (
              <div key={l} className="stat-mini" style={{ flexDirection: 'row', alignItems: 'center', gap: 12 }}>
                <Ring value={v} size={54} stroke={6}><I size={16} color="var(--text-2)" /></Ring>
                <div><div className="l">{l}</div><div className="v"><AnimatedNumber value={v} /><span style={{ fontSize: 12, color: 'var(--text-3)' }}> %</span></div></div>
              </div>
            ))}
          </div>
          <div className="row" style={{ marginBottom: 6 }}>
            <b style={{ fontSize: 12.5 }}>Trafic réseau agrégé</b>
            <div className="legend" style={{ marginLeft: 'auto' }}>
              <span><i style={{ background: 'var(--s1)' }} /><ArrowDownToLine size={12} />Entrant <b className="num" style={{ color: 'var(--text)' }}>{(avg.netIn / 1000).toFixed(2)} Gb/s</b></span>
              <span><i style={{ background: 'var(--s3)' }} /><ArrowUpFromLine size={12} />Sortant <b className="num" style={{ color: 'var(--text)' }}>{(avg.netOut / 1000).toFixed(2)} Gb/s</b></span>
            </div>
          </div>
          <LineChart height={160} unit=" Mb/s" labels={secLabels} series={[{ name: 'Entrant', data: fleetSeries(live, 'netIn'), color: 'var(--s1)' }, { name: 'Sortant', data: fleetSeries(live, 'netOut'), color: 'var(--s3)' }]} />
        </Card>

        {/* ------------------------------------------------ MITRE */}
        <Card className="c-4" title="MITRE ATT&CK" sub={`Techniques les plus observées · ${rangeLabel}`} icon={<div className="icon-tile" style={{ background: 'rgba(106,76,226,.12)', color: 'var(--s7)' }}><Fingerprint size={17} /></div>}>
          <div className="col" style={{ gap: 12 }}>
            {!mitreTop.length && <div className="empty">Aucune technique observée sur la période.</div>}
            {mitreTop.map(t => (
              <div key={t.id}>
                <div className="row" style={{ fontSize: 12.5, marginBottom: 5, gap: 8 }}><span className="mitre">{t.id}</span><span style={{ fontWeight: 550, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{t.name}</span><b className="num" style={{ marginLeft: 'auto' }}>{t.n.toLocaleString('fr-FR')}</b></div>
                <div className="meter"><span style={{ width: `${t.n / mitreTop[0].n * 100}%`, background: 'var(--s7)' }} /></div>
              </div>
            ))}
          </div>
        </Card>

        {/* ------------------------------------------------ Accès rapide */}
        <Card className="c-12" title="Accès rapide" sub="Les fonctions de la plateforme, par domaine" right={<Help label="Modules" text={TERM_HELP.modules} />}>
          <div className="quick">
            {modules.map(g => (
              <div className="quick-group" key={g.group}>
                <h4>{g.group}</h4>
                {g.items.map(it => (
                  <button key={it.t} className="quick-item" onClick={go(it.to)} title={it.s}>
                    {'logo' in it ? <BrandIcon name={it.logo!} size={26} /> : <span className="quick-ic">{it.icon}</span>}
                    <span className="quick-t">{it.t}<small>{it.s}</small></span>
                    <ChevronRight size={14} className="faint" />
                  </button>
                ))}
              </div>
            ))}
          </div>
        </Card>

        <Card className="c-12" style={{ padding: 14 }}>
          <div className="row wrap" style={{ gap: 14, fontSize: 12.5 }}>
            <span className="faint">Sources de données</span>
            {(DEMO ? ['suricata', 'crowdsec', 'windows', 'linux', 'proxmox', 'vmware', 'pfsense', 'nginx', 'postgresql', 'trivy', 'openvas', 'gitlab'] : [...new Set(machines.map(m => m.os === 'windows' ? 'windows' : 'linux'))]).map(n => <BrandIcon key={n} name={n} size={26} />)}
            <span className="row" style={{ marginLeft: 'auto', gap: 8 }}><Activity size={14} color="var(--good)" /><b>{DEMO ? 12 : activeConn + (machines.length ? 1 : 0)} intégration(s) active(s)</b>{DEMO ? <span className="faint">· 1 en erreur (AWS)</span> : errConn.length ? <span className="faint">· {errConn.length} en erreur</span> : null}</span>
          </div>
        </Card>
      </div>
    </>
  );
}
