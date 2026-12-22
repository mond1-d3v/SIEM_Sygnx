import { useState } from 'react';
import { Users, Wand2, History, Route, Scissors, ChevronRight, Download, Crown, CheckCircle2 } from 'lucide-react';
import { Card, Ring, Meter, SevBadge, Help, ExportButton } from '../components/ui';
import { scoreColor } from '../components/meta';
import { toast } from '../components/toast';
import { FixModal, RollbackModal, AppliedRow, LiveFixModal } from '../components/FixFlow';
import { DEMO } from '../data/mock';
import { ago, adState } from '../data/remote';
import { EmptyState, DeployButton } from '../components/DeployAgents';
import { applyFix, rollbackFix, useRemediationLog } from '../data/remediation';
import { AD_CATS, useAd, issuesFrom, type AdIssue } from '../data/ad';
import { getSession } from '../security/session';
import { record } from '../activity/journal';
import { downloadReport, esc, badge, type ReportFormat } from '../lib/report';
import { PAGE_HELP } from '../data/help';

const spec = (i: AdIssue) => ({ key: 'ad:' + i.id, title: i.fix, assets: i.assets, command: i.command, plan: i.plan, needsRoot: true, category: 'identity' as const, gain: `+${i.points} pts` });

export default function ActiveDirectory() {
  const { all, open, score, paths, facts } = useAd();
  const log = useRemediationLog().filter(a => a.source === 'ad');
  const [fixing, setFixing] = useState<AdIssue | null>(null);
  const [undo, setUndo] = useState<AdIssue | null>(null);
  const [cat, setCat] = useState<string>('Toutes');
  const live = paths.filter(p => !p.cut).length;
  const catScore = (c: string) => { const inCat = all.filter(i => i.cat === c); const tot = inCat.reduce((a, i) => a + i.points, 0); if (!tot) return 100; const lost = open.filter(i => i.cat === c).reduce((a, i) => a + i.points, 0); return Math.round(100 * (1 - lost / tot)); };
  const shown = open.filter(i => cat === 'Toutes' || i.cat === cat);

  const domain = DEMO ? 'corp.local' : facts?.domain ?? '—';
  const exportIt = (fmt: ReportFormat) => {
    void downloadReport(fmt, 'audit-active-directory', `Audit Active Directory — ${domain}`,
      `<h1>Audit Active Directory — ${esc(domain)}</h1><p class="sub">${esc(new Date().toLocaleString('fr-FR'))} · Sygnx</p>
      <div class="kpis"><div class="kpi">Score de santé<b>${score}/100</b></div><div class="kpi">Anomalies ouvertes<b>${open.length}</b></div><div class="kpi">Chemins vers les Admins du domaine<b>${live}</b></div></div>
      <h2>Chemins d'attaque</h2><table><tr><th>Chemin</th><th>Étapes</th><th>État</th></tr>${paths.map(p => `<tr><td><b>${esc(p.name)}</b><br>${esc(p.entry)}</td><td>${p.steps.map(s => esc(`${s.from} → ${s.to} : ${s.how}`)).join('<br>')}</td><td>${p.cut ? badge('coupé', 'ok') : badge('ouvert', 'ko')}</td></tr>`).join('')}</table>
      <h2>Anomalies à corriger</h2><table><tr><th>Gravité</th><th>Anomalie</th><th>Correction</th></tr>${open.map(i => `<tr><td>${badge(i.sev, i.sev === 'critical' || i.sev === 'high' ? 'ko' : 'mid')}</td><td><b>${esc(i.title)}</b><br>${esc(i.detail)}</td><td>${esc(i.fix)}</td></tr>`).join('')}</table>`);
    record({ category: 'export', action: "Export de l'audit Active Directory" });
  };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Audit Active Directory<Help text={PAGE_HELP.ad} label="Audit Active Directory" /></h1><p className="page-sub">{DEMO ? "corp.local · 1 forêt, 2 contrôleurs de domaine, 412 comptes · dernière collecte il y a 2 h (agent sur dc-ad-01)" : facts ? `${facts.domain ?? '?'} · ${facts.dcs.length} contrôleur(s) de domaine, ${facts.users ?? '?'} comptes actifs · collecte ${ago(facts.receivedAt)} (agent sur ${facts.host})` : 'Analyse de votre annuaire par l’agent Sygnx installé sur un contrôleur de domaine'}</p></div>
        <div className="page-actions"><ExportButton onExport={exportIt} icon={<Download size={15} />} label="Exporter l'audit" /></div>
      </div>
      {!DEMO && (!facts || facts.error) ? <Card><EmptyState icon={<Users size={22} />} title={facts?.error ? 'Collecte Active Directory incomplète' : 'Aucun contrôleur de domaine supervisé'}
        text={facts?.error ? `${facts.error} (agent sur ${facts.host}).` : 'Installez l’agent Windows sur un contrôleur de domaine : il analyse l’annuaire en lecture seule (comptes à privilèges, Kerberos, délégations, LAPS, SYSVOL…) toutes les heures.'}>
        <DeployButton primary /></EmptyState></Card> : <>
      <div className="grid g-12">
        <Card className="c-4">
          <div style={{ display: 'grid', placeItems: 'center', padding: '6px 0' }}>
            <Ring value={score} size={180} stroke={14} color={scoreColor(score)}><div><div style={{ fontSize: 54, fontWeight: 800, lineHeight: 1 }}>{score}</div><div className="faint">santé AD / 100</div></div></Ring>
            <div style={{ marginTop: 12, textAlign: 'center' }}>
              <b style={{ fontSize: 15, color: live ? 'var(--crit-ink)' : 'var(--good-ink)' }}>{live ? `${live} chemin(s) mènent aux Admins du domaine` : 'Aucun chemin connu vers les Admins du domaine'}</b>
              <div className="faint" style={{ fontSize: 12.5 }}>L'Active Directory est la cible n° 1 des rançongiciels</div>
            </div>
          </div>
        </Card>
        <Card className="c-8" title="Score par domaine de contrôle" sub="Méthode inspirée des audits PingCastle : chaque anomalie retire des points">
          <div className="col" style={{ gap: 14, marginTop: 6 }}>{AD_CATS.map(c => { const v = catScore(c); return <Meter key={c} label={c} right={`${v} %`} value={v} color={scoreColor(v)} />; })}</div>
        </Card>

        <Card className="c-12" title="Chemins d'attaque vers les Admins du domaine" sub="Corriger une seule étape marquée d'un ciseau suffit à couper le chemin" icon={<Route size={18} className="faint" />}>
          <div className="col" style={{ gap: 12 }}>{paths.map(p => (
            <div key={p.id} className={`ad-path ${p.cut ? 'cut' : ''}`}>
              <div className="ad-path-head"><b>{p.name}</b><span className="faint">· {p.entry}</span>{p.cut ? <span className="badge good" style={{ marginLeft: 'auto' }}><Scissors size={12} />chemin coupé</span> : <span className="badge crit" style={{ marginLeft: 'auto' }}>exploitable</span>}</div>
              <div className="ad-chain">
                <span className="ad-node">{p.steps[0].from}</span>
                {p.steps.map((s, i) => { const done = s.issue && !open.some(o => o.id === s.issue); const iss = all.find(x => x.id === s.issue); return (
                  <span key={i} className="ad-hop">
                    <span className={`ad-edge ${s.issue ? (done ? 'fixed' : 'fixable') : ''}`} title={s.how}>
                      <ChevronRight size={14} />{s.how}{s.issue && (done ? <CheckCircle2 size={13} /> : <button className="ad-cut" onClick={() => iss && setFixing(iss)} title="Corriger cette étape"><Scissors size={12} /></button>)}
                    </span>
                    <span className={`ad-node ${s.to === 'Admins du domaine' ? 'da' : ''}`}>{s.to === 'Admins du domaine' && <Crown size={12} />}{s.to}</span>
                  </span>); })}
              </div>
            </div>))}
          </div>
        </Card>

        <Card className="c-12" title={`Anomalies ouvertes · ${open.length}`} sub="Chaque correction passe par un plan et une simulation, et reste annulable" icon={<Users size={18} className="faint" />}>
          <div className="chips" style={{ marginBottom: 4 }}>{['Toutes', ...AD_CATS].map(c => <button key={c} className={`chip ${cat === c ? 'on' : ''}`} onClick={() => setCat(c)}>{c}</button>)}</div>
          <div className="list">{shown.map(i => (
            <div className="list-row" key={i.id} style={{ alignItems: 'flex-start', padding: '14px 0' }}>
              <div style={{ width: 100, flex: 'none' }}><SevBadge sev={i.sev} /></div>
              <div className="grow"><div className="row wrap" style={{ gap: 8 }}><b style={{ fontSize: 13.5 }}>{i.title}</b><span className="badge">{i.cat}</span></div>
                <div className="muted" style={{ fontSize: 12.5, whiteSpace: 'normal', margin: '4px 0' }}>{i.detail}</div><div className="faint" style={{ fontSize: 12.5 }}>→ {i.fix}</div></div>
              <div className="col" style={{ alignItems: 'flex-end', gap: 8, flex: 'none' }}><span className="badge good">+{i.points} pts</span><button className="btn soft sm" onClick={() => setFixing(i)}><Wand2 size={14} />{DEMO ? 'Simuler et corriger' : 'Corriger'}</button></div>
            </div>))}
            {!shown.length && <div className="empty"><CheckCircle2 size={26} color="var(--good)" /><p>Aucune anomalie ouverte ici.</p></div>}
          </div>
        </Card>

        <Card className="c-12" title="Historique des corrections" icon={<History size={18} className="faint" />}>
          <div className="list">{[...log].reverse().map((a, idx) => { const i = all.find(x => 'ad:' + x.id === a.key); const latest = log.map(x => x.key).lastIndexOf(a.key) === log.length - 1 - idx;
            return <AppliedRow key={a.at + a.key} title={a.title} at={a.at} by={a.by} mode={a.mode} rolledBack={a.rolledBack} onRollback={latest && i ? () => setUndo(i) : undefined} />; })}
            {!log.length && <div className="empty" style={{ padding: 20 }}>Aucune correction appliquée.</div>}
          </div>
        </Card>
      </div>
      </>}
      {fixing && !DEMO && <LiveFixModal title={fixing.fix} detail={fixing.detail} command={fixing.command} assets={fixing.assets} needsRoot kind="ad" fkey={fixing.id}
        evaluate={() => { const f = adState.facts; const still = f && !f.error ? issuesFrom(f).find(x => x.id === fixing.id) : undefined; return still ? { ok: false, detail: still.detail } : { ok: true }; }} onClose={() => setFixing(null)} />}
      {fixing && DEMO && <FixModal spec={spec(fixing)} onClose={() => setFixing(null)} onApplied={mode => { applyFix({ key: 'ad:' + fixing.id, title: fixing.fix, source: 'ad', by: getSession()?.user ?? 'inconnu', mode }); toast(`Anomalie corrigée : +${fixing.points} pts`); }} />}
      {undo && <RollbackModal title={undo.fix} plan={undo.plan} assets={undo.assets} category="identity" onClose={() => setUndo(null)} onDone={() => { rollbackFix('ad:' + undo.id); toast('Retour arrière effectué', 'info'); }} />}
    </>
  );
}
