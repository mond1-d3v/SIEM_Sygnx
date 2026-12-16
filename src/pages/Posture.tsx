// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useState } from 'react';
import { Wand2, CheckCircle2, Download, TrendingUp, History, FileText } from 'lucide-react';
import { Card, Ring, SevBadge, LineChart, Meter, Help, ExportButton } from '../components/ui';
import { downloadReport, esc, badge, type ReportFormat } from '../lib/report';
import { FixModal, RollbackModal, AppliedRow, LiveFixModal } from '../components/FixFlow';
import { POSTURE_PLANS, applyFix, rollbackFix, useOpenFindings, useRemediationLog, scoreOf } from '../data/remediation';
import { getSession } from '../security/session';
import { scoreColor } from '../components/meta';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { findings as seed, scoreHistory, machines, DEMO, type Finding } from '../data/mock';
import { useRemote } from '../data/remote';
import { EmptyFleet } from '../components/DeployAgents';
import { PAGE_HELP } from '../data/help';

const specOf = (f: Finding) => ({ key: 'posture:' + f.id, title: f.fix, assets: f.assets, command: f.command, plan: POSTURE_PLANS[f.id], needsRoot: f.needsRoot, category: 'remediation' as const, gain: `+${f.impact} pts` });

/** Espace réel : sous-score par catégorie = 100 moins l'impact des constats ouverts de la catégorie. */
function catScores(list: Finding[]): [string, number][] {
  const by = new Map<string, number>();
  for (const f of list) by.set(f.category, (by.get(f.category) ?? 0) + f.impact * 4);
  const cats = [...by.keys()].slice(0, 4);
  return (cats.length ? cats : ['Réseau', 'Mises à jour', 'Système', 'Comptes']).map(c => [c, Math.max(0, 100 - (by.get(c) ?? 0))]);
}

export default function Posture() {
  useRemote();
  const list = useOpenFindings();
  const log = useRemediationLog().filter(a => a.source === 'posture');
  const [undo, setUndo] = useState<Finding | null>(null);
  const [fixing, setFixing] = useState<Finding | null>(null);
  const [guide, setGuide] = useState<Finding | null>(null);
  const [cat, setCat] = useState('Toutes');
  const score = scoreOf(list);
  const lost = 100 - score;
  const cats = ['Toutes', ...new Set(seed.map(f => f.category))];
  const shown = list.filter(f => cat === 'Toutes' || f.category === cat);
  const days = scoreHistory.map((_, i) => { const d = new Date(); d.setDate(d.getDate() - (scoreHistory.length - 1 - i)); return d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' }); });

  const SEV: Record<string, [string, 'ok' | 'ko' | 'mid' | 'na']> = { critical: ['critique', 'ko'], high: ['élevée', 'ko'], medium: ['moyenne', 'mid'], low: ['faible', 'na'], info: ['info', 'na'] };
  const exportIt = (fmt: ReportFormat) => {
    void downloadReport(fmt, 'score-de-securite', 'Score de sécurité et correctifs',
      `<h1>Score de sécurité : ${score}/100</h1><p class="sub">${esc(new Date().toLocaleString('fr-FR'))} · Sygnx</p>
      <div class="kpis"><div class="kpi">Score<b>${score}/100</b></div><div class="kpi">Points à corriger<b>${list.length}</b></div><div class="kpi">Gain possible<b>+${lost} pts</b></div><div class="kpi">Correctifs appliqués<b>${log.filter(a => !a.rolledBack).length}</b></div></div>
      <h2>Points à corriger (par impact)</h2><table><tr><th>Sévérité</th><th>Constat</th><th>Machines</th><th>Correctif</th><th>Gain</th></tr>${[...list].sort((a, b) => b.impact - a.impact).map(f => `<tr><td>${badge(SEV[f.sev]?.[0] ?? f.sev, SEV[f.sev]?.[1] ?? 'na')}</td><td><b>${esc(f.title)}</b><br>${esc(f.detail)}</td><td>${esc(f.assets.join(', '))}</td><td>${esc(f.fix)}</td><td>+${f.impact}</td></tr>`).join('')}</table>
      <h2>Historique des correctifs</h2><table><tr><th>Date</th><th>Correctif</th><th>Par</th><th>État</th></tr>${[...log].reverse().map(a => `<tr><td>${esc(new Date(a.at).toLocaleString('fr-FR'))}</td><td>${esc(a.title)}</td><td>${esc(a.by)}</td><td>${a.rolledBack ? badge('annulé', 'na') : badge('appliqué', 'ok')}</td></tr>`).join('') || '<tr><td colspan="4">Aucun correctif appliqué.</td></tr>'}</table>`);
    record({ category: 'export', action: `Export du rapport de score de sécurité (${fmt.toUpperCase()})` });
  };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Score de sécurité & correctifs<Help text={PAGE_HELP.posture} label="Score de sécurité & correctifs" /></h1><p className="page-sub">Évaluation globale de l'architecture : mises à jour, paquets, ports exposés, fichiers sensibles, configuration</p></div>
        <div className="page-actions"><ExportButton onExport={exportIt} icon={<Download size={15} />} label="Exporter le rapport" /><button className="btn" onClick={() => (location.hash = 'report')}><FileText size={15} />Rapport de direction</button></div>
      </div>
      {!DEMO && !machines.length && <Card style={{ marginBottom: 16 }}><EmptyFleet what="constats et le score" /></Card>}
      <div className="grid g-12">
        <Card className="c-4">
          <div style={{ display: 'grid', placeItems: 'center', padding: '6px 0 10px' }}>
            <Ring value={score} size={176} stroke={12} color={scoreColor(score)}>
              <div><div style={{ fontSize: 52, fontWeight: 700, letterSpacing: '-.04em', lineHeight: 1 }}>{score}</div><div className="faint">sur 100</div></div>
            </Ring>
            <div style={{ marginTop: 14, textAlign: 'center' }}>
              <div style={{ fontWeight: 700, fontSize: 17 }}>{score >= 90 ? 'Excellent' : score >= 80 ? 'Bon niveau' : score >= 60 ? 'À améliorer' : 'Critique'}</div>
              <div className="faint" style={{ fontSize: 13 }}>{list.length} points à corriger · +{lost} pts possibles</div>
            </div>
          </div>
        </Card>
        <Card className="c-8" title="Évolution du score — 14 jours" right={scoreHistory.length > 1 ? <span className="delta up"><TrendingUp size={14} />{score - scoreHistory[0] >= 0 ? '+' : ''}{score - scoreHistory[0]} pts</span> : undefined}>
          {scoreHistory.length > 1
            ? <LineChart height={200} max={100} labels={days} series={[{ name: 'Score', data: [...scoreHistory.slice(0, -1), score], color: 'var(--good)' }]} />
            : <div className="empty" style={{ height: 200, display: 'grid', placeItems: 'center' }}>{machines.length ? 'La courbe se construit jour après jour : revenez demain pour voir l’évolution.' : 'La courbe apparaîtra avec les premières machines connectées.'}</div>}
          <div className="grid" style={{ gridTemplateColumns: 'repeat(4,1fr)', gap: 12, marginTop: 14 }}>
            {(DEMO ? [['Réseau', 72], ['Mises à jour', 76], ['Identités', 81], ['Données', 70]] : catScores(list)).map(([l, v]) => <Meter key={l} label={l} right={v} value={v as number} color={scoreColor(v as number)} />)}
          </div>
        </Card>

        <Card className="c-12" title="Points à corriger" sub="Triés par impact sur le score · correctifs standards applicables en un clic"
>
          <div className="chips" style={{ marginBottom: 4 }}>{cats.map(c => <button key={c} className={`chip ${cat === c ? 'on' : ''}`} onClick={() => setCat(c)}>{c}</button>)}</div>
          <div className="list">
            {shown.map(f => (
              <div className="list-row" key={f.id} style={{ alignItems: 'flex-start', paddingTop: 14, paddingBottom: 14 }}>
                <div style={{ width: 92, flex: 'none' }}><SevBadge sev={f.sev} /></div>
                <div className="grow">
                  <div className="row wrap" style={{ gap: 8 }}><b style={{ fontSize: 14 }}>{f.title}</b><span className="badge">{f.category}</span></div>
                  <div className="muted" style={{ fontSize: 13, margin: '4px 0 8px', whiteSpace: 'normal' }}>{f.detail}</div>
                  <div className="row wrap" style={{ gap: 6 }}>{f.assets.map(a => <span key={a} className="tag">{a}</span>)}<span className="faint" style={{ fontSize: 12.5, marginLeft: 6 }}>→ {f.fix}</span></div>
                </div>
                <div className="col" style={{ alignItems: 'flex-end', gap: 8, flex: 'none' }}>
                  <span className="badge good">+{f.impact} pts</span>
                  {f.auto && POSTURE_PLANS[f.id] ? <button className="btn soft sm" onClick={() => setFixing(f)}><Wand2 size={14} />Simuler et corriger</button> : DEMO ? <button className="btn sm" onClick={() => toast('Guide de remédiation ouvert', 'info')}>Voir le guide</button> : <button className="btn soft sm" onClick={() => setGuide(f)}><Wand2 size={14} />Corriger</button>}
                </div>
              </div>
            ))}
            {!shown.length && <div className="empty"><CheckCircle2 size={28} color="var(--good)" /><p>Aucun point ouvert dans cette catégorie.</p></div>}
          </div>
        </Card>

        <Card className="c-12" title="Historique des correctifs" sub="Chaque correctif peut être annulé : l'agent restaure le point enregistré juste avant" icon={<History size={18} className="faint" />}>
          <div className="list">
            {[...log].reverse().map((a, i) => { const f = seed.find(x => 'posture:' + x.id === a.key); const latest = log.map(x => x.key).lastIndexOf(a.key) === log.length - 1 - i;
              return <AppliedRow key={a.at + a.key} title={a.title} at={a.at} by={a.by} mode={a.mode} rolledBack={a.rolledBack} onRollback={latest && f ? () => setUndo(f) : undefined} />; })}
            {!log.length && <div className="empty" style={{ padding: 24 }}>Aucun correctif appliqué pour l'instant.</div>}
          </div>
        </Card>
      </div>
      {guide && <LiveFixModal title={guide.fix} detail={guide.detail} command={guide.command} assets={guide.assets} needsRoot={guide.needsRoot} onClose={() => setGuide(null)} />}
      {fixing && <FixModal spec={specOf(fixing)} onClose={() => setFixing(null)} onApplied={(mode) => { applyFix({ key: 'posture:' + fixing.id, title: fixing.fix, source: 'posture', by: getSession()?.user ?? 'inconnu', mode }); toast(`Correctif appliqué : +${fixing.impact} pts`); }} />}
      {undo && <RollbackModal title={undo.fix} plan={POSTURE_PLANS[undo.id]} assets={undo.assets} category="remediation" onClose={() => setUndo(null)} onDone={() => { rollbackFix('posture:' + undo.id); toast(`Retour arrière effectué : -${undo.impact} pts`, 'info'); }} />}
    </>
  );
}

