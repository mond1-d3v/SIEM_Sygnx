// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useMemo, useState } from 'react';
import { Printer, TrendingUp, TrendingDown, AlertTriangle, CheckCircle2, Gavel, Mail } from 'lucide-react';
import { Card, LineChart, Toggle, Help } from '../components/ui';
import { scoreColor } from '../components/meta';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { useControls } from '../data/compliance';
import { useRemediationLog } from '../data/remediation';
import { GRADE_COLOR } from '../data/exposure';
import { scoreHistory, org, DEMO } from '../data/mock';
import { useOpenFindings } from '../data/remediation';
import { persisted, useStore } from '../lib/persisted';
import { PAGE_HELP } from '../data/help';

const sub = persisted<boolean>('vigilo-report-sub', (v): v is boolean => typeof v === 'boolean', () => false);
// Panel indicatif (démonstration) : en production, médiane anonymisée des clients du même secteur et de même taille.
const PANEL = { median: 67, top: 84, label: 'Industrie · 100 à 250 salariés' };

export default function Report() {
  const { controls, signals: s, coverage } = useControls();
  const applied = useRemediationLog().filter(a => !a.rolledBack);
  const subscribed = useStore(sub);
  const [month] = useState(() => new Date().toLocaleDateString('fr-FR', { month: 'long', year: 'numeric' }));
  const open = useOpenFindings();
  const delta = scoreHistory.length > 1 ? s.posture - scoreHistory[0] : undefined;
  const nis2 = coverage('nis2');
  const days = scoreHistory.map((_, i) => { const d = new Date(); d.setDate(d.getDate() - (scoreHistory.length - 1 - i)); return d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' }); });

  const risks = useMemo(() => {
    const r: { t: string; why: string; go: string }[] = [];
    const livePaths = s.ad.paths.filter(p => !p.cut).length;
    if (livePaths) r.push({ t: `Un attaquant peut prendre le contrôle de tout le réseau par ${livePaths} chemin(s)`, why: 'Faiblesses de l\'annuaire Active Directory, utilisées dans la plupart des attaques par rançongiciel.', go: 'ad' });
    if (!s.res.ok48) r.push({ t: 'Un redémarrage en 48 h après une attaque n\'est pas garanti', why: `${s.res.rules.filter(x => !x.ok).length} condition(s) de sauvegarde non remplie(s) ; temps estimé ${s.res.hours} h.`, go: 'resilience' });
    if (!DEMO) for (const f of open.filter(f => f.sev === 'critical' || f.sev === 'high').sort((a, b) => b.impact - a.impact).slice(0, 3))
      r.push({ t: f.title, why: `${f.assets.length} machine(s) concernée(s) : ${f.assets.slice(0, 3).join(', ')}${f.assets.length > 3 ? '…' : ''}.`, go: 'posture' });
    if (DEMO && s.openIds.has('f3')) r.push({ t: 'Une faille activement exploitée n\'est pas corrigée', why: 'Correctif Windows de décembre manquant sur le contrôleur de domaine et un poste comptable.', go: 'posture' });
    if (s.expo && s.expo.grade > 'C') r.push({ t: `Exposition sur Internet notée ${s.expo.grade}`, why: `${s.expo.issues.filter(i => i.sev === 'critical').length} problème(s) critique(s) visibles de l'extérieur.`, go: 'exposure' });
    if (DEMO && s.openIds.has('f1')) r.push({ t: 'Un accès d\'administration est ouvert sur Internet', why: 'Port SSH exposé, 1 240 tentatives d\'intrusion en 24 h.', go: 'posture' });
    return r.slice(0, 3);
  }, [s, open]);
  const decisions = [
    ...(!s.res.ok48 ? ['Valider le budget d\'une sauvegarde immuable et des tests de restauration trimestriels'] : []),
    ...(controls.some(c => c.id === 'c15' && c.status !== 'ok') ? ['Approuver formellement les mesures de sécurité (obligation de la direction selon NIS2, art. 20)'] : []),
    ...(controls.some(c => c.id === 'c11' && c.status !== 'ok') ? ['Lancer la formation anti-hameçonnage de tous les collaborateurs'] : []),
    ...(s.ad.score < 60 ? ['Accorder 2 jours d\'intervention pour corriger l\'annuaire Active Directory'] : []),
  ];

  const kpis = [
    { l: 'Score de sécurité', v: `${s.posture}/100`, c: scoreColor(s.posture), d: delta },
    { l: 'Santé Active Directory', v: `${s.ad.score}/100`, c: scoreColor(s.ad.score) },
    { l: 'Redémarrage en 48 h', v: s.res.ok48 ? 'Oui' : 'Non', c: s.res.ok48 ? 'var(--good)' : 'var(--crit)' },
    { l: 'Exposition Internet', v: s.expo ? s.expo.grade : '—', c: s.expo ? GRADE_COLOR[s.expo.grade] : 'var(--text-3)' },
    { l: 'Conformité NIS2', v: `${nis2} %`, c: scoreColor(nis2) },
  ];

  return (
    <div className="report-page">
      <div className="page-head">
        <div><h1 className="page-title">Rapport de direction · {month}<Help text={PAGE_HELP.report} label="Rapport de direction" /></h1><p className="page-sub">{org.name} · une page pour décider, sans jargon technique</p></div>
        <div className="page-actions no-print">
          <label className="row" style={{ gap: 8, fontSize: 13 }}><Mail size={15} className="faint" />Envoi automatique le 1er du mois<Toggle on={subscribed} onChange={v => { sub.set(v); record({ category: 'config', action: `Envoi mensuel du rapport de direction ${v ? 'activé' : 'désactivé'}` }); toast(v ? 'Envoi mensuel activé (phase 2 : e-mail aux dirigeants)' : 'Envoi mensuel désactivé', 'info'); }} /></label>
          <button className="btn primary" onClick={() => { record({ category: 'export', action: 'Impression / PDF du rapport de direction', result: 'info' }); window.print(); }}><Printer size={15} />Imprimer ou PDF</button>
        </div>
      </div>
      <div className="grid g-12">
        <div className="c-12 report-kpis">{kpis.map(k => (
          <div key={k.l} className="report-kpi"><span>{k.l}</span><b style={{ color: k.c }}>{k.v}</b>
            {k.d !== undefined && <em className={k.d >= 0 ? 'up' : 'down'}>{k.d >= 0 ? <TrendingUp size={13} /> : <TrendingDown size={13} />}{k.d >= 0 ? '+' : ''}{k.d} pts en 14 jours</em>}</div>))}
        </div>
        <Card className="c-7" title="Les 3 risques principaux" icon={<AlertTriangle size={18} color="var(--crit)" />}>
          <ol className="report-risks">{risks.map(r => <li key={r.t}><b>{r.t}</b><div className="muted">{r.why}</div></li>)}</ol>
          {!risks.length && <div className="empty"><CheckCircle2 size={26} color="var(--good)" /><p>Aucun risque majeur ouvert.</p></div>}
        </Card>
        <Card className="c-5" title="Comparaison avec votre secteur" sub={`${PANEL.label} · panel indicatif`}>
          {[['Votre organisation', s.posture, scoreColor(s.posture)], ['Médiane du secteur', PANEL.median, 'var(--text-3)'], ['Meilleurs 25 %', PANEL.top, 'var(--s2)']].map(([l, v, c]) => (
            <div key={l as string} className="bench"><span>{l}</span><div className="bench-bar"><i style={{ width: `${v}%`, background: c as string }} /></div><b>{v}</b></div>))}
          <p className="faint" style={{ fontSize: 12, marginBottom: 0 }}>Vous êtes {s.posture >= PANEL.median ? 'au-dessus' : 'en dessous'} de la médiane de {Math.abs(s.posture - PANEL.median)} points.</p>
        </Card>
        <Card className="c-7" title="Évolution du score de sécurité">
          {scoreHistory.length > 1
            ? <LineChart height={170} max={100} labels={days} series={[{ name: 'Score', data: [...scoreHistory.slice(0, -1), s.posture], color: 'var(--good)' }]} />
            : <div className="empty" style={{ height: 170, display: 'grid', placeItems: 'center' }}>Historique en cours de constitution (un point par jour).</div>}
        </Card>
        <Card className="c-5" title={`Actions réalisées · ${applied.length}`} sub="Correctifs appliqués par l'équipe, avec retour arrière possible">
          <div className="list">{[...applied].reverse().slice(0, 6).map(a => <div className="list-row" key={a.at + a.key}><CheckCircle2 size={16} color="var(--good)" /><div className="grow"><div className="t">{a.title}</div><div className="s">{new Date(a.at).toLocaleDateString('fr-FR')} · {a.by}</div></div></div>)}
            {!applied.length && <div className="faint" style={{ padding: '10px 0', fontSize: 13 }}>Aucun correctif appliqué sur la période.</div>}
          </div>
        </Card>
        <Card className="c-12" title="Décisions attendues de la direction" icon={<Gavel size={18} className="faint" />}>
          <ol className="report-risks">{decisions.map(d => <li key={d}><b>{d}</b></li>)}</ol>
          {!decisions.length && <p className="muted">Aucune décision en attente ce mois-ci.</p>}
        </Card>
      </div>
    </div>
  );
}
