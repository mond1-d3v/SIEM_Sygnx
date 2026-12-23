import { useMemo, useState } from 'react';
import { Printer, TrendingUp, TrendingDown, CheckCircle2, Mail, ArrowRight } from 'lucide-react';
import { LineChart, Ring, Help } from '../components/ui';
import { scoreColor } from '../components/meta';
import { record } from '../activity/journal';
import { useControls } from '../data/compliance';
import { useRemediationLog, useOpenFindings } from '../data/remediation';
import { GRADE_COLOR } from '../data/exposure';
import { scoreHistory, org, machines, agentStats, DEMO } from '../data/mock';
import { adState, currentUser } from '../data/remote';
import { useOrgProfile } from '../data/org';
import { writeRaw } from '../security/storage';
import { PAGE_HELP } from '../data/help';
import { go } from '../store';

// Rapport de direction : un document d'une à deux pages, identique à l'écran et à l'impression (PDF), qui ne montre
// que ce qui a réellement été mesuré. Une mesure absente s'affiche « Non évalué » avec sa raison, jamais une note par défaut.

// Panel de comparaison sectorielle : uniquement en démonstration (aucune donnée de panel réelle n'existe).
const PANEL = { median: 67, top: 84, label: 'Industrie · 100 à 250 salariés' };

type Kpi = { l: string; v: string | null; c?: string; why: string; d?: number };
type Risk = { t: string; why: string; go: string; where: string; sev: 'crit' | 'high' };

export default function Report() {
  const { controls, signals: s, coverage } = useControls();
  const profile = useOrgProfile();
  const applied = useRemediationLog().filter(a => !a.rolledBack);
  const open = useOpenFindings();
  const [now] = useState(() => new Date());
  const month = now.toLocaleDateString('fr-FR', { month: 'long', year: 'numeric' });
  const ref = `RD-${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
  const classification = profile?.classification ?? 'Diffusion restreinte';
  const orgName = profile?.legalName || org.name;

  const rated = DEMO || machines.length > 0;
  const hasAd = DEMO || !!adState.facts;
  const hasBackups = DEMO || s.res.jobs.length > 0;
  const nis2 = coverage('nis2');
  const delta = scoreHistory.length > 1 ? s.posture - (scoreHistory.at(-15) ?? scoreHistory[0]) : undefined;
  const days = scoreHistory.map((_, i) => { const d = new Date(now); d.setDate(d.getDate() - (scoreHistory.length - 1 - i)); return d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' }); });
  const level = !rated ? 'Pas encore évalué' : s.posture >= 90 ? 'Excellent' : s.posture >= 80 ? 'Bon niveau' : s.posture >= 60 ? 'À améliorer' : 'Critique';

  const risks = useMemo(() => {
    const r: Risk[] = [];
    const livePaths = s.ad.paths.filter(p => !p.cut).length;
    if (hasAd && livePaths) r.push({ sev: 'crit', t: `Un attaquant peut prendre le contrôle de tout le réseau par ${livePaths} chemin${livePaths > 1 ? 's' : ''}`, why: 'Faiblesses de l\'annuaire Active Directory, utilisées dans la plupart des attaques par rançongiciel.', go: 'ad', where: 'Active Directory' });
    if (hasBackups && !s.res.ok48) r.push({ sev: 'high', t: 'Un redémarrage en 48 h après une attaque n\'est pas garanti', why: `${s.res.rules.filter(x => !x.ok).length} condition(s) de sauvegarde sur 5 non remplie(s) ; remise en route estimée à ${s.res.hours} h.`, go: 'resilience', where: 'Résilience rançongiciel' });
    if (!DEMO) for (const f of open.filter(f => f.sev === 'critical' || f.sev === 'high').sort((a, b) => b.impact - a.impact).slice(0, 3))
      r.push({ sev: f.sev === 'critical' ? 'crit' : 'high', t: f.title, why: `${f.assets.length} machine(s) concernée(s) : ${f.assets.slice(0, 3).join(', ')}${f.assets.length > 3 ? '…' : ''}.`, go: 'posture', where: 'Score & correctifs' });
    if (DEMO && s.openIds.has('f3')) r.push({ sev: 'crit', t: 'Une faille activement exploitée n\'est pas corrigée', why: 'Correctif Windows de décembre manquant sur le contrôleur de domaine et un poste comptable.', go: 'posture', where: 'Score & correctifs' });
    if (s.expo && s.expo.grade > 'C') r.push({ sev: 'high', t: `Exposition sur Internet notée ${s.expo.grade}`, why: `${s.expo.issues.filter(i => i.sev === 'critical').length} problème(s) critique(s) visibles de l'extérieur.`, go: 'exposure', where: 'Exposition externe' });
    if (DEMO && s.openIds.has('f1')) r.push({ sev: 'high', t: 'Un accès d\'administration est ouvert sur Internet', why: 'Port SSH exposé, 1 240 tentatives d\'intrusion en 24 h.', go: 'posture', where: 'Score & correctifs' });
    return r.slice(0, 3);
  }, [s, open, hasAd, hasBackups]);

  const decisions = [
    ...(hasBackups && !s.res.ok48 ? ['Valider le budget d\'une sauvegarde immuable et des tests de restauration trimestriels'] : []),
    ...(!hasBackups ? ['Désigner un responsable des sauvegardes et déclarer les sauvegardes existantes dans Sygnx'] : []),
    ...(controls.some(c => c.id === 'c15' && c.status !== 'ok') ? ['Approuver formellement les mesures de sécurité (obligation de la direction, NIS2 art. 20)'] : []),
    ...(controls.some(c => c.id === 'c11' && c.status !== 'ok') ? ['Lancer la formation anti-hameçonnage de tous les collaborateurs'] : []),
    ...(hasAd && s.ad.score < 60 ? ['Accorder 2 jours d\'intervention pour corriger l\'annuaire Active Directory'] : []),
  ];

  const kpis: Kpi[] = [
    { l: 'Score de sécurité', v: rated ? `${s.posture}/100` : null, c: scoreColor(s.posture), d: rated ? delta : undefined,
      why: rated ? `Mesuré sur ${machines.length} machine${machines.length > 1 ? 's' : ''} (${agentStats.active} connectée${agentStats.active > 1 ? 's' : ''})` : 'Aucune machine supervisée' },
    { l: 'Annuaire Active Directory', v: hasAd ? `${s.ad.score}/100` : null, c: scoreColor(s.ad.score), why: hasAd ? `${s.ad.paths.filter(p => !p.cut).length} chemin(s) d'attaque ouvert(s)` : 'Aucun contrôleur de domaine supervisé' },
    { l: 'Redémarrage en 48 h', v: hasBackups ? (s.res.ok48 ? 'Oui' : 'Non') : null, c: s.res.ok48 ? 'var(--good)' : 'var(--crit)', why: hasBackups ? `Règle 3-2-1-1-0 : ${s.res.rules.filter(r => r.ok).length}/5` : 'Aucune sauvegarde déclarée' },
    { l: 'Exposition Internet', v: s.expo ? s.expo.grade : null, c: s.expo ? GRADE_COLOR[s.expo.grade] : undefined, why: s.expo ? 'Note de A (meilleure) à F' : 'Aucun domaine vérifié' },
    { l: 'Conformité NIS2', v: `${nis2} %`, c: scoreColor(nis2), why: `${controls.filter(c => c.status === 'ok').length}/${controls.length} mesures satisfaites` },
  ];
  const conclusion = !rated ? 'Aucune machine n\'est encore supervisée : ce rapport se remplira dès le premier agent déployé.'
    : risks.length ? `${risks.length} risque${risks.length > 1 ? 's' : ''} majeur${risks.length > 1 ? 's' : ''} ${risks.length > 1 ? 'demandent' : 'demande'} une action ce mois-ci${decisions.length ? ` et ${decisions.length} décision${decisions.length > 1 ? 's' : ''} relève${decisions.length > 1 ? 'nt' : ''} de la direction` : ''}.`
    : decisions.length ? `Aucun risque majeur ouvert ; ${decisions.length} décision${decisions.length > 1 ? 's' : ''} relève${decisions.length > 1 ? 'nt' : ''} de la direction.` : 'Aucun risque majeur ouvert et aucune décision en attente.';

  const print = () => { record({ category: 'export', action: 'Impression / PDF du rapport de direction', result: 'info' }); window.print(); };

  return (
    <div className="rd-wrap">
      <div className="page-head no-print">
        <div><h1 className="page-title">Rapport de direction<Help text={PAGE_HELP.report} label="Rapport de direction" /></h1><p className="page-sub">Un document pour décider, sans jargon technique · identique à l'écran et en PDF</p></div>
        <div className="page-actions">
          <button className="btn" onClick={() => { writeRaw('vigilo-settings-tab', 'notifs', 'session'); location.hash = 'settings'; }}><Mail size={15} />Recevoir chaque lundi par e-mail</button>
          <button className="btn primary" onClick={print}><Printer size={15} />Imprimer ou PDF</button>
        </div>
      </div>

      <article className="rd-doc">
        <header className="rd-head">
          <div className="rd-brand"><img src="/logos/sygnx-192.png" alt="" width="30" height="30" /><span>SYGNX</span></div>
          <div className="rd-title">
            <div className="rd-kind">Rapport de direction</div>
            <h2>{orgName}</h2>
            <div className="rd-month">Situation de cybersécurité · {month}</div>
          </div>
          <dl className="rd-meta">
            <div><dt>Référence</dt><dd>{ref}</dd></div>
            <div><dt>Établi le</dt><dd>{now.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' })}</dd></div>
            <div><dt>Classification</dt><dd>{classification}</dd></div>
          </dl>
        </header>

        <section className="rd-verdict">
          <Ring value={rated ? s.posture : 0} size={92} stroke={9} color={scoreColor(s.posture)}>
            <div className="rd-ring"><b>{rated ? s.posture : '—'}</b><span>/ 100</span></div>
          </Ring>
          <div>
            <div className="rd-label">En une phrase</div>
            <p className="rd-level">Niveau de sécurité : <b style={{ color: rated ? scoreColor(s.posture) : undefined }}>{level}</b>{delta !== undefined && rated && <em className={delta >= 0 ? 'up' : 'down'}>{delta >= 0 ? <TrendingUp size={14} /> : <TrendingDown size={14} />}{delta >= 0 ? '+' : ''}{delta} pts en 14 jours</em>}</p>
            <p className="rd-concl">{conclusion}</p>
          </div>
        </section>

        <section className="rd-kpis">{kpis.map(k => (
          <div key={k.l} className="rd-kpi" data-na={k.v === null || undefined}>
            <span>{k.l}</span>
            <b style={{ color: k.v === null ? undefined : k.c }}>{k.v ?? 'Non évalué'}</b>
            <small>{k.why}</small>
          </div>))}
        </section>

        <div className="rd-cols">
          <section className="rd-sec">
            <h3>Les risques principaux</h3>
            {risks.length ? <ol className="rd-risks">{risks.map(r => (
              <li key={r.t} data-sev={r.sev}>
                <b>{r.t}</b><p>{r.why}</p>
                <button className="link no-print" onClick={go(r.go)}>Où agir : {r.where}<ArrowRight size={13} /></button>
              </li>))}</ol>
              : <p className="rd-none"><CheckCircle2 size={18} color="var(--good)" />Aucun risque majeur ouvert.</p>}
          </section>
          <section className="rd-sec">
            <h3>Décisions attendues de la direction</h3>
            {decisions.length ? <ol className="rd-decisions">{decisions.map(d => (
              <li key={d}><b>{d}</b><div className="rd-choice"><span>☐ Validée</span><span>☐ Reportée</span><span>Resp. : …………</span><span>Échéance : ………</span></div></li>))}</ol>
              : <p className="rd-none"><CheckCircle2 size={18} color="var(--good)" />Aucune décision en attente ce mois-ci.</p>}
          </section>
        </div>

        <div className="rd-cols">
          <section className="rd-sec">
            <h3>Évolution du score de sécurité</h3>
            {scoreHistory.length > 1
              ? <LineChart height={150} max={100} labels={days} series={[{ name: 'Score', data: [...scoreHistory.slice(0, -1), s.posture], color: 'var(--accent)' }]} />
              : <p className="rd-none">Historique en cours de constitution : un point par jour à partir de la mise en service.</p>}
          </section>
          <section className="rd-sec">
            <h3>Actions réalisées · {applied.length}</h3>
            {applied.length ? <ul className="rd-done">{[...applied].reverse().slice(0, 6).map(a => (
              <li key={a.at + a.key}><CheckCircle2 size={15} color="var(--good)" /><span>{a.title}</span><small>{new Date(a.at).toLocaleDateString('fr-FR')} · {a.by}</small></li>))}</ul>
              : <p className="rd-none">Aucun correctif appliqué sur la période.</p>}
          </section>
        </div>

        {DEMO && (
          <section className="rd-sec">
            <h3>Comparaison avec votre secteur <small>{PANEL.label} · panel de démonstration</small></h3>
            {[['Votre organisation', s.posture, scoreColor(s.posture)], ['Médiane du secteur', PANEL.median, 'var(--text-3)'], ['Meilleurs 25 %', PANEL.top, 'var(--s2)']].map(([l, v, c]) => (
              <div key={l as string} className="bench"><span>{l}</span><div className="bench-bar"><i style={{ width: `${v}%`, background: c as string }} /></div><b>{v}</b></div>))}
          </section>
        )}

        <footer className="rd-foot">
          <div className="rd-visa">
            <div><span>Visa de la direction</span><i>Nom, fonction</i></div>
            <div><span>Date</span><i /></div>
            <div><span>Signature</span><i /></div>
          </div>
          <p>Établi par {currentUser().name || currentUser().login || 'Sygnx'} avec Sygnx, à partir des données mesurées le {now.toLocaleString('fr-FR', { dateStyle: 'long', timeStyle: 'short' })}. {DEMO ? 'Données de démonstration, fictives.' : 'Les indicateurs « Non évalué » se rempliront quand la source correspondante sera branchée.'}</p>
        </footer>
      </article>
    </div>
  );
}
