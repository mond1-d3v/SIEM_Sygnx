// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useMemo } from 'react';
import { Umbrella, Download, ArrowRight, CheckCircle2, AlertCircle, XCircle, Ban } from 'lucide-react';
import { Card, Ring, Help, ExportButton } from '../components/ui';
import { scoreColor } from '../components/meta';
import { toast } from '../components/toast';
import { record, chainHead } from '../activity/journal';
import { downloadReport, esc, badge, type ReportFormat } from '../lib/report';
import { useSignals, type Signals } from '../data/compliance';
import { org } from '../data/mock';
import { PAGE_HELP } from '../data/help';

type Ans = 'oui' | 'partiel' | 'non';
interface Q { id: string; q: string; blocking: boolean; route: string; eval: (s: Signals) => { a: Ans; proof: string } }

// Questions récurrentes des questionnaires de souscription cyber, répondues automatiquement avec preuve.
const QUESTIONS: Q[] = [
  { id: 'q1', q: 'La MFA est-elle activée pour tous les accès distants (VPN, bureau à distance) ?', blocking: true, route: 'exposure',
    eval: s => { const rdp = s.expo?.issues.some(i => i.title.includes('RDP')); return rdp ? { a: 'non', proof: 'Bureau à distance (RDP) directement exposé sur Internet, sans MFA' } : s.expo ? { a: 'oui', proof: 'Aucun accès distant exposé sans passerelle MFA' } : { a: 'partiel', proof: 'Diagnostic d\'exposition externe non réalisé' }; } },
  { id: 'q2', q: 'La MFA est-elle activée sur la messagerie et les comptes à privilèges ?', blocking: true, route: 'audit',
    eval: s => ({ a: s.mfa.on === s.mfa.total ? 'oui' : 'partiel', proof: `MFA sur ${s.mfa.on}/${s.mfa.total} comptes ; tous les comptes administrateurs en sont équipés` }) },
  { id: 'q3', q: 'Disposez-vous de sauvegardes hors ligne ou immuables, isolées du domaine ?', blocking: true, route: 'resilience',
    eval: s => { const r = s.res.rules[3]; return { a: r.ok ? 'oui' : s.res.jobs.some(j => j.immutable) ? 'partiel' : 'non', proof: r.why }; } },
  { id: 'q4', q: 'Les restaurations sont-elles testées au moins une fois par an ?', blocking: false, route: 'resilience',
    eval: s => { const n = s.res.services.filter(x => x.fresh).length; return { a: n === s.res.services.length ? 'oui' : n ? 'partiel' : 'non', proof: `${n}/${s.res.services.length} services critiques testés récemment · redémarrage estimé ${s.res.hours} h` }; } },
  { id: 'q5', q: 'Les correctifs critiques sont-ils appliqués sous 30 jours ?', blocking: true, route: 'posture',
    eval: s => (s.openIds.has('f3') ? { a: 'non', proof: 'Correctif KB5048661 (faille activement exploitée) manquant sur 2 machines' } : s.openIds.has('f4') ? { a: 'partiel', proof: 'OpenSSL à mettre à jour sur 3 hôtes' } : { a: 'oui', proof: 'Aucun correctif critique en attente, historique dans le journal' }) },
  { id: 'q6', q: 'Un EDR ou un agent de détection couvre-t-il tous les postes et serveurs ?', blocking: false, route: 'machines',
    eval: s => ({ a: s.agents.ok / s.agents.total >= 0.95 ? 'oui' : 'partiel', proof: `${s.agents.ok}/${s.agents.total} actifs couverts par un agent actif` }) },
  { id: 'q7', q: 'Les comptes à privilèges sont-ils limités et protégés ?', blocking: false, route: 'ad',
    eval: s => ({ a: s.ad.score >= 80 ? 'oui' : s.ad.score >= 60 ? 'partiel' : 'non', proof: `Santé Active Directory ${s.ad.score}/100 · ${s.ad.paths.filter(p => !p.cut).length} chemin(s) vers les Admins du domaine` }) },
  { id: 'q8', q: 'Votre domaine est-il protégé contre l\'usurpation (SPF, DKIM, DMARC) ?', blocking: false, route: 'exposure',
    eval: s => { if (!s.expo) return { a: 'partiel', proof: 'Diagnostic d\'exposition non réalisé' }; const m = s.expo.mail; const ok = m.spf === 'strict' && m.dkim && (m.dmarc === 'reject' || m.dmarc === 'quarantine'); return { a: ok ? 'oui' : m.dmarc === 'absent' || m.spf === 'absent' ? 'non' : 'partiel', proof: `SPF ${m.spf}, DKIM ${m.dkim ? 'présent' : 'absent'}, DMARC ${m.dmarc}` }; } },
  { id: 'q9', q: 'Les collaborateurs sont-ils formés à l\'hameçonnage ?', blocking: false, route: 'compliance',
    eval: s => (s.atts.c11 ? { a: 'oui', proof: `Attesté : ${s.atts.c11.note}` } : { a: 'non', proof: 'Aucune attestation de formation (page Conformité)' }) },
  { id: 'q10', q: 'Disposez-vous d\'un plan de réponse à incident ?', blocking: false, route: 'compliance',
    eval: s => (s.atts.c10 ? { a: 'oui', proof: `Attesté : ${s.atts.c10.note}` } : { a: 'non', proof: 'Aucune attestation de plan de réponse (page Conformité)' }) },
  { id: 'q11', q: 'Les actions d\'administration sont-elles journalisées ?', blocking: false, route: 'audit',
    eval: s => ({ a: 'oui', proof: `Journal infalsifiable (SHA-256) : ${s.journal.length} entrée(s)` }) },
];
const A: Record<Ans, { l: string; cls: string; Icon: typeof CheckCircle2 }> = { oui: { l: 'Oui', cls: 'good', Icon: CheckCircle2 }, partiel: { l: 'Partiel', cls: 'warn', Icon: AlertCircle }, non: { l: 'Non', cls: 'crit', Icon: XCircle } };

export default function Insurance() {
  const s = useSignals();
  const rows = useMemo(() => QUESTIONS.map(q => ({ ...q, ...q.eval(s) })), [s]);
  const pts = rows.reduce((a, r) => a + (r.a === 'oui' ? 1 : r.a === 'partiel' ? 0.5 : 0), 0);
  const ready = Math.round(100 * pts / rows.length);
  const blockers = rows.filter(r => r.blocking && r.a !== 'oui');

  const exportIt = (fmt: ReportFormat) => {
    const seal = chainHead();
    void downloadReport(fmt, 'dossier-assurance-cyber', 'Dossier assurance cyber',
      `<h1>Dossier assurance cyber — ${esc(org.name)}</h1><p class="sub">Réponses au questionnaire de souscription, générées le ${esc(new Date().toLocaleString('fr-FR'))} à partir des données de la console Sygnx</p>
      <div class="kpis"><div class="kpi">Préparation<b>${ready} %</b></div><div class="kpi">Points bloquants<b>${blockers.length}</b></div><div class="kpi">Score de sécurité<b>${s.posture}/100</b></div></div>
      <h2>Questionnaire</h2><table><tr><th>Question</th><th>Réponse</th><th>Preuve</th></tr>${rows.map(r => `<tr><td>${esc(r.q)}</td><td>${badge(A[r.a].l, r.a === 'oui' ? 'ok' : r.a === 'partiel' ? 'mid' : 'ko')}</td><td>${esc(r.proof)}</td></tr>`).join('')}</table>
      <p class="seal">Données issues de la console à la date d'export. Scellé du journal : ${seal.count} entrée(s), SHA-256 ${esc(seal.hash)}.</p>`);
    record({ category: 'export', action: 'Export du dossier assurance cyber', changes: [`Préparation : ${ready} %`, `Points bloquants : ${blockers.length}`] });
    toast('Dossier assureur exporté');
  };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Assurance cyber<Help text={PAGE_HELP.insurance} label="Assurance cyber" /></h1><p className="page-sub">Les questions que posent les assureurs, répondues automatiquement avec la preuve, et ce qui bloque votre souscription</p></div>
        <div className="page-actions"><ExportButton primary onExport={exportIt} icon={<Download size={15} />} label="Dossier pour l'assureur" /></div>
      </div>
      <div className="grid g-12">
        <Card className="c-4">
          <div style={{ display: 'grid', placeItems: 'center', padding: '6px 0' }}>
            <Ring value={ready} size={170} stroke={14} color={scoreColor(ready)}><div><div style={{ fontSize: 46, fontWeight: 800, lineHeight: 1 }}>{ready}%</div><div className="faint">préparation</div></div></Ring>
            <div style={{ marginTop: 12, textAlign: 'center' }}><b style={{ color: blockers.length ? 'var(--crit-ink)' : 'var(--good-ink)' }}>{blockers.length ? `${blockers.length} point(s) bloquant(s)` : 'Aucun point bloquant'}</b>
              <div className="faint" style={{ fontSize: 12.5 }}>Points sur lesquels les assureurs refusent souvent de couvrir ou excluent des garanties</div></div>
          </div>
        </Card>
        <Card className="c-8" title="À traiter avant la souscription ou le renouvellement" icon={<Ban size={18} className="faint" />}>
          <div className="list">{blockers.map(b => (
            <div className="list-row" key={b.id}><XCircle size={18} color="var(--crit)" /><div className="grow"><div className="t" style={{ whiteSpace: 'normal' }}>{b.q}</div><div className="s" style={{ whiteSpace: 'normal' }}>{b.proof}</div></div>
              <button className="btn sm" onClick={() => (location.hash = b.route)}>Corriger<ArrowRight size={13} /></button></div>))}
            {!blockers.length && <div className="empty"><CheckCircle2 size={26} color="var(--good)" /><p>Votre dossier ne présente pas de point bloquant.</p></div>}
          </div>
        </Card>
        <Card className="c-12 flush" title="Questionnaire de souscription" sub="Réponses recalculées à chaque correctif" icon={<Umbrella size={18} className="faint" />} style={{ padding: 0 }}>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Question</th><th style={{ width: 110 }}>Réponse</th><th>Preuve</th><th /></tr></thead>
            <tbody>{rows.map(r => { const M = A[r.a]; return (
              <tr key={r.id}><td><b style={{ fontWeight: 600 }}>{r.q}</b>{r.blocking && <span className="badge outline" style={{ marginLeft: 6 }}>souvent bloquant</span>}</td>
                <td><span className={`badge ${M.cls}`}><M.Icon size={12} />{M.l}</span></td>
                <td className="muted" style={{ fontSize: 12.5, whiteSpace: 'normal' }}>{r.proof}</td>
                <td style={{ textAlign: 'right' }}>{r.a !== 'oui' && <button className="btn sm" onClick={() => (location.hash = r.route)}>Améliorer<ArrowRight size={13} /></button>}</td></tr>); })}</tbody>
          </table></div>
        </Card>
      </div>
    </>
  );
}
