// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useState } from 'react';
import { Scale, Download, FileSignature, ArrowRight, Building2, Undo2, Settings2, Loader2 } from 'lucide-react';
import { Card, Ring, Modal, IconTile, Help, ExportButton } from '../components/ui';
import { scoreColor } from '../components/meta';
import { toast } from '../components/toast';
import { record, chainHead } from '../activity/journal';
import { getSession } from '../security/session';
import { downloadReport, esc, badge, type ReportFormat } from '../lib/report';
import { FRAMEWORKS, SECTORS, attestations, nis2Scope, useControls, STATUS, type Fw, type Evaluated, type Status } from '../data/compliance';
import { useFrameworks } from '../data/org';
import { openSettings } from '../lib/nav';
import { remoteState } from '../data/remote';
import { DEMO } from '../data/mock';
import { PAGE_HELP } from '../data/help';

const openComplianceSettings = () => openSettings('compliance');

export default function Compliance() {
  const enabled = useFrameworks();
  const [scope, setScope] = useState(false);
  const admin = DEMO || remoteState().me?.role === 'admin';
  if (enabled === undefined) return <div className="faint" role="status" style={{ padding: 24 }}><Loader2 size={15} className="spin" /> Chargement…</div>;
  const list = FRAMEWORKS.filter(f => enabled.includes(f.id));
  if (!list.length) return (
    <>
      <div className="page-head"><div><h1 className="page-title">Conformité<Help text={PAGE_HELP.compliance} label="Conformité" /></h1><p className="page-sub">Vos contrôles techniques servent de preuves, calculées en direct, pour les référentiels qui vous concernent</p></div>
        <div className="page-actions"><button className="btn" onClick={() => setScope(true)}><Building2 size={15} />Suis-je concerné par NIS2 ?</button></div></div>
      <div className="card"><div className="empty-state">
        <div className="es-ico"><Scale size={24} /></div>
        <h3>Aucun référentiel suivi pour le moment</h3>
        <p>Choisissez dans les paramètres les référentiels auxquels votre organisation est soumise ou qu'elle vise (NIS2, hygiène ANSSI, ISO 27001, DORA). Seuls ceux-là apparaîtront ici, avec leurs contrôles, leurs preuves et leur dossier à télécharger.</p>
        <div className="row">{admin ? <button className="btn primary" onClick={openComplianceSettings}><Settings2 size={15} />Choisir mes référentiels</button> : <span className="faint">Demandez à un administrateur de les activer.</span>}</div>
      </div></div>
      {scope && <ScopeModal onClose={() => setScope(false)} />}
    </>
  );
  return <ComplianceView list={list} admin={admin} />;
}

function ComplianceView({ list, admin }: { list: typeof FRAMEWORKS; admin: boolean }) {
  const { controls, coverage } = useControls();
  const [pick, setFw] = useState<Fw>(list[0].id);
  const fw = list.some(f => f.id === pick) ? pick : list[0].id;
  const [attest, setAttest] = useState<Evaluated | null>(null);
  const [scope, setScope] = useState(false);
  const shown = controls.filter(c => c.refs[fw]);
  const meta = FRAMEWORKS.find(f => f.id === fw)!;

  const exportPack = (fmt: ReportFormat) => {
    const seal = chainHead();
    const tone = (s: Status) => (s === 'ok' ? 'ok' : s === 'partial' ? 'mid' : 'ko');
    void downloadReport(fmt, `preuves-${meta.name}`, `Dossier de preuves — ${meta.name}`,
      `<h1>Dossier de preuves — ${esc(meta.name)}</h1><p class="sub">${esc(meta.full)}</p>
      <div class="kpis"><div class="kpi">Couverture<b>${coverage(fw)} %</b></div><div class="kpi">Contrôles conformes<b>${shown.filter(c => c.status === 'ok').length}/${shown.length}</b></div></div>
      <h2>Contrôles</h2><table><tr><th>Référence</th><th>Contrôle</th><th>Statut</th><th>Preuve</th></tr>${shown.map(c => `<tr><td>${esc(c.refs[fw])}</td><td>${esc(c.title)}</td><td>${badge(STATUS[c.status].l, tone(c.status))}</td><td>${esc(c.evidence)}</td></tr>`).join('')}</table>
      ${list.length > 1 ? `<h2>Correspondances avec les autres référentiels suivis</h2><table><tr><th>Contrôle</th>${list.map(f => `<th>${esc(f.name)}</th>`).join('')}</tr>${controls.filter(c => list.some(f => c.refs[f.id])).map(c => `<tr><td>${esc(c.title)}</td>${list.map(f => `<td>${esc(c.refs[f.id] ?? '—')}</td>`).join('')}</tr>`).join('')}</table>` : ''}
      <p class="seal">Scellé du journal d'activité au moment de l'export : ${seal.count} entrée(s), dernière empreinte SHA-256 ${esc(seal.hash)}. Toute modification ultérieure du journal se détecte avec « Vérifier l'intégrité ».</p>`);
    record({ category: 'export', action: `Export du dossier de preuves ${meta.name}`, changes: [`Couverture : ${coverage(fw)} %`, `Scellé du journal : ${seal.hash.slice(0, 16)}…`] });
    toast('Dossier de preuves exporté');
  };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Conformité<Help text={PAGE_HELP.compliance} label="Conformité" /></h1><p className="page-sub">Vos contrôles techniques servent de preuves, calculées en direct : {list.map(f => f.name).join(', ')}</p></div>
        <div className="page-actions">{admin && <button className="btn" onClick={openComplianceSettings}><Settings2 size={15} />Référentiels suivis</button>}<button className="btn" onClick={() => setScope(true)}><Building2 size={15} />Suis-je concerné par NIS2 ?</button><ExportButton primary onExport={exportPack} icon={<Download size={15} />} label={<>Dossier de preuves {meta.name}</>} /></div>
      </div>
      <div className="grid g-12">
        {list.map(f => { const v = coverage(f.id); return (
          <Card key={f.id} className={`${list.length >= 4 ? 'c-3' : list.length === 3 ? 'c-4' : 'c-6'} hover fw-card ${fw === f.id ? 'on' : ''}`} onClick={() => setFw(f.id)}>
            <div className="row" style={{ gap: 14 }}>
              <Ring value={v} size={64} stroke={7} color={scoreColor(v)}><b style={{ fontSize: 15 }}>{v}%</b></Ring>
              <div style={{ minWidth: 0 }}><div style={{ fontWeight: 750, fontSize: 15 }}>{f.name}</div><div className="faint" style={{ fontSize: 12, whiteSpace: 'normal' }}>{f.full}</div></div>
            </div>
          </Card>); })}

        <Card className="c-12 flush" title={`${meta.name} · ${shown.length} contrôles`} sub={meta.full} icon={<Scale size={18} className="faint" />} style={{ padding: 0 }}>
          <div className="table-wrap"><table className="table">
            <thead><tr><th style={{ width: 150 }}>Référence</th><th>Contrôle</th><th style={{ width: 110 }}>Statut</th><th>Preuve</th><th /></tr></thead>
            <tbody>{shown.map(c => { const S = STATUS[c.status]; return (
              <tr key={c.id}>
                <td className="mono" style={{ fontSize: 12 }}>{c.refs[fw]}</td>
                <td><b>{c.title}</b>{c.manual && <div className="faint" style={{ fontSize: 11.5 }}>contrôle organisationnel · attestation</div>}</td>
                <td><span className={`badge ${S.cls}`}><S.Icon size={12} />{S.l}</span></td>
                <td className="muted" style={{ fontSize: 12.5, whiteSpace: 'normal' }}>{c.evidence}</td>
                <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                  {c.manual ? <button className="btn sm" onClick={() => setAttest(c)}><FileSignature size={13} />{c.status === 'ok' ? 'Modifier' : 'Attester'}</button>
                    : c.route && c.status !== 'ok' ? <button className="btn sm" onClick={() => (location.hash = c.route!)}>Corriger<ArrowRight size={13} /></button> : null}
                </td>
              </tr>); })}</tbody>
          </table></div>
        </Card>
      </div>
      {attest && <AttestModal c={attest} onClose={() => setAttest(null)} />}
      {scope && <ScopeModal onClose={() => setScope(false)} />}
    </>
  );
}

function AttestModal({ c, onClose }: { c: Evaluated; onClose: () => void }) {
  const cur = attestations.get()[c.id];
  const [note, setNote] = useState(cur?.note ?? '');
  const ok = note.trim().length >= 10;
  const save = () => {
    const by = getSession()?.user ?? 'inconnu';
    attestations.set(a => ({ ...a, [c.id]: { by, at: new Date().toISOString(), note: note.trim().slice(0, 400) } }));
    record({ category: 'compliance', action: `Attestation du contrôle « ${c.title} »`, changes: [`Preuve : ${note.trim()}`] });
    toast('Attestation enregistrée'); onClose();
  };
  const revoke = () => {
    attestations.set(a => { const n = { ...a }; delete n[c.id]; return n; });
    record({ category: 'compliance', action: `Attestation retirée : « ${c.title} »` });
    toast('Attestation retirée', 'info'); onClose();
  };
  return (
    <Modal title={c.title} icon={<IconTile><FileSignature size={17} /></IconTile>} onClose={onClose}
      footer={<>{cur && <button className="btn danger" style={{ marginRight: 'auto' }} onClick={revoke}><Undo2 size={14} />Retirer</button>}<button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!ok} onClick={save}>Attester</button></>}>
      <p className="muted" style={{ marginTop: 0 }}>Ce contrôle est organisationnel : un responsable atteste qu'il est en place et décrit la preuve que l'auditeur pourra consulter.</p>
      <div className="field"><label>Preuve attendue</label><div className="code" style={{ whiteSpace: 'pre-wrap' }}>{c.manual}</div></div>
      <div className="field"><label htmlFor="att-note">Description de la preuve (document, version, emplacement)</label>
        <textarea id="att-note" className="input" rows={3} maxLength={400} value={note} onChange={e => setNote(e.target.value)} placeholder="ex. PRI v2.1 validé en CODIR le 03/11/2026, SharePoint > Sécurité > Procédures" /></div>
      <div className="faint" style={{ fontSize: 12.5 }}>Votre identifiant, la date et le texte sont enregistrés dans le journal infalsifiable.</div>
    </Modal>
  );
}

function ScopeModal({ onClose }: { onClose: () => void }) {
  const [sector, setSector] = useState('fabrication');
  const [staff, setStaff] = useState('120');
  const [ca, setCa] = useState('28');
  const n = (s: string) => Math.max(0, Math.min(1e7, Number(s.replace(',', '.')) || 0));
  const r = nis2Scope(sector, n(staff), n(ca));
  return (
    <Modal title="Suis-je concerné par NIS2 ?" icon={<IconTile><Building2 size={17} /></IconTile>} onClose={onClose}
      footer={<button className="btn primary" onClick={() => { record({ category: 'compliance', action: 'Évaluation du périmètre NIS2', changes: [`Secteur : ${SECTORS.find(s => s.v === sector)?.l}`, `Effectif : ${n(staff)}`, `CA : ${n(ca)} M€`, `Résultat : ${r.level}`], result: 'info' }); onClose(); }}>Fermer</button>}>
      <div className="field"><label htmlFor="nis-sec">Secteur d'activité principal</label>
        <select id="nis-sec" className="input" value={sector} onChange={e => setSector(e.target.value)}>{SECTORS.map(s => <option key={s.v} value={s.v}>{s.l}</option>)}</select></div>
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="field"><label htmlFor="nis-staff">Effectif (salariés)</label><input id="nis-staff" className="input" inputMode="numeric" value={staff} maxLength={7} onChange={e => setStaff(e.target.value.replace(/[^\d]/g, ''))} /></div>
        <div className="field"><label htmlFor="nis-ca">Chiffre d'affaires annuel (M€)</label><input id="nis-ca" className="input" inputMode="decimal" value={ca} maxLength={8} onChange={e => setCa(e.target.value.replace(/[^\d.,]/g, ''))} /></div>
      </div>
      <div className={`verdict ${r.level === 'hors' ? 'ok' : 'ko'}`} style={{ marginTop: 4 }}>
        <div><div className="faint" style={{ fontSize: 12, fontWeight: 600, textTransform: 'uppercase' }}>Résultat indicatif</div>
          <div style={{ fontSize: 20, fontWeight: 800 }}>{r.level === 'essentielle' ? 'Entité essentielle' : r.level === 'importante' ? 'Entité importante' : 'A priori hors champ'}</div>
          <div className="muted" style={{ fontSize: 13 }}>{r.why}</div></div>
      </div>
      <p className="faint" style={{ fontSize: 12, marginBottom: 0 }}>Calcul simplifié selon la directive (UE) 2022/2555 (seuils : moyenne entreprise à partir de 50 salariés ou 10 M€, grande à partir de 250 salariés ou 50 M€). Vérifiez le texte de transposition français applicable et, en cas de doute, l'outil officiel de l'ANSSI.</p>
    </Modal>
  );
}
