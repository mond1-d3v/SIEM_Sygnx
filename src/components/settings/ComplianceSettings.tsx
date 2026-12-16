// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Paramètres › Conformité & documents : référentiels suivis (seuls ceux-ci apparaissent dans l'onglet Conformité)
// et identité de l'organisation reprise dans l'en-tête des documents officiels.
import { useState } from 'react';
import { Save, Loader2, Building2, Scale, FileText } from 'lucide-react';
import { Card, Toggle } from '../ui';
import { DemoNotice } from '../DemoNotice';
import { toast } from '../toast';
import { errorText } from '../../data/api';
import { DEMO } from '../../data/mock';
import { remoteState } from '../../data/remote';
import { FRAMEWORKS, type Fw } from '../../data/compliance';
import { CLASSIFICATIONS, frameworksStore, orgProfileStore, useFrameworks, useOrgProfile, type OrgProfile } from '../../data/org';
import { record } from '../../activity/journal';

const WHO: Record<Fw, string> = {
  nis2: 'Entités essentielles et importantes des 18 secteurs de la directive (énergie, transports, santé, numérique, industrie, administrations…), en général à partir de 50 salariés ou 10 M€ de chiffre d\'affaires.',
  anssi: 'Toute organisation : socle de 42 mesures recommandé par l\'ANSSI, utile même sans obligation réglementaire.',
  iso: 'Organisations certifiées ISO/IEC 27001 ou en cours de certification, ou dont les clients l\'exigent.',
  dora: 'Secteur financier (banques, assurances, sociétés de gestion, prestataires de paiement) et leurs prestataires TIC critiques.',
};

export function ComplianceSettings() {
  const fws = useFrameworks();
  const prof = useOrgProfile();
  if (!fws || !prof) return <Card><div className="empty"><Loader2 size={15} className="spin" /> Chargement…</div></Card>;
  return <ComplianceForm fws={fws} prof={prof} />;
}

function ComplianceForm({ fws, prof }: { fws: Fw[]; prof: OrgProfile }) {
  const admin = DEMO || remoteState().me?.role === 'admin';
  const [sel, setSel] = useState<Fw[]>(fws);
  const [p, setP] = useState<OrgProfile>(prof);
  const [busy, setBusy] = useState('');

  const fwDirty = JSON.stringify([...sel].sort()) !== JSON.stringify([...fws].sort());
  const pDirty = JSON.stringify(p) !== JSON.stringify(prof);
  const saveFw = () => {
    setBusy('fw');
    frameworksStore.set(FRAMEWORKS.map(f => f.id).filter(id => sel.includes(id))).then(() => {
      record({ category: 'compliance', action: 'Référentiels de conformité suivis modifiés', changes: [`${fws.map(id => FRAMEWORKS.find(f => f.id === id)?.name).join(', ') || 'aucun'} → ${sel.map(id => FRAMEWORKS.find(f => f.id === id)?.name).join(', ') || 'aucun'}`] });
      toast(DEMO ? 'Démo : choix conservé dans ce navigateur uniquement.' : 'Référentiels enregistrés · modification tracée', DEMO ? 'info' : 'good');
    }, e => toast(errorText(e), 'crit')).finally(() => setBusy(''));
  };
  const saveP = () => {
    if (p.contactEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(p.contactEmail)) { toast('Adresse e-mail du contact invalide.', 'crit'); return; }
    setBusy('p');
    const next = Object.fromEntries(Object.entries(p).map(([k, v]) => [k, typeof v === 'string' ? v.trim() : v])) as unknown as OrgProfile;
    orgProfileStore.set(next).then(() => {
      setP(next);
      record({ category: 'config', action: 'Identité de l\'organisation modifiée (en-tête des documents)', changes: (Object.keys(next) as (keyof OrgProfile)[]).filter(k => next[k] !== prof[k]).map(k => `${k} : ${prof[k] || '—'} → ${next[k] || '—'}`) });
      toast(DEMO ? 'Démo : conservé dans ce navigateur uniquement.' : 'Identité enregistrée · modification tracée', DEMO ? 'info' : 'good');
    }, e => toast(errorText(e), 'crit')).finally(() => setBusy(''));
  };
  const field = (k: keyof OrgProfile, lbl: string, ph = '', wide = false) => (
    <div className="field" style={wide ? { gridColumn: '1 / -1' } : undefined}><label htmlFor={`op-${k}`}>{lbl}</label>
      <input id={`op-${k}`} className="input" maxLength={300} disabled={!admin} value={p[k]} placeholder={ph} onChange={e => setP({ ...p, [k]: e.target.value })} /></div>
  );
  return (
    <>
      {DEMO && <DemoNotice what="Identité fictive ; les choix faits ici restent dans ce navigateur." />}
      <Card className="set-group">
        <div className="gh"><b><Scale size={14} /> Référentiels suivis</b><div>Activez uniquement ceux qui concernent votre organisation : l'onglet Conformité n'affichera que ceux-là (contrôles, preuves, dossier à télécharger).</div></div>
        {FRAMEWORKS.map(f => (
          <div className="set-row" key={f.id}>
            <div><div className="lb">{f.name} <span className="faint" style={{ fontWeight: 400 }}>· {f.full}</span></div><div className="ds">Pour qui : {WHO[f.id]}</div></div>
            <div className="ctl"><Toggle on={sel.includes(f.id)} onChange={v => admin && setSel(v ? [...sel, f.id] : sel.filter(x => x !== f.id))} /></div>
          </div>
        ))}
        {admin && <div className="row" style={{ padding: '12px 20px', justifyContent: 'flex-end', borderTop: '1px solid var(--border)' }}>
          <button className="btn primary" disabled={!fwDirty || busy === 'fw'} onClick={saveFw}>{busy === 'fw' ? <Loader2 size={14} className="spin" /> : <Save size={14} />}Enregistrer</button></div>}
      </Card>

      <Card className="set-group">
        <div className="gh"><b><Building2 size={14} /> Identité de l'organisation</b><div>Reprise en en-tête de tous les documents téléchargés (dossier de conformité, rapport de direction, audit AD, exposition, assurance…) et dans le bloc de validation.</div></div>
        <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: '0 16px', padding: '14px 20px 0' }}>
          {field('legalName', 'Raison sociale', 'Société Exemple SAS')}
          {field('siret', 'SIRET', '123 456 789 00012')}
          {field('address', 'Adresse du siège', '10 rue de la Paix, 75002 Paris', true)}
          {field('sector', 'Secteur d\'activité', 'Industrie, santé, services…')}
          <div className="field"><label htmlFor="op-cls">Classification des documents</label>
            <select id="op-cls" className="select" disabled={!admin} value={p.classification} onChange={e => setP({ ...p, classification: e.target.value as OrgProfile['classification'] })}>{CLASSIFICATIONS.map(c => <option key={c}>{c}</option>)}</select></div>
          {field('contactName', 'Responsable de la sécurité (signataire)', 'Prénom Nom')}
          {field('contactTitle', 'Fonction', 'RSSI')}
          {field('contactEmail', 'E-mail du responsable', 'rssi@votre-entreprise.fr')}
          {field('contactPhone', 'Téléphone', '01 23 45 67 89')}
        </div>
        <div className="row" style={{ padding: '4px 20px 14px', gap: 10 }}>
          <span className="faint" style={{ fontSize: 12.5 }}><FileText size={12} /> Chaque document reçoit une référence unique, la date, la classification, l'auteur et un bloc « Visa et approbation » à signer.</span>
          {admin && <button className="btn primary" style={{ marginLeft: 'auto' }} disabled={!pDirty || busy === 'p'} onClick={saveP}>{busy === 'p' ? <Loader2 size={14} className="spin" /> : <Save size={14} />}Enregistrer</button>}
        </div>
      </Card>
    </>
  );
}
