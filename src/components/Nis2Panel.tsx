// Mode crise NIS2 dans la fiche d'un incident : qualification, chrono des trois échéances légales,
// rapports pré-remplis (PDF ou Markdown), suivi des envois et dossier de preuves signé.
import { useCallback, useEffect, useState } from 'react';
import { AlarmClock, CheckCircle2, FileDown, FileText, ShieldCheck, Undo2, Send, Fingerprint, Scale } from 'lucide-react';
import { toast } from './toast';
import { errorText, api } from '../data/api';
import { record, download } from '../activity/journal';
import { DEMO } from '../data/mock';
import { esc, downloadReport } from '../lib/report';
import { profileNow } from '../data/org';
import type { Detail } from '../data/incidents';
import {
  CRITERIA, FIELDS, STAGE_HINT, declare, demoDraft, demoEvidence, getNis2, left, markSent, mdToHtml, nis2Changed,
  type EvidencePack, type Nis2State, type Stage,
} from '../data/nis2';

const fmt = (ms: number) => new Date(ms).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const toLocalInput = (ms: number) => { const d = new Date(ms - new Date(ms).getTimezoneOffset() * 60_000); return d.toISOString().slice(0, 16); };

/** Bouton « Dossier de preuves signé » (fiche d'incident), disponible que l'incident soit déclaré ou non. */
export function EvidenceButton({ d }: { d: Detail }) {
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try {
      let filename = `preuves-incident-${d.id}.sygnx.json`, pack: EvidencePack, timestampError: string | undefined;
      if (DEMO) { pack = await demoEvidence(d, await getNis2(d.id)); timestampError = 'démo'; }
      else ({ filename, pack, timestampError } = await api<{ filename: string; pack: EvidencePack; timestampError?: string }>(`/api/incidents/${d.id}/evidence`));
      download(filename, JSON.stringify(pack, null, 2), 'application/json');
      record({ category: 'export', action: `Dossier de preuves signé de l'incident #${d.id}`, target: d.title });
      if (pack.timestamp) toast(`Dossier signé et horodaté (RFC 3161) le ${new Date(pack.timestamp.genTime).toLocaleString('fr-FR')} · clé ${pack.fingerprint.slice(0, 14)}…`);
      else toast(DEMO ? `Dossier signé (démo, sans horodatage) · clé ${pack.fingerprint.slice(0, 14)}…` : `Dossier signé, mais sans horodatage : ${timestampError ?? 'raison inconnue'}`, DEMO ? 'good' : 'info');
    } catch (e) { toast(e instanceof Error && e.name === 'NotSupportedError' ? 'Ce navigateur ne sait pas signer en Ed25519 (démo).' : errorText(e), 'crit'); }
    finally { setBusy(false); }
  };
  return <button className="btn sm" onClick={() => void go()} disabled={busy} title="Export JSON signé en Ed25519 et horodaté (RFC 3161), vérifiable hors ligne par un auditeur"><Fingerprint size={13} />Preuves signées</button>;
}

export function Nis2Panel({ d }: { d: Detail }) {
  const [st, setSt] = useState<Nis2State | null | undefined>(undefined);
  const [now, setNow] = useState(() => Date.now());
  const load = useCallback(async () => { try { setSt(await getNis2(d.id)); } catch (e) { setSt(null); toast(errorText(e), 'crit'); } }, [d.id]);
  useEffect(() => { const t = setTimeout(() => void load(), 0); const i = setInterval(() => setNow(Date.now()), 30_000); return () => { clearTimeout(t); clearInterval(i); }; }, [load]);
  if (st === undefined) return null;
  return st ? <Declared d={d} st={st} now={now} onChange={s => { setSt(s); nis2Changed(); }} /> : <Qualify d={d} now={now} onDone={s => { setSt(s); nis2Changed(); }} />;
}

function Qualify({ d, now, onDone }: { d: Detail; now: number; onDone: (s: Nis2State) => void }) {
  const [open, setOpen] = useState(false);
  const [crit, setCrit] = useState<Record<string, boolean>>({ disruption: false, harm: false });
  const [aware, setAware] = useState(() => toLocalInput(Date.now()));
  const [authority, setAuthority] = useState('ANSSI (CERT-FR)');
  const [busy, setBusy] = useState(false);
  const significant = Object.values(crit).some(Boolean);
  const submit = async () => {
    const at = new Date(aware).getTime();
    if (!Number.isFinite(at) || at > Date.now() + 60_000) { toast('Date de prise de connaissance invalide (elle ne peut pas être dans le futur).', 'crit'); return; }
    setBusy(true);
    try {
      const s = await declare(d.id, { awareAt: at, criteria: crit, authority: authority.trim() || 'ANSSI (CERT-FR)' });
      record({ category: 'incident', action: `Incident #${d.id} déclaré important (NIS2)`, target: d.title });
      toast('Chrono NIS2 lancé : alerte précoce sous 24 h');
      onDone(s);
    } catch (e) { toast(errorText(e), 'crit'); } finally { setBusy(false); }
  };
  if (!open) return (
    <div className="nis2-box">
      <div className="row" style={{ gap: 10 }}>
        <Scale size={18} className="faint" />
        <div style={{ flex: 1 }}><b>Incident important au sens de NIS2 ?</b><div className="muted" style={{ fontSize: 12.5 }}>Qualifiez-le en 30 secondes. S'il l'est, Sygnx lance le chrono légal (24 h · 72 h · 1 mois) et pré-remplit chaque rapport.</div></div>
        <button className="btn sm" onClick={() => setOpen(true)}>Qualifier</button>
      </div>
    </div>
  );
  return (
    <div className="nis2-box">
      <b>Qualification (article 23, paragraphe 3)</b>
      <div style={{ display: 'grid', gap: 8, margin: '10px 0' }}>
        {Object.entries(CRITERIA).map(([k, l]) => (
          <label key={k} className="row" style={{ gap: 8, alignItems: 'flex-start', fontSize: 13 }}>
            <input type="checkbox" checked={!!crit[k]} onChange={e => setCrit(c => ({ ...c, [k]: e.target.checked }))} style={{ marginTop: 3 }} />{l}
          </label>
        ))}
      </div>
      <div className={`nis2-verdict ${significant ? 'on' : ''}`}>
        {significant ? <><b>Incident important.</b> Notification obligatoire à l'autorité : alerte précoce sous 24 h après la prise de connaissance.</>
          : <>Aucun critère coché : l'incident n'est probablement pas « important ». Vous pouvez tout de même le déclarer volontairement (article 30).</>}
      </div>
      <div className="row wrap" style={{ gap: 12, marginTop: 12 }}>
        <label className="field" style={{ flex: '1 1 200px' }}><span>Prise de connaissance</span>
          <input className="input" type="datetime-local" value={aware} max={toLocalInput(now)} onChange={e => setAware(e.target.value)} /></label>
        <label className="field" style={{ flex: '1 1 200px' }}><span>Autorité destinataire</span>
          <input className="input" value={authority} maxLength={120} onChange={e => setAuthority(e.target.value)} /></label>
      </div>
      <div className="row" style={{ gap: 8, marginTop: 12, justifyContent: 'flex-end' }}>
        <button className="btn sm" onClick={() => setOpen(false)}>Annuler</button>
        <button className="btn sm primary" disabled={busy} onClick={() => void submit()}><AlarmClock size={13} />{significant ? 'Déclarer et lancer le chrono' : 'Déclarer volontairement'}</button>
      </div>
      <p className="faint" style={{ fontSize: 11.5, margin: '8px 0 0' }}>La date de prise de connaissance ne pourra plus être modifiée : les échéances légales en dépendent. La déclaration est tracée dans le journal d'audit.</p>
    </div>
  );
}

function Declared({ d, st, now, onChange }: { d: Detail; st: Nis2State; now: number; onChange: (s: Nis2State) => void }) {
  const [sending, setSending] = useState<Stage | null>(null);
  const [ref, setRef] = useState('');
  const [info, setInfo] = useState<Record<string, string>>(st.info);
  const [editing, setEditing] = useState(false);
  const closed = !!st.closedAt;
  const dirty = Object.keys(FIELDS).some(k => (info[k] ?? '') !== (st.info[k] ?? ''));

  const save = async () => {
    try { onChange(await declare(d.id, { info: Object.fromEntries(Object.keys(FIELDS).map(k => [k, info[k] ?? ''])) })); toast('Informations enregistrées'); setEditing(false); }
    catch (e) { toast(errorText(e), 'crit'); }
  };
  const send = async (stage: Stage, undo = false) => {
    try {
      const s = await markSent(d.id, stage, ref.trim(), undefined, undo);
      record({ category: 'incident', action: `NIS2 · incident #${d.id} : ${undo ? 'envoi annulé' : 'transmis'} (${stage})`, target: d.title });
      onChange(s); setSending(null); setRef('');
      if (!undo) toast(stage === 'final' ? 'Rapport final transmis : déclaration clôturée' : 'Envoi enregistré');
    } catch (e) { toast(errorText(e), 'crit'); }
  };
  const draft = async (stage: Stage, fmtOut: 'pdf' | 'md') => {
    if (dirty) { toast('Enregistrez d\'abord les informations modifiées.', 'info'); return; }
    try {
      const r = DEMO ? { filename: `nis2-${stage}-incident-${d.id}.md`, markdown: demoDraft(d, st, stage, profileNow().legalName || 'Groupe Horizon') }
        : await api<{ filename: string; markdown: string }>(`/api/incidents/${d.id}/nis2/draft?stage=${stage}`);
      const label = st.stages.find(s => s.id === stage)!.label;
      if (fmtOut === 'md') download(r.filename, r.markdown, 'text/markdown;charset=utf-8');
      else await downloadReport('pdf', `nis2-${stage}-incident-${d.id}`, `${label} — incident #${d.id}`, mdToHtml(r.markdown, esc), 'Déclaration d\'incident NIS2 (article 23)');
      record({ category: 'export', action: `Rapport NIS2 « ${label} » de l'incident #${d.id}`, target: d.title });
    } catch (e) { toast(errorText(e), 'crit'); }
  };

  return (
    <div className="nis2-box declared">
      <div className="row" style={{ gap: 10, marginBottom: 10 }}>
        <ShieldCheck size={18} color="var(--accent)" />
        <div style={{ flex: 1 }}>
          <b>{closed ? 'Déclaration NIS2 clôturée' : 'Incident important · déclaration NIS2 en cours'}</b>
          <div className="faint" style={{ fontSize: 12 }}>Prise de connaissance le {fmt(st.awareAt)} · {st.authority} · déclaré par {st.declaredBy}</div>
        </div>
      </div>
      <ol className="nis2-steps">
        {st.stages.map((s, i) => {
          const prevDone = st.stages.slice(0, i).every(p => p.sent);
          const urgent = !s.sent && s.dueAt - now < 6 * 3_600_000;
          return (
            <li key={s.id} className={s.sent ? 'done' : s.overdue ? 'late' : urgent ? 'urgent' : ''}>
              <span className="nis2-dot">{s.sent ? <CheckCircle2 size={15} /> : i + 1}</span>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="row wrap" style={{ gap: 8 }}>
                  <b>{s.label}</b>
                  <span className="nis2-due">{s.sent ? `transmise le ${fmt(s.sent.sentAt)}${s.sent.ref ? ` · réf. ${s.sent.ref}` : ''}` : `avant le ${fmt(s.dueAt)} · ${left(s.dueAt)}`}</span>
                </div>
                {!s.sent && <div className="faint" style={{ fontSize: 12 }}>{STAGE_HINT[s.id]}</div>}
                <div className="row wrap" style={{ gap: 6, marginTop: 6 }}>
                  <button className="btn xs" onClick={() => void draft(s.id, 'pdf')}><FileDown size={12} />Rapport PDF</button>
                  <button className="btn xs" onClick={() => void draft(s.id, 'md')}><FileText size={12} />Markdown</button>
                  {!closed && !s.sent && prevDone && sending !== s.id && <button className="btn xs primary" onClick={() => { setSending(s.id); setRef(''); }}><Send size={12} />Marquer transmise</button>}
                  {!closed && s.sent && !st.stages[i + 1]?.sent && <button className="btn xs" onClick={() => void send(s.id, true)} title="Annuler l'enregistrement de cet envoi"><Undo2 size={12} />Annuler</button>}
                </div>
                {sending === s.id && <form className="row" style={{ gap: 6, marginTop: 8 }} onSubmit={e => { e.preventDefault(); void send(s.id); }}>
                  <input className="input" style={{ flex: 1, height: 30 }} autoFocus value={ref} maxLength={120} onChange={e => setRef(e.target.value)} placeholder="Référence attribuée par l'autorité (facultatif)" />
                  <button className="btn xs primary" type="submit">Confirmer l'envoi</button>
                  <button className="btn xs" type="button" onClick={() => setSending(null)}>Annuler</button>
                </form>}
              </div>
            </li>
          );
        })}
      </ol>
      <div style={{ marginTop: 12 }}>
        <button className="link" onClick={() => setEditing(e => !e)} style={{ background: 'none', border: 0, padding: 0, fontWeight: 600 }}>
          {editing ? 'Masquer' : 'Compléter'} les informations pour l'autorité ({Object.keys(FIELDS).filter(k => st.info[k]).length}/{Object.keys(FIELDS).length})
        </button>
        {editing && <div style={{ display: 'grid', gap: 10, marginTop: 10 }}>
          {Object.entries(FIELDS).map(([k, l]) => (k === 'malicious' || k === 'crossBorder')
            ? <label key={k} className="field"><span>{l}</span>
                <select className="select" value={info[k] ?? ''} disabled={closed} onChange={e => setInfo(x => ({ ...x, [k]: e.target.value }))}>
                  <option value="">Non renseigné</option><option value="oui">Oui</option><option value="non">Non</option><option value="inconnu">Inconnu à ce stade</option>
                </select></label>
            : <label key={k} className="field"><span>{l}</span>
                <textarea className="input" rows={k === 'summary' || k === 'measures' || k === 'impact' ? 3 : 2} maxLength={4000} disabled={closed} value={info[k] ?? ''} onChange={e => setInfo(x => ({ ...x, [k]: e.target.value }))} /></label>)}
          {!closed && <div className="row" style={{ justifyContent: 'flex-end', gap: 8 }}>
            <button className="btn sm" disabled={!dirty} onClick={() => setInfo(st.info)}>Rétablir</button>
            <button className="btn sm primary" disabled={!dirty} onClick={() => void save()}>Enregistrer</button>
          </div>}
        </div>}
      </div>
    </div>
  );
}
