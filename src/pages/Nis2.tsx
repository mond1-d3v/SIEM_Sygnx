// Crise NIS2 : toutes les déclarations d'incidents importants et leurs échéances légales (article 23),
// vérification d'un dossier de preuves signé (dans le navigateur, rien n'est envoyé) et clé de signature de l'installation.
import { useEffect, useRef, useState } from 'react';
import { AlarmClock, CheckCircle2, XCircle, Upload, KeyRound, Download, Copy, ShieldCheck, FileSearch } from 'lucide-react';
import { Card, Help } from '../components/ui';
import { toast } from '../components/toast';
import { api, errorText } from '../data/api';
import { download, record } from '../activity/journal';
import { DEMO } from '../data/mock';
import { useRemote } from '../data/remote';
import { EmptyState } from '../components/DeployAgents';
import { left, nextStage, useDeclarations, verifyPack, type Verdict } from '../data/nis2';

/** Nom commun d'un nom distinctif (« C=US, O=…, CN=X » → « X »). */
const cn = (dn?: string) => /CN=([^,]+)/.exec(dn ?? '')?.[1]?.trim() ?? dn ?? '';
const fmt = (ms: number) => new Date(ms).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });

export default function Nis2() {
  useRemote();
  const decls = useDeclarations();
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const i = setInterval(() => setNow(Date.now()), 30_000); return () => clearInterval(i); }, []);
  const open = decls.filter(d => !d.closedAt);
  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Crise NIS2<Help label="Crise NIS2" text="Quand un incident est déclaré « important » (fiche de l'incident › Qualifier), Sygnx fixe la prise de connaissance et suit les trois échéances de l'article 23 de la directive NIS2 : alerte précoce (24 h), notification (72 h) et rapport final (1 mois). Chaque rapport est pré-rempli avec les données de l'incident, et l'équipe est relancée sur ses canaux de notification 6 h et 1 h avant l'échéance." /></h1>
          <p className="page-sub">Échéances légales de l'article 23, rapports pré-remplis et dossiers de preuves signés, vérifiables par un auditeur sans Sygnx</p></div>
      </div>

      <Card className="flush" style={{ marginBottom: 16 }}>
        {decls.length ? <div className="table-wrap"><table className="table">
          <thead><tr><th>#</th><th>Incident</th><th>Prise de connaissance</th><th>Prochaine échéance</th><th>Avancement</th><th>Autorité</th></tr></thead>
          <tbody>{decls.map(d => { const n = nextStage(d); const urgent = n && n.dueAt - now < 6 * 3_600_000; return (
            <tr key={d.incidentId} className="clickable" onClick={() => { location.hash = 'incidents'; }}>
              <td className="mono faint">{d.incidentId}</td>
              <td style={{ fontWeight: 600, maxWidth: 380 }}>{d.title}</td>
              <td className="mono faint" style={{ whiteSpace: 'nowrap' }}>{fmt(d.awareAt)}</td>
              <td style={{ whiteSpace: 'nowrap' }}>{n ? <span style={{ color: n.overdue ? 'var(--crit-ink)' : urgent ? 'var(--warn-ink)' : undefined, fontWeight: 600 }}>{n.label} · {n.overdue ? left(n.dueAt) : `dans ${left(n.dueAt)}`}</span> : <span className="row" style={{ gap: 6, color: 'var(--good-ink)', fontWeight: 600 }}><CheckCircle2 size={14} />Clôturée</span>}</td>
              <td><div className="row" style={{ gap: 4 }}>{d.stages.map(s => <span key={s.id} title={`${s.label} : ${s.sent ? 'transmise' : s.overdue ? 'en retard' : 'à transmettre'}`} style={{ width: 26, height: 6, borderRadius: 3, background: s.sent ? 'var(--accent)' : s.overdue ? 'var(--crit)' : 'var(--fill)' }} />)}</div></td>
              <td>{d.authority}</td>
            </tr>); })}</tbody>
        </table></div>
          : <EmptyState icon={<AlarmClock size={22} />} title="Aucune déclaration en cours" compact
              text="Ouvrez un incident (Supervision › Incidents) et cliquez sur « Qualifier » : si l'incident est important au sens de NIS2, Sygnx lance le chrono légal et prépare les rapports." />}
      </Card>
      {open.length > 0 && <p className="faint" style={{ fontSize: 12, margin: '-6px 0 16px' }}>{open.length} déclaration(s) ouverte(s). Les relances partent sur les canaux de Paramètres › Notifications.</p>}

      <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: 16 }}>
        <Verifier />
        <SigningKey />
      </div>
    </>
  );
}

function Verifier() {
  const [over, setOver] = useState(false);
  const [res, setRes] = useState<(Verdict & { name: string }) | null>(null);
  const [expected, setExpected] = useState('');
  const input = useRef<HTMLInputElement>(null);
  const check = async (f: File) => {
    if (f.size > 8 * 1024 * 1024) { setRes({ ok: false, reason: 'Fichier trop volumineux (8 Mo au plus).', name: f.name }); return; }
    let json: unknown;
    try { json = JSON.parse(await f.text()); } catch { setRes({ ok: false, reason: "Ce fichier n'est pas du JSON.", name: f.name }); return; }
    const v = await verifyPack(json, expected.trim() || undefined);
    setRes({ ...v, name: f.name });
    record({ category: 'export', action: `Vérification d'un dossier de preuves : ${v.ok ? 'authentique' : 'refusé'}`, target: f.name.slice(0, 120), result: v.ok ? 'success' : 'failed' });
  };
  const p = res?.payload as { generatedAt?: string; generatedBy?: string; organisation?: string; version?: string; incident?: { id: number; title: string; events?: unknown[] }; audit?: { entries: unknown[]; chain: { intact: boolean; entries: number } } } | undefined;
  return (
    <Card title="Vérifier un dossier de preuves" icon={<FileSearch size={17} />} sub="Dans votre navigateur : le fichier n'est envoyé nulle part">
      <div className={`verify-drop ${over ? 'over' : ''}`} role="button" tabIndex={0}
        onClick={() => input.current?.click()} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') input.current?.click(); }}
        onDragOver={e => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
        onDrop={e => { e.preventDefault(); setOver(false); const f = e.dataTransfer.files[0]; if (f) void check(f); }}>
        <Upload size={20} className="faint" />
        <div style={{ fontWeight: 600, marginTop: 6 }}>Déposez un fichier <span className="mono">.sygnx.json</span></div>
        <div className="faint" style={{ fontSize: 12 }}>ou cliquez pour le choisir</div>
        <input ref={input} type="file" accept=".json,application/json" hidden onChange={e => { const f = e.target.files?.[0]; if (f) void check(f); e.target.value = ''; }} />
      </div>
      <label className="field" style={{ marginTop: 12 }}><span>Empreinte de clé attendue (facultatif)</span>
        <input className="input mono" value={expected} onChange={e => setExpected(e.target.value)} placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" maxLength={60} /></label>
      {res && <div className={`verify-res ${res.ok ? 'ok' : 'ko'}`} role="status">
        <div className="row" style={{ gap: 8, fontWeight: 700 }}>{res.ok ? <CheckCircle2 size={17} /> : <XCircle size={17} />}{res.ok ? 'Authentique : contenu intact, signature valide' : 'Non valide'}</div>
        {!res.ok && <div>{res.reason}</div>}
        {res.ok && p && <dl>
          <dt>Fichier</dt><dd>{res.name}</dd>
          <dt>Clé</dt><dd className="mono">{res.fingerprint}{expected ? ' · conforme' : ''}</dd>
          <dt>Émis par</dt><dd>{p.organisation} · {p.generatedBy} · {p.generatedAt ? fmt(Date.parse(p.generatedAt)) : ''} · Sygnx {p.version}</dd>
          {p.incident && <><dt>Incident</dt><dd>#{p.incident.id} — {p.incident.title} ({p.incident.events?.length ?? 0} alerte(s))</dd></>}
          {p.audit && <><dt>Journal</dt><dd>{p.audit.entries.length} entrée(s) liée(s) · chaîne {p.audit.chain.intact ? 'intacte' : 'ROMPUE'} ({p.audit.chain.entries} entrées)</dd></>}
          <dt>Horodatage</dt><dd>{!res.stamp ? <span className="faint">Aucun : la date est celle déclarée par le serveur</span>
            : res.stamp.ok ? <><b>{fmt(Date.parse(res.stamp.genTime!))}</b> · RFC 3161 · {cn(res.stamp.authority)}<div className="faint" style={{ fontSize: 11.5 }}>Chaîne : {res.stamp.chain?.map(cn).join(' ← ')}. La confiance dans la racine est contrôlée à l'export et par le script.</div></>
            : <span style={{ color: 'var(--crit-ink)' }}><XCircle size={12} /> Jeton invalide : {res.stamp.reason}</span>}</dd>
        </dl>}
      </div>}
      <p className="faint" style={{ fontSize: 12, margin: '12px 0 0' }}>Sans navigateur : <span className="mono">node verify-evidence.mjs dossier.sygnx.json EMPREINTE</span> (script autonome du dépôt, sans dépendance ni réseau, qui contrôle aussi la chaîne de confiance de l'horodatage).</p>
    </Card>
  );
}

function SigningKey() {
  const [k, setK] = useState<{ fingerprint: string; publicKeyPem: string } | null>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    if (DEMO) return;
    let stop = false;
    api<{ fingerprint: string; publicKeyPem: string }>('/api/evidence/key').then(r => { if (!stop) setK(r); }).catch(e => { if (!stop) setErr(errorText(e)); });
    return () => { stop = true; };
  }, []);
  return (
    <Card title="Clé de signature de cette installation" icon={<KeyRound size={17} />} sub="Ed25519 · clé privée chiffrée au repos, jamais exportée">
      {DEMO ? <p className="muted" style={{ fontSize: 13, margin: 0 }}>Démo : les dossiers sont signés par une clé éphémère de votre navigateur, différente à chaque visite. Dans votre espace, Sygnx crée une clé propre à votre installation.</p>
        : err ? <div role="alert" style={{ color: 'var(--crit-ink)', fontSize: 13 }}>{err}</div>
        : !k ? <div className="faint" style={{ fontSize: 13 }}>Chargement…</div>
        : <>
          <div className="faint" style={{ fontSize: 12 }}>Empreinte à communiquer à vos auditeurs et assureurs</div>
          <div className="row" style={{ gap: 8, margin: '6px 0 14px' }}>
            <code className="mono" style={{ fontSize: 14, fontWeight: 600, overflowWrap: 'anywhere' }}>{k.fingerprint}</code>
            <button className="btn xs" onClick={() => { void navigator.clipboard.writeText(k.fingerprint); toast('Empreinte copiée'); }}><Copy size={12} />Copier</button>
          </div>
          <button className="btn sm" onClick={() => download('sygnx-cle-publique.pem', k.publicKeyPem, 'application/x-pem-file')}><Download size={13} />Clé publique (PEM)</button>
          <Tsa />
        </>}
      <ul className="muted" style={{ fontSize: 12.5, margin: '14px 0 0', paddingLeft: 18, display: 'grid', gap: 4 }}>
        <li><ShieldCheck size={12} style={{ verticalAlign: -1 }} /> Chaque dossier contient l'incident, ses alertes (empreinte SHA-256 de chacune), la chronologie, la déclaration NIS2 et les entrées du journal d'audit qui le concernent.</li>
        <li>L'état de la chaîne d'audit (intacte ou rompue) est figé au moment de l'export.</li>
        <li>Toute modification, même d'un caractère, invalide la signature.</li>
      </ul>
    </Card>
  );
}

const TSA_PRESETS = [
  { url: 'http://timestamp.digicert.com', l: 'DigiCert (par défaut)' }, { url: 'http://timestamp.sectigo.com', l: 'Sectigo' },
  { url: 'http://timestamp.globalsign.com/tsa/r6advanced1', l: 'GlobalSign' }, { url: 'http://ts.ssl.com', l: 'SSL.com' },
];
/** Autorité d'horodatage RFC 3161 des dossiers (administrateur) : essai réel avant enregistrement, tracé. */
function Tsa() {
  const admin = useRemote().me?.role === 'admin';
  const [cfg, setCfg] = useState<{ url: string; default: string; roots: { subject: string; fingerprint: string; validTo: string }[] } | null>(null);
  const [url, setUrl] = useState('');
  const [pem, setPem] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let stop = false;
    api<NonNullable<typeof cfg>>('/api/evidence/tsa').then(r => { if (!stop) { setCfg(r); setUrl(r.url); } }).catch(() => undefined);
    return () => { stop = true; };
  }, []);
  const save = (next: string) => {
    setBusy(true);
    api<{ url: string; test: { signerSubject: string; trusted: boolean; genTime: string } | null }>('/api/evidence/tsa', { body: { url: next, ...(pem.trim() ? { rootsPem: pem } : { keepRoots: true }) } })
      .then(r => {
        toast(r.url ? `Autorité enregistrée après essai : ${r.test?.signerSubject ?? ''}${r.test && !r.test.trusted ? ' (racine NON reconnue : ajoutez-la)' : ''} · tracé` : 'Horodatage désactivé · tracé', r.test && !r.test.trusted ? 'info' : 'good');
        setPem('');
        return api<NonNullable<typeof cfg>>('/api/evidence/tsa').then(c => { setCfg(c); setUrl(c.url); });
      }, e => toast(errorText(e), 'crit'))
      .finally(() => setBusy(false));
  };
  if (!cfg) return null;
  return (
    <div style={{ borderTop: '1px solid var(--border)', marginTop: 16, paddingTop: 14 }}>
      <div style={{ fontWeight: 600, fontSize: 13.5 }}>Horodatage RFC 3161</div>
      <div className="faint" style={{ fontSize: 12, margin: '2px 0 8px' }}>{cfg.url ? <>Chaque dossier est horodaté par <span className="mono">{cfg.url}</span> : la date ne dépend plus de l'horloge du serveur.</> : 'Désactivé : la date des dossiers est celle déclarée par le serveur.'}{cfg.roots.length ? ` Racines ajoutées : ${cfg.roots.map(r => r.subject).join(' ; ')}.` : ''}</div>
      {admin && <>
        <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
          <select className="select" style={{ height: 32 }} aria-label="Autorité prédéfinie" value={TSA_PRESETS.some(x => x.url === url) ? url : ''} onChange={e => setUrl(e.target.value)}>
            {TSA_PRESETS.map(x => <option key={x.url} value={x.url}>{x.l}</option>)}<option value="">Autre (TSA qualifiée eIDAS…)</option>
          </select>
          <input className="input mono" style={{ flex: 1, minWidth: 220, height: 32 }} value={url} onChange={e => setUrl(e.target.value)} placeholder="https://tsa.exemple.eu/tsp" aria-label="Adresse de l'autorité d'horodatage" maxLength={300} />
        </div>
        <details style={{ marginTop: 6 }}><summary className="faint" style={{ fontSize: 12, cursor: 'pointer' }}>Racine de confiance supplémentaire (autorité non reconnue par le magasin Mozilla)</summary>
          <textarea className="input mono" style={{ width: '100%', minHeight: 90, fontSize: 11.5, marginTop: 6 }} value={pem} onChange={e => setPem(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" aria-label="Certificat racine PEM" /></details>
        <div className="row" style={{ gap: 6, marginTop: 8 }}>
          <button className="btn sm primary" disabled={busy || !url.trim()} onClick={() => save(url.trim())}>{busy ? 'Essai en cours…' : 'Tester et enregistrer'}</button>
          {cfg.url && <button className="btn sm" disabled={busy} onClick={() => save('')}>Désactiver</button>}
        </div>
      </>}
    </div>
  );
}
