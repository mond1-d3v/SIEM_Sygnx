// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Analyse d'images de conteneurs avec Trivy, exécuté par le serveur Sygnx (espace réel) ; résultats factices dans la démo.
import { useCallback, useEffect, useRef, useState } from 'react';
import { Box, Search, Loader2, Flame, CheckCircle2, XCircle, Clock, ExternalLink, AlertTriangle } from 'lucide-react';
import { Card, Segmented } from './ui';
import { DemoNotice } from './DemoNotice';
import { demoRng } from '../lib/demo';
import { toast } from './toast';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { record } from '../activity/journal';
import { remoteState } from '../data/remote';

type Sev = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
interface Vuln { id: string; pkg: string; installed: string; fixed: string; severity: Sev; title: string; target: string; cvss: number | null; epss: number | null; kev: boolean; url: string }
interface Summary { counts: Record<Sev, number>; total: number; kev: number; fixable: number; os: string; eosl: boolean }
interface Scan { id: string; kind: string; target: string; by: string; at: number; finishedAt: number | null; status: 'queued' | 'running' | 'done' | 'failed'; error: string | null; summary: Summary | null; result?: { image: string; digest: string; targets: { target: string; type: string; n: number }[]; vulns: Vuln[] } | null }
export interface TrivyStatus { available: boolean; version: string }

const SEV_LABEL: Record<Sev, [string, string]> = { CRITICAL: ['Critique', 'crit'], HIGH: ['Élevée', 'serious'], MEDIUM: ['Moyenne', 'warn'], LOW: ['Faible', 'info'], UNKNOWN: ['Inconnue', ''] };
const IMAGE_RE = /^[a-z0-9][a-z0-9._\-/:@]{0,254}$/i;

function demoScan(image: string): Scan {
  const r = demoRng(image);
  const pkgs = ['openssl', 'zlib', 'libxml2', 'curl', 'busybox', 'expat', 'sqlite-libs', 'ncurses', 'pcre2', 'musl'];
  const sevs: Sev[] = ['CRITICAL', 'HIGH', 'HIGH', 'MEDIUM', 'MEDIUM', 'MEDIUM', 'LOW', 'LOW'];
  const vulns: Vuln[] = Array.from({ length: 6 + Math.floor(r() * 14) }, (_, i) => {
    const sev = sevs[Math.floor(r() * sevs.length)];
    return { id: `CVE-2026-9${String(2000 + i * 53).padStart(4, '0')}`, pkg: pkgs[i % pkgs.length], installed: `1.${Math.floor(r() * 9)}.${Math.floor(r() * 20)}`, fixed: r() < 0.75 ? `1.${Math.floor(r() * 9) + 1}.0` : '', severity: sev, title: 'Faille fictive générée pour la démonstration', target: `${image} (démo)`, cvss: Math.round((sev === 'CRITICAL' ? 9 + r() : sev === 'HIGH' ? 7 + r() * 2 : sev === 'MEDIUM' ? 4 + r() * 3 : 1 + r() * 3) * 10) / 10, epss: Math.round(r() * 0.5 * 1e4) / 1e4, kev: r() < 0.08, url: '' };
  });
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 } as Record<Sev, number>;
  vulns.forEach(v => counts[v.severity]++);
  return { id: 'demo-' + image, kind: 'image', target: image, by: 'visiteur-demo', at: Date.now(), finishedAt: Date.now(), status: 'done', error: null,
    summary: { counts, total: vulns.length, kev: vulns.filter(v => v.kev).length, fixable: vulns.filter(v => v.fixed).length, os: 'alpine 3.x (fictif)', eosl: false },
    result: { image, digest: '', targets: [{ target: `${image} (démo)`, type: 'alpine', n: vulns.length }], vulns } };
}

export function TrivyImages({ status }: { status: TrivyStatus | null }) {
  const [image, setImage] = useState('');
  const [scans, setScans] = useState<Scan[]>([]);
  const [shown, setShown] = useState<Scan | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const admin = DEMO || remoteState().me?.role === 'admin';

  // Analyse qu'on vient de lancer : ouverte automatiquement dès qu'elle est terminée.
  const follow = useRef<string | null>(null);
  const open = useCallback((s: Scan) => {
    if (DEMO || s.status !== 'done') { setShown(s); return; }
    void api<Scan>(`/api/trivy/${s.id}`).then(setShown, e => toast(errorText(e), 'crit'));
  }, []);
  const load = useCallback(() => {
    if (DEMO) return;
    void api<{ scans: Scan[] }>('/api/trivy').then(r => {
      const list = r.scans.filter(s => s.kind === 'image');
      setScans(list);
      const f = list.find(x => x.id === follow.current);
      if (f && (f.status === 'done' || f.status === 'failed')) { follow.current = null; open(f); }
      else if (f) setShown(f);
    }, () => undefined);
  }, [open]);
  useEffect(load, [load]);
  const pending = scans.some(s => s.status === 'queued' || s.status === 'running');
  useEffect(() => { if (!pending) return; const t = setInterval(load, 3000); return () => clearInterval(t); }, [pending, load]);
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const v = image.trim();
    if (!IMAGE_RE.test(v) || v.includes('..')) { setErr('Référence d\'image invalide (ex. nginx:1.27, python:3.12-slim, ghcr.io/org/app:2.1).'); return; }
    setErr('');
    if (DEMO) {
      setBusy(true);
      setTimeout(() => { const s = demoScan(v); setScans(l => [s, ...l.filter(x => x.target !== v)].slice(0, 10)); setShown(s); setBusy(false); record({ category: 'scan', action: `Analyse Trivy (démo) : ${v}`, result: 'info' }); }, 1200);
      return;
    }
    setBusy(true);
    api<{ id: string }>('/api/trivy/image', { body: { image: v } }).then(r => { follow.current = r.id; load(); toast('Analyse Trivy lancée : la première peut prendre quelques minutes (téléchargement de la base).', 'info'); }, e2 => setErr(errorText(e2))).finally(() => setBusy(false));
  };

  return (
    <>
      {DEMO && <DemoNotice what="Les vulnérabilités affichées pour l'image saisie sont inventées." />}
      {!DEMO && status && !status.available && <Card style={{ marginBottom: 16 }}><div className="row" style={{ gap: 10, fontSize: 13 }}><AlertTriangle size={17} color="var(--warn)" /><div><b>Trivy n'est pas installé sur le serveur Sygnx.</b> Installez-le (Linux : <span className="mono">apt install trivy</span> ou le script officiel ; Windows : <span className="mono">winget install AquaSecurity.Trivy</span>), ou indiquez son chemin dans <span className="mono">SYGNX_TRIVY</span>, puis redémarrez le serveur.</div></div></Card>}
      <Card style={{ marginBottom: 16 }}>
        <form className="row wrap" style={{ gap: 10 }} onSubmit={submit}>
          <div className="search" style={{ flex: 1, maxWidth: 480 }}><Box size={15} /><input value={image} maxLength={255} onChange={e => setImage(e.target.value)} placeholder="nginx:1.27 · python:3.12-slim · ghcr.io/organisation/app:2.1" className="mono" spellCheck={false} autoCapitalize="none" /></div>
          <button className="btn primary" disabled={busy || !image.trim() || !admin || (!DEMO && !status?.available)}>{busy ? <Loader2 size={15} className="spin" /> : <Search size={15} />}Analyser l'image</button>
          <span className="faint" style={{ fontSize: 12.5 }}>{DEMO ? 'Moteur : Trivy (simulé)' : status?.available ? `Moteur : Trivy ${status.version} · téléchargement direct depuis le registre, sans Docker` : ''}</span>
        </form>
        {!admin && <div className="faint" style={{ fontSize: 12.5, marginTop: 8 }}>Lancement réservé aux administrateurs.</div>}
        {err && <div className="field-err" style={{ marginTop: 8 }}>{err}</div>}
      </Card>
      <div className="grid g-12">
        <Card className="c-4 flush" style={{ padding: 8, alignSelf: 'start' }}>
          <div className="nav-group" style={{ padding: '8px 12px' }}>Analyses récentes</div>
          {scans.map(s => (
            <button key={s.id} className={`nav-item ${shown?.id === s.id ? 'active' : ''}`} style={{ padding: 10 }} onClick={() => open(s)}>
              {s.status === 'done' ? <CheckCircle2 size={16} color="var(--good)" /> : s.status === 'failed' ? <XCircle size={16} color="var(--crit)" /> : s.status === 'running' ? <Loader2 size={16} className="spin" /> : <Clock size={16} className="faint" />}
              <div style={{ minWidth: 0 }}><div className="mono" style={{ fontWeight: 600, fontSize: 12.5, overflow: 'hidden', textOverflow: 'ellipsis' }}>{s.target}</div><div style={{ fontSize: 11.5, opacity: .7 }}>{new Date(s.at).toLocaleString('fr-FR')} · {s.by}</div></div>
              {s.summary && <b style={{ marginLeft: 'auto', color: s.summary.counts.CRITICAL ? 'var(--crit)' : s.summary.counts.HIGH ? 'var(--serious)' : 'var(--good)' }}>{s.summary.total}</b>}
            </button>))}
          {!scans.length && <div className="faint" style={{ padding: 14, fontSize: 12.5 }}>Aucune analyse pour l'instant.</div>}
        </Card>
        <div className="c-8">{shown ? <ScanView s={shown} /> : <Card><div className="empty" style={{ padding: 30 }}><Box size={24} /><p>Saisissez une image publique ou de votre registre : Trivy liste les paquets vulnérables, le correctif disponible, et Sygnx ajoute les indicateurs KEV et EPSS.</p></div></Card>}</div>
      </div>
    </>
  );
}

function ScanView({ s }: { s: Scan }) {
  const [sev, setSev] = useState<'all' | Sev>('all');
  const [fixable, setFixable] = useState(false);
  const [q, setQ] = useState('');
  if (s.status === 'failed') return <Card title={s.target}><div className="row" style={{ gap: 8, color: 'var(--crit-ink)' }}><XCircle size={16} />Échec de l'analyse : {s.error}</div><p className="faint" style={{ fontSize: 12.5 }}>Vérifiez le nom et le tag de l'image, et que le serveur Sygnx peut joindre le registre (image privée : connectez le serveur au registre avec <span className="mono">trivy registry login</span>).</p></Card>;
  if (s.status !== 'done' || !s.summary) return <Card title={s.target}><div className="row" style={{ gap: 8 }}><Loader2 size={16} className="spin" />Analyse en cours… la première exécution télécharge la base de vulnérabilités de Trivy.</div></Card>;
  const sm = s.summary;
  const list = (s.result?.vulns ?? []).filter(v => (sev === 'all' || v.severity === sev) && (!fixable || v.fixed) && (!q || `${v.id} ${v.pkg} ${v.title}`.toLowerCase().includes(q.toLowerCase())));
  return (
    <div className="col" style={{ gap: 16 }}>
      <Card title={<span className="mono">{s.target}</span>} sub={`${sm.os || 'Système non détecté'}${sm.eosl ? ' · système en fin de support' : ''} · analysée le ${new Date(s.finishedAt ?? s.at).toLocaleString('fr-FR')}`}>
        <div className="intel-grid">
          {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as Sev[]).map(k => <div key={k} className="stat-mini"><span className="l">{SEV_LABEL[k][0]}</span><span className="v" style={{ color: k === 'CRITICAL' ? 'var(--crit)' : k === 'HIGH' ? 'var(--serious)' : k === 'MEDIUM' ? 'var(--warn)' : undefined }}>{sm.counts[k]}</span></div>)}
        </div>
        <div className="row wrap" style={{ gap: 8, fontSize: 12.5 }}>
          {sm.kev > 0 && <span className="badge crit"><Flame size={12} />{sm.kev} activement exploitée(s) (KEV)</span>}
          <span className="badge good">{sm.fixable} corrigeable(s) par mise à jour</span>
          {sm.eosl && <span className="badge warn"><AlertTriangle size={12} />Image de base en fin de support : changez de version</span>}
          {s.result?.digest && <span className="faint mono" style={{ fontSize: 11 }}>{s.result.digest.slice(0, 80)}</span>}
        </div>
      </Card>
      <Card className="flush">
        <div className="row wrap" style={{ gap: 10, padding: 14 }}>
          <div className="search" style={{ maxWidth: 300 }}><Search size={15} /><input value={q} onChange={e => setQ(e.target.value)} placeholder="CVE, paquet…" maxLength={100} /></div>
          <Segmented value={sev} onChange={setSev} options={[{ v: 'all', l: 'Toutes' }, { v: 'CRITICAL', l: 'Critiques' }, { v: 'HIGH', l: 'Élevées' }, { v: 'MEDIUM', l: 'Moyennes' }, { v: 'LOW', l: 'Faibles' }]} />
          <label className="row" style={{ gap: 6, fontSize: 12.5 }}><input type="checkbox" checked={fixable} onChange={e => setFixable(e.target.checked)} />Corrigeables uniquement</label>
        </div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>Vulnérabilité</th><th>Paquet</th><th>Installé → corrigé</th><th>Gravité</th><th>CVSS</th><th>EPSS</th></tr></thead>
          <tbody>{list.slice(0, 500).map((v, i) => (
            <tr key={v.id + v.pkg + i}>
              <td><div className="row" style={{ gap: 6 }}><b className="mono" style={{ fontSize: 12.5 }}>{v.id}</b>{v.kev && <span className="badge crit"><Flame size={11} />KEV</span>}{v.url && !DEMO && <a href={v.url} target="_blank" rel="noopener noreferrer" aria-label={`Fiche ${v.id}`}><ExternalLink size={12} /></a>}</div><div className="muted" style={{ fontSize: 12, maxWidth: 360 }}>{v.title}</div></td>
              <td className="mono" style={{ fontSize: 12 }}>{v.pkg}</td>
              <td className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{v.installed} → {v.fixed ? <span style={{ color: 'var(--good)' }}>{v.fixed}</span> : <span className="faint">aucun</span>}</td>
              <td><span className={`badge ${SEV_LABEL[v.severity][1]}`}>{SEV_LABEL[v.severity][0]}</span></td>
              <td className="num">{v.cvss?.toFixed(1) ?? '—'}</td>
              <td className="num">{v.epss != null ? `${(v.epss * 100).toFixed(1)} %` : '—'}</td>
            </tr>))}</tbody>
        </table></div>
        {!list.length && <div className="empty">{sm.total ? 'Aucune vulnérabilité ne correspond aux filtres.' : 'Aucune vulnérabilité connue dans cette image.'}</div>}
        {list.length > 500 && <div className="faint" style={{ padding: 12, fontSize: 12.5 }}>500 premières lignes affichées sur {list.length}.</div>}
      </Card>
    </div>
  );
}
