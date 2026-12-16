// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Test applicatif web aligné sur l'OWASP Top 10 (2025), exécuté par le serveur Sygnx sur un domaine VÉRIFIÉ uniquement.
// Démo : aucun test, résultat factice.
import { useCallback, useEffect, useState } from 'react';
import { AppWindow, Loader2, ShieldAlert, CheckCircle2, XCircle, MinusCircle, Play, Scale } from 'lucide-react';
import { Card, Ring, SevBadge } from './ui';
import { DemoNotice } from './DemoNotice';
import { demoRng } from '../lib/demo';
import { toast } from './toast';
import { scoreColor } from './meta';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { record } from '../activity/journal';
import { remoteState } from '../data/remote';

type Sev = 'critical' | 'high' | 'medium' | 'low' | 'info';
interface Finding { owasp: string; sev: Sev; title: string; detail: string; fix: string; evidence?: string }
interface Result { url: string; finalUrl: string; at: string; requests: number; status: number | null; server: string; findings: Finding[]; checks: { owasp: string; label: string; ok: boolean | null }[]; score: number }
interface Run { id: string; url: string; by: string; at: number; finishedAt: number | null; status: 'running' | 'done' | 'failed'; error: string | null; result: Result | null }

const OWASP_2025: Record<string, string> = {
  A01: 'Contrôle d\'accès défaillant', A02: 'Mauvaise configuration de sécurité', A03: 'Chaîne d\'approvisionnement logicielle',
  A04: 'Défaillances cryptographiques', A05: 'Injection', A06: 'Conception non sécurisée', A07: 'Défaillances d\'authentification',
  A08: 'Intégrité des logiciels et des données', A09: 'Journalisation et alerte', A10: 'Conditions exceptionnelles',
};

function demoRun(url: string): Run {
  const r = demoRng(url);
  const pool: Finding[] = [
    { owasp: 'A02', sev: 'medium', title: 'Content-Security-Policy absente (exemple)', detail: 'Constat fictif généré pour la démonstration.', fix: "Définir une CSP stricte (default-src 'self')." },
    { owasp: 'A04', sev: 'medium', title: 'En-tête HSTS absent (exemple)', detail: 'Constat fictif généré pour la démonstration.', fix: 'Strict-Transport-Security: max-age=31536000' },
    { owasp: 'A01', sev: 'high', title: 'CORS : origine arbitraire acceptée (exemple)', detail: 'Constat fictif généré pour la démonstration.', fix: 'Liste fixe d\'origines autorisées.' },
    { owasp: 'A07', sev: 'medium', title: 'Cookie de session sans attribut Secure (exemple)', detail: 'Constat fictif généré pour la démonstration.', fix: 'Set-Cookie: …; HttpOnly; Secure; SameSite=Lax' },
    { owasp: 'A03', sev: 'medium', title: 'Bibliothèque JavaScript obsolète (exemple)', detail: 'Constat fictif généré pour la démonstration.', fix: 'Mettre à jour les dépendances front-end.' },
    { owasp: 'A09', sev: 'info', title: 'Pas de fichier security.txt (exemple)', detail: 'Constat fictif généré pour la démonstration.', fix: 'Publier /.well-known/security.txt' },
  ];
  const findings = pool.filter(() => r() < 0.6);
  const pen = { critical: 25, high: 12, medium: 6, low: 2, info: 0 };
  const checks = Object.keys(OWASP_2025).filter(k => k !== 'A06').map(k => ({ owasp: k, label: OWASP_2025[k], ok: !findings.some(f => f.owasp === k) }));
  return { id: 'demo-' + url, url, by: 'visiteur-demo', at: Date.now(), finishedAt: Date.now(), status: 'done', error: null,
    result: { url, finalUrl: url, at: new Date().toISOString(), requests: 0, status: 200, server: 'démo', findings, checks, score: Math.max(0, 100 - findings.reduce((a, f) => a + pen[f.sev], 0)) } };
}

export function WebAudit() {
  const [url, setUrl] = useState('');
  const [attest, setAttest] = useState(false);
  const [runs, setRuns] = useState<Run[]>([]);
  const [domains, setDomains] = useState<string[]>([]);
  const [shown, setShown] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const admin = DEMO || remoteState().me?.role === 'admin';
  const load = useCallback(() => {
    if (DEMO) return;
    void api<Run[]>('/api/pentest/web').then(setRuns, () => undefined);
  }, []);
  useEffect(() => {
    load();
    if (!DEMO) void api<{ domains: { domain: string; verifiedAt: string | null }[] }>('/api/exposure').then(r => setDomains(r.domains.filter(d => d.verifiedAt).map(d => d.domain)), () => undefined);
  }, [load]);
  const running = runs.some(r => r.status === 'running');
  useEffect(() => { if (!running) return; const t = setInterval(load, 3000); return () => clearInterval(t); }, [running, load]);

  const launch = (e: React.FormEvent) => {
    e.preventDefault();
    const v = url.trim();
    if (!v) return;
    setErr('');
    if (DEMO) {
      setBusy(true);
      setTimeout(() => { const r = demoRun(v); setRuns(l => [r, ...l.filter(x => x.url !== v)]); setShown(r.id); setBusy(false); record({ category: 'pentest', action: `Test OWASP Top 10 (démo, résultat factice) : ${v}`, result: 'info' }); }, 1500);
      return;
    }
    setBusy(true);
    api<{ id: string }>('/api/pentest/web', { body: { url: v, attest } }).then(r => { setShown(r.id); load(); toast('Test OWASP Top 10 lancé (environ 1 minute)', 'info'); }, e2 => setErr(errorText(e2))).finally(() => setBusy(false));
  };
  const cur = runs.find(r => r.id === shown) ?? runs[0];

  return (
    <>
      <Card className="c-12" title="Test applicatif web : OWASP Top 10 (2025)" sub={DEMO ? 'Démo : aucun test n\'est exécuté' : 'Test non destructif, réservé aux domaines dont vous avez prouvé la propriété (Exposition externe)'} icon={<AppWindow size={18} className="faint" />}>
        {DEMO && <DemoNotice what="Les constats affichés sont des exemples, l'adresse saisie n'est pas contactée." />}
        <form className="col" style={{ gap: 10 }} onSubmit={launch}>
          <div className="row wrap" style={{ gap: 10 }}>
            <input className="input mono" style={{ flex: 1, minWidth: 260 }} value={url} maxLength={500} onChange={e => setUrl(e.target.value)} placeholder={domains[0] ? `https://${domains[0]}/` : 'https://www.votre-domaine.fr/'} list="verified-domains" spellCheck={false} autoCapitalize="none" />
            <datalist id="verified-domains">{domains.map(d => <option key={d} value={`https://${d}/`} />)}</datalist>
            <button className="btn primary" disabled={busy || !url.trim() || (!DEMO && (!attest || !admin))}>{busy ? <Loader2 size={15} className="spin" /> : <Play size={15} />}Lancer le test</button>
          </div>
          {!DEMO && <label className="row" style={{ alignItems: 'flex-start', gap: 10, padding: 10, borderRadius: 12, background: 'var(--warn-soft)', fontSize: 12.5, cursor: 'pointer' }}>
            <input type="checkbox" checked={attest} onChange={e => setAttest(e.target.checked)} style={{ marginTop: 2 }} />
            <span><Scale size={13} style={{ verticalAlign: -2 }} /> J'atteste être autorisé à tester ce site (art. 323-1 du Code pénal). Le test envoie environ 60 requêtes en lecture, espacées, sans charge d'exploitation ; il est tracé dans le journal.</span>
          </label>}
          {!DEMO && !domains.length && <div className="faint" style={{ fontSize: 12.5 }}>Aucun domaine vérifié : prouvez d'abord la propriété d'un domaine dans <a href="#exposure">Exposition externe</a>.</div>}
          {!admin && <div className="faint" style={{ fontSize: 12.5 }}>Lancement réservé aux administrateurs.</div>}
          {err && <div className="field-err">{err}</div>}
        </form>
        {runs.length > 0 && <div className="chips" style={{ marginTop: 12 }}>{runs.slice(0, 8).map(r => <button key={r.id} className={`chip ${cur?.id === r.id ? 'on' : ''}`} onClick={() => setShown(r.id)}>{r.status === 'running' ? <Loader2 size={12} className="spin" /> : r.status === 'failed' ? <XCircle size={12} /> : <CheckCircle2 size={12} />}{new URL(r.url).hostname} · {new Date(r.at).toLocaleDateString('fr-FR')}</button>)}</div>}
      </Card>
      {cur && <RunView r={cur} />}
    </>
  );
}

function RunView({ r }: { r: Run }) {
  if (r.status === 'running') return <Card className="c-12"><div className="row" style={{ gap: 8 }}><Loader2 size={16} className="spin" />Test en cours sur {r.url}…</div></Card>;
  if (r.status === 'failed' || !r.result) return <Card className="c-12"><div className="row" style={{ gap: 8, color: 'var(--crit-ink)' }}><XCircle size={16} />Échec du test : {r.error ?? 'erreur'}</div></Card>;
  const x = r.result;
  const cats = Object.keys(OWASP_2025);
  return (
    <>
      <Card className="c-4" title="Résultat" sub={`${new Date(x.at).toLocaleString('fr-FR')} · ${x.requests} requête(s)`}>
        <div className="row" style={{ gap: 16 }}>
          <Ring value={x.score} size={96} stroke={9} color={scoreColor(x.score)}><b style={{ fontSize: 24 }}>{x.score}</b></Ring>
          <div style={{ minWidth: 0, fontSize: 12.5 }}><div className="mono" style={{ fontWeight: 600, wordBreak: 'break-all' }}>{x.finalUrl}</div>{x.server && <div className="faint">Serveur : {x.server}</div>}<div style={{ marginTop: 6 }}><b>{x.findings.length}</b> constat(s)</div></div>
        </div>
        <div className="sep" />
        {cats.map(k => { const cs = x.checks.filter(c => c.owasp === k); const bad = x.findings.filter(f => f.owasp === k); const ok = cs.length ? cs.every(c => c.ok !== false) && !bad.length : null; return (
          <div key={k} className="check-row">{ok === null ? <MinusCircle size={14} className="faint" /> : ok ? <CheckCircle2 size={14} color="var(--good)" /> : <XCircle size={14} color="var(--crit)" />}<span className="owasp-tag">{k}</span><span style={{ flex: 1 }}>{OWASP_2025[k]}</span>{ok === null && <span className="faint" style={{ fontSize: 11 }}>{k === 'A06' ? 'revue de conception' : 'non testé'}</span>}</div>); })}
      </Card>
      <div className="c-8 col" style={{ gap: 12 }}>
        {x.findings.map((f, i) => (
          <Card key={i}>
            <div className="row" style={{ marginBottom: 8, gap: 8 }}><SevBadge sev={f.sev} /><b>{f.title}</b><span className="owasp-tag" style={{ marginLeft: 'auto' }} title={OWASP_2025[f.owasp]}>{f.owasp}:2025</span></div>
            <div className="muted" style={{ fontSize: 13 }}>{f.detail}</div>
            {f.evidence && <div className="mono faint" style={{ fontSize: 11.5, marginTop: 6, wordBreak: 'break-all' }}>Preuve : {f.evidence}</div>}
            <div className="code" style={{ marginTop: 10 }}><span className="add">+ {f.fix}</span></div>
          </Card>))}
        {!x.findings.length && <Card><div className="row" style={{ gap: 8 }}><ShieldAlert size={16} color="var(--good)" />Aucun constat sur les points testés automatiquement. Un test manuel (logique métier, A06) reste recommandé.</div></Card>}
      </div>
    </>
  );
}
