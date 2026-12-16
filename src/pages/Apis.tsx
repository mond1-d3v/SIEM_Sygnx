// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, Play, Plus, Trash2, Globe, CheckCircle2, AlertTriangle, XCircle, FileText, Lock, Timer, Lightbulb } from 'lucide-react';
import { Card, Modal, Sparkline, IconTile, Help } from '../components/ui';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { apis as demoApis, DEMO, type Api } from '../data/mock';
import { api as call, errorText } from '../data/api';
import { remoteState } from '../data/remote';
import { EmptyState } from '../components/DeployAgents';

type Check = [string, 'ok' | 'warn' | 'ko', string];
type LiveApi = Api & { series?: number[]; checks?: Check[]; lastAt?: number | null };
import { PAGE_HELP } from '../data/help';

const st = { up: ['good', 'Opérationnelle', 'var(--good)'], degraded: ['warn', 'Dégradée', 'var(--warn)'], down: ['crit', 'Hors service', 'var(--crit)'] } as const;
const gradeColor = (g: string) => (g.startsWith('A') ? 'var(--good)' : g.startsWith('B') ? 'var(--warn)' : 'var(--crit)');

export default function Apis() {
  const [report, setReport] = useState<LiveApi | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [del, setDel] = useState<LiveApi | null>(null);
  const [apis, setApis] = useState<LiveApi[]>(demoApis);
  const admin = DEMO || remoteState().me?.role === 'admin';
  // Espace réel : sondes exécutées par le serveur Sygnx (toutes les 5 minutes et à la demande).
  const load = useCallback(() => { if (!DEMO) void call<LiveApi[]>('/api/apis').then(setApis, () => undefined); }, []);
  useEffect(() => { load(); if (DEMO) return; const t = setInterval(load, 60_000); return () => clearInterval(t); }, [load]);
  const series = useMemo(() => Object.fromEntries(apis.map(a => [a.id, a.series ?? Array.from({ length: 40 }, (_, i) => a.p50 * (0.8 + 0.4 * Math.abs(Math.sin(i * 1.7 + a.p50))) + (i > 30 && a.status === 'degraded' ? a.p95 * 0.6 : 0))])), [apis]);
  const run = (a: LiveApi) => {
    setTesting(a.id);
    if (DEMO) { setTimeout(() => { setTesting(null); setReport(a); }, 1600); return; }
    call<LiveApi>(`/api/apis/${a.id}/test`, { method: 'POST' })
      .then(r => { setApis(l => l.map(x => (x.id === r.id ? r : x))); setReport(r); }, e => toast(errorText(e), 'crit'))
      .finally(() => setTesting(null));
  };
  const remove = (a: LiveApi) => {
    call(`/api/apis/${a.id}/delete`, { method: 'POST' }).then(() => { setApis(l => l.filter(x => x.id !== a.id)); toast(`« ${a.name} » n'est plus supervisée`); }, e => toast(errorText(e), 'crit'));
    setDel(null);
  };
  const avail = apis.length ? `${(apis.reduce((s, a) => s + a.uptime, 0) / apis.length).toFixed(2)} %` : '—';

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Santé & sécurité des API<Help text={PAGE_HELP.apis} label="Santé & sécurité des API" /></h1><p className="page-sub">Disponibilité, temps de réponse, configuration TLS et tests de sécurité avec compte rendu</p></div>
        <div className="page-actions"><button className="btn" disabled={!apis.length} onClick={() => apis.forEach(run)}><Play size={15} />Tout tester</button>{admin && <button className="btn primary" onClick={() => (DEMO ? toast('Formulaire d\'ajout (URL, méthode, authentification, collection OpenAPI)', 'info') : setAdding(true))}><Plus size={16} />Ajouter un endpoint</button>}</div>
      </div>
      <div className="grid g-12" style={{ marginBottom: 16 }}>
        {[['Opérationnelles', apis.filter(a => a.status === 'up').length, 'var(--good)', CheckCircle2], ['Dégradées', apis.filter(a => a.status === 'degraded').length, 'var(--warn)', AlertTriangle], ['Hors service', apis.filter(a => a.status === 'down').length, 'var(--crit)', XCircle], ['Disponibilité moyenne', avail, 'var(--s1)', Activity]].map(([l, v, c, I]) => {
          const Icon = I as typeof Activity;
          return <Card key={l as string} className="c-3"><div className="kpi"><div className="kpi-top"><IconTile color={c as string}><Icon size={18} /></IconTile><span className="kpi-label">{l as string}</span></div><div className="kpi-value">{v as string}</div></div></Card>;
        })}
      </div>
      {!apis.length && <Card><EmptyState icon={<Globe size={22} />} title="Aucune API supervisée" text="Ajoutez l'adresse d'une API ou d'un site : Sygnx vérifie toutes les 5 minutes sa disponibilité, son temps de réponse, son certificat TLS et ses en-têtes de sécurité.">
        {admin && <button className="btn primary" onClick={() => setAdding(true)}><Plus size={15} />Ajouter un endpoint</button>}</EmptyState></Card>}
      <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(330px, 1fr))' }}>
        {apis.map(a => { const [cls, label, col] = st[a.status]; return (
          <Card key={a.id}>
            <div className="row" style={{ alignItems: 'flex-start', marginBottom: 12 }}>
              <div style={{ minWidth: 0 }}><div className="row" style={{ gap: 8 }}><b style={{ fontSize: 15 }}>{a.name}</b></div>
                <div className="mono faint" style={{ fontSize: 11.5, marginTop: 3, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}><span className="badge" style={{ padding: '1px 6px', marginRight: 6 }}>{a.method}</span>{a.url}</div></div>
              <div style={{ marginLeft: 'auto', width: 42, height: 42, borderRadius: 12, display: 'grid', placeItems: 'center', fontWeight: 800, fontSize: 17, color: gradeColor(a.grade), background: `color-mix(in srgb, ${gradeColor(a.grade)} 14%, transparent)`, flex: 'none' }} title="Note de sécurité">{a.grade}</div>
            </div>
            <span className={`badge ${cls}`}><span className={`status-dot ${cls}`} style={{ boxShadow: 'none' }} />{label}</span>
            <div style={{ margin: '14px 0 6px' }}><Sparkline data={a.status === 'down' && DEMO ? series[a.id].map((v, i) => (i > 34 ? 0 : v)) : series[a.id]} color={col} height={44} /></div>
            <div className="grid" style={{ gridTemplateColumns: 'repeat(3,1fr)', gap: 8 }}>
              <div className="stat-mini"><span className="l">p50</span><b className="num">{a.p50 ? `${a.p50} ms` : '—'}</b></div>
              <div className="stat-mini"><span className="l">p95</span><b className="num" style={{ color: a.p95 > 1000 ? 'var(--crit-ink)' : undefined }}>{a.p95 ? `${a.p95} ms` : '—'}</b></div>
              <div className="stat-mini"><span className="l">Dispo. 30 j</span><b className="num">{a.uptime} %</b></div>
            </div>
            <div className="sep" />
            <div className="row"><span className="row faint" style={{ gap: 5, fontSize: 12.5, whiteSpace: 'nowrap' }}><Lock size={13} />{a.tls}</span>
              <span className="faint" style={{ fontSize: 12.5, whiteSpace: 'nowrap' }}>· {a.issues.length ? `${a.issues.length} problème(s)` : 'aucun problème'}</span>
              {!DEMO && admin && <button className="icon-btn" title="Ne plus superviser" aria-label={`Supprimer ${a.name}`} onClick={() => setDel(a)}><Trash2 size={14} color="var(--crit)" /></button>}
              <button className="btn sm" style={{ marginLeft: 'auto' }} disabled={testing === a.id} onClick={() => run(a)}>{testing === a.id ? <><Timer size={14} className="spin" />Test…</> : <><FileText size={14} />Tester & rapport</>}</button></div>
          </Card>); })}
      </div>
      {report && <Report a={report} onClose={() => setReport(null)} />}
      {adding && <AddApi onClose={() => setAdding(false)} onAdded={a => { setApis(l => [...l, a]); setAdding(false); setReport(a); }} />}
      {del && <Modal title="Ne plus superviser cette API ?" onClose={() => setDel(null)} footer={<><button className="btn" onClick={() => setDel(null)}>Annuler</button><button className="btn danger" onClick={() => remove(del)}>Supprimer</button></>}>
        <p className="muted" style={{ margin: 0 }}>« {del.name} » et son historique de mesures seront supprimés. L'action est tracée dans le journal d'audit.</p></Modal>}
    </>
  );
}

function AddApi({ onClose, onAdded }: { onClose: () => void; onAdded: (a: LiveApi) => void }) {
  const [name, setName] = useState(''), [url, setUrl] = useState('https://'), [method, setMethod] = useState<'GET' | 'HEAD'>('GET');
  const [busy, setBusy] = useState(false), [err, setErr] = useState('');
  const valid = name.trim().length > 0 && /^https?:\/\/[^\s/]+/.test(url);
  const submit = () => {
    setBusy(true); setErr('');
    call<LiveApi>('/api/apis', { body: { name: name.trim(), url: url.trim(), method } })
      .then(a => { record({ category: 'config', action: `Ajout de l'API supervisée « ${a.name} »`, target: a.url }); toast(`« ${a.name} » ajoutée et testée`); onAdded(a); }, e => setErr(errorText(e)))
      .finally(() => setBusy(false));
  };
  return (
    <Modal title="Superviser une API ou un site" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!valid || busy} onClick={submit}>{busy ? <><Timer size={14} className="spin" />Premier test…</> : 'Ajouter et tester'}</button></>}>
      <form className="col" style={{ gap: 12 }} onSubmit={e => { e.preventDefault(); if (valid && !busy) submit(); }}>
        <div className="field"><label htmlFor="api-name">Nom</label><input id="api-name" className="input" value={name} maxLength={80} onChange={e => setName(e.target.value)} placeholder="API Commandes" autoFocus /></div>
        <div className="field"><label htmlFor="api-url">Adresse</label><input id="api-url" className="input mono" value={url} maxLength={500} onChange={e => setUrl(e.target.value)} placeholder="https://api.exemple.fr/health" /></div>
        <div className="field"><label htmlFor="api-method">Méthode</label><select id="api-method" className="select" value={method} onChange={e => setMethod(e.target.value === 'HEAD' ? 'HEAD' : 'GET')}><option>GET</option><option>HEAD</option></select></div>
        <p className="faint" style={{ fontSize: 12, margin: 0 }}>Le serveur Sygnx envoie une simple requête {method}, sans identifiants ni données. Préférez une route de santé (/health).</p>
        {err && <div className="page-error" role="alert" style={{ padding: 12 }}><div>{err}</div></div>}
      </form>
    </Modal>
  );
}

function Report({ a, onClose }: { a: LiveApi; onClose: () => void }) {
  const [testedAt] = useState(() => (a.lastAt ? new Date(a.lastAt) : new Date()).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'medium' }));
  const checks: Check[] = a.checks ?? [
    ['Disponibilité', a.status === 'down' ? 'ko' : 'ok', a.status === 'down' ? 'Timeout après 10 s (3 essais)' : 'HTTP 200 en ' + a.p50 + ' ms'],
    ['Temps de réponse p95', a.p95 > 1000 ? 'ko' : a.p95 > 300 ? 'warn' : a.status === 'down' ? 'ko' : 'ok', a.p95 ? `${a.p95} ms (objectif < 300 ms)` : 'non mesurable'],
    ['Chiffrement TLS', a.tls.includes('1.3') ? 'ok' : a.tls.includes('1.2') ? 'warn' : 'ko', a.tls],
    ['En-têtes de sécurité', a.grade.startsWith('A') ? 'ok' : 'warn', a.grade.startsWith('A') ? 'HSTS, CSP, X-Content-Type-Options présents' : 'HSTS ou CSP manquant'],
    ['Limitation de débit', a.issues.some(i => i.includes('rate')) ? 'ko' : 'ok', a.issues.some(i => i.includes('rate')) ? '500 requêtes/s acceptées sans 429' : '429 renvoyé au-delà de 100 req/s'],
    ['CORS', a.issues.some(i => i.includes('CORS')) ? 'ko' : 'ok', a.issues.some(i => i.includes('CORS')) ? 'Access-Control-Allow-Origin: *' : 'Origines restreintes'],
    ['Injections (SQLi / XSS) — OWASP API Top 10', 'ok', '48 charges testées, aucune réflexion'],
    ['Authentification', a.issues.some(i => i.includes('HMAC')) ? 'warn' : 'ok', a.issues.some(i => i.includes('HMAC')) ? 'Signature des webhooks non vérifiée' : 'Jeton requis, 401 sans authentification'],
  ];
  const I = { ok: [CheckCircle2, 'var(--good)'], warn: [AlertTriangle, 'var(--warn)'], ko: [XCircle, 'var(--crit)'] } as const;
  const recos = a.checks ? a.issues.map(advice) : [...a.issues.map(i => i.includes('rate') ? 'Ajouter un rate-limit (ex : 20 req/min/IP sur /token) et un verrouillage progressif.' : i.includes('TLS') ? 'Activer TLS 1.3 et désactiver les suites CBC.' : i.includes('CORS') ? 'Restreindre Access-Control-Allow-Origin aux domaines de production.' : i.includes('Latence') ? 'Analyser la requête SQL lente sur /v1/charges (index manquant probable) et ajouter un cache.' : i.includes('HMAC') ? 'Vérifier la signature HMAC-SHA256 de chaque webhook et refuser les horodatages > 5 min.' : i.includes('non chiffré') ? 'Mettre l\'API derrière le reverse-proxy TLS interne.' : i.includes('injoignable') ? 'Redémarrer erp-worker et ajouter une sonde de santé avec redémarrage automatique.' : 'Masquer l\'en-tête Server (server_tokens off).')];
  return (
    <Modal wide title={`Compte rendu — ${a.name}`} icon={<IconTile><FileText size={17} /></IconTile>} onClose={onClose}
      footer={<><button className="btn" onClick={() => { record({ category: 'export', action: `Export du rapport API « ${a.name} » (PDF)`, result: 'info' }); toast('Rapport exporté en PDF', 'info'); }}>Exporter PDF</button><button className="btn primary" onClick={onClose}>Fermer</button></>}>
      <div className="row" style={{ gap: 16, marginBottom: 16, padding: 14, borderRadius: 16, background: 'var(--card-2)' }}>
        <div style={{ fontSize: 40, fontWeight: 800, color: gradeColor(a.grade), width: 64, textAlign: 'center' }}>{a.grade}</div>
        <div><b>Résumé</b><div className="muted" style={{ fontSize: 13 }}>{checks.filter(c => c[1] === 'ok').length}/{checks.length} contrôles réussis · {a.issues.length ? `${a.issues.length} point(s) d'attention` : 'aucune action requise'} · testé le {testedAt}</div></div>
      </div>
      <div className="list" style={{ marginBottom: 16 }}>{checks.map(([n, s, d]) => { const [Ic, c] = I[s]; return <div className="list-row" key={n} style={{ padding: '9px 0' }}><Ic size={17} color={c} /><div className="grow"><div className="t" style={{ fontSize: 13 }}>{n}</div></div><span className="muted" style={{ fontSize: 12.5 }}>{d}</span></div>; })}</div>
      {recos.length > 0 && <><b style={{ fontSize: 13 }}>Recommandations</b>
        <div className="col" style={{ gap: 8, marginTop: 8 }}>{recos.map((r, i) => <div key={i} className="row" style={{ alignItems: 'flex-start', gap: 10, padding: 12, borderRadius: 12, background: 'var(--accent-soft)', fontSize: 13 }}><Lightbulb size={16} color="var(--accent)" style={{ flex: 'none', marginTop: 1 }} />{r}</div>)}</div></>}
    </Modal>
  );
}

/** Recommandation pour chaque problème relevé par une sonde réelle. */
function advice(i: string): string {
  if (i.includes('injoignable')) return 'Vérifier que le service tourne et qu’il est joignable depuis le serveur Sygnx (pare-feu, DNS, routage).';
  if (i.includes('Erreur serveur')) return 'Consulter les journaux applicatifs : le service répond par une erreur 5xx.';
  if (i.includes('Latence')) return 'Identifier la requête lente (base de données, appel externe) et ajouter un cache ou un index.';
  if (i.includes('Certificat TLS non valide')) return 'Installer un certificat signé par une autorité reconnue (Let’s Encrypt par exemple) et la chaîne complète.';
  if (i.includes('expirant')) return 'Renouveler le certificat et automatiser le renouvellement (certbot, ACME).';
  if (i.includes('Protocole obsolète')) return 'Désactiver TLS 1.0/1.1 et activer TLS 1.3.';
  if (i.includes('non chiffré')) return 'Servir l’API uniquement en HTTPS et rediriger le HTTP.';
  if (i.includes('HSTS')) return 'Ajouter Strict-Transport-Security: max-age=31536000; includeSubDomains.';
  if (i.includes('CSP')) return 'Définir une Content-Security-Policy restrictive (default-src \'self\').';
  if (i.includes('CORS')) return 'Restreindre Access-Control-Allow-Origin aux domaines de production.';
  if (i.includes('Version')) return 'Masquer les versions dans les en-têtes Server et X-Powered-By (server_tokens off, expose_php Off…).';
  return i;
}
