// Recherche dans tout l'historique des événements (espace réel) : la requête est exécutée par le serveur
// (index plein texte FTS5, filtres par champ, pagination), jamais filtrée dans le navigateur.
import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { Search as SearchIcon, Download, ChevronDown, ChevronRight, Lightbulb, Pause, Play, Copy, X, HelpCircle } from 'lucide-react';
import { Card, StackedBars, Help } from '../components/ui';
import { toast } from '../components/toast';
import { Level } from '../components/level';
import { api, errorText } from '../data/api';
import { record, download } from '../activity/journal';
import { explainOf } from '../data/explain';
import { PAGE_HELP } from '../data/help';

interface Ev { id: number; at: number; host: string; source: string; level: string; msg: string; fields: Record<string, string>; rule: string; rlevel: number; mitre?: string; rules: string[] }
interface Res { items: Ev[]; next: number | null; terms: string[]; histogram?: { t: number; n: number }[]; total?: number }

const PERIODS = [
  { id: '1h', label: '1 heure', ms: 3_600_000 }, { id: '24h', label: '24 heures', ms: 86_400_000 },
  { id: '7d', label: '7 jours', ms: 7 * 86_400_000 }, { id: '30d', label: '30 jours', ms: 30 * 86_400_000 }, { id: 'all', label: 'Tout l\'historique', ms: 0 },
] as const;
const EXAMPLES = [
  { q: 'level>=10', l: 'Alertes (niveau ≥ 10)' },
  { q: 'rule:SX-COR-*', l: 'Corrélations' },
  { q: 'event.code:4625', l: 'Échecs Windows' },
  { q: 'source:sshd "Failed password"', l: 'Échecs SSH' },
  { q: 'mitre:T1490', l: 'Rançongiciel (T1490)' },
];
const fmt = (ms: number) => new Date(ms).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const quote = (v: string) => (/[\s"]/.test(v) ? `"${v.replace(/"/g, '\\"')}"` : v);

export default function RealSearch({ initial = '' }: { initial?: string }) {
  const [q, setQ] = useState(initial);
  const [period, setPeriod] = useState<(typeof PERIODS)[number]['id']>('24h');
  const [res, setRes] = useState<Res | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const [live, setLive] = useState(true);
  const [top, setTop] = useState<{ source: { key: string; n: number }[]; host: { key: string; n: number }[] }>({ source: [], host: [] });
  const asked = useRef('');

  const run = useCallback(async (query: string, opts: { more?: number; quiet?: boolean } = {}) => {
    const p = PERIODS.find(x => x.id === period)!;
    const params = new URLSearchParams({ q: query, limit: '200' });
    if (p.ms) params.set('from', String(Date.now() - p.ms));
    if (opts.more) params.set('before', String(opts.more)); else params.set('histogram', '1');
    if (!opts.quiet) setBusy(true);
    try {
      const r = await api<Res>(`/api/events?${params}`);
      setErr('');
      setRes(prev => (opts.more && prev ? { ...prev, items: [...prev.items, ...r.items], next: r.next } : r));
      if (!opts.more && !opts.quiet && query !== asked.current) {
        asked.current = query;
        if (query) record({ category: 'hunting', action: 'Recherche dans les événements', changes: [`Requête : ${query}`, `Période : ${p.label}`] });
      }
    } catch (e) { setErr(errorText(e)); if (!opts.more) setRes(null); }
    finally { if (!opts.quiet) setBusy(false); }
  }, [period]);

  // Nouvelle période : la requête en cours est relancée.
  useEffect(() => { const t = setTimeout(() => void run(asked.current || q), 0); return () => clearTimeout(t); }, [period]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const hours = PERIODS.find(x => x.id === period)!.ms / 3_600_000 || 24 * 400;
    void Promise.all([api<{ key: string; n: number }[]>(`/api/events/top?dim=source&hours=${hours}`), api<{ key: string; n: number }[]>(`/api/events/top?dim=host&hours=${hours}`)])
      .then(([source, host]) => setTop({ source: source.slice(0, 8), host: host.slice(0, 8) })).catch(() => undefined);
  }, [period]);
  // Flux direct : la première page est rafraîchie toutes les 10 s tant que l'onglet est visible.
  useEffect(() => {
    if (!live) return;
    const t = setInterval(() => { if (!document.hidden) void run(asked.current, { quiet: true }); }, 10_000);
    return () => clearInterval(t);
  }, [live, run]);

  const add = (k: string, v: string, neg = false) => { const nq = `${q.trim()} ${neg ? '-' : ''}${k}:${quote(v)}`.trim(); setQ(nq); void run(nq); };
  const submit = () => { asked.current = ''; void run(q.trim()); };
  const items = res?.items ?? [];
  const hist = res?.histogram ?? [];

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Recherche<Help text={PAGE_HELP.logs} label="Recherche" /></h1><p className="page-sub">Tout l'historique des événements, indexé et interrogé côté serveur</p></div>
        <div className="page-actions">
          <button className="btn" onClick={() => setLive(v => !v)}>{live ? <Pause size={15} /> : <Play size={15} />}{live ? 'Pause' : 'Flux direct'}</button>
          <button className="btn" disabled={!items.length} onClick={() => { exportCsv(items); record({ category: 'export', action: `Export CSV de la recherche (${items.length} lignes)`, changes: q ? [`Requête : ${q}`] : undefined }); toast(`Export CSV généré (${items.length} lignes)`); }}><Download size={15} />Exporter</button>
          <button className="btn" title="Jusqu'à 10 000 événements de la recherche, au format Elastic Common Schema (NDJSON) : Elasticsearch, OpenSearch, Splunk, Sentinel…" onClick={() => {
            const p = PERIODS.find(x => x.id === period)!;
            const params = new URLSearchParams({ q: asked.current || q });
            if (p.ms) params.set('from', String(Date.now() - p.ms));
            const a = document.createElement('a'); a.href = `/api/events/export?${params}`; a.rel = 'noopener'; document.body.appendChild(a); a.click(); a.remove();
            toast('Export ECS lancé · action tracée', 'info');
          }}><Download size={15} />ECS</button>
        </div>
      </div>

      <Card style={{ marginBottom: 16 }}>
        <form className="row wrap" style={{ gap: 12, marginBottom: 12 }} onSubmit={e => { e.preventDefault(); submit(); }}>
          <div className="search" style={{ maxWidth: 'none', flex: 2, minWidth: 280 }}>
            <SearchIcon size={16} />
            <input value={q} onChange={e => setQ(e.target.value)} placeholder='host:srv-ad01 level>=10 source.ip:203.0.113.5 "mot de passe"' className="mono" aria-label="Requête" />
            {q && <X size={14} style={{ cursor: 'pointer' }} onClick={() => { setQ(''); void run(''); }} />}
          </div>
          <select className="select" style={{ width: 180 }} value={period} onChange={e => setPeriod(e.target.value as typeof period)} aria-label="Période">
            {PERIODS.map(p => <option key={p.id} value={p.id}>{p.label}</option>)}
          </select>
          <button className="btn primary" type="submit" disabled={busy}>{busy ? 'Recherche…' : 'Rechercher'}</button>
        </form>
        <div className="row wrap" style={{ gap: 8 }}>
          <HelpCircle size={15} className="faint" />
          {EXAMPLES.map(x => <button key={x.q} className="chip" onClick={() => { setQ(x.q); void run(x.q); }}>{x.l}</button>)}
          <span className="faint" style={{ fontSize: 12, marginLeft: 'auto' }} title="Champs : host, source, rule, level, mitre et tout champ d'événement (src_ip, user, event_id…). Alias ECS acceptés : source.ip, user.name, event.code, host.name. Préfixe : valeur*. Exclusion : -champ:valeur.">
            Syntaxe : <span className="mono">champ:valeur</span> · <span className="mono">level&gt;=10</span> · <span className="mono">-champ:valeur</span> · <span className="mono">valeur*</span>
          </span>
        </div>
        {(top.source.length > 0 || top.host.length > 0) && <div className="row wrap" style={{ gap: 6, marginTop: 10 }}>
          <span className="faint" style={{ fontSize: 12 }}>Volume :</span>
          {top.host.map(t => <button key={'h' + t.key} className="chip" onClick={() => add('host', t.key)}><span className="faint">host</span>{t.key} <span style={{ opacity: .6 }}>{t.n}</span></button>)}
          {top.source.map(t => <button key={'s' + t.key} className="chip" onClick={() => add('source', t.key)}><span className="faint">source</span>{t.key} <span style={{ opacity: .6 }}>{t.n}</span></button>)}
        </div>}
        {err && <div role="alert" style={{ marginTop: 12, padding: '10px 12px', borderRadius: 10, fontSize: 13, color: 'var(--crit-ink)', background: 'color-mix(in srgb, var(--crit) 12%, transparent)' }}>{err}</div>}
        {hist.length > 0 && <>
          <div className="sep" />
          <div className="row" style={{ justifyContent: 'space-between', marginBottom: 6 }}>
            <b style={{ fontSize: 13 }}>{(res?.total ?? 0).toLocaleString('fr-FR')} événement(s)</b>
            {live && <span className="live-tag">Flux en direct</span>}
          </div>
          {hist.length > 1 && <StackedBars height={110} labels={hist.map(h => fmt(h.t).slice(0, -3))} data={hist.map(h => ({ n: h.n }))} keys={[{ key: 'n', name: 'Événements', color: 'var(--s1)' }]} />}
        </>}
      </Card>

      <Card className="flush">
        <div className="table-wrap"><table className="table">
          <thead><tr><th style={{ width: 28 }} /><th>Horodatage</th><th>Machine</th><th>Source</th><th>Description</th><th>Niv.</th><th>Règle</th><th>MITRE</th></tr></thead>
          <tbody>
            {items.map(r => (
              <Fragment key={r.id}>
                <tr className="clickable" onClick={() => setOpen(open === r.id ? null : r.id)}>
                  <td className="faint">{open === r.id ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</td>
                  <td className="mono faint" style={{ whiteSpace: 'nowrap' }}>{fmt(r.at)}</td>
                  <td style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>{r.host}</td>
                  <td className="mono" style={{ fontSize: 11.5 }}>{r.source}</td>
                  <td style={{ maxWidth: 520 }}>{r.msg}</td>
                  <td><Level l={r.rlevel} /></td>
                  <td className="mono faint">{r.rule}{r.rules.length > 0 && <span title={r.rules.join(', ')}> +{r.rules.length}</span>}</td>
                  <td>{r.mitre ? <span className="mitre">{r.mitre}</span> : <span className="faint">—</span>}</td>
                </tr>
                {open === r.id && <tr><td colSpan={8} style={{ background: 'var(--card-2)', padding: '16px 20px 18px 52px' }}><Detail e={r} onFilter={add} /></td></tr>}
              </Fragment>
            ))}
          </tbody>
        </table></div>
        {!items.length && !busy && <div className="empty">{q ? 'Aucun événement ne correspond à cette recherche sur la période.' : 'Aucun événement reçu sur la période. Déployez un agent ou déclarez une source syslog.'}</div>}
        {res?.next && <div style={{ padding: 14, textAlign: 'center' }}><button className="btn" disabled={busy} onClick={() => void run(asked.current, { more: res.next! })}>Charger 200 événements de plus</button></div>}
      </Card>
    </>
  );
}

function Detail({ e, onFilter }: { e: Ev; onFilter: (k: string, v: string, neg?: boolean) => void }) {
  const x = explainOf(e.rule, e.source);
  return (
    <>
      <div className="row wrap" style={{ gap: 8, marginBottom: 12 }}>
        {Object.entries(e.fields).map(([k, v]) => (
          <span key={k} className="chip" style={{ cursor: 'default' }}>
            <span className="faint">{k}</span><b className="mono" style={{ color: 'var(--text)' }}>{v}</b>
            <button className="icon-btn" title="Filtrer sur cette valeur" onClick={() => onFilter(k, v)}>+</button>
            <button className="icon-btn" title="Exclure cette valeur" onClick={() => onFilter(k, v, true)}>−</button>
          </span>
        ))}
        {e.rules.length > 0 && <span className="faint" style={{ fontSize: 12 }}>Autres règles déclenchées : {e.rules.join(', ')}</span>}
      </div>
      {x && 'text' in x && <Clear><b>En clair : </b>{x.text}</Clear>}
      {x && 'what' in x && <Clear>
        <div><b>Ce qui s'est passé : </b>{x.what}</div>
        <div><b>Pour vous : </b>{x.impact}</div>
        <div><b>Quoi faire : </b>{x.todo}</div>
        {x.command && <div className="row" style={{ gap: 8, marginTop: 4 }}><code className="mono" style={{ fontSize: 12, flex: 1, overflowX: 'auto' }}>{x.command}</code>
          <button className="btn sm" onClick={() => { void navigator.clipboard.writeText(x.command!); toast('Commande copiée'); }}><Copy size={13} />Copier</button></div>}
        <div><b>Comment vérifier : </b>{x.verify}</div>
      </Clear>}
    </>
  );
}
const Clear = ({ children }: { children: React.ReactNode }) => (
  <div className="row" style={{ alignItems: 'flex-start', gap: 10, padding: 12, borderRadius: 12, background: 'var(--accent-soft)' }}>
    <Lightbulb size={17} color="var(--accent)" style={{ flex: 'none', marginTop: 1 }} />
    <div style={{ fontSize: 13, display: 'grid', gap: 4 }}>{children}</div>
  </div>
);

function exportCsv(list: Ev[]) {
  const cell = (v: string) => { const s = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v; return `"${s.replace(/"/g, '""')}"`; };
  const lines = list.map(r => [new Date(r.at).toISOString(), r.host, r.source, String(r.rlevel), r.rule, r.mitre ?? '', r.msg, Object.entries(r.fields).map(([k, v]) => `${k}=${v}`).join(' ')].map(cell).join(';'));
  download(`sygnx-recherche-${new Date().toISOString().slice(0, 10)}.csv`, ['horodatage;machine;source;niveau;regle;mitre;message;champs', ...lines].join('\r\n'));
}
