// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useState } from 'react';
import { Plus, X, Hash, LineChart as LineIcon, BarChart3, ListOrdered, Gauge, PieChart, Search, Share2, Pencil } from 'lucide-react';
import { Card, Modal, LineChart, StackedBars, Ring, Donut, Segmented, AnimatedNumber, IconTile, Help } from '../components/ui';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { events24h, logs, alertLevels24h, DEMO, type LogLine } from '../data/mock';
import { useRemote } from '../data/remote';
import { useLive, fleetSeries, fleetAverage } from '../live';
import { PAGE_HELP } from '../data/help';

type WType = 'counter' | 'line' | 'bars' | 'top' | 'gauge' | 'donut';
interface Widget { id: number; type: WType; title: string; query: string; span: 3 | 4 | 6 | 8 | 12; }
const TYPES: { t: WType; label: string; Icon: typeof Hash; desc: string }[] = [
  { t: 'counter', label: 'Compteur', Icon: Hash, desc: 'Une valeur clé (nombre de logs, d\'alertes…)' },
  { t: 'line', label: 'Courbe', Icon: LineIcon, desc: 'Évolution dans le temps' },
  { t: 'bars', label: 'Histogramme', Icon: BarChart3, desc: 'Volumes par intervalle' },
  { t: 'top', label: 'Top N', Icon: ListOrdered, desc: 'Classement (IP, utilisateurs, hôtes)' },
  { t: 'gauge', label: 'Jauge', Icon: Gauge, desc: 'Pourcentage par rapport à un seuil' },
  { t: 'donut', label: 'Répartition', Icon: PieChart, desc: 'Part de chaque catégorie' },
];
const boards: Record<string, Widget[]> = {
  'SOC — Temps réel': [
    { id: 1, type: 'counter', title: 'Échecs SSH (1 h)', query: 'source:sshd AND level:warning', span: 3 },
    { id: 2, type: 'counter', title: 'Requêtes bloquées WAF', query: 'source:modsecurity', span: 3 },
    { id: 3, type: 'gauge', title: 'CPU moyen du parc', query: 'metric:cpu', span: 3 },
    { id: 4, type: 'donut', title: 'Alertes par gravité', query: 'type:alert', span: 3 },
    { id: 5, type: 'line', title: 'Événements / seconde', query: '*', span: 8 },
    { id: 6, type: 'top', title: 'Top IP sources bloquées', query: 'action:blocked | top src_ip', span: 4 },
    { id: 7, type: 'bars', title: 'Volume de logs — 24 h', query: '*', span: 12 },
  ],
  'Active Directory': [
    { id: 11, type: 'counter', title: 'Comptes verrouillés', query: 'event_id:4740', span: 4 },
    { id: 12, type: 'counter', title: 'Ajouts groupes privilégiés', query: 'event_id:4728', span: 4 },
    { id: 13, type: 'gauge', title: 'Comptes avec MFA', query: 'mfa:true', span: 4 },
    { id: 14, type: 'top', title: 'Utilisateurs les plus actifs', query: 'top user', span: 12 },
  ],
};

export default function Dashboards() {
  const [all, setAll] = useState(boards);
  const [cur, setCur] = useState(Object.keys(boards)[0]);
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState<{ type: WType; title: string; query: string; span: Widget['span'] }>({ type: 'counter', title: '', query: '', span: 4 });
  const widgets = all[cur];

  const add = () => {
    setAll(a => ({ ...a, [cur]: [...a[cur], { ...draft, id: Date.now(), title: draft.title || TYPES.find(t => t.t === draft.type)!.label }] }));
    setAdding(false); setDraft({ type: 'counter', title: '', query: '', span: 4 }); record({ category: 'dashboard', action: `Ajout du widget « ${draft.title || TYPES.find(t => t.t === draft.type)!.label} »`, target: cur, changes: draft.query ? [`Requête : ${draft.query}`] : undefined }); toast('Widget ajouté au tableau de bord');
  };
  const remove = (id: number) => setAll(a => ({ ...a, [cur]: a[cur].filter(w => w.id !== id) }));

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Tableaux de bord<Help text={PAGE_HELP.dashboards} label="Tableaux de bord" /></h1><p className="page-sub">Composez vos vues avec des widgets, des requêtes et des filtres</p></div>
        <div className="page-actions">
          <button className="btn" onClick={() => { record({ category: 'dashboard', action: `Partage du tableau de bord « ${cur} »`, result: 'info' }); toast('Lien de partage copié', 'info'); }}><Share2 size={15} />Partager</button>
          <button className="btn" onClick={() => { const n = `Nouveau tableau ${Object.keys(all).length + 1}`; setAll(a => ({ ...a, [n]: [] })); setCur(n); }}><Pencil size={15} />Nouveau tableau</button>
          <button className="btn primary" onClick={() => setAdding(true)}><Plus size={16} />Ajouter un widget</button>
        </div>
      </div>
      <div className="row wrap" style={{ gap: 12, marginBottom: 16 }}>
        <div className="chips">{Object.keys(all).map(b => <button key={b} className={`chip ${b === cur ? 'on' : ''}`} onClick={() => setCur(b)}>{b}</button>)}</div>
        <div className="search" style={{ marginLeft: 'auto', maxWidth: 340 }}><Search size={15} /><input placeholder="Filtre global : host:web-front-*" /></div>
      </div>

      <div className="grid g-12">
        {widgets.map(w => (
          <Card key={w.id} className={`c-${w.span}`} title={w.title} sub={<span className="mono" style={{ fontSize: 11.5 }}>{w.query}</span>}
            right={<button className="icon-btn" style={{ width: 28, height: 28 }} onClick={() => remove(w.id)} aria-label="Retirer"><X size={14} /></button>}>
            <WidgetBody w={w} />
          </Card>
        ))}
        {!widgets.length && <Card className="c-12"><div className="empty"><LineIcon size={28} /><p>Ce tableau est vide. Ajoutez votre premier widget.</p><button className="btn primary" onClick={() => setAdding(true)}><Plus size={16} />Ajouter un widget</button></div></Card>}
      </div>

      {adding && (
        <Modal title="Nouveau widget" onClose={() => setAdding(false)} wide footer={<><button className="btn" onClick={() => setAdding(false)}>Annuler</button><button className="btn primary" onClick={add}>Ajouter</button></>}>
          <div className="grid" style={{ gridTemplateColumns: 'repeat(3,1fr)', gap: 10, marginBottom: 18 }}>
            {TYPES.map(t => (
              <button key={t.t} className="card" onClick={() => setDraft(d => ({ ...d, type: t.t }))} style={{ textAlign: 'left', padding: 14, borderColor: draft.type === t.t ? 'var(--accent)' : undefined, boxShadow: draft.type === t.t ? '0 0 0 3px var(--accent-soft)' : undefined }}>
                <IconTile><t.Icon size={17} /></IconTile><div style={{ fontWeight: 600, marginTop: 8 }}>{t.label}</div><div className="faint" style={{ fontSize: 12 }}>{t.desc}</div>
              </button>
            ))}
          </div>
          <div className="field"><label>Titre</label><input className="input" value={draft.title} onChange={e => setDraft(d => ({ ...d, title: e.target.value }))} placeholder="ex : Connexions RDP échouées" /></div>
          <div className="field"><label>Requête</label><input className="input mono" value={draft.query} onChange={e => setDraft(d => ({ ...d, query: e.target.value }))} placeholder="source:windows-security AND event_id:4625" /></div>
          <div className="field"><label>Largeur</label><Segmented value={String(draft.span)} onChange={v => setDraft(d => ({ ...d, span: Number(v) as Widget['span'] }))} options={[{ v: '3', l: '1/4' }, { v: '4', l: '1/3' }, { v: '6', l: '1/2' }, { v: '8', l: '2/3' }, { v: '12', l: 'Pleine' }]} /></div>
        </Modal>
      )}
    </>
  );
}

/**
 * Mini-langage de requête évalué sur les événements reçus des agents (espace réel) :
 *   champ:valeur (joker *), termes reliés par AND, texte libre, « * » pour tout ; « | top champ » ou « top champ » pour un classement.
 * Champs : source, level, host, msg, ou n'importe quel champ de l'événement (src_ip, user, event_id…).
 */
function parseQuery(q: string) {
  const [filter, pipe] = q.split('|');
  const topField = /top\s+([\w.-]+)/i.exec(pipe ?? filter)?.[1];
  const terms = filter.replace(/top\s+[\w.-]+/i, '').split(/\s+AND\s+/i).map(t => t.trim()).filter(t => t && t !== '*');
  return { terms, topField };
}
const glob = (pat: string, v: string) => new RegExp('^' + pat.toLowerCase().replace(/[.+?^${}()[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$').test(v.toLowerCase());
function matches(l: LogLine, terms: string[]) {
  return terms.every(t => {
    const i = t.indexOf(':');
    if (i < 1) return `${l.msg} ${l.host} ${l.source}`.toLowerCase().includes(t.toLowerCase());
    const k = t.slice(0, i), v = t.slice(i + 1).replace(/^"|"$/g, '');
    if (k === 'metric' || k === 'type' || k === 'mfa') return true;
    const val = k === 'source' ? l.source : k === 'level' ? l.level : k === 'host' ? l.host : k === 'msg' ? l.msg : l.fields[k];
    return val !== undefined && glob(v, String(val));
  });
}

function WidgetBody({ w }: { w: Widget }) {
  const live = useLive();
  useRemote();
  if (!DEMO) return <RealWidget w={w} />;
  const seed = (w.id * 7919) % 1000;
  switch (w.type) {
    case 'counter': return <div><div className="kpi-value"><AnimatedNumber value={seed + (live.tick % 5) * (w.id % 3)} /></div><div className="delta down" style={{ marginTop: 8 }}>+{(seed % 30) + 4} % vs période précédente</div></div>;
    case 'gauge': { const v = w.query.includes('cpu') ? fleetAverage(live).cpu : 78; return <div style={{ display: 'grid', placeItems: 'center' }}><Ring value={v} size={110}><b style={{ fontSize: 22 }}><AnimatedNumber value={v} />%</b></Ring></div>; }
    case 'donut': return <div className="row" style={{ gap: 16 }}><Donut size={110} stroke={14} parts={[{ label: 'Critique', value: 12, color: 'var(--crit)' }, { label: 'Élevée', value: 31, color: 'var(--serious)' }, { label: 'Moyenne', value: 54, color: 'var(--warn)' }, { label: 'Faible', value: 88, color: 'var(--s1)' }]} center={<b style={{ fontSize: 20 }}>185</b>} />
      <div className="col" style={{ gap: 6, fontSize: 12.5 }}>{[['Critique', 12, 'var(--crit)'], ['Élevée', 31, 'var(--serious)'], ['Moyenne', 54, 'var(--warn)'], ['Faible', 88, 'var(--s1)']].map(([l, v, c]) => <div className="row" key={l} style={{ gap: 6 }}><i style={{ width: 8, height: 8, borderRadius: 2, background: c as string }} />{l}<b style={{ marginLeft: 'auto' }}>{v}</b></div>)}</div></div>;
    case 'line': return <LineChart height={200} labels={Array.from({ length: 60 }, (_, i) => `-${60 - i} s`)} series={[{ name: 'Événements/s', data: live.events, color: 'var(--s7)' }, { name: 'Réseau (Mb/s)', data: fleetSeries(live, 'netIn').map(v => v / 2), color: 'var(--s1)' }]} />;
    case 'bars': return <StackedBars height={180} labels={events24h.map(e => `${e.h}h`)} data={events24h} keys={[{ key: 'info', name: 'Info', color: 'var(--s1)' }, { key: 'warning', name: 'Avertissement', color: 'var(--warn)' }, { key: 'critical', name: 'Critique', color: 'var(--crit)' }]} />;
    case 'top': {
      const items = w.query.includes('user') ? [['t.lefevre', 412], ['c.rousseau', 288], ['svc_backup', 201], ['n.garnier', 97], ['l.moreau', 64]] : [['185.220.101.44', 1240], ['45.155.205.12', 312], ['91.92.248.7', 188], ['103.75.190.11', 96], ['193.32.162.9', 41]];
      const max = items[0][1] as number;
      return <div className="col" style={{ gap: 10 }}>{items.map(([k, v], i) => (
        <div key={k as string}><div className="row" style={{ fontSize: 12.5, marginBottom: 4 }}><span className="faint num" style={{ width: 14 }}>{i + 1}</span><span className="mono">{k}</span><b className="num" style={{ marginLeft: 'auto' }}>{(v as number).toLocaleString('fr-FR')}</b></div>
          <div className="meter"><span style={{ width: `${(v as number) / max * 100}%`, background: 'var(--s1)' }} /></div></div>))}</div>;
    }
  }
}

/** Espace réel : chaque widget est calculé à partir des événements réellement reçus (aucune valeur inventée). */
function RealWidget({ w }: { w: Widget }) {
  const live = useLive();
  const { terms, topField } = parseQuery(w.query);
  const hit = logs.filter(l => matches(l, terms));
  const empty = <div className="faint" style={{ fontSize: 12.5, padding: '10px 0' }}>Aucun événement ne correspond encore à cette requête. Les données arrivent avec les agents.</div>;
  switch (w.type) {
    case 'counter': return <div><div className="kpi-value"><AnimatedNumber value={hit.length} /></div><div className="faint" style={{ marginTop: 8, fontSize: 12 }}>sur les {logs.length} derniers événements reçus</div></div>;
    case 'gauge': { const v = w.query.includes('cpu') ? fleetAverage(live).cpu : w.query.includes('mfa') ? 100 : logs.length ? Math.round(hit.length / logs.length * 100) : 0;
      return <div style={{ display: 'grid', placeItems: 'center' }}><Ring value={v} size={110}><b style={{ fontSize: 22 }}><AnimatedNumber value={v} />%</b></Ring>{w.query.includes('mfa') && <div className="faint" style={{ fontSize: 11.5, marginTop: 6 }}>MFA (TOTP) obligatoire pour tous les comptes Sygnx</div>}</div>; }
    case 'donut': { const a = alertLevels24h; const parts = [{ label: 'Critique', value: a.critical, color: 'var(--crit)' }, { label: 'Élevée', value: a.high, color: 'var(--serious)' }, { label: 'Moyenne', value: a.medium, color: 'var(--warn)' }, { label: 'Faible', value: a.low, color: 'var(--s1)' }];
      const total = parts.reduce((x, p) => x + p.value, 0);
      if (!total) return empty;
      return <div className="row" style={{ gap: 16 }}><Donut size={110} stroke={14} parts={parts} center={<b style={{ fontSize: 20 }}>{total}</b>} />
        <div className="col" style={{ gap: 6, fontSize: 12.5 }}>{parts.map(p => <div className="row" key={p.label} style={{ gap: 6 }}><i style={{ width: 8, height: 8, borderRadius: 2, background: p.color }} />{p.label}<b style={{ marginLeft: 'auto' }}>{p.value}</b></div>)}</div></div>; }
    case 'line': return <LineChart height={200} labels={Array.from({ length: 60 }, (_, i) => `-${60 - i}`)} series={[{ name: 'Événements/s', data: live.events, color: 'var(--s7)' }, { name: 'Réseau (Mb/s)', data: fleetSeries(live, 'netIn'), color: 'var(--s1)' }]} />;
    case 'bars': return <StackedBars height={180} labels={events24h.map(e => `${e.h}h`)} data={events24h} keys={[{ key: 'info', name: 'Info', color: 'var(--s1)' }, { key: 'warning', name: 'Avertissement', color: 'var(--warn)' }, { key: 'critical', name: 'Critique', color: 'var(--crit)' }]} />;
    case 'top': {
      const field = topField ?? (w.query.includes('user') ? 'user' : 'src_ip');
      const count = new Map<string, number>();
      for (const l of hit) { const v = field === 'host' ? l.host : field === 'source' ? l.source : l.fields[field]; if (v) count.set(v, (count.get(v) ?? 0) + 1); }
      const items = [...count].sort((a, b) => b[1] - a[1]).slice(0, 5);
      if (!items.length) return empty;
      const max = items[0][1];
      return <div className="col" style={{ gap: 10 }}>{items.map(([k, v], i) => (
        <div key={k}><div className="row" style={{ fontSize: 12.5, marginBottom: 4 }}><span className="faint num" style={{ width: 14 }}>{i + 1}</span><span className="mono">{k}</span><b className="num" style={{ marginLeft: 'auto' }}>{v.toLocaleString('fr-FR')}</b></div>
          <div className="meter"><span style={{ width: `${v / max * 100}%`, background: 'var(--s1)' }} /></div></div>))}</div>;
    }
  }
}
