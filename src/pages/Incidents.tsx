// Incidents : alertes regroupées par machine et technique ATT&CK, avec statut, responsable, commentaires et chronologie.
// Espace réel : tout vient du serveur (incidents.ts) et chaque changement est tracé dans le journal d'audit.
// Démo : quelques incidents d'exemple, modifiés en mémoire seulement (aucune requête).
import { useCallback, useEffect, useState } from 'react';
import { Siren, Download, MessageSquare, UserRound, CircleDot, CheckCircle2, Ban, Loader2, Lightbulb, Copy } from 'lucide-react';
import { Card, Drawer, Segmented, Help } from '../components/ui';
import { Level } from '../components/level';
import { toast } from '../components/toast';
import { api, errorText } from '../data/api';
import { record, download } from '../activity/journal';
import { DEMO, users } from '../data/mock';
import { currentUser } from '../data/remote';
import { useRemote } from '../data/remote';
import { EXPLAIN } from '../data/explain';
import { PAGE_HELP } from '../data/help';
import { EmptyState } from '../components/DeployAgents';
import { demoIncidents, type Status, type Inc, type Detail } from '../data/incidents';
import { Nis2Panel, EvidenceButton } from '../components/Nis2Panel';
import { BlockIpModal } from '../components/ActiveResponse';
import { useDeclarations, nextStage, left } from '../data/nis2';

const LABEL: Record<Status, string> = { new: 'Nouveau', in_progress: 'En cours', resolved: 'Résolu', false_positive: 'Faux positif' };
const ICON: Record<Status, typeof CircleDot> = { new: CircleDot, in_progress: Loader2, resolved: CheckCircle2, false_positive: Ban };
const TONE: Record<Status, string> = { new: 'var(--crit)', in_progress: 'var(--warn)', resolved: 'var(--good)', false_positive: 'var(--muted)' };
const fmt = (ms: number) => new Date(ms).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });


export default function Incidents() {
  useRemote();
  const [filter, setFilter] = useState<'open' | Status | 'all'>('open');
  const [list, setList] = useState<Inc[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [sel, setSel] = useState<Detail | null>(null);
  const [err, setErr] = useState('');

  const load = useCallback(async () => {
    if (DEMO) {
      const all = demoIncidents();
      setList(all.filter(i => filter === 'all' || (filter === 'open' ? i.status === 'new' || i.status === 'in_progress' : i.status === filter)));
      setCounts(Object.fromEntries((['new', 'in_progress', 'resolved', 'false_positive'] as Status[]).map(s => [s, all.filter(i => i.status === s).length])));
      return;
    }
    try {
      const r = await api<{ items: Inc[]; counts: Record<string, number> }>(`/api/incidents${filter === 'all' ? '' : `?status=${filter}`}`);
      setList(r.items); setCounts(r.counts); setErr('');
    } catch (e) { setErr(errorText(e)); }
  }, [filter]);
  useEffect(() => {
    const first = setTimeout(() => void load(), 0);
    const t = setInterval(() => { if (!document.hidden) void load(); }, 15_000);
    return () => { clearTimeout(first); clearInterval(t); };
  }, [load]);

  const openOne = async (id: number) => {
    if (DEMO) { setSel(demoIncidents().find(i => i.id === id) ?? null); return; }
    try { setSel(await api<Detail>(`/api/incidents/${id}`)); } catch (e) { toast(errorText(e), 'crit'); }
  };
  const update = async (patch: { status?: Status; assignee?: string | null; comment?: string }) => {
    if (!sel) return;
    if (DEMO) {
      const d = demoIncidents().find(i => i.id === sel.id)!;
      const now = Date.now(), me = 'visiteur-demo';
      if (patch.status && patch.status !== d.status) { d.notes.push({ id: now, ts: now, login: me, kind: 'status', text: `Statut : ${LABEL[d.status]} → ${LABEL[patch.status]}` }); d.status = patch.status; d.statusLabel = LABEL[patch.status]; }
      if (patch.assignee !== undefined && patch.assignee !== d.assignee) { d.assignee = patch.assignee; d.notes.push({ id: now + 1, ts: now, login: me, kind: 'assign', text: patch.assignee ? `Assigné à ${patch.assignee}` : 'Responsable retiré' }); }
      if (patch.comment) d.notes.push({ id: now + 2, ts: now, login: me, kind: 'comment', text: patch.comment });
      setSel({ ...d }); void load(); return;
    }
    try {
      const d = patch.comment
        ? await api<Detail>(`/api/incidents/${sel.id}/comments`, { body: { text: patch.comment } })
        : await api<Detail>(`/api/incidents/${sel.id}`, { body: patch });
      setSel(d); void load();
    } catch (e) { toast(errorText(e), 'crit'); }
  };

  const open = (counts.new ?? 0) + (counts.in_progress ?? 0);
  const decls = useDeclarations();
  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Incidents<Help text={PAGE_HELP.incidents} label="Incidents" /></h1>
          <p className="page-sub">Alertes regroupées par machine et technique d'attaque · statut, responsable, commentaires et chronologie tracés</p></div>
      </div>
      <Card style={{ marginBottom: 16 }}>
        <div className="row wrap" style={{ gap: 12, justifyContent: 'space-between' }}>
          <Segmented value={filter} onChange={setFilter} options={[
            { v: 'open', l: `Ouverts (${open})` }, { v: 'new', l: `Nouveaux (${counts.new ?? 0})` }, { v: 'in_progress', l: `En cours (${counts.in_progress ?? 0})` },
            { v: 'resolved', l: `Résolus (${counts.resolved ?? 0})` }, { v: 'false_positive', l: `Faux positifs (${counts.false_positive ?? 0})` }, { v: 'all', l: 'Tous' },
          ]} />
          {DEMO && <span className="faint" style={{ fontSize: 12 }}>Démo : modifications gardées en mémoire, rien n'est envoyé.</span>}
        </div>
        {err && <div role="alert" style={{ marginTop: 12, fontSize: 13, color: 'var(--crit-ink)' }}>{err}</div>}
      </Card>
      <Card className="flush">
        {list.length ? <div className="table-wrap"><table className="table">
          <thead><tr><th>#</th><th>Incident</th><th>Machine</th><th>Technique</th><th>Niv.</th><th>Alertes</th><th>Dernière</th><th>Statut</th><th>Responsable</th></tr></thead>
          <tbody>{list.map(i => { const I = ICON[i.status]; return (
            <tr key={i.id} className="clickable" onClick={() => void openOne(i.id)}>
              <td className="mono faint">{i.id}</td>
              <td style={{ fontWeight: 600, maxWidth: 420 }}>{i.title}{(() => { const dl = decls.find(x => x.incidentId === i.id); if (!dl) return null; const n = nextStage(dl);
                return <span className={`nis2-tag ${n && n.dueAt - Date.now() < 6 * 3_600_000 ? 'urgent' : ''}`} title="Déclaration NIS2 (article 23)">NIS2 · {n ? `${n.label.toLowerCase()} ${n.overdue ? left(n.dueAt) : 'dans ' + left(n.dueAt)}` : 'clôturée'}</span>; })()}</td>
              <td>{i.host}</td>
              <td>{i.technique ? <span className="mitre" title={i.techniqueName ?? ''}>{i.technique}</span> : <span className="faint">—</span>}</td>
              <td><Level l={i.level} /></td>
              <td className="mono">{i.count}</td>
              <td className="mono faint" style={{ whiteSpace: 'nowrap' }}>{fmt(i.lastAt)}</td>
              <td><span className="row" style={{ gap: 6, color: TONE[i.status], fontWeight: 600, fontSize: 12.5 }}><I size={14} />{LABEL[i.status]}</span></td>
              <td>{i.assignee ?? <span className="faint">—</span>}</td>
            </tr>); })}</tbody>
        </table></div>
          : <EmptyState icon={<Siren size={22} />} title={filter === 'open' ? 'Aucun incident ouvert' : 'Aucun incident'} compact
              text="Les alertes dont le niveau atteint le seuil (Paramètres › Règles & alertes) ouvrent automatiquement un incident, ou s'ajoutent à l'incident ouvert de la même machine et de la même technique." />}
      </Card>
      {sel && <IncidentDrawer d={sel} onClose={() => setSel(null)} onUpdate={update} />}
    </>
  );
}

function IncidentDrawer({ d, onClose, onUpdate }: { d: Detail; onClose: () => void; onUpdate: (p: { status?: Status; assignee?: string | null; comment?: string }) => Promise<void> }) {
  const [text, setText] = useState('');
  const [block, setBlock] = useState<string | null>(null);
  const admin = DEMO || currentUser().role === 'admin';
  const people = users.map(u => u.login); // remplis par l'instantané du serveur hors démo
  const x = EXPLAIN[d.rule];
  const exportMd = async () => {
    try {
      const r = DEMO ? { filename: `incident-${d.id}.md`, markdown: `# Incident #${d.id} — ${d.title}\n\n(Démo)\n` } : await api<{ filename: string; markdown: string }>(`/api/incidents/${d.id}/export`);
      download(r.filename, r.markdown, 'text/markdown;charset=utf-8');
      record({ category: 'export', action: `Export de l'incident #${d.id}`, target: d.title });
    } catch (e) { toast(errorText(e), 'crit'); }
  };
  return (
    <Drawer onClose={onClose}>
      <div style={{ paddingBottom: 16, borderBottom: '1px solid var(--border)' }}>
        <div className="faint mono" style={{ fontSize: 12 }}>Incident #{d.id} · {d.rule}{d.technique ? ` · ${d.technique} ${d.techniqueName ?? ''}` : ''}</div>
        <h2 style={{ margin: '4px 0 10px', fontSize: 18 }}>{d.title}</h2>
        <div className="row wrap" style={{ gap: 10 }}>
          <Level l={d.level} />
          <select className="select" style={{ width: 160 }} value={d.status} onChange={e => void onUpdate({ status: e.target.value as Status })} aria-label="Statut">
            {(Object.keys(LABEL) as Status[]).map(s => <option key={s} value={s}>{LABEL[s]}</option>)}
          </select>
          <label className="row" style={{ gap: 6 }}><UserRound size={15} className="faint" />
            <select className="select" style={{ width: 170 }} value={d.assignee ?? ''} onChange={e => void onUpdate({ assignee: e.target.value || null })} aria-label="Responsable">
              <option value="">Non assigné</option>{people.map(p => <option key={p} value={p}>{p}</option>)}
            </select></label>
          <button className="btn sm" onClick={() => void exportMd()}><Download size={13} />Exporter</button>
          <EvidenceButton d={d} />
        </div>
      </div>
      <div style={{ paddingTop: 18, display: 'grid', gap: 18 }}>
        <Nis2Panel key={d.id} d={d} />
        <div className="row wrap" style={{ gap: 18, fontSize: 13 }}>
          <span><span className="faint">Machine </span><b>{d.host}</b></span>
          <span><span className="faint">Période </span>{fmt(d.firstAt)} → {fmt(d.lastAt)}</span>
          <span><span className="faint">Alertes </span><b>{d.count}</b></span>
          {d.users.length > 0 && <span><span className="faint">Comptes </span>{d.users.join(', ')}</span>}
          {d.ips.length > 0 && <span className="row wrap" style={{ gap: 6 }}><span className="faint">Adresses </span>{d.ips.map(ip => <span key={ip} className="row" style={{ gap: 4 }}><span className="mono">{ip}</span>
            {admin && <button className="btn sm ghost" style={{ padding: '0 6px', height: 22 }} title="Bloquer cette adresse par CrowdSec (réponse active)" onClick={() => setBlock(ip)}><Ban size={12} />Bloquer</button>}</span>)}</span>}
        </div>
        {x && <div style={{ padding: 12, borderRadius: 12, background: 'var(--accent-soft)', fontSize: 13, display: 'grid', gap: 4 }}>
          <div className="row" style={{ gap: 6 }}><Lightbulb size={16} color="var(--accent)" /><b>En clair</b></div>
          <div><b>Ce qui s'est passé : </b>{x.what}</div><div><b>Pour vous : </b>{x.impact}</div><div><b>Quoi faire : </b>{x.todo}</div>
          {x.command && <div className="row" style={{ gap: 8 }}><code className="mono" style={{ fontSize: 12, flex: 1, overflowX: 'auto' }}>{x.command}</code>
            <button className="btn sm" onClick={() => { void navigator.clipboard.writeText(x.command!); toast('Commande copiée'); }}><Copy size={13} />Copier</button></div>}
          <div><b>Comment vérifier : </b>{x.verify}</div>
        </div>}
        <section>
          <h3 style={{ fontSize: 14, margin: '0 0 8px' }}>Chronologie</h3>
          <ol style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 8 }}>
            {d.notes.map(n => <li key={n.id} className="row" style={{ alignItems: 'flex-start', gap: 10, fontSize: 13 }}>
              <span className="mono faint" style={{ whiteSpace: 'nowrap', fontSize: 12 }}>{fmt(n.ts)}</span>
              <span>{n.kind === 'comment' && <MessageSquare size={13} style={{ verticalAlign: -2, marginRight: 4 }} />}<b>{n.login}</b> · {n.text}</span>
            </li>)}
          </ol>
          <form className="row" style={{ gap: 8, marginTop: 10 }} onSubmit={e => { e.preventDefault(); if (text.trim()) { void onUpdate({ comment: text.trim() }); setText(''); } }}>
            <input className="input" style={{ flex: 1 }} value={text} onChange={e => setText(e.target.value)} placeholder="Ajouter un commentaire (constat, action menée…)" maxLength={4000} />
            <button className="btn primary" type="submit" disabled={!text.trim()}>Commenter</button>
          </form>
        </section>
        <section>
          <h3 style={{ fontSize: 14, margin: '0 0 8px' }}>Alertes rattachées ({d.events.length})</h3>
          <div style={{ display: 'grid', gap: 8 }}>
            {d.events.map(e => <div key={e.id} style={{ padding: 10, borderRadius: 10, border: '1px solid var(--border)', fontSize: 13 }}>
              <div className="row" style={{ gap: 8, marginBottom: 4 }}><Level l={e.rlevel} /><span className="mono faint" style={{ fontSize: 12 }}>{fmt(e.at)} · {e.rule} · {e.source}</span></div>
              <div>{e.msg}</div>
              {Object.keys(e.fields).length > 0 && <div className="mono faint" style={{ fontSize: 11.5, marginTop: 4 }}>{Object.entries(e.fields).map(([k, v]) => `${k}=${v}`).join('  ')}</div>}
            </div>)}
          </div>
        </section>
      </div>
      {block && <BlockIpModal ip={block} incidentId={d.id} title={d.title} onClose={() => setBlock(null)} />}
    </Drawer>
  );
}
