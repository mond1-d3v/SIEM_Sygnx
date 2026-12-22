// Paramètres › Règles & alertes › Règles Sigma : import du paquet officiel SigmaHQ (téléchargé par le serveur depuis
// GitHub), import de fichiers .yml (collés ou chargés) avec essai préalable sur les derniers événements, activation,
// suppression. Les règles dont la source de journaux n'est pas collectée sont refusées avec la raison.
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Download, Upload, FlaskConical, Trash2, Loader2, FileCode2, CheckCircle2, XCircle, Eye } from 'lucide-react';
import { Card, Modal, Toggle } from '../ui';
import { toast } from '../toast';
import { api, errorText } from '../../data/api';

interface SRule { id: string; uuid: string; title: string; level: number; sigmaLevel: string; status: string; logsource: string; author: string; mitre: string | null; origin: string; enabled: boolean; createdBy: string; createdAt: number; hits: number; lastHit: number | null }
interface Job { running: boolean; step: string; by: string; startedAt: number; finishedAt?: number; result?: string; error?: string }
interface Preview { rules: ({ ok: true; id: string; title: string; level: number; sigmaLevel: string; logsource: string; mitre: string | null } | { ok: false; title: string; error: string })[]; scanned: number; matches: number; sample: { rule: string; host: string; at: number; source: string; msg: string }[] }
const LV: Record<string, string> = { informational: 'Information', low: 'Faible', medium: 'Moyen', high: 'Élevé', critical: 'Critique' };
const nf = (n: number) => n.toLocaleString('fr-FR');
const PAGE = 40;

export function SigmaRules() {
  const [data, setData] = useState<{ rules: SRule[]; active: number; job: Job | null } | null>(null);
  const [q, setQ] = useState('');
  const [page, setPage] = useState(1);
  const [hq, setHq] = useState(false);
  const [imp, setImp] = useState(false);
  const [view, setView] = useState<SRule | null>(null);
  const [bulk, setBulk] = useState<'delete' | null>(null);
  const load = useCallback(() => api<NonNullable<typeof data>>('/api/sigma').then(setData, e => toast(errorText(e), 'crit')), []);
  useEffect(() => { void load(); }, [load]);
  // Suivi de l'import SigmaHQ en cours.
  const running = !!data?.job?.running;
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => { void load(); }, 1500);
    return () => clearInterval(t);
  }, [running, load]);
  const list = useMemo(() => {
    const t = q.trim().toLowerCase();
    return (data?.rules ?? []).filter(r => !t || `${r.title} ${r.id} ${r.mitre ?? ''} ${r.logsource} ${r.author}`.toLowerCase().includes(t));
  }, [data, q]);
  const act = (r: SRule, body: Record<string, unknown>, msg: string) => api(`/api/sigma/${r.id}`, { body }).then(() => { toast(msg); void load(); }, e => toast(errorText(e), 'crit'));
  const doBulk = (action: 'enable' | 'disable' | 'delete') => api<{ changed: number }>('/api/sigma/bulk', { body: { action } }).then(r => { toast(`${nf(r.changed)} règle(s) ${action === 'delete' ? 'supprimée(s)' : action === 'enable' ? 'activée(s)' : 'désactivée(s)'} · tracé`); setBulk(null); void load(); }, e => toast(errorText(e), 'crit'));

  const job = data?.job;
  return (
    <Card className="set-group">
      <div className="gh row"><div><b>Règles Sigma</b><div>Format ouvert de détection partagé par la communauté (SigmaHQ). Les règles sont compilées vers le moteur Sygnx et s'appliquent aux journaux Windows (agent ou Winlogbeat avec Sysmon), PowerShell, Defender et Linux. {data ? `${nf(data.active)} règle(s) active(s) sur ${nf(data.rules.length)}.` : ''}</div></div>
        <div className="row" style={{ marginLeft: 'auto', gap: 6 }}>
          <button className="btn sm" onClick={() => setImp(true)}><Upload size={13} />Importer des .yml</button>
          <button className="btn sm primary" disabled={running} onClick={() => setHq(true)}>{running ? <Loader2 size={13} className="spin" /> : <Download size={13} />}Paquet SigmaHQ</button>
        </div></div>
      {job && <div className="set-row" style={{ display: 'block' }}>
        <div style={{ fontSize: 13 }}>{job.running ? <><Loader2 size={13} className="spin" /> {job.step}…</> : job.error ? <span style={{ color: 'var(--crit-ink)' }}><XCircle size={13} /> Import SigmaHQ en échec : {job.error}</span> : <span><CheckCircle2 size={13} color="var(--good)" /> {job.result}</span>}</div>
        <div className="faint" style={{ fontSize: 11.5, marginTop: 3 }}>Lancé par {job.by} le {new Date(job.startedAt).toLocaleString('fr-FR')}</div>
      </div>}
      {!data ? <div className="empty"><Loader2 size={15} className="spin" /> Chargement…</div> : !data.rules.length ? <div className="empty">Aucune règle Sigma. « Paquet SigmaHQ » télécharge les règles officielles stables et testées (environ 1 000 applicables) ; « Importer des .yml » ajoute vos propres règles ou celles d'un éditeur.</div> : <>
        <div className="row" style={{ gap: 8, padding: '10px 16px' }}>
          <input className="input" style={{ flex: 1, height: 32 }} placeholder="Filtrer : titre, technique MITRE, source, auteur…" value={q} onChange={e => { setQ(e.target.value); setPage(1); }} aria-label="Filtrer les règles Sigma" />
          <button className="btn sm" onClick={() => void doBulk('enable')}>Tout activer</button>
          <button className="btn sm" onClick={() => void doBulk('disable')}>Tout désactiver</button>
          <button className="btn sm danger" onClick={() => setBulk('delete')}><Trash2 size={13} />Tout supprimer</button>
        </div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>Règle</th><th>Source</th><th>Niveau</th><th>Déclenchements</th><th style={{ textAlign: 'right' }}>Actions</th></tr></thead>
          <tbody>{list.slice(0, page * PAGE).map(r => (
            <tr key={r.id} style={r.enabled ? undefined : { opacity: .55 }}>
              <td><b>{r.title}</b><div className="faint mono" style={{ fontSize: 11 }}>{r.id}{r.mitre ? ` · ${r.mitre}` : ''} · {r.origin}{r.author ? ` · ${r.author.slice(0, 60)}` : ''}</div></td>
              <td className="mono" style={{ fontSize: 11.5 }}>{r.logsource}</td>
              <td><span className="badge" title={`Sigma : ${r.sigmaLevel}`}>{r.level} · {LV[r.sigmaLevel] ?? r.sigmaLevel}</span></td>
              <td className="mono">{nf(r.hits)}</td>
              <td><div className="row-actions"><Toggle on={r.enabled} onChange={on => void act(r, { enabled: on }, on ? 'Règle activée · tracé' : 'Règle désactivée · tracé')} />
                <button className="icon-btn" aria-label="Voir le YAML" title="Voir le YAML" onClick={() => setView(r)}><Eye size={15} /></button>
                <button className="icon-btn" aria-label="Supprimer" title="Supprimer" onClick={() => void act(r, { delete: true }, 'Règle supprimée · tracé')}><Trash2 size={15} /></button></div></td>
            </tr>))}</tbody>
        </table></div>
        {list.length > page * PAGE && <div style={{ padding: 12, textAlign: 'center' }}><button className="btn sm" onClick={() => setPage(p => p + 1)}>Afficher plus ({nf(list.length - page * PAGE)} restantes)</button></div>}
        {!list.length && <div className="empty">Aucune règle ne correspond au filtre.</div>}
      </>}
      {hq && <SigmaHQModal onClose={() => setHq(false)} onStarted={() => { setHq(false); void load(); }} />}
      {imp && <ImportModal onClose={() => setImp(false)} onDone={() => { setImp(false); void load(); }} />}
      {view && <YamlModal rule={view} onClose={() => setView(null)} />}
      {bulk && <Modal title="Supprimer toutes les règles Sigma ?" icon={<Trash2 size={18} />} critical onClose={() => setBulk(null)} footer={<><button className="btn" onClick={() => setBulk(null)}>Annuler</button><button className="btn danger" onClick={() => void doBulk('delete')}><Trash2 size={14} />Supprimer {nf(data?.rules.length ?? 0)} règle(s)</button></>}>
        <p style={{ margin: 0 }}>Les règles importées sont retirées du moteur immédiatement. Les alertes déjà créées sont conservées. Vous pourrez réimporter le paquet SigmaHQ à tout moment. L'action est tracée.</p>
      </Modal>}
    </Card>
  );
}

function SigmaHQModal({ onClose, onStarted }: { onClose: () => void; onStarted: () => void }) {
  const [min, setMin] = useState('medium');
  const [busy, setBusy] = useState(false);
  const go = () => { setBusy(true); api('/api/sigma/sigmahq', { body: { minLevel: min } }).then(() => { toast('Import SigmaHQ lancé · suivi dans la carte « Règles Sigma »', 'info'); onStarted(); }, e => { toast(errorText(e), 'crit'); setBusy(false); }); };
  return (
    <Modal title="Importer le paquet officiel SigmaHQ" icon={<Download size={18} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={busy} onClick={go}>{busy ? <Loader2 size={14} className="spin" /> : <Download size={14} />}Télécharger et importer</button></>}>
      <p style={{ marginTop: 0 }}>Le serveur télécharge la dernière publication « sigma_core » depuis github.com/SigmaHQ/sigma, ne garde que les règles stables ou testées, et compile celles dont la source de journaux est collectée par Sygnx. Les règles déjà présentes sont mises à jour sans changer leur activation.</p>
      <div className="field"><label htmlFor="hq-min">Niveau minimal importé</label>
        <select id="hq-min" className="select" value={min} onChange={e => setMin(e.target.value)}>
          <option value="critical">Critique uniquement</option><option value="high">Élevé et critique</option><option value="medium">Moyen et plus (recommandé)</option><option value="low">Faible et plus</option><option value="informational">Toutes</option>
        </select></div>
      <p className="faint" style={{ fontSize: 12, marginBottom: 0 }}>Règles SigmaHQ publiées sous Detection Rule License (DRL) 1.1 : l'auteur de chaque règle reste affiché.</p>
    </Modal>
  );
}

function ImportModal({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [yaml, setYaml] = useState('');
  const [prev, setPrev] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  const pick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = [...(e.target.files ?? [])].slice(0, 200);
    void Promise.all(files.map(f => (f.size > 512 * 1024 ? Promise.resolve('') : f.text()))).then(t => { setYaml(t.filter(Boolean).join('\n---\n')); setPrev(null); });
  };
  const test = () => { setBusy(true); api<Preview>('/api/sigma/preview', { body: { yaml } }).then(setPrev, e => toast(errorText(e), 'crit')).finally(() => setBusy(false)); };
  const save = () => { setBusy(true); api<{ imported: number; updated: number; rejected: { title: string; error: string }[] }>('/api/sigma/import', { body: { yaml } }).then(r => { toast(`${r.imported} règle(s) ajoutée(s), ${r.updated} mise(s) à jour${r.rejected.length ? `, ${r.rejected.length} refusée(s)` : ''} · tracé`, r.rejected.length && !r.imported && !r.updated ? 'crit' : 'good'); onDone(); }, e => { toast(errorText(e), 'crit'); setBusy(false); }); };
  const okCount = prev?.rules.filter(r => r.ok).length ?? 0;
  return (
    <Modal wide title="Importer des règles Sigma" icon={<FileCode2 size={18} />} onClose={onClose}
      footer={<><button className="btn" disabled={busy || !yaml.trim()} onClick={test}><FlaskConical size={14} />Vérifier et tester</button><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={busy || !prev || !okCount} onClick={save}>{busy ? <Loader2 size={14} className="spin" /> : <Upload size={14} />}Importer {okCount ? `${okCount} règle(s)` : ''}</button></>}>
      <div className="row" style={{ gap: 8, marginBottom: 8 }}>
        <label className="btn sm"><Upload size={13} />Choisir des fichiers .yml<input type="file" accept=".yml,.yaml" multiple hidden onChange={pick} /></label>
        <span className="faint" style={{ fontSize: 12 }}>ou collez une ou plusieurs règles (séparées par ---). Au plus 200 règles par import.</span>
      </div>
      <textarea className="input mono" style={{ width: '100%', minHeight: 220, fontSize: 12 }} spellCheck={false} value={yaml} onChange={e => { setYaml(e.target.value); setPrev(null); }} placeholder={'title: Exemple\nid: 0b7c1c1a-…\nstatus: test\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        Image|endswith: \'\\\\certutil.exe\'\n        CommandLine|contains: \'urlcache\'\n    condition: selection\nlevel: high'} aria-label="Règles Sigma au format YAML" />
      {prev && <div style={{ marginTop: 10 }}>
        <div className="verdict"><FlaskConical size={16} /><div><b>{okCount} règle(s) applicable(s)</b>{prev.rules.length - okCount ? `, ${prev.rules.length - okCount} refusée(s)` : ''} · {prev.matches} correspondance(s) sur les {nf(prev.scanned)} derniers événements.
          {prev.sample.map((x, i) => <div key={i} className="mono faint" style={{ fontSize: 11.5, marginTop: 4 }}>{new Date(x.at).toLocaleString('fr-FR')} · {x.host} · {x.rule} · {x.msg}</div>)}</div></div>
        <div style={{ maxHeight: 200, overflow: 'auto', marginTop: 8 }}>{prev.rules.map((r, i) => (
          <div key={i} style={{ fontSize: 12.5, padding: '4px 0', borderBottom: '1px solid var(--border)' }}>
            {r.ok ? <><CheckCircle2 size={13} color="var(--good)" /> <b>{r.title}</b> <span className="faint">· {r.id} · niveau {r.level} · {r.logsource}{r.mitre ? ` · ${r.mitre}` : ''}</span></>
              : <><XCircle size={13} color="var(--crit)" /> <b>{r.title}</b> <span style={{ color: 'var(--crit-ink)' }}>· {r.error}</span></>}
          </div>))}</div>
      </div>}
    </Modal>
  );
}

function YamlModal({ rule, onClose }: { rule: SRule; onClose: () => void }) {
  const [yaml, setYaml] = useState<string | null>(null);
  useEffect(() => { let live = true; void api<{ yaml: string }>(`/api/sigma/${rule.id}/yaml`).then(r => { if (live) setYaml(r.yaml); }, e => toast(errorText(e), 'crit')); return () => { live = false; }; }, [rule.id]);
  return (
    <Modal wide title={rule.title} icon={<FileCode2 size={18} />} onClose={onClose} footer={<button className="btn" onClick={onClose}>Fermer</button>}>
      <div className="faint" style={{ fontSize: 12, marginBottom: 8 }}>{rule.id} · {rule.origin} · {rule.status}{rule.author ? ` · ${rule.author}` : ''}</div>
      {yaml === null ? <div className="empty"><Loader2 size={15} className="spin" /> Chargement…</div> : <pre className="code" style={{ whiteSpace: 'pre-wrap', maxHeight: 460, overflow: 'auto', fontSize: 12 }}>{yaml}</pre>}
    </Modal>
  );
}
