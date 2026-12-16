// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { Fragment, useEffect, useState } from 'react';
import { Search, Download, Pause, Play, ChevronDown, ChevronRight, Lightbulb, Filter, Save } from 'lucide-react';
import { Card, StackedBars, BrandIcon, Help } from '../components/ui';
import { toast } from '../components/toast';
import { record, useJournal, CATEGORY_LABEL, type Entry } from '../activity/journal';
import { Level } from '../components/level';
import { logs as seed, events24h, ruleMeta, logSource, DEMO, type LogLine } from '../data/mock';
import { refresh, useRemote } from '../data/remote';
import { download } from '../activity/journal';
import { PAGE_HELP } from '../data/help';

const LEVELS = ['critical', 'error', 'warning', 'info', 'debug'] as const;
const explain: Record<string, string> = {
  suricata: "Détection réseau de l'IDS Suricata. Vérifiez si l'action est « blocked » ; sinon, isolez la source et contrôlez la machine de destination.",
  sshd: "Nombreux échecs de connexion SSH depuis une même IP : signe typique d'attaque par force brute. Correctif recommandé : restreindre SSH au VPN.",
  'windows-security': "Événement de sécurité Windows remonté par le contrôleur de domaine.",
  defender: 'Microsoft Defender a détecté et isolé un fichier. Lancez un scan complet du poste et vérifiez l\'origine du téléchargement.',
  'sygnx-audit': "Action effectuée dans la console Sygnx elle-même (journal d'activité). Le détail complet et l'empreinte d'intégrité sont dans Accès & traçabilité.",
  modsecurity: 'Le WAF a bloqué une requête malveillante. Aucune action immédiate si le blocage est effectif.',
  nginx: "Erreur du serveur web. Un « upstream timed out » indique que le service applicatif derrière nginx ne répond plus.",
  postgresql: "Échec d'authentification à la base : mot de passe erroné ou compte applicatif désynchronisé.",
};
const fake: Omit<LogLine, 'id' | 'ts'>[] = [
  { host: 'fw-edge-01', source: 'suricata', level: 'warning', msg: 'ET POLICY connexion sortante vers TOR', fields: { src_ip: '10.0.100.57', dest_port: '9001' } },
  { host: 'web-front-02', source: 'nginx', level: 'info', msg: 'GET /api/v2/products 200 (63 ms)', fields: { status: '200', latency_ms: '63' } },
  { host: 'dc-ad-01', source: 'windows-security', level: 'info', msg: 'Ouverture de session réussie (Event 4624)', fields: { user: 'c.rousseau', logon_type: '10' } },
  { host: 'web-front-01', source: 'sshd', level: 'warning', msg: 'Invalid user admin from 45.155.205.12', fields: { src_ip: '45.155.205.12' } },
  { host: 'ml-gpu-01', source: 'kernel', level: 'debug', msg: 'nvidia-smi : utilisation GPU0 92 %', fields: { gpu: '0' } },
];

/** « jj/mm hh:mm:ss » : les logs de démonstration n'ont que l'heure (datés du 14/12). */
const stamp = (d: Date) => `${d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' })} ${d.toLocaleTimeString('fr-FR')}`;

/** Les actions de la console sont ingérées comme une source de logs à part entière. */
const fromJournal = (e: Entry): LogLine => ({
  id: -e.seq, ts: stamp(new Date(e.ts)), host: 'sygnx-console', source: 'sygnx-audit',
  level: e.result === 'failed' ? 'warning' : e.category === 'navigation' ? 'debug' : 'info', msg: e.target ? `${e.action} → ${e.target}` : e.action,
  fields: { user: e.login, category: CATEGORY_LABEL[e.category], result: e.result, session: e.session, ...(e.changes?.length ? { changes: e.changes.join(' | ') } : {}) },
});

export default function Logs() {
  const journal = useJournal();
  useRemote(); // espace réel : redessine à chaque nouvel instantané de l'API
  const [demoRows, setRows] = useState<LogLine[]>(seed);
  // Espace réel : uniquement les événements envoyés par les agents (le tableau est mis à jour sur place par remote.ts).
  const rows = DEMO ? demoRows : [...seed];
  const [levels, setLevels] = useState<string[]>([...LEVELS]);
  const [q, setQ] = useState('');
  const [source, setSource] = useState('all');
  const [open, setOpen] = useState<number | null>(1);
  const [tail, setTail] = useState(true);

  useEffect(() => {
    if (!tail) return;
    if (!DEMO) { const t = setInterval(() => { if (!document.hidden) void refresh(); }, 5000); return () => clearInterval(t); }
    const t = setInterval(() => {
      const f = fake[Math.floor(Math.random() * fake.length)];
      setRows(r => [{ ...f, id: Date.now(), ts: stamp(new Date()) }, ...r].slice(0, 80));
    }, 2500);
    return () => clearInterval(t);
  }, [tail]);

  // Démo : les actions de la console sont mêlées aux logs. Espace réel : elles sont dans Accès & traçabilité (journal serveur).
  const all = [...(DEMO ? journal.slice(-100).reverse().map(fromJournal) : []), ...rows];
  const sources = ['all', ...new Set(all.map(r => r.source))];
  const filtered = all.filter(r => levels.includes(r.level) && (source === 'all' || r.source === source) &&
    (!q || `${r.msg} ${r.host} ${r.source} ${Object.values(r.fields).join(' ')}`.toLowerCase().includes(q.toLowerCase())));
  const toggle = (l: string) => setLevels(s => (s.includes(l) ? s.filter(x => x !== l) : [...s, l]));

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Threat hunting<Help text={PAGE_HELP.logs} label="Threat hunting" /></h1><p className="page-sub">Recherche, filtrage et lecture assistée de tous les événements de sécurité</p></div>
        <div className="page-actions">
          <button className="btn" onClick={() => setTail(t => !t)}>{tail ? <Pause size={15} /> : <Play size={15} />}{tail ? 'Pause' : 'Flux direct'}</button>
          <button className="btn" onClick={() => { exportCsv(filtered); record({ category: 'export', action: `Export CSV du threat hunting (${filtered.length} lignes)`, changes: q ? [`Filtre : ${q}`] : undefined }); toast('Export CSV généré (' + filtered.length + ' lignes)'); }}><Download size={15} />Exporter</button>
        </div>
      </div>

      <Card style={{ marginBottom: 16 }}>
        <div className="row wrap" style={{ gap: 12, marginBottom: 14 }}>
          <div className="search" style={{ maxWidth: 'none', flex: 2, minWidth: 260 }}><Search size={16} /><input value={q} onChange={e => setQ(e.target.value)} placeholder='Requête : rule.level >= 12 AND agent.name: web-front-* — ou texte libre' className="mono" /></div>
          <select className="select" style={{ width: 200 }} value={source} onChange={e => setSource(e.target.value)}>
            {sources.map(s => <option key={s} value={s}>{s === 'all' ? 'Toutes les sources' : s}</option>)}
          </select>
          <button className="btn" onClick={() => { record({ category: 'hunting', action: 'Recherche enregistrée comme widget', changes: q ? [`Requête : ${q}`] : undefined }); toast('Recherche enregistrée comme widget', 'info'); }}><Save size={15} />Enregistrer</button>
        </div>
        <div className="row wrap" style={{ gap: 8 }}>
          <Filter size={15} className="faint" />
          {LEVELS.map(l => <button key={l} className={`chip ${levels.includes(l) ? 'on' : ''}`} onClick={() => toggle(l)}>{SevBadgeLabel(l)} <span style={{ opacity: .6 }}>{rows.filter(r => r.level === l).length}</span></button>)}
          {tail && <span className="live-tag" style={{ marginLeft: 'auto' }}>Flux en direct</span>}
        </div>
        <div className="sep" />
        <StackedBars height={120} labels={events24h.map(e => `${String(e.h).padStart(2, '0')}:00`)} data={events24h}
          keys={[{ key: 'info', name: 'Info', color: 'var(--s1)' }, { key: 'warning', name: 'Avertissement', color: 'var(--warn)' }, { key: 'critical', name: 'Critique', color: 'var(--crit)' }]} />
      </Card>

      <Card className="flush">
        <div className="table-wrap"><table className="table">
          <thead><tr><th style={{ width: 28 }} /><th>Horodatage</th><th>Agent</th><th>Source</th><th>Description</th><th>Niv.</th><th>Règle</th><th>MITRE</th></tr></thead>
          <tbody>
            {filtered.map(r => (
              <Fragment key={r.id}>
                <tr className="clickable" onClick={() => setOpen(open === r.id ? null : r.id)}>
                  <td className="faint">{open === r.id ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</td>
                  <td className="mono faint" style={{ whiteSpace: 'nowrap' }}>{r.ts.includes('/') || !DEMO ? r.ts : `14/12 ${r.ts}`}</td>
                  <td style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>{r.host}</td>
                  <td><div className="row" style={{ gap: 7 }}><BrandIcon name={logSource[r.source] ?? 'linux'} size={20} /><span className="mono" style={{ fontSize: 11.5 }}>{r.source}</span></div></td>
                  <td style={{ maxWidth: 480 }}>{r.msg}</td>
                  <td>{ruleMeta[r.id] ? <Level l={ruleMeta[r.id].level} /> : <Level l={r.level === 'warning' ? 5 : r.level === 'debug' ? 1 : 3} />}</td>
                  <td className="mono faint">{ruleMeta[r.id]?.rule ?? '—'}</td>
                  <td>{ruleMeta[r.id]?.mitre ? <span className="mitre">{ruleMeta[r.id].mitre}</span> : <span className="faint">—</span>}</td>
                </tr>
                {open === r.id && (
                  <tr><td colSpan={8} style={{ background: 'var(--card-2)', padding: '16px 20px 18px 52px' }}>
                    <div className="row wrap" style={{ gap: 8, marginBottom: 12 }}>
                      {Object.entries(r.fields).map(([k, v]) => (
                        <button key={k} className="chip" title="Filtrer sur cette valeur" onClick={() => setQ(v)}><span className="faint">{k}</span><b className="mono" style={{ color: 'var(--text)' }}>{v}</b></button>
                      ))}
                    </div>
                    {explain[r.source] && <div className="row" style={{ alignItems: 'flex-start', gap: 10, padding: 12, borderRadius: 12, background: 'var(--accent-soft)' }}>
                      <Lightbulb size={17} color="var(--accent)" style={{ flex: 'none', marginTop: 1 }} />
                      <div style={{ fontSize: 13 }}><b>En clair : </b>{explain[r.source]}</div>
                    </div>}
                  </td></tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table></div>
        {!filtered.length && <div className="empty">Aucun log ne correspond à ces filtres.</div>}
      </Card>
    </>
  );
}
function exportCsv(list: LogLine[]) {
  const cell = (v: string) => { const s = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v; return `"${s.replace(/"/g, '""')}"`; };
  const lines = list.map(r => [r.ts, r.host, r.source, r.level, r.msg, Object.entries(r.fields).map(([k, v]) => `${k}=${v}`).join(' ')].map(cell).join(';'));
  download(`sygnx-threat-hunting-${new Date().toISOString().slice(0, 10)}.csv`, ['horodatage;agent;source;niveau;message;champs', ...lines].join('\r\n'));
}
function SevBadgeLabel(l: string) { return ({ critical: 'Critique', error: 'Erreur', warning: 'Avertissement', info: 'Info', debug: 'Debug' } as Record<string, string>)[l]; }
