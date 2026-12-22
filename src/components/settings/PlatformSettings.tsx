// Paramètres réellement appliqués par le serveur (espace réel) : Règles & alertes, Rétention, Scans, Pentest.
// Chaque enregistrement est validé par le serveur et tracé dans le journal d'audit (valeur avant → après).
import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { Check, Plus, Pencil, Trash2, FlaskConical, Database, Archive, ShieldAlert, Clock, Loader2 } from 'lucide-react';
import { Card, Toggle, Segmented, Modal } from '../ui';
import { toast } from '../toast';
import { api, errorText } from '../../data/api';
import { ActiveResponseCard } from '../ActiveResponse';
import { ArchiveSettings } from './ArchiveSettings';
import { IntegritySettings } from './IntegritySettings';
import { currentUser } from '../../data/remote';
import { SigmaRules } from './SigmaRules';

type V = number | boolean | string | string[] | number[];
type Vals = Record<string, V>;
type Sec = 'rules' | 'retention' | 'scans' | 'pentest';
interface Builtin { id: string; level: number; title?: string; mitre?: string; mitreName: string | null; enabled: boolean; override: number | null; hits: number; lastHit: number | null }
interface Custom { id: string; title: string; level: number; mitre: string | null; source: string | null; msg: string | null; field: string | null; fieldRe: string | null; enabled: boolean; createdBy: string; createdAt: number; hits: number }
interface Data {
  values: Record<Sec, Vals>; defaults: Record<Sec, Vals>; builtin: Builtin[]; custom: Custom[];
  storage: { dbBytes: number; events: number; alerts: number; metrics: number; audit: number; jobs: number; oldestEvent: number | null };
  purgePreview: Record<string, number>; offHours: boolean; pentestWindow: string | null; webAttestedBy: string | null; verifiedDomains: string[];
}
type F = { k: string; label: string; desc?: string; t: 'int'; min: number; max: number; unit?: string } | { k: string; label: string; desc?: string; t: 'bool' }
  | { k: string; label: string; desc?: string; t: 'enum'; opts: [string, string][] } | { k: string; label: string; desc?: string; t: 'time' }
  | { k: string; label: string; desc?: string; t: 'days' } | { k: string; label: string; desc?: string; t: 'list'; placeholder: string };

const DAYS = ['dim.', 'lun.', 'mar.', 'mer.', 'jeu.', 'ven.', 'sam.'];
const FORMS: Record<Sec, { title: string; desc?: string; fields: F[] }[]> = {
  rules: [{ title: 'Seuils', desc: 'Niveaux de 0 à 15 attribués par les règles de détection', fields: [
    { k: 'alertLevel', label: 'Niveau minimal affiché comme alerte', desc: 'Tableau de bord et liste des alertes récentes', t: 'int', min: 1, max: 15 },
    { k: 'dedupMinutes', label: 'Déduplication des notifications', desc: 'Une même règle sur une même machine n\'est notifiée qu\'une fois par fenêtre (0 = désactivé)', t: 'int', min: 0, max: 1440, unit: 'min' },
  ] }],
  retention: [{ title: 'Durée de conservation', desc: 'Purge automatique toutes les heures. Le journal d\'audit n\'est jamais purgé (ajout seul, empreintes chaînées).', fields: [
    { k: 'alertsDays', label: 'Alertes (niveau 7 et plus)', desc: 'Preuves d\'incident : 1 an minimum conseillé (NIS2, ISO 27001 A.8.15)', t: 'int', min: 30, max: 3650, unit: 'jours' },
    { k: 'eventsDays', label: 'Autres événements', desc: 'Journaux système et applicatifs sans alerte', t: 'int', min: 7, max: 3650, unit: 'jours' },
    { k: 'metricsDays', label: 'Métriques des machines', desc: 'CPU, mémoire, disque, réseau', t: 'int', min: 1, max: 400, unit: 'jours' },
    { k: 'jobsDays', label: 'Historique des tâches', desc: 'Tâches envoyées aux agents et installations du catalogue', t: 'int', min: 7, max: 3650, unit: 'jours' },
    { k: 'scansDays', label: 'Résultats des scans', desc: 'Diagnostics d\'exposition et tests web', t: 'int', min: 30, max: 3650, unit: 'jours' },
    { k: 'legalHold', label: 'Gel légal', desc: 'Suspend toute suppression (enquête, litige). La purge reprend à la désactivation.', t: 'bool' },
  ] }, { title: 'Données personnelles (RGPD)', desc: 'Après ce délai, noms de compte et adresses e-mail sont remplacés par un pseudonyme stable (p:…) : la corrélation reste possible, l\'identité non, sauf recherche tracée d\'une personne. Jamais pendant un gel légal ni sur les alertes d\'un incident ouvert.', fields: [
    { k: 'pseudoDays', label: 'Pseudonymiser après', desc: '0 = désactivé. La CNIL recommande de 6 mois à 1 an pour les journaux de sécurité.', t: 'int', min: 0, max: 3650, unit: 'jours' },
    { k: 'pseudoIps', label: 'Pseudonymiser aussi les adresses IP', desc: 'Utile si les journaux contiennent les adresses de vos salariés ; à éviter si vous partagez des indicateurs d\'attaque.', t: 'bool' },
  ] }],
  scans: [
    { title: 'Créneaux', desc: 'Heure de Paris', fields: [
      { k: 'window', label: 'Exécution des scans planifiés', t: 'enum', opts: [['offhours', 'Hors heures de bureau'], ['always', 'À tout moment']] },
      { k: 'days', label: 'Jours ouvrés', t: 'days' },
      { k: 'from', label: 'Début des heures de bureau', t: 'time' },
      { k: 'to', label: 'Fin des heures de bureau', t: 'time' },
    ] },
    { title: 'Planification', desc: 'Uniquement sur les domaines dont la propriété est prouvée (page Exposition externe)', fields: [
      { k: 'exposureEvery', label: 'Diagnostic d\'exposition automatique', desc: 'DNS, TLS, ports exposés, e-mail (SPF, DKIM, DMARC)', t: 'enum', opts: [['off', 'Désactivé'], ['daily', 'Chaque jour'], ['weekly', 'Chaque semaine']] },
      { k: 'webEvery', label: 'Test web OWASP Top 10 automatique', desc: 'Exige une attestation d\'autorisation permanente', t: 'enum', opts: [['off', 'Désactivé'], ['weekly', 'Chaque semaine'], ['monthly', 'Chaque mois']] },
    ] },
    { title: 'Exclusions', fields: [
      { k: 'exclusions', label: 'Cibles jamais analysées', desc: 'Un nom ou une adresse par ligne (*.domaine.fr accepté). S\'applique aussi aux lancements manuels.', t: 'list', placeholder: 'erp.votre-domaine.fr\n*.preprod.votre-domaine.fr' },
    ] },
  ],
  pentest: [
    { title: 'Créneau de lancement', fields: [
      { k: 'window', label: 'Lancement autorisé', t: 'enum', opts: [['any', 'Sans restriction'], ['offhours', 'Hors heures de bureau'], ['nights', 'Nuits (22 h – 6 h) et week-ends']] },
    ] },
    { title: 'Limites du test web', desc: 'Le test reste non destructif : aucune exploitation, aucune force brute', fields: [
      { k: 'maxRequests', label: 'Requêtes maximales par test', t: 'int', min: 20, max: 200 },
      { k: 'delayMs', label: 'Pause entre deux requêtes', desc: 'Plus la pause est longue, plus le test est discret', t: 'int', min: 50, max: 5000, unit: 'ms' },
      { k: 'timeoutS', label: 'Délai d\'attente par requête', t: 'int', min: 3, max: 60, unit: 's' },
      { k: 'activeProbes', label: 'Sondes d\'injection', desc: 'Marqueur XSS inoffensif et apostrophe dans les paramètres (détection d\'erreurs SQL)', t: 'bool' },
      { k: 'excludedPaths', label: 'Chemins exclus', desc: 'Jamais demandés pendant le test (un chemin par ligne)', t: 'list', placeholder: '/admin\n/api/paiement' },
    ] },
  ],
};

const same = (a: V | undefined, b: V | undefined) => JSON.stringify(a) === JSON.stringify(b);
const fmtBytes = (n: number) => (n > 1e9 ? `${(n / 1e9).toFixed(1)} Go` : n > 1e6 ? `${(n / 1e6).toFixed(1)} Mo` : `${Math.round(n / 1e3)} Ko`);
const nf = (n: number) => n.toLocaleString('fr-FR');

/** Onglet de paramètres réels : charge l'état du serveur puis affiche le formulaire de la section. */
export function PlatformSection({ sec }: { sec: Sec }) {
  const [data, setData] = useState<Data | null>(null);
  const [err, setErr] = useState('');
  const load = useCallback(() => { api<Data>('/api/platform/settings').then(d => { setData(d); setErr(''); }, e => setErr(errorText(e))); }, []);
  useEffect(load, [load]);
  if (err) return <Card><div className="empty">{err}</div></Card>;
  if (!data) return <Card><div className="empty"><Loader2 size={16} className="spin" /> Chargement…</div></Card>;
  return (
    <>
      {sec === 'scans' && <Card className="set-group"><div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}><div><div className="lb"><Clock size={14} /> Maintenant : {data.offHours ? 'hors heures de bureau' : 'heures de bureau'}</div><div className="ds">Domaines vérifiés : {data.verifiedDomains.length ? data.verifiedDomains.join(', ') : 'aucun (Sécurité › Exposition externe)'}</div></div></div></Card>}
      {sec === 'pentest' && <Card className="set-group"><div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}><div><div className="lb">{data.pentestWindow ? 'Lancement refusé en ce moment' : 'Lancement autorisé en ce moment'}</div><div className="ds">{data.pentestWindow ?? 'Le test web OWASP Top 10 peut être lancé depuis Tests d\'intrusion, sur un domaine vérifié et après attestation d\'autorisation.'}</div></div><span className={`badge ${data.pentestWindow ? 'warn' : 'good'}`}>{data.pentestWindow ? 'Hors créneau' : 'Dans le créneau'}</span></div></Card>}
      <SectionForm key={JSON.stringify(data.values[sec])} sec={sec} saved={data.values[sec]} defaults={data.defaults[sec]} webAttestedBy={data.webAttestedBy} onSaved={load} />
      {sec === 'rules' && <BuiltinRules list={data.builtin} onChange={load} />}
      {sec === 'rules' && <CustomRules list={data.custom} onChange={load} />}
      {sec === 'rules' && <SigmaRules />}
      {sec === 'rules' && <ActiveResponseCard />}
      {sec === 'retention' && <Storage data={data} onChange={load} />}
      {sec === 'retention' && <IntegritySettings admin={currentUser().role === 'admin'} />}
      {sec === 'retention' && currentUser().role === 'admin' && <ArchiveSettings />}
    </>
  );
}

function SectionForm({ sec, saved, defaults, webAttestedBy, onSaved }: { sec: Sec; saved: Vals; defaults: Vals; webAttestedBy: string | null; onSaved: () => void }) {
  const [vals, setVals] = useState<Vals>(saved);
  const [attest, setAttest] = useState(false);
  const [busy, setBusy] = useState(false);
  const dirty = Object.keys(vals).filter(k => !same(vals[k], saved[k]));
  const set = (k: string, v: V) => setVals(x => ({ ...x, [k]: v }));
  const needAttest = sec === 'scans' && vals.webEvery !== 'off' && saved.webEvery === 'off';
  const save = () => {
    setBusy(true);
    api<{ values: Vals }>(`/api/platform/settings/${sec}`, { body: { values: vals, attest } })
      .then(() => { toast(`${dirty.length} paramètre(s) enregistré(s) · modification tracée`); onSaved(); }, e => { toast(errorText(e), 'crit'); setBusy(false); });
  };
  return (
    <>
      {FORMS[sec].map(g => (
        <Card key={g.title} className="set-group">
          <div className="gh"><b>{g.title}</b>{g.desc && <div>{g.desc}</div>}</div>
          {g.fields.map(f => <FieldRow key={f.k} f={f} v={vals[f.k]} dirty={!same(vals[f.k], saved[f.k])} isDefault={same(vals[f.k], defaults[f.k])} onChange={v => set(f.k, v)} />)}
          {g.fields.some(f => f.k === 'webEvery') && saved.webEvery !== 'off' && webAttestedBy && <div className="set-row" style={{ gridTemplateColumns: '1fr' }}><div className="ds">Attestation d'autorisation permanente donnée par <b>{webAttestedBy}</b>.</div></div>}
        </Card>
      ))}
      {dirty.length > 0 && (
        <div className="set-save">
          <div><b>{dirty.length} modification(s) non enregistrée(s)</b>
            {needAttest && <label className="row" style={{ gap: 8, fontSize: 12.5, marginTop: 6 }}><input type="checkbox" checked={attest} onChange={e => setAttest(e.target.checked)} />J'atteste être autorisé(e) à tester régulièrement les sites des domaines vérifiés (art. 323-1 du Code pénal).</label>}
          </div>
          <div className="row" style={{ marginLeft: 'auto', gap: 8 }}><button className="btn" onClick={() => setVals(saved)}>Annuler</button><button className="btn primary" disabled={busy || (needAttest && !attest)} onClick={save}><Check size={15} />Enregistrer</button></div>
        </div>
      )}
    </>
  );
}

function FieldRow({ f, v, dirty, isDefault, onChange }: { f: F; v: V; dirty: boolean; isDefault: boolean; onChange: (v: V) => void }) {
  let ctl: ReactNode = null;
  if (f.t === 'bool') ctl = <Toggle on={!!v} onChange={onChange} />;
  if (f.t === 'int') ctl = <div className="unit-input"><input type="number" value={Number(v)} min={f.min} max={f.max} onChange={e => onChange(Math.max(f.min, Math.min(f.max, Math.round(Number(e.target.value) || 0))))} />{f.unit && <span>{f.unit}</span>}</div>;
  if (f.t === 'enum') ctl = f.opts.length <= 3 && f.opts.every(([, l]) => l.length < 26) ? <Segmented value={String(v)} onChange={onChange} options={f.opts.map(([k, l]) => ({ v: k, l }))} /> : <select className="select" value={String(v)} onChange={e => onChange(e.target.value)}>{f.opts.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>;
  if (f.t === 'time') ctl = <input className="input" type="time" value={String(v)} onChange={e => onChange(e.target.value)} style={{ width: 130 }} />;
  if (f.t === 'days') { const a = v as number[]; ctl = <div className="chips" style={{ justifyContent: 'flex-end' }}>{[1, 2, 3, 4, 5, 6, 0].map(d => <button key={d} className={`chip ${a.includes(d) ? 'on' : ''}`} onClick={() => onChange(a.includes(d) ? a.filter(x => x !== d) : [...a, d])}>{DAYS[d]}</button>)}</div>; }
  if (f.t === 'list') ctl = <textarea className="input mono" rows={3} value={(v as string[]).join('\n')} placeholder={f.placeholder} onChange={e => onChange(e.target.value.split('\n'))} onBlur={e => onChange(e.target.value.split('\n').map(x => x.trim()).filter(Boolean))} style={{ fontSize: 12, minWidth: 280 }} />;
  return (
    <div className={`set-row ${dirty ? 'dirty' : ''}`}>
      <div><div className="lb">{f.label}{!isDefault && <span className="badge outline">modifié</span>}</div>{f.desc && <div className="ds">{f.desc}</div>}</div>
      <div className="ctl">{ctl}</div>
    </div>
  );
}

// ---------------------------------------------------------------- Règles intégrées
function BuiltinRules({ list, onChange }: { list: Builtin[]; onChange: () => void }) {
  const upd = (id: string, body: Record<string, unknown>) => api(`/api/rules/builtin/${id}`, { body }).then(() => { toast('Règle mise à jour · modification tracée'); onChange(); }, e => toast(errorText(e), 'crit'));
  return (
    <Card className="set-group">
      <div className="gh"><b>Règles intégrées</b><div>Désactivez une règle trop bruyante ou ajustez son niveau. Les connecteurs proposent aussi un niveau, surchargeable par vos propres règles.</div></div>
      <div className="table-wrap"><table className="table">
        <thead><tr><th>Règle</th><th>MITRE ATT&amp;CK</th><th>Niveau</th><th>Déclenchements</th><th style={{ textAlign: 'right' }}>Active</th></tr></thead>
        <tbody>{list.map(r => (
          <tr key={r.id} style={r.enabled ? undefined : { opacity: .55 }}>
            <td><b>{r.title ?? r.id}</b><div className="faint mono" style={{ fontSize: 11 }}>{r.id}</div></td>
            <td>{r.mitre ? <span className="mono" title={r.mitreName ?? ''}>{r.mitre}</span> : <span className="faint">—</span>}{r.mitreName && <div className="faint" style={{ fontSize: 11 }}>{r.mitreName}</div>}</td>
            <td><div className="unit-input" style={{ width: 90 }}><input type="number" min={0} max={15} defaultValue={r.override ?? r.level} onBlur={e => { const n = Number(e.target.value); if (Number.isInteger(n) && n !== (r.override ?? r.level)) void upd(r.id, { level: n === r.level ? null : n }); }} /></div>{r.override !== null && <div className="faint" style={{ fontSize: 11 }}>défaut {r.level}</div>}</td>
            <td className="mono">{nf(r.hits)}</td>
            <td style={{ textAlign: 'right' }}><Toggle on={r.enabled} onChange={on => void upd(r.id, { enabled: on })} /></td>
          </tr>))}</tbody>
      </table></div>
    </Card>
  );
}

// ---------------------------------------------------------------- Règles de l'organisation
const EMPTY = { title: '', level: 8, mitre: '', source: '', msg: '', field: '', fieldRe: '' };
function CustomRules({ list, onChange }: { list: Custom[]; onChange: () => void }) {
  const [edit, setEdit] = useState<Custom | 'new' | null>(null);
  const [del, setDel] = useState<Custom | null>(null);
  const act = (r: Custom, body: Record<string, unknown>, msg: string) => api(`/api/rules/custom/${r.id}`, { body }).then(() => { toast(msg); setDel(null); onChange(); }, e => toast(errorText(e), 'crit'));
  return (
    <Card className="set-group">
      <div className="gh row"><div><b>Règles de votre organisation</b><div>Prioritaires sur les règles intégrées. Conditions par expressions régulières (insensibles à la casse) ; les groupes nommés (?&lt;user&gt;…) deviennent des champs.</div></div><button className="btn sm primary" style={{ marginLeft: 'auto' }} onClick={() => setEdit('new')}><Plus size={13} />Nouvelle règle</button></div>
      {list.length ? <div className="table-wrap"><table className="table">
        <thead><tr><th>Règle</th><th>Conditions</th><th>Niveau</th><th>Déclenchements</th><th style={{ textAlign: 'right' }}>Actions</th></tr></thead>
        <tbody>{list.map(r => (
          <tr key={r.id} style={r.enabled ? undefined : { opacity: .55 }}>
            <td><b>{r.title}</b><div className="faint mono" style={{ fontSize: 11 }}>{r.id}{r.mitre ? ` · ${r.mitre}` : ''} · par {r.createdBy}</div></td>
            <td className="mono" style={{ fontSize: 11.5 }}>{[r.source && `source ~ ${r.source}`, r.msg && `message ~ ${r.msg}`, r.field && `${r.field} ~ ${r.fieldRe ?? '.'}`].filter(Boolean).map(x => <div key={x}>{x}</div>)}</td>
            <td><span className="badge">{r.level}</span></td>
            <td className="mono">{nf(r.hits)}</td>
            <td><div className="row-actions"><Toggle on={r.enabled} onChange={on => void act(r, { enabled: on }, on ? 'Règle activée' : 'Règle désactivée')} /><button className="icon-btn" aria-label="Modifier" onClick={() => setEdit(r)}><Pencil size={15} /></button><button className="icon-btn" aria-label="Supprimer" onClick={() => setDel(r)}><Trash2 size={15} /></button></div></td>
          </tr>))}</tbody>
      </table></div> : <div className="empty">Aucune règle personnalisée. Exemple : alerter (niveau 10) quand le message contient « sudo: .* COMMAND=/bin/bash » sur vos serveurs.</div>}
      {edit && <RuleModal rule={edit === 'new' ? null : edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); onChange(); }} />}
      {del && <Modal title="Supprimer la règle" icon={<Trash2 size={18} />} critical onClose={() => setDel(null)} footer={<><button className="btn" onClick={() => setDel(null)}>Annuler</button><button className="btn danger" onClick={() => void act(del, { delete: true }, 'Règle supprimée · tracé')}>Supprimer</button></>}>
        <p>La règle <b>{del.title}</b> ({del.id}) ne s'appliquera plus aux nouveaux événements. Les alertes déjà créées sont conservées.</p>
      </Modal>}
    </Card>
  );
}

function RuleModal({ rule, onClose, onSaved }: { rule: Custom | null; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState(rule ? { title: rule.title, level: rule.level, mitre: rule.mitre ?? '', source: rule.source ?? '', msg: rule.msg ?? '', field: rule.field ?? '', fieldRe: rule.fieldRe ?? '' } : EMPTY);
  const [test, setTest] = useState<{ scanned: number; matches: number; sample: { host: string; at: number; source: string; msg: string }[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof EMPTY, v: string | number) => { setF(x => ({ ...x, [k]: v })); setTest(null); };
  const run = () => api<NonNullable<typeof test>>('/api/rules/test', { body: f }).then(setTest, e => toast(errorText(e), 'crit'));
  const save = () => { setBusy(true); api(rule ? `/api/rules/custom/${rule.id}` : '/api/rules/custom', { body: f }).then(() => { toast(rule ? 'Règle modifiée · tracé' : 'Règle créée · active immédiatement'); onSaved(); }, e => { toast(errorText(e), 'crit'); setBusy(false); }); };
  const input = (k: keyof typeof EMPTY, label: string, ph: string, help?: string) => (
    <div className="field"><label>{label}</label><input className={`input ${k === 'title' ? '' : 'mono'}`} value={String(f[k])} placeholder={ph} onChange={e => set(k, e.target.value)} maxLength={300} />{help && <div className="faint" style={{ fontSize: 11.5, marginTop: 4 }}>{help}</div>}</div>
  );
  return (
    <Modal wide title={rule ? `Modifier ${rule.id}` : 'Nouvelle règle de détection'} icon={<ShieldAlert size={18} />} onClose={onClose}
      footer={<><button className="btn" onClick={() => void run()}><FlaskConical size={14} />Tester sur les derniers événements</button><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={busy || f.title.trim().length < 3} onClick={save}><Check size={14} />Enregistrer</button></>}>
      {input('title', 'Titre', 'Shell root lancé via sudo')}
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="field"><label>Niveau (0 à 15)</label><div className="unit-input"><input type="number" min={0} max={15} value={f.level} onChange={e => set('level', Math.max(0, Math.min(15, Math.round(Number(e.target.value) || 0))))} /></div><div className="faint" style={{ fontSize: 11.5, marginTop: 4 }}>7 = moyen · 10 = élevé · 12 = critique</div></div>
        {input('mitre', 'Technique MITRE ATT&CK (facultatif)', 'T1548')}
      </div>
      {input('source', 'Source (expression régulière)', 'sudo|sshd|windows-security', 'Programme ou journal d\'origine : sshd, sudo, windows-security, fortigate, okta, entra, kubernetes-audit…')}
      {input('msg', 'Message (expression régulière)', 'COMMAND=/bin/(ba)?sh')}
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        {input('field', 'Champ (facultatif)', 'src_ip')}
        {input('fieldRe', 'Valeur du champ (expression régulière)', '^(?!10\\.)')}
      </div>
      {test && <div className="verdict" style={{ marginTop: 6 }}><FlaskConical size={16} /><div><b>{test.matches} correspondance(s)</b> sur les {nf(test.scanned)} derniers événements.
        {test.sample.map((x, i) => <div key={i} className="mono faint" style={{ fontSize: 11.5, marginTop: 4 }}>{new Date(x.at).toLocaleString('fr-FR')} · {x.host} · {x.source} · {x.msg}</div>)}</div></div>}
    </Modal>
  );
}

// ---------------------------------------------------------------- Stockage et purge
function Storage({ data, onChange }: { data: Data; onChange: () => void }) {
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const s = data.storage; const p = data.purgePreview;
  const total = Object.values(p).reduce((a, x) => a + x, 0);
  const purge = () => { setBusy(true); api<{ deleted: Record<string, number> }>('/api/retention/purge', { body: {} }).then(r => { toast(`Purge terminée : ${nf(Object.values(r.deleted).reduce((a, x) => a + x, 0))} élément(s) supprimé(s)`); setConfirm(false); setBusy(false); onChange(); }, e => { toast(errorText(e), 'crit'); setBusy(false); }); };
  return (
    <Card className="set-group">
      <div className="gh row"><div><b>Stockage</b><div>Base SQLite du serveur (à inclure dans vos sauvegardes)</div></div>
        <button className="btn sm" style={{ marginLeft: 'auto' }} disabled={!total || !!data.values.retention.legalHold} onClick={() => setConfirm(true)}><Archive size={13} />Purger maintenant</button></div>
      <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 0 }}>
        {[['Taille de la base', fmtBytes(s.dbBytes)], ['Événements', nf(s.events)], ['dont alertes', nf(s.alerts)], ['Métriques', nf(s.metrics)], ['Journal d\'audit', `${nf(s.audit)} (jamais purgé)`], ['Plus ancien événement', s.oldestEvent ? new Date(s.oldestEvent).toLocaleDateString('fr-FR') : '—']].map(([k, v]) => (
          <div key={k} style={{ padding: '12px 20px', borderTop: '1px solid var(--border)' }}><div className="faint" style={{ fontSize: 11.5 }}>{k}</div><b>{v}</b></div>
        ))}
      </div>
      <div className="row" style={{ gap: 10, padding: '12px 20px', background: 'var(--card-2)', fontSize: 13, borderTop: '1px solid var(--border)' }}><Database size={16} className="faint" />
        {data.values.retention.legalHold ? 'Gel légal actif : aucune suppression.' : total ? `Prochaine purge : ${nf(total)} élément(s) au-delà des durées enregistrées (alertes ${nf(p.alerts)}, événements ${nf(p.events)}, métriques ${nf(p.metrics)}, tâches ${nf(p.jobs)}, scans ${nf(p.scans)}).` : 'Rien à purger avec les durées enregistrées.'}</div>
      {confirm && <Modal title="Purger maintenant" icon={<Archive size={18} />} critical onClose={() => setConfirm(false)} footer={<><button className="btn" onClick={() => setConfirm(false)}>Annuler</button><button className="btn danger" disabled={busy} onClick={purge}>Supprimer {nf(total)} élément(s)</button></>}>
        <p>Les données plus anciennes que les durées enregistrées seront <b>supprimées définitivement</b> : {nf(total)} élément(s). La purge est tracée dans le journal d'audit.</p>
      </Modal>}
    </Card>
  );
}
