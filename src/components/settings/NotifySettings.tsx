// Paramètres › Notifications : canaux d'alerte réels (e-mail SMTP, Teams, Slack, Mattermost, Discord, webhook)
// et modèles de messages personnalisables (HTML pour l'e-mail, Markdown pour les messageries).
// L'aperçu HTML est rendu par le serveur dans une iframe isolée (sandbox sans script, CSP « default-src 'none' »).
import { useCallback, useEffect, useState } from 'react';
import { Mail, Trash2, Send, Loader2, Pause, Play, Eye, Save, RotateCcw, Code2, CheckCircle2, AlertTriangle, Copy } from 'lucide-react';
import { Card, Modal, Segmented, BrandIcon } from '../ui';
import { DemoNotice } from '../DemoNotice';
import { toast } from '../toast';
import { api, errorText } from '../../data/api';
import { DEMO } from '../../data/mock';
import { remoteState, ago } from '../../data/remote';

type Type = 'email' | 'teams' | 'slack' | 'mattermost' | 'discord' | 'webhook';
interface Channel { id: string; type: Type; name: string; host: string; minLevel: number; enabled: boolean; digest?: boolean; createdBy: string; createdAt: number; lastOk: number | null; lastError: string | null; smtp?: { host: string; port: number; security: string; user: string | null; from: string; fromName: string; to: string[] } }
interface Tpl { type: Type; language: string; subject: boolean | string; max: number; note: string; body: string; custom: boolean; updatedBy?: string; updatedAt?: number; defaultSubject?: string }
const TYPES: { t: Type; label: string; logo: string; url?: string; help: string }[] = [
  { t: 'email', label: 'E-mail (SMTP)', logo: 'microsoft', help: 'Serveur d\'envoi de votre messagerie : Microsoft 365 (smtp.office365.com, 587, STARTTLS), Google Workspace (smtp.gmail.com, 587, mot de passe d\'application), ou relais interne.' },
  { t: 'teams', label: 'Microsoft Teams', logo: 'teams', url: 'https://….webhook.office.com/… ou https://….logic.azure.com/…', help: 'Dans le canal Teams : ⋯ › Workflows › « Publier dans un canal lorsqu\'une requête webhook est reçue », puis copiez l\'URL générée.' },
  { t: 'slack', label: 'Slack', logo: 'slack', url: 'https://hooks.slack.com/services/…', help: 'api.slack.com/apps › Create App › Incoming Webhooks › Add New Webhook to Workspace, choisissez le canal.' },
  { t: 'mattermost', label: 'Mattermost', logo: 'mattermost', url: 'https://mattermost.votre-domaine.fr/hooks/…', help: 'Menu principal › Intégrations › Webhooks entrants › Ajouter, choisissez le canal.' },
  { t: 'discord', label: 'Discord', logo: 'discord', url: 'https://discord.com/api/webhooks/…', help: 'Paramètres du salon › Intégrations › Webhooks › Nouveau webhook › Copier l\'URL.' },
  { t: 'webhook', label: 'Webhook générique (JSON signé)', logo: 'webhook', url: 'https://outil-interne.votre-domaine.fr/alertes', help: 'Pour votre outil de ticketing ou d\'astreinte : Sygnx envoie un JSON signé HMAC-SHA256. Le secret de signature est affiché une seule fois.' },
];
const label = (t: Type) => TYPES.find(x => x.t === t)!.label;
const LEVELS = [{ v: '12', l: 'Critique (≥ 12)' }, { v: '10', l: 'Élevée (≥ 10)' }, { v: '7', l: 'Moyenne (≥ 7)' }, { v: '3', l: 'Toutes (≥ 3)' }];

const DEMO_CHANNELS: Channel[] = [
  { id: 'd1', type: 'email', name: 'Équipe SecOps', host: 'smtp.office365.com:587', minLevel: 10, enabled: true, digest: true, createdBy: 'visiteur-demo', createdAt: Date.now() - 9e8, lastOk: Date.now() - 4e6, lastError: null, smtp: { host: 'smtp.office365.com', port: 587, security: 'starttls', user: 'alertes@groupe-horizon.example', from: 'alertes@groupe-horizon.example', fromName: 'Sygnx', to: ['secops@groupe-horizon.example'] } },
  { id: 'd2', type: 'teams', name: 'Canal SOC', host: 'prod-00.westeurope.logic.azure.com', minLevel: 12, enabled: true, createdBy: 'visiteur-demo', createdAt: Date.now() - 8e8, lastOk: Date.now() - 2e7, lastError: null },
];

export function NotifySettings() {
  const admin = DEMO || remoteState().me?.role === 'admin';
  const [list, setList] = useState<Channel[] | null>(DEMO ? DEMO_CHANNELS : null);
  const [add, setAdd] = useState<Type | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [busy, setBusy] = useState('');
  const [del, setDel] = useState<Channel | null>(null);
  const load = useCallback(() => { if (!DEMO) void api<Channel[]>('/api/notify/channels').then(setList, e => toast(errorText(e), 'crit')); }, []);
  useEffect(load, [load]);
  const demo = () => { toast('Démo : aucun message n\'est envoyé, rien n\'est enregistré.', 'info'); return true; };
  const test = (c: Channel) => {
    if (DEMO && demo()) return;
    setBusy(c.id);
    void api<Channel>(`/api/notify/channels/${c.id}/test`, { method: 'POST', body: {} }).then(() => { toast(`Message de test envoyé à ${c.name}`); load(); }, e => { toast(errorText(e), 'crit'); load(); }).finally(() => setBusy(''));
  };
  const update = (c: Channel, body: { minLevel?: number; enabled?: boolean; digest?: boolean }) => {
    if (DEMO) { setList(l => l!.map(x => (x.id === c.id ? { ...x, ...body } : x))); return; }
    void api<Channel>(`/api/notify/channels/${c.id}/update`, { method: 'POST', body }).then(() => { toast('Canal modifié · modification tracée'); load(); }, e => toast(errorText(e), 'crit'));
  };
  const remove = () => {
    const c = del!; setDel(null);
    if (DEMO) { setList(l => l!.filter(x => x.id !== c.id)); demo(); return; }
    void api(`/api/notify/channels/${c.id}/delete`, { method: 'POST', body: {} }).then(() => { toast(`${c.name} supprimé · action tracée`); load(); }, e => toast(errorText(e), 'crit'));
  };
  return (
    <>
      {DEMO && <DemoNotice what="Canaux et modèles d'exemple : aucun message n'est envoyé depuis la démo." />}
      <Card className="set-group">
        <div className="gh row"><div><b>Canaux d'alerte</b><div>Toutes les 30 secondes, les nouvelles alertes au-dessus du niveau choisi sont regroupées en un seul message par canal. Chaque canal est testé avant d'être enregistré.</div></div>
          {admin && <div style={{ marginLeft: 'auto', position: 'relative' }}><select className="select" style={{ height: 32 }} value="" aria-label="Ajouter un canal" onChange={e => setAdd(e.target.value as Type)}><option value="" disabled>+ Ajouter un canal…</option>{TYPES.map(t => <option key={t.t} value={t.t}>{t.label}</option>)}</select></div>}</div>
        {!list ? <div className="empty"><Loader2 size={15} className="spin" /> Chargement…</div> : !list.length ? <div className="empty">Aucun canal : les alertes ne sont visibles que dans la console. Ajoutez au moins un e-mail ou une messagerie d'équipe.</div>
          : list.map(c => (
            <div className="set-row" key={c.id} style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
              <div className="row" style={{ gap: 12, alignItems: 'flex-start' }}><BrandIcon name={TYPES.find(t => t.t === c.type)?.logo ?? 'webhook'} size={30} />
                <div><div className="lb">{c.name} <span className="faint" style={{ fontWeight: 400 }}>· {label(c.type)}</span></div>
                  <div className="ds">{c.smtp ? <>{c.smtp.to.join(', ')} · via {c.host} ({c.smtp.security === 'tls' ? 'TLS' : c.smtp.security === 'starttls' ? 'STARTTLS' : 'non chiffré'})</> : c.host} · ajouté par {c.createdBy}</div>
                  <label className="row" style={{ gap: 6, fontSize: 12.5, marginTop: 5, cursor: admin ? 'pointer' : 'default' }}><input type="checkbox" disabled={!admin} checked={!!c.digest} onChange={e => update(c, { digest: e.target.checked })} />Rapport hebdomadaire (lundi 8 h)</label>
                  <div style={{ fontSize: 12, marginTop: 3 }}>{c.lastError ? <span style={{ color: 'var(--crit-ink)' }}><AlertTriangle size={12} /> Dernier envoi en échec : {c.lastError}</span> : c.lastOk ? <span className="faint"><CheckCircle2 size={12} color="var(--good)" /> Dernier envoi réussi {ago(c.lastOk)}</span> : null}</div></div></div>
              <div className="ctl row" style={{ gap: 6 }}>
                <select className="select" style={{ height: 32, width: 150 }} disabled={!admin} value={String(c.minLevel >= 12 ? 12 : c.minLevel >= 10 ? 10 : c.minLevel >= 7 ? 7 : 3)} aria-label="Niveau minimal" onChange={e => update(c, { minLevel: Number(e.target.value) })}>{LEVELS.map(l => <option key={l.v} value={l.v}>{l.l}</option>)}</select>
                {admin && <><button className="btn sm" disabled={busy === c.id} onClick={() => test(c)}>{busy === c.id ? <Loader2 size={13} className="spin" /> : <Send size={13} />}Tester</button>
                  <button className="icon-btn" title={c.enabled ? 'Suspendre' : 'Réactiver'} aria-label={c.enabled ? 'Suspendre' : 'Réactiver'} onClick={() => update(c, { enabled: !c.enabled })}>{c.enabled ? <Pause size={15} /> : <Play size={15} />}</button>
                  <button className="icon-btn" title="Supprimer" aria-label="Supprimer" onClick={() => setDel(c)}><Trash2 size={15} /></button></>}
              </div>
            </div>))}
      </Card>
      <WeeklyDigest admin={admin} count={(list ?? []).filter(c => c.enabled && c.digest).length} />
      <Templates admin={admin} />
      {add && <AddChannel type={add} onClose={() => setAdd(null)} onDone={(s) => { setAdd(null); load(); if (s) setSecret(s); }} />}
      {secret && <Modal title="Secret de signature du webhook" icon={<Code2 size={18} />} onClose={() => setSecret(null)} footer={<button className="btn primary" onClick={() => setSecret(null)}>J'ai copié le secret</button>}>
        <p style={{ marginTop: 0 }}>Affiché une seule fois. Votre outil vérifie chaque message avec HMAC-SHA256(secret, X-Sygnx-Timestamp + "." + corps) comparé à l'en-tête X-Sygnx-Signature.</p>
        <div className="row" style={{ gap: 8 }}><code className="mono" style={{ flex: 1, wordBreak: 'break-all' }}>{secret}</code><button className="btn sm" onClick={() => { void navigator.clipboard.writeText(secret); toast('Copié', 'info'); }}><Copy size={13} />Copier</button></div>
      </Modal>}
      {del && <Modal title={`Supprimer « ${del.name} » ?`} icon={<Trash2 size={18} />} critical onClose={() => setDel(null)}
        footer={<><button className="btn" onClick={() => setDel(null)}>Annuler</button><button className="btn danger" onClick={remove}><Trash2 size={14} />Supprimer</button></>}>
        <p style={{ margin: 0 }}>Plus aucune alerte ne sera envoyée vers ce canal. Les identifiants enregistrés sont effacés. L'action est tracée.</p>
      </Modal>}
    </>
  );
}

function AddChannel({ type, onClose, onDone }: { type: Type; onClose: () => void; onDone: (secret?: string) => void }) {
  const meta = TYPES.find(t => t.t === type)!;
  const [f, setF] = useState({ name: '', url: '', minLevel: '10', smtpHost: '', smtpPort: '587', security: 'starttls', smtpUser: '', smtpPass: '', from: '', fromName: 'Sygnx', to: '' });
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF(x => ({ ...x, [k]: e.target.value }));
  const ok = f.name.trim().length >= 1 && (type === 'email' ? f.smtpHost && f.from && f.to : f.url.startsWith('https://'));
  const submit = () => {
    if (DEMO) { toast('Démo : aucun canal n\'est créé ni testé.', 'info'); onClose(); return; }
    setBusy(true);
    const body = type === 'email' ? { type, name: f.name, minLevel: Number(f.minLevel), smtpHost: f.smtpHost.trim(), smtpPort: Number(f.smtpPort), security: f.security, smtpUser: f.smtpUser, smtpPass: f.smtpPass, from: f.from.trim(), fromName: f.fromName, to: f.to }
      : { type, name: f.name, minLevel: Number(f.minLevel), url: f.url.trim() };
    void api<Channel & { secret: string | null }>('/api/notify/channels', { body }).then(r => { toast(`${f.name} connecté : un message de test vient d'être envoyé · action tracée`); onDone(r.secret ?? undefined); }, e => toast(errorText(e), 'crit')).finally(() => setBusy(false));
  };
  return (
    <Modal wide title={`Nouveau canal · ${meta.label}`} icon={<BrandIcon name={meta.logo} size={22} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!ok || busy} onClick={submit}>{busy ? <Loader2 size={14} className="spin" /> : <Send size={14} />}Tester et enregistrer</button></>}>
      <p className="faint" style={{ marginTop: 0, fontSize: 13 }}>{meta.help}</p>
      <div className="grid" style={{ gridTemplateColumns: '2fr 1fr', gap: 12 }}>
        <div className="field"><label htmlFor="nc-name">Nom du canal</label><input id="nc-name" className="input" maxLength={80} value={f.name} onChange={set('name')} placeholder={type === 'email' ? 'Équipe SecOps' : 'Canal SOC'} /></div>
        <div className="field"><label htmlFor="nc-lvl">Alertes envoyées</label><select id="nc-lvl" className="select" value={f.minLevel} onChange={set('minLevel')}>{LEVELS.map(l => <option key={l.v} value={l.v}>{l.l}</option>)}</select></div>
      </div>
      {type === 'email' ? <>
        <div className="grid" style={{ gridTemplateColumns: '2fr 1fr 1.4fr', gap: 12 }}>
          <div className="field"><label htmlFor="nc-host">Serveur SMTP</label><input id="nc-host" className="input mono" value={f.smtpHost} onChange={set('smtpHost')} placeholder="smtp.office365.com" /></div>
          <div className="field"><label htmlFor="nc-port">Port</label><input id="nc-port" className="input mono" inputMode="numeric" value={f.smtpPort} onChange={e => setF(x => ({ ...x, smtpPort: e.target.value.replace(/\D/g, '').slice(0, 5) }))} /></div>
          <div className="field"><label>Chiffrement</label><Segmented value={f.security} onChange={v => setF(x => ({ ...x, security: v, smtpPort: v === 'tls' ? '465' : v === 'starttls' ? '587' : '25' }))} options={[{ v: 'starttls', l: 'STARTTLS' }, { v: 'tls', l: 'TLS' }, { v: 'none', l: 'Aucun' }]} /></div>
        </div>
        <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
          <div className="field"><label htmlFor="nc-user">Identifiant (facultatif)</label><input id="nc-user" className="input" autoComplete="off" value={f.smtpUser} onChange={set('smtpUser')} placeholder="alertes@votre-entreprise.fr" /></div>
          <div className="field"><label htmlFor="nc-pass">Mot de passe ou mot de passe d'application</label><input id="nc-pass" className="input" type="password" autoComplete="new-password" value={f.smtpPass} onChange={set('smtpPass')} /></div>
          <div className="field"><label htmlFor="nc-from">Adresse d'expédition</label><input id="nc-from" className="input" value={f.from} onChange={set('from')} placeholder="alertes@votre-entreprise.fr" /></div>
          <div className="field"><label htmlFor="nc-fromn">Nom affiché</label><input id="nc-fromn" className="input" maxLength={80} value={f.fromName} onChange={set('fromName')} /></div>
        </div>
        <div className="field"><label htmlFor="nc-to">Destinataires (jusqu'à 20, séparés par des virgules)</label><input id="nc-to" className="input" value={f.to} onChange={set('to')} placeholder="secops@votre-entreprise.fr, astreinte@votre-entreprise.fr" /></div>
        <p className="faint" style={{ fontSize: 12, margin: 0 }}>Le certificat du serveur SMTP est toujours vérifié. L'authentification est refusée sans chiffrement. Le mot de passe est chiffré sur le serveur Sygnx et n'est jamais réaffiché.</p>
      </> : <div className="field"><label htmlFor="nc-url">URL du webhook</label><input id="nc-url" className="input mono" value={f.url} onChange={set('url')} placeholder={meta.url} autoComplete="off" />
        <span className="faint" style={{ fontSize: 12 }}>L'URL contient un jeton secret : elle est chiffrée sur le serveur et jamais réaffichée.</span></div>}
    </Modal>
  );
}

// ---------------------------------------------------------------- Modèles
const DEMO_TPL: Tpl[] = [
  { type: 'email', language: 'HTML', subject: '[Sygnx] {{titre}} — {{organisation}}', max: 65536, note: 'HTML complet avec styles en ligne. Scripts, formulaires, iframes et liens javascript: refusés.', body: '<!doctype html>\n<html lang="fr">\n<body style="font-family:Segoe UI,Arial,sans-serif">\n  <h2 style="color:{{couleur}}">{{titre}}</h2>\n  <p>{{organisation}} · {{date}}</p>\n  {{#alertes}}<p><b>{{severite}}</b> · {{machine}} · {{message}}</p>{{/alertes}}\n  <a href="{{console}}">Ouvrir la console</a>\n</body>\n</html>', custom: false, defaultSubject: '[Sygnx] {{titre}} — {{organisation}}' },
  { type: 'teams', language: 'Markdown (Adaptive Card)', subject: false, max: 3500, note: '**gras**, _italique_, listes, liens.', body: '**{{titre}}** — {{organisation}}\n{{#alertes}}- **{{severite}}** · {{machine}} : {{message}}\n{{/alertes}}[Ouvrir la console]({{console}})', custom: false },
];
function Templates({ admin }: { admin: boolean }) {
  const [tpls, setTpls] = useState<Tpl[] | null>(DEMO ? DEMO_TPL : null);
  const [vars, setVars] = useState<[string, string][]>([]);
  const [type, setType] = useState<Type>('email');
  useEffect(() => { if (!DEMO) void api<{ templates: Tpl[]; variables: [string, string][] }>('/api/notify/templates').then(r => { setTpls(r.templates); setVars(r.variables); }, e => toast(errorText(e), 'crit')); }, []);
  const cur = tpls?.find(t => t.type === type);
  if (!tpls || !cur) return <Card><div className="empty"><Loader2 size={15} className="spin" /> Chargement des modèles…</div></Card>;
  const update = (r: Partial<Tpl>) => setTpls(l => l!.map(t => (t.type === type ? { ...t, ...r, type } : t)));
  return (
    <Card className="set-group">
      <div className="gh"><b>Modèles de messages</b><div>Un modèle professionnel est fourni pour chaque canal ; les administrateurs peuvent le personnaliser. Les variables entre doubles accolades sont remplacées à l'envoi (et échappées : une donnée d'alerte ne peut pas injecter de code).</div></div>
      <div style={{ padding: '14px 20px' }}>
        <Segmented value={type} onChange={setType} options={tpls.map(t => ({ v: t.type, l: t.type === 'webhook' ? 'Webhook' : label(t.type).replace(' (SMTP)', '') }))} />
        <Editor key={`${cur.type}:${cur.updatedAt ?? 0}:${cur.custom}`} cur={cur} vars={vars} admin={admin} onSaved={update} />
      </div>
    </Card>
  );
}

function Editor({ cur, vars, admin, onSaved }: { cur: Tpl; vars: [string, string][]; admin: boolean; onSaved: (t: Partial<Tpl>) => void }) {
  const type = cur.type;
  const [subject, setSubject] = useState(() => subjectOf(cur));
  const [body, setBody] = useState(cur.body);
  const [preview, setPreview] = useState<{ subject?: string; text: string; id?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const dirty = body !== cur.body || (cur.type === 'email' && subject !== subjectOf(cur));
  const doPreview = () => {
    if (DEMO) { toast('Démo : l\'aperçu est généré par le serveur Sygnx, indisponible ici.', 'info'); return; }
    setBusy(true);
    void api<{ subject?: string; text: string; previewId?: string }>('/api/notify/preview', { body: { type, body, subject } }).then(r => setPreview({ subject: r.subject, text: r.text, id: r.previewId }), e => toast(errorText(e), 'crit')).finally(() => setBusy(false));
  };
  const save = () => {
    if (DEMO) { toast('Démo : le modèle n\'est pas enregistré.', 'info'); return; }
    void api<Tpl>(`/api/notify/templates/${type}`, { body: { body, subject } }).then(r => { onSaved(r); toast('Modèle enregistré · modification tracée'); }, e => toast(errorText(e), 'crit'));
  };
  const reset = () => {
    if (DEMO) { setBody(cur.body); setSubject(subjectOf(cur)); return; }
    void api<Tpl>(`/api/notify/templates/${type}/reset`, { method: 'POST', body: {} }).then(r => { onSaved({ ...r, updatedAt: undefined, updatedBy: undefined }); toast('Modèle par défaut rétabli · action tracée'); }, e => toast(errorText(e), 'crit'));
  };
  return (
    <>
        <div className="row" style={{ gap: 8, margin: '12px 0', flexWrap: 'wrap' }}>
          <span className="badge info"><Code2 size={12} />Format accepté : {cur.language}</span>
          {cur.max > 0 && <span className="badge">{(cur.max >= 2048 ? `${Math.round(cur.max / 1024)} Ko` : `${cur.max} caractères`)} au maximum</span>}
          {type === 'webhook' ? null : cur.custom ? <span className="badge warn">Personnalisé{cur.updatedBy ? ` par ${cur.updatedBy}` : ''}{cur.updatedAt ? ` · ${ago(cur.updatedAt)}` : ''}</span> : <span className="badge good">Modèle Sygnx par défaut</span>}
        </div>
        <p className="faint" style={{ fontSize: 12.5, marginTop: 0 }}>{cur.note}</p>
        {type === 'webhook' ? <pre className="cmd-block">{'{\n  "source": "sygnx",\n  "at": "2026-12-16T09:00:00.000Z",\n  "title": "3 nouvelle(s) alerte(s)",\n  "level": 12, "severity": "critical",\n  "lines": ["…"],\n  "alerts": [{ "level": 12, "host": "srv-web-01", "source": "auth", "message": "…", "rule": "SX-5715", "at": "…" }]\n}'}</pre> : <>
          {cur.subject !== false && <div className="field"><label htmlFor="tpl-subj">Objet de l'e-mail</label><input id="tpl-subj" className="input" maxLength={200} disabled={!admin} value={subject} onChange={e => setSubject(e.target.value)} /></div>}
          <div className="field"><label htmlFor="tpl-body">Corps du message ({cur.language})</label>
            <textarea id="tpl-body" className="input mono" rows={type === 'email' ? 18 : 9} style={{ fontSize: 12, lineHeight: 1.5 }} spellCheck={false} disabled={!admin} value={body} onChange={e => setBody(e.target.value)} /></div>
          <details style={{ marginBottom: 12 }}><summary className="faint" style={{ cursor: 'pointer', fontSize: 13 }}>Variables disponibles</summary>
            <table className="table" style={{ marginTop: 8 }}><tbody>{(vars.length ? vars : [['titre', 'Titre du message'], ['organisation', 'Nom de votre organisation'], ['#alertes … /alertes', 'Bloc répété pour chaque alerte']] as [string, string][]).map(([k, d]) => <tr key={k}><td className="mono" style={{ whiteSpace: 'nowrap' }}>{`{{${k}}}`}</td><td className="faint">{d}</td></tr>)}</tbody></table></details>
          <div className="row" style={{ gap: 8 }}>
            <button className="btn" disabled={busy} onClick={doPreview}>{busy ? <Loader2 size={14} className="spin" /> : <Eye size={14} />}Aperçu avec des alertes d'exemple</button>
            {admin && <><button className="btn primary" disabled={!dirty} onClick={save}><Save size={14} />Enregistrer</button>
              <button className="btn" disabled={!cur.custom && !dirty} onClick={reset}><RotateCcw size={14} />Rétablir le modèle par défaut</button></>}
          </div>
          {preview && <div style={{ marginTop: 14 }}>
            {preview.subject !== undefined && <div className="field"><label>Objet</label><div className="code">{preview.subject}</div></div>}
            {preview.id ? <iframe title="Aperçu de l'e-mail" sandbox="" src={`/api/notify/preview/${preview.id}`} style={{ width: '100%', height: 520, border: '1px solid var(--border)', borderRadius: 8, background: '#fff' }} />
              : <pre className="code" style={{ whiteSpace: 'pre-wrap', maxHeight: 360, overflow: 'auto' }}>{preview.text}</pre>}
          </div>}
        </>}
        {!admin && <p className="faint" style={{ fontSize: 12.5 }}><Mail size={12} /> Seuls les administrateurs peuvent modifier les modèles.</p>}
    </>
  );
}
const subjectOf = (t: Tpl) => (typeof t.subject === 'string' ? t.subject : t.defaultSubject ?? '');

/** Rapport hebdomadaire : la semaine écoulée en une page (score, alertes, incidents, machines hors ligne, NIS2). */
function WeeklyDigest({ admin, count }: { admin: boolean; count: number }) {
  const [preview, setPreview] = useState<{ id?: string; subject: string; text: string } | null>(null);
  const [busy, setBusy] = useState<'' | 'preview' | 'send'>('');
  const show = () => {
    if (DEMO) { setPreview({ subject: 'Sygnx · semaine du 14 décembre au 21 décembre · score 78/100 · 1 incident(s) critique(s)', text: 'Score de sécurité : 78/100 (+8 en 7 jours).\n1 incident(s) critique(s) encore ouvert(s) : à traiter en priorité.\n3 machine(s) ne remontent plus : srv-backup-02, pc-rh-04, nas-archives.\n\nAlertes : 214 (6 critiques, 21 élevées) · Incidents : 4 nouveaux, 5 clos, 2 ouverts · Machines : 9/12' }); return; }
    setBusy('preview');
    void api<{ id: string; subject: string; text: string }>('/api/notify/digest/preview', { method: 'POST', body: {} }).then(setPreview, e => toast(errorText(e), 'crit')).finally(() => setBusy(''));
  };
  const send = () => {
    if (DEMO) { toast('Démo : aucun message n\'est envoyé.', 'info'); return; }
    setBusy('send');
    void api<{ sent: number; failed: number }>('/api/notify/digest/send', { method: 'POST', body: {} })
      .then(r => toast(r.failed ? `Rapport envoyé à ${r.sent} canal(aux), ${r.failed} en échec (voir le canal)` : `Rapport envoyé à ${r.sent} canal(aux) · action tracée`, r.failed ? 'crit' : 'good'), e => toast(errorText(e), 'crit'))
      .finally(() => setBusy(''));
  };
  return (
    <Card className="set-group">
      <div className="gh row"><div><b>Rapport hebdomadaire</b><div>Chaque lundi à 8 h (heure de Paris) : score et tendance, alertes par gravité, incidents ouverts et clos, machines qui ne remontent plus, déclarations NIS2 en cours. {count ? `${count} canal(aux) abonné(s).` : 'Cochez « Rapport hebdomadaire » sur un canal pour le recevoir.'}</div></div>
        <div className="row" style={{ marginLeft: 'auto', gap: 6 }}>
          <button className="btn sm" disabled={!!busy} onClick={show}>{busy === 'preview' ? <Loader2 size={13} className="spin" /> : <Eye size={13} />}Aperçu</button>
          {admin && <button className="btn sm" disabled={!!busy || !count} onClick={send}>{busy === 'send' ? <Loader2 size={13} className="spin" /> : <Send size={13} />}Envoyer maintenant</button>}
        </div></div>
      {preview && <div className="set-row" style={{ display: 'block' }}>
        <div className="field"><label>Objet</label><div className="code">{preview.subject}</div></div>
        {preview.id ? <iframe title="Aperçu du rapport hebdomadaire" sandbox="" src={`/api/notify/preview/${preview.id}`} style={{ width: '100%', height: 620, border: '1px solid var(--border)', borderRadius: 8, background: '#fff' }} />
          : <pre className="code" style={{ whiteSpace: 'pre-wrap' }}>{preview.text}</pre>}
      </div>}
    </Card>
  );
}
