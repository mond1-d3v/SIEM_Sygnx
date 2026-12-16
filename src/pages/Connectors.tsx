// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useCallback, useEffect, useState } from 'react';
import { Plug, CheckCircle2, AlertTriangle, Settings2, Loader2, Search, Send, Trash2, Clock, Copy } from 'lucide-react';
import { BrandIcon, Modal, Help } from '../components/ui';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { type Connector, CONNECTOR_CATS, DEMO } from '../data/mock';
import { api, errorText } from '../data/api';
import { remoteState } from '../data/remote';
import { useConnectors, setConnector } from '../data/identity';
import { PAGE_HELP } from '../data/help';
import { openSettings } from '../lib/nav';
import { ApiConnectorModal, type ApiConnector } from '../components/ConnectorConfig';

/** Connecteurs réellement disponibles dans l'espace réel : canaux d'alerte (envoi des alertes du SIEM). */
const NOTIFY: Record<string, { type: string; help: string; placeholder: string }> = {
  k12: { type: 'slack', help: 'Slack › Applications › Incoming Webhooks › Ajouter à un canal, puis copiez l\'URL du webhook.', placeholder: 'https://hooks.slack.com/services/T…/B…/…' },
  k50: { type: 'teams', help: 'Teams › canal › Workflows › « Publier dans un canal lorsqu\'une requête webhook est reçue », puis copiez l\'URL.', placeholder: 'https://….logic.azure.com/workflows/…' },
  k51: { type: 'mattermost', help: 'Mattermost › Intégrations › Webhooks entrants › Ajouter, puis copiez l\'URL.', placeholder: 'https://mattermost.votre-domaine.fr/hooks/…' },
  k52: { type: 'discord', help: 'Discord › Paramètres du salon › Intégrations › Webhooks › Nouveau webhook › Copier l\'URL.', placeholder: 'https://discord.com/api/webhooks/…' },
  k53: { type: 'email', help: 'Serveur SMTP de votre messagerie (Microsoft 365, Google Workspace ou relais interne).', placeholder: '' },
  k54: { type: 'webhook', help: 'Chaque envoi est un POST JSON signé : en-têtes X-Sygnx-Timestamp et X-Sygnx-Signature = sha256=HMAC(secret, horodatage + "." + corps).', placeholder: 'https://outil.votre-domaine.fr/webhooks/sygnx' },
};
/** Équipements qui envoient leurs journaux en syslog vers Sygnx (page Sources de journaux). */
const SYSLOG: Record<string, string> = { k9: 'pfSense / OPNsense', k28: 'FortiGate', k29: 'Cisco / Meraki', k30: 'UniFi', k31: 'MikroTik', k3: 'VMware ESXi', k42: 'Synology', k43: 'TrueNAS' };
const BADGE: Record<string, string> = { pull: 'API', push: 'Webhook', action: 'Tickets', syslog: 'Via syslog', agent: 'Via l\'agent' };
interface Channel { id: string; type: string; name: string; host: string; minLevel: number; enabled: boolean; createdBy: string; createdAt: number; lastOk: number | null; lastError: string | null }

export default function Connectors() {
  const local = useConnectors();
  const [channels, setChannels] = useState<Channel[]>([]);
  const [apis, setApis] = useState<Record<string, ApiConnector>>({});
  const loadChannels = useCallback(() => {
    if (DEMO) return;
    void api<Channel[]>('/api/notify/channels').then(setChannels, () => undefined);
    void api<ApiConnector[]>('/api/connectors').then(l => setApis(Object.fromEntries(l.map(x => [x.id, x]))), () => undefined);
  }, []);
  useEffect(loadChannels, [loadChannels]);
  // Espace réel : seuls les canaux d'alerte enregistrés sur le serveur sont « connectés ».
  const list: Connector[] = DEMO ? local : local.map(c => {
    const a = apis[c.id];
    if (a?.configured) return { ...c, status: a.lastError ? 'error' : 'connected', detail: a.lastError ? `Erreur : ${a.lastError}` : !a.enabled ? 'Suspendu' : a.mode === 'pull' ? `${a.total.toLocaleString('fr-FR')} événement(s) collecté(s)` : a.mode === 'push' ? `${a.total.toLocaleString('fr-FR')} événement(s) reçu(s)` : `${a.total} ticket(s) créé(s)` };
    const n = NOTIFY[c.id]; const mine = n ? channels.filter(x => x.type === n.type) : [];
    if (!mine.length) return c;
    const bad = mine.find(x => x.lastError);
    return { ...c, status: bad ? 'error' : 'connected', detail: bad ? `Dernier envoi refusé : ${bad.lastError}` : `${mine.length} canal(aux) · ${mine.map(x => x.name).join(', ')}` };
  });
  const [cfg, setCfg] = useState<Connector | null>(null);
  const [busy, setBusy] = useState(false);
  const save = () => { setBusy(true); setTimeout(() => { setBusy(false); setConnector(cfg!.id, { status: 'connected', detail: 'Connexion testée avec succès · sync initiale en cours' }); record({ category: 'integration', action: `Configuration du connecteur ${cfg!.name}`, target: cfg!.name, command: `sygnx connector add ${cfg!.icon} --test --read-only --secret-ref vault://connectors/${cfg!.id}` }); toast(`${cfg!.name} connecté`); setCfg(null); }, 1400); };
  const [q, setQ] = useState('');
  const [cat, setCat] = useState('Toutes');
  const [st, setSt] = useState<'all' | Connector['status']>('all');
  const ql = q.trim().toLowerCase();
  const order = { error: 0, connected: 1, available: 2 } as const;
  const shown = list.filter(c => (cat === 'Toutes' || c.cat === cat) && (st === 'all' || c.status === st) && (!ql || `${c.name} ${c.desc} ${c.cat ?? ''}`.toLowerCase().includes(ql)))
    .sort((x, y) => order[x.status] - order[y.status] || x.name.localeCompare(y.name, 'fr'));
  const n = (s2: Connector['status']) => list.filter(c => c.status === s2).length;
  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Connecteurs<Help text={PAGE_HELP.connectors} label="Connecteurs" /></h1><p className="page-sub">{list.length} intégrations : canaux d'alerte, équipements réseau, annuaires, clouds, hyperviseurs, outils de sécurité et tickets</p></div>
      </div>
      {!DEMO && <div className="card" style={{ padding: '12px 16px', marginBottom: 14, fontSize: 13, display: 'flex', gap: 18, flexWrap: 'wrap' }}>
        <span><span className="badge good">API</span> Annuaires, clouds, EDR, CI/CD : collecte des journaux par API ou webhook entrant (jeton secret).</span>
        <span><span className="badge good">Tickets</span> Jira, ServiceNow, Zendesk, PagerDuty, Opsgenie : un ticket par alerte élevée.</span>
        <span><span className="badge good">Alertes</span> E-mail, Teams, Slack, Mattermost, Discord, webhook signé.</span>
        <span><span className="badge good">Via syslog</span> Pare-feu, réseau, NAS, hyperviseurs : envoient leurs journaux (page Sources de journaux).</span>
        <span><span className="badge good">Via l'agent</span> Active Directory, hôtes Hyper-V… : collectés par l'agent Sygnx.</span>
      </div>}
      <div className="conn-stats">
        <button className={`conn-stat ${st === 'connected' ? 'on' : ''}`} onClick={() => setSt(st === 'connected' ? 'all' : 'connected')}><CheckCircle2 size={16} color="var(--good)" /><b>{n('connected')}</b>connectés</button>
        <button className={`conn-stat ${st === 'error' ? 'on' : ''}`} onClick={() => setSt(st === 'error' ? 'all' : 'error')}><AlertTriangle size={16} color="var(--crit)" /><b>{n('error')}</b>à corriger</button>
        <button className={`conn-stat ${st === 'available' ? 'on' : ''}`} onClick={() => setSt(st === 'available' ? 'all' : 'available')}><Plug size={16} className="faint" /><b>{n('available')}</b>disponibles</button>
        <label className="search" style={{ marginLeft: 'auto', minWidth: 240, maxWidth: 340 }}><Search size={15} /><input value={q} maxLength={100} onChange={e => setQ(e.target.value)} placeholder="Rechercher un connecteur…" /></label>
      </div>
      <div className="chips" style={{ marginBottom: 16 }}>{['Toutes', ...CONNECTOR_CATS].map(c => <button key={c} className={`chip ${cat === c ? 'on' : ''}`} onClick={() => setCat(c)}>{c}</button>)}</div>
      <div className="conn-grid">{shown.map(c => (
        <button key={c.id} className={`conn ${c.status}`} onClick={() => setCfg(c)}>
          <BrandIcon name={c.icon} size={38} title={c.name} />
          <div className="conn-body">
            <div className="row" style={{ gap: 6 }}><b>{c.name}</b>{c.status === 'connected' ? <span className="dot-state good" title="Connecté" /> : c.status === 'error' ? <span className="dot-state crit" title="Erreur" /> : null}</div>
            <div className="conn-desc">{c.detail && c.status !== 'available' ? <span className={c.status === 'error' ? 'crit-text' : ''}>{c.detail}</span> : c.desc}</div>
          </div>
          <span className="conn-cta">{!DEMO && !NOTIFY[c.id] && c.status === 'available' ? <span className={apis[c.id] ? 'badge good' : 'faint'} style={{ fontSize: 11.5 }}>{BADGE[apis[c.id]?.mode ?? ''] ?? 'Bientôt'}</span> : c.status === 'available' ? 'Connecter' : c.status === 'error' ? 'Corriger' : <Settings2 size={15} />}</span>
        </button>))}
        {!shown.length && <div className="empty" style={{ gridColumn: '1 / -1' }}>Aucun connecteur ne correspond.</div>}
      </div>
      {cfg && !DEMO && apis[cfg.id] && ['pull', 'push', 'action'].includes(apis[cfg.id].mode) && <ApiConnectorModal name={cfg.name} icon={cfg.icon} c={apis[cfg.id]} onChange={loadChannels} onClose={() => setCfg(null)} />}
      {cfg && !DEMO && !(apis[cfg.id] && ['pull', 'push', 'action'].includes(apis[cfg.id].mode)) && <RealConnector c={cfg} api={apis[cfg.id]} channels={channels.filter(x => x.type === NOTIFY[cfg.id]?.type)} onChange={loadChannels} onClose={() => setCfg(null)} />}
      {cfg && DEMO && (
        <Modal title={`Configurer ${cfg.name}`} icon={<BrandIcon name={cfg.icon} size={36} />} onClose={() => setCfg(null)}
          footer={<><button className="btn" onClick={() => setCfg(null)}>Annuler</button><button className="btn primary" onClick={save} disabled={busy}>{busy ? <><Loader2 size={15} className="spin" />Test…</> : <><Plug size={15} />Tester et connecter</>}</button></>}>
          {cfg.icon === 'ad' ? <>
            <div className="field"><label>Contrôleur de domaine (LDAPS)</label><input className="input mono" defaultValue="ldaps://dc-ad-01.corp.local:636" /></div>
            <div className="field"><label>Base DN</label><input className="input mono" defaultValue="DC=corp,DC=local" /></div>
            <div className="field"><label>Compte de service (lecture seule)</label><input className="input" defaultValue="svc_sygnx_ro" /></div>
          </> : cfg.icon === 'aws' ? <>
            <div className="field"><label>Méthode</label><select className="select"><option>Rôle IAM avec External ID (recommandé)</option><option>Clé d'accès</option></select></div>
            <div className="field"><label>ARN du rôle</label><input className="input mono" placeholder="arn:aws:iam::123456789012:role/SygnxReadOnly" /></div>
            <div className="field"><label>Régions</label><input className="input" defaultValue="eu-west-3, eu-west-1" /></div>
          </> : cfg.icon === 'azure' ? <>
            <div className="field"><label>Tenant ID</label><input className="input mono" placeholder="00000000-0000-0000-0000-000000000000" /></div>
            <div className="field"><label>Application (client) ID</label><input className="input mono" /></div>
            <div className="field"><label>Abonnements</label><input className="input" placeholder="Tous les abonnements accessibles" /></div>
          </> : <>
            <div className="field"><label>URL de l'API</label><input className="input mono" placeholder="https://…" /></div>
            <div className="field"><label>Jeton d'API (lecture seule)</label><input className="input mono" type="password" placeholder="••••••••••••" autoComplete="off" spellCheck={false} maxLength={4096} /></div>
          </>}
          <div className="faint" style={{ fontSize: 12.5 }}>Sygnx n'a besoin que de droits en lecture. Les secrets sont chiffrés (AES-256-GCM) et jamais affichés après enregistrement.</div>
        </Modal>
      )}
    </>
  );
}

/** Espace réel : configuration effective d'un canal d'alerte, ou indication honnête pour les autres connecteurs. */
function RealConnector({ c, api: drv, channels, onChange, onClose }: { c: Connector; api?: ApiConnector; channels: Channel[]; onChange: () => void; onClose: () => void }) {
  const n = NOTIFY[c.id];
  const admin = remoteState().me?.role === 'admin';
  const [name, setName] = useState(c.name);
  const [url, setUrl] = useState('');
  const [level, setLevel] = useState(10);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [secret, setSecret] = useState('');
  if (!n) return (
    <Modal title={c.name} icon={<BrandIcon name={c.icon} size={36} />} onClose={onClose} footer={<button className="btn" onClick={onClose}>Fermer</button>}>
      {drv?.mode === 'syslog' || drv?.mode === 'agent' ? <>
        <p style={{ marginTop: 0 }}>{drv.what}</p>
        <ol className="steps-mini">{drv.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
        <button className="btn primary" onClick={() => { onClose(); location.hash = drv.mode === 'syslog' ? 'sources' : 'machines'; }}><Plug size={14} />{drv.mode === 'syslog' ? 'Ouvrir Sources de journaux' : 'Déployer un agent'}</button>
      </> : SYSLOG[c.id] ? <>
        <p style={{ marginTop: 0 }}>{SYSLOG[c.id]} envoie ses journaux à Sygnx en <b>syslog</b> (UDP, TCP ou TLS) : aucun compte ni mot de passe à confier à Sygnx. Les règles de détection (connexions refusées, administrateurs, VPN, pare-feu…) s'appliquent dès la réception.</p>
        <ol className="steps-mini"><li>Autorisez l'adresse IP de l'équipement dans Sources de journaux › Syslog.</li><li>Suivez la fiche de configuration de l'équipement (commandes prêtes à copier).</li><li>Les événements apparaissent dans Journaux &amp; threat hunting sous le nom choisi.</li></ol>
        <button className="btn primary" onClick={() => { onClose(); location.hash = 'sources'; }}><Plug size={14} />Ouvrir Sources de journaux</button>
      </> : c.id === 'k1' ? <>
        <p style={{ marginTop: 0 }}>L'audit Active Directory se fait par l'<b>agent Sygnx installé sur un contrôleur de domaine</b> : aucun compte de service ni mot de passe à confier à Sygnx.</p>
        <p className="muted" style={{ fontSize: 13 }}>Déployez l'agent Windows sur un DC depuis <a href="#machines" onClick={onClose}>Agents & actifs › Déployer un agent</a> : les résultats apparaissent dans la page Active Directory.</p>
      </> : <>
        <div className="row" style={{ gap: 10, alignItems: 'flex-start' }}><Clock size={18} className="faint" style={{ flex: 'none', marginTop: 2 }} /><p style={{ margin: 0 }}><b>Intégration en préparation.</b> Ce connecteur n'est pas encore disponible dans cette version de Sygnx : aucune donnée n'est collectée et rien n'est simulé.</p></div>
        <p className="muted" style={{ fontSize: 13 }}>{c.desc} Disponible dès maintenant : les canaux d'alerte (e-mail, Teams, Slack, Mattermost, Discord, webhook signé), les équipements en syslog et les serveurs via l'agent Sygnx, Filebeat ou Winlogbeat.</p>
      </>}
    </Modal>
  );
  if (n.type === 'email') return (
    <Modal title={c.name} icon={<BrandIcon name={c.icon} size={36} />} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Fermer</button><button className="btn primary" onClick={() => { onClose(); openSettings('notifs'); }}><Settings2 size={14} />Paramètres › Notifications</button></>}>
      <p style={{ marginTop: 0 }}>Les alertes par e-mail passent par le serveur d'envoi (SMTP) de votre messagerie. La configuration (serveur, chiffrement, destinataires) et le modèle HTML du message se règlent dans Paramètres › Notifications.</p>
      {channels.length > 0 && <p className="muted" style={{ fontSize: 13 }}>Configuré : {channels.map(x => x.name).join(', ')}.</p>}
    </Modal>
  );
  const add = () => {
    setBusy(true); setErr('');
    api<Channel & { secret: string | null }>('/api/notify/channels', { body: { type: n.type, name: name.trim(), url: url.trim(), minLevel: level } })
      .then(r => { record({ category: 'integration', action: `Canal d'alerte ${c.name} connecté : ${r.name}`, target: r.host }); toast(`${c.name} connecté : message de test envoyé`); setUrl(''); if (r.secret) setSecret(r.secret); onChange(); }, e => setErr(errorText(e)))
      .finally(() => setBusy(false));
  };
  const test = (ch: Channel) => api(`/api/notify/channels/${ch.id}/test`, { method: 'POST', body: {} }).then(() => { toast('Message de test envoyé'); onChange(); }, e => { toast(errorText(e), 'crit'); onChange(); });
  const del = (ch: Channel) => api(`/api/notify/channels/${ch.id}/delete`, { method: 'POST', body: {} }).then(() => { toast('Canal supprimé', 'info'); onChange(); }, e => toast(errorText(e), 'crit'));
  return (
    <Modal wide title={`${c.name} : canal d'alerte`} icon={<BrandIcon name={c.icon} size={36} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Fermer</button>{admin && <button className="btn primary" disabled={busy || !url.trim() || !name.trim()} onClick={add}>{busy ? <><Loader2 size={15} className="spin" />Test…</> : <><Plug size={15} />Tester et connecter</>}</button>}</>}>
      <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>Les nouvelles alertes du SIEM (événements remontés par vos agents) sont envoyées dans ce canal, regroupées toutes les 30 secondes. {n.help}</p>
      {channels.length > 0 && <div className="list" style={{ marginBottom: 14 }}>{channels.map(ch => (
        <div className="list-row" key={ch.id}>
          {ch.lastError ? <AlertTriangle size={16} color="var(--crit)" /> : <CheckCircle2 size={16} color="var(--good)" />}
          <div className="grow"><div className="t">{ch.name} <span className="faint mono" style={{ fontSize: 11.5 }}>{ch.host}</span></div><div className="s">Niveau ≥ {ch.minLevel} · ajouté par {ch.createdBy}{ch.lastError ? ` · erreur : ${ch.lastError}` : ch.lastOk ? ` · dernier envoi ${new Date(ch.lastOk).toLocaleString('fr-FR')}` : ''}</div></div>
          {admin && <><button className="btn sm" onClick={() => void test(ch)}><Send size={13} />Tester</button><button className="icon-btn" aria-label={`Supprimer ${ch.name}`} onClick={() => void del(ch)}><Trash2 size={14} /></button></>}
        </div>))}</div>}
      {secret && <div className="row" style={{ gap: 8, padding: 12, borderRadius: 12, background: 'var(--warn-soft)', fontSize: 12.5, marginBottom: 12 }}><span><b>Secret de signature (affiché une seule fois) :</b> <span className="mono">{secret}</span></span><button className="icon-btn" aria-label="Copier le secret" onClick={() => navigator.clipboard?.writeText(secret).then(() => toast('Secret copié', 'info'), () => undefined)}><Copy size={14} /></button></div>}
      {admin ? <>
        <div className="grid" style={{ gridTemplateColumns: '1fr 160px', gap: 12 }}>
          <div className="field"><label htmlFor="ch-n">Nom</label><input id="ch-n" className="input" value={name} maxLength={80} onChange={e => setName(e.target.value)} /></div>
          <div className="field"><label htmlFor="ch-l">Niveau minimal</label><select id="ch-l" className="select" value={level} onChange={e => setLevel(Number(e.target.value))}>{[[12, '12 · critique'], [10, '10 · élevé'], [7, '7 · moyen'], [5, '5 · faible']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
        </div>
        <div className="field"><label htmlFor="ch-u">URL du webhook (secrète)</label><input id="ch-u" className="input mono" type="password" value={url} maxLength={1000} onChange={e => setUrl(e.target.value)} placeholder={n.placeholder} autoComplete="off" spellCheck={false} /></div>
        {err && <div className="field-err">{err}</div>}
        <div className="faint" style={{ fontSize: 12.5 }}>L'URL est chiffrée sur le serveur et n'est plus jamais affichée. HTTPS obligatoire, adresse publique uniquement. Un message de test est envoyé avant l'enregistrement.</div>
      </> : <div className="faint" style={{ fontSize: 12.5 }}>Configuration réservée aux administrateurs.</div>}
    </Modal>
  );
}
