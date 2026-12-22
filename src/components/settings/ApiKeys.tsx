// Paramètres › Clés API : création (code TOTP, clé montrée une seule fois), révocation, routes ouvertes, description
// OpenAPI. Une clé n'a jamais de droits d'administration. En démo, tout est simulé localement (aucun appel).
import { useEffect, useState } from 'react';
import { KeyRound, Plus, Copy, Download, Loader2, ShieldCheck } from 'lucide-react';
import { Card, Modal, OtpInput, Segmented } from '../ui';
import { toast } from '../toast';
import { api, errorText } from '../../data/api';
import { DEMO } from '../../data/mock';
import { download } from '../../activity/journal';

type Scope = 'read' | 'write';
interface Key { id: number; name: string; prefix: string; scope: Scope; createdBy: string; createdAt: number; expiresAt: number; lastUsed: number | null; lastIp: string | null; revokedAt: number | null; state: 'active' | 'expired' | 'revoked' }
interface RouteDoc { method: string; path: string; scope: Scope; summary: string }

const DAY = 86_400_000;
const now = Date.now();
const DEMO_KEYS: Key[] = [
  { id: 2, name: 'Tableau de bord Grafana', prefix: 'sgx_Qm4pX2aL', scope: 'read', createdBy: 't.lefevre', createdAt: now - 40 * DAY, expiresAt: now + 140 * DAY, lastUsed: now - 3 * 60_000, lastIp: '10.0.20.15', revokedAt: null, state: 'active' },
  { id: 1, name: 'Ticketing (GLPI)', prefix: 'sgx_c81Rw0Tz', scope: 'write', createdBy: 't.lefevre', createdAt: now - 95 * DAY, expiresAt: now + 85 * DAY, lastUsed: now - 2 * 3_600_000, lastIp: '10.0.20.31', revokedAt: null, state: 'active' },
];
const DEMO_ROUTES: RouteDoc[] = [
  { method: 'GET', path: '/api/events', scope: 'read', summary: 'Recherche d\'événements' },
  { method: 'GET', path: '/api/incidents', scope: 'read', summary: 'Liste des incidents' },
  { method: 'GET', path: '/api/incidents/:id', scope: 'read', summary: 'Détail d\'un incident' },
  { method: 'POST', path: '/api/incidents/:id', scope: 'write', summary: 'Mettre à jour un incident' },
  { method: 'POST', path: '/api/incidents/:id/comments', scope: 'write', summary: 'Commenter un incident' },
  { method: 'GET', path: '/api/vulns/kev', scope: 'read', summary: 'Vulnérabilités exploitées du parc' },
];
const fmt = (t: number | null) => (t ? new Date(t).toLocaleDateString('fr-FR') : '—');
const ago = (t: number | null) => {
  if (!t) return 'jamais utilisée';
  const m = Math.round((Date.now() - t) / 60_000);
  return m < 2 ? 'utilisée à l\'instant' : m < 60 ? `utilisée il y a ${m} min` : m < 1440 ? `utilisée il y a ${Math.round(m / 60)} h` : `utilisée le ${fmt(t)}`;
};
const copy = (t: string, what = 'Copié') => { void navigator.clipboard.writeText(t).then(() => toast(what, 'info'), () => toast('Copie impossible : sélectionnez le texte', 'crit')); };
const SCOPE_LABEL: Record<Scope, string> = { read: 'Lecture seule', write: 'Lecture + incidents' };

export function ApiKeys() {
  const [keys, setKeys] = useState<Key[] | null>(DEMO ? DEMO_KEYS : null);
  const [routes, setRoutes] = useState<RouteDoc[]>(DEMO ? DEMO_ROUTES : []);
  const [creating, setCreating] = useState(false);
  const [revoke, setRevoke] = useState<Key | null>(null);

  useEffect(() => {
    if (DEMO) return;
    let live = true;
    api<{ keys: Key[]; routes: RouteDoc[] }>('/api/apikeys')
      .then(r => { if (live) { setKeys(r.keys); setRoutes(r.routes); } })
      .catch((e: unknown) => { if (live) { toast(errorText(e), 'crit'); setKeys([]); } });
    return () => { live = false; };
  }, []);

  const doRevoke = async (k: Key) => {
    try {
      if (!DEMO) await api(`/api/apikeys/${k.id}/revoke`, { method: 'POST', body: {} });
      setKeys(ks => (ks ?? []).map(x => (x.id === k.id ? { ...x, revokedAt: Date.now(), state: 'revoked' } : x)));
      toast(`Clé « ${k.name} » révoquée : elle est refusée immédiatement`, 'good');
      setRevoke(null);
    } catch (e) { toast(errorText(e), 'crit'); }
  };
  const openapi = async () => {
    try {
      const doc = DEMO ? { openapi: '3.1.0', info: { title: 'API Sygnx (démonstration)', version: 'démo' }, paths: {} } : await api<unknown>('/api/openapi.json');
      download('sygnx-openapi.json', JSON.stringify(doc, null, 2), 'application/json');
    } catch (e) { toast(errorText(e), 'crit'); }
  };
  const active = (keys ?? []).filter(k => k.state === 'active');
  const old = (keys ?? []).filter(k => k.state !== 'active');

  return (
    <>
      <Card className="set-group">
        <div className="gh row"><div><b>Clés actives</b><div>Une clé n'est affichée qu'une seule fois, à sa création. Elle n'a jamais de droits d'administration.</div></div>
          <button className="btn sm primary" style={{ marginLeft: 'auto' }} onClick={() => setCreating(true)}><Plus size={13} />Nouvelle clé</button></div>
        {keys === null && <div className="set-row"><div className="faint"><Loader2 size={14} className="spin" /> Chargement…</div></div>}
        {keys && !active.length && <div className="set-row"><div className="faint">Aucune clé active. Créez-en une pour un outil de ticketing, un SOAR ou un tableau de bord.</div></div>}
        {active.map(k => (
          <div className="set-row" key={k.id} style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
            <div><div className="lb">{k.name}</div><div className="ds"><span className="mono">{k.prefix}…</span> · {SCOPE_LABEL[k.scope]} · expire le {fmt(k.expiresAt)} · {ago(k.lastUsed)}{k.lastIp ? ` (${k.lastIp})` : ''}</div></div>
            <div className="ctl"><button className="btn sm danger" onClick={() => setRevoke(k)}>Révoquer</button></div>
          </div>
        ))}
        {old.length > 0 && <details className="set-row" style={{ display: 'block' }}><summary className="faint">{old.length} clé(s) révoquée(s) ou expirée(s)</summary>
          {old.map(k => <div key={k.id} className="ds" style={{ marginTop: 6 }}><span className="mono">{k.prefix}…</span> {k.name} · {k.state === 'revoked' ? `révoquée le ${fmt(k.revokedAt)}` : `expirée le ${fmt(k.expiresAt)}`}</div>)}
        </details>}
      </Card>
      <Card className="set-group">
        <div className="gh row"><div><b>Routes ouvertes aux clés</b><div>Toute autre route est refusée (403). En-tête : <span className="mono">Authorization: Bearer sgx_…</span> · 300 requêtes/min par clé.</div></div>
          <button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => void openapi()}><Download size={13} />Description OpenAPI</button></div>
        <div className="set-row" style={{ display: 'block' }}>
          <table className="table"><tbody>{routes.map(r => (
            <tr key={r.method + r.path}><td className="mono" style={{ width: 56 }}>{r.method}</td><td className="mono">{r.path}</td><td>{r.summary}</td><td><span className={`badge ${r.scope === 'write' ? 'warn' : ''}`}>{r.scope === 'write' ? 'écriture' : 'lecture'}</span></td></tr>
          ))}</tbody></table>
        </div>
      </Card>
      {creating && <CreateKey onClose={() => setCreating(false)} onCreated={k => setKeys(ks => [k, ...(ks ?? [])])} />}
      {revoke && <Modal title="Révoquer la clé" icon={<KeyRound size={16} />} critical onClose={() => setRevoke(null)}
        footer={<><button className="btn" onClick={() => setRevoke(null)}>Annuler</button><button className="btn danger" onClick={() => void doRevoke(revoke)}>Révoquer</button></>}>
        <p>La clé <b>« {revoke.name} »</b> (<span className="mono">{revoke.prefix}…</span>) sera refusée dès maintenant. Les outils qui l'utilisent perdront l'accès. Cette action est définitive et tracée.</p>
      </Modal>}
    </>
  );
}

function CreateKey({ onClose, onCreated }: { onClose: () => void; onCreated: (k: Key) => void }) {
  const [name, setName] = useState('');
  const [scope, setScope] = useState<Scope>('read');
  const [days, setDays] = useState(90);
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);
  const valid = /^[\p{L}\p{N} ._'()-]{2,60}$/u.test(name.trim()) && (DEMO || otp.length === 6);

  const submit = async () => {
    setBusy(true);
    try {
      let k: Key & { key: string };
      if (DEMO) {
        await new Promise(r => setTimeout(r, 600));
        const rnd = Array.from(crypto.getRandomValues(new Uint8Array(36)), b => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'[b & 63]).join('');
        const key = `sgx_DEMO${rnd.slice(4)}`;
        k = { key, id: Date.now(), name: name.trim(), prefix: key.slice(0, 12), scope, createdBy: 'vous', createdAt: Date.now(), expiresAt: Date.now() + days * DAY, lastUsed: null, lastIp: null, revokedAt: null, state: 'active' };
      } else {
        k = await api<Key & { key: string }>('/api/apikeys', { method: 'POST', body: { name: name.trim(), scope, days, otp } });
      }
      const { key, ...rest } = k;
      onCreated(rest);
      setSecret(key);
    } catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };

  if (secret) return (
    <Modal title="Clé créée" icon={<ShieldCheck size={16} />} onClose={onClose} footer={<button className="btn primary" onClick={onClose}>J'ai enregistré la clé</button>}>
      <p>Copiez cette clé maintenant dans le coffre de l'outil qui l'utilisera : <b>elle ne sera plus jamais affichée</b>. Sygnx n'en garde que l'empreinte.</p>
      {DEMO && <p className="faint">Démonstration : cette clé n'ouvre aucun accès.</p>}
      <div style={{ position: 'relative' }}><pre className="cmd-block" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{secret}</pre>
        <button className="icon-btn" style={{ position: 'absolute', top: 6, right: 6, color: '#e2e8f0' }} aria-label="Copier la clé" onClick={() => copy(secret, 'Clé copiée')}><Copy size={13} /></button></div>
      <p className="faint" style={{ marginTop: 10 }}>Exemple : <span className="mono">curl -H "Authorization: Bearer {secret.slice(0, 12)}…" {location.origin}/api/incidents</span></p>
    </Modal>
  );
  return (
    <Modal title="Nouvelle clé API" icon={<KeyRound size={16} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!valid || busy} onClick={() => void submit()}>{busy ? <Loader2 size={14} className="spin" /> : <Plus size={14} />}Créer la clé</button></>}>
      <div className="field"><label htmlFor="ak-name">Nom de l'outil</label><input id="ak-name" className="input" value={name} maxLength={60} placeholder="Ex. : GLPI, Grafana, n8n" onChange={e => setName(e.target.value)} autoFocus /></div>
      <div className="field"><label>Portée</label><Segmented<Scope> value={scope} onChange={setScope} options={[{ v: 'read', l: 'Lecture seule' }, { v: 'write', l: 'Lecture + incidents' }]} /></div>
      <p className="faint" style={{ margin: '4px 0 10px' }}>{scope === 'read' ? 'Événements, incidents, vulnérabilités, métriques : en lecture.' : 'En plus : changer le statut d\'un incident et le commenter. Jamais d\'action d\'administration.'}</p>
      <div className="field"><label htmlFor="ak-days">Validité</label>
        <select id="ak-days" className="select" value={days} onChange={e => setDays(+e.target.value)}>{[30, 90, 180, 365].map(d => <option key={d} value={d}>{d} jours</option>)}</select></div>
      {!DEMO && <div className="field"><label>Code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
    </Modal>
  );
}
