// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Espace réel : configuration d'un connecteur par API (collecte, webhook entrant ou création de tickets).
// Les secrets partent une fois vers le serveur, qui les chiffre et ne les renvoie jamais.
import { useState } from 'react';
import { Plug, Loader2, CheckCircle2, AlertTriangle, RefreshCw, Trash2, Copy, ExternalLink, FlaskConical, Power } from 'lucide-react';
import { BrandIcon, Modal, Toggle } from './ui';
import { toast } from './toast';
import { api, errorText } from '../data/api';
import { remoteState } from '../data/remote';

export interface ApiField { k: string; label: string; type: 'text' | 'secret' | 'select' | 'textarea'; required?: boolean; placeholder?: string; help?: string; options?: [string, string][]; value?: string; set: boolean }
export interface ApiConnector {
  id: string; mode: 'pull' | 'push' | 'action' | 'syslog' | 'agent'; what: string; steps: string[]; docs: string | null; push: boolean; fields: ApiField[];
  configured: boolean; enabled: boolean; intervalMin: number; lastRun: number | null; lastOk: number | null; lastError: string | null; lastCount: number; total: number;
  createdBy: string | null; hookUrl: string | null; hasHookToken: boolean;
}
const MODE: Record<string, string> = { pull: 'Collecte par API', push: 'Webhook entrant', action: 'Création de tickets' };
const ago = (t: number | null) => (t ? new Date(t).toLocaleString('fr-FR') : 'jamais');

export function ApiConnectorModal({ name, icon, c, onChange, onClose }: { name: string; icon: string; c: ApiConnector; onChange: () => void; onClose: () => void }) {
  const admin = remoteState().me?.role === 'admin';
  const [vals, setVals] = useState<Record<string, string>>(() => Object.fromEntries(c.fields.map(f => [f.k, f.type === 'secret' ? '' : f.value ?? ''])));
  const [interval, setInterval] = useState(c.intervalMin);
  const [busy, setBusy] = useState<'' | 'test' | 'save' | 'sync' | 'del'>('');
  const [result, setResult] = useState<{ ok: boolean; message: string; sample?: { at: number; host: string; level: number; msg: string }[] } | null>(null);
  const [hookToken, setHookToken] = useState('');
  const [confirmDel, setConfirmDel] = useState(false);
  const missing = c.fields.some(f => f.required && !vals[f.k]?.trim() && !(f.type === 'secret' && f.set));
  const body = () => ({ config: vals, intervalMin: interval });
  const run = <T,>(kind: typeof busy, p: Promise<T>, ok: (r: T) => void) => { setBusy(kind); p.then(ok, e => toast(errorText(e), 'crit')).finally(() => setBusy('')); };
  const test = () => run('test', api<NonNullable<typeof result>>(`/api/connectors/${c.id}/test`, { body: body() }), setResult);
  const save = () => run('save', api<ApiConnector & { token?: string }>(`/api/connectors/${c.id}`, { body: body() }), r => { if (r.token) setHookToken(r.token); toast(`${name} enregistré · ${c.mode === 'pull' ? 'première collecte dans la minute' : 'actif'}`); onChange(); });
  const sync = () => run('sync', api<ApiConnector>(`/api/connectors/${c.id}/sync`, { body: {} }), r => { toast(r.lastError ? `Échec : ${r.lastError}` : `${r.lastCount} événement(s) collecté(s)`, r.lastError ? 'crit' : undefined); onChange(); });
  const toggle = (on: boolean) => run('', api(`/api/connectors/${c.id}/toggle`, { body: {} }), () => { toast(on ? 'Connecteur activé' : 'Connecteur suspendu', 'info'); onChange(); });
  const del = () => run('del', api(`/api/connectors/${c.id}/delete`, { body: {} }), () => { toast('Connecteur supprimé · secrets effacés', 'info'); onClose(); onChange(); });
  const copy = (t: string) => navigator.clipboard?.writeText(t).then(() => toast('Copié', 'info'), () => undefined);

  return (
    <Modal wide title={`${name} · ${MODE[c.mode]}`} icon={<BrandIcon name={icon} size={36} />} onClose={onClose}
      footer={<>
        {c.configured && admin && <button className="btn ghost" style={{ marginRight: 'auto' }} onClick={() => setConfirmDel(true)}><Trash2 size={14} />Supprimer</button>}
        <button className="btn" onClick={onClose}>Fermer</button>
        {admin && c.mode !== 'push' && <button className="btn" disabled={!!busy || missing} onClick={test}>{busy === 'test' ? <Loader2 size={14} className="spin" /> : <FlaskConical size={14} />}Tester</button>}
        {admin && <button className="btn primary" disabled={!!busy || missing} onClick={save}>{busy === 'save' ? <Loader2 size={14} className="spin" /> : <Plug size={14} />}{c.configured ? 'Enregistrer' : 'Connecter'}</button>}
      </>}>
      <p style={{ marginTop: 0 }}>{c.what}</p>
      {c.configured && (
        <div className="list" style={{ marginBottom: 14 }}>
          <div className="list-row">
            {c.lastError ? <AlertTriangle size={16} color="var(--crit)" /> : <CheckCircle2 size={16} color={c.enabled ? 'var(--good)' : 'var(--text-3)'} />}
            <div className="grow"><div className="t">{!c.enabled ? 'Suspendu' : c.lastError ? 'Erreur' : 'Actif'} <span className="faint" style={{ fontSize: 12 }}>· configuré par {c.createdBy}</span></div>
              <div className="s">{c.mode === 'pull' ? `Collecte toutes les ${c.intervalMin} min · dernier passage ${ago(c.lastRun)} · ${c.lastCount} au dernier passage · ${c.total.toLocaleString('fr-FR')} au total` : c.mode === 'push' ? `Dernière réception ${ago(c.lastOk)} · ${c.total.toLocaleString('fr-FR')} événement(s) reçus` : `Dernier ticket ${ago(c.lastOk)} · ${c.total} ticket(s) créés`}{c.lastError ? ` · ${c.lastError}` : ''}</div></div>
            {admin && c.mode === 'pull' && <button className="btn sm" disabled={!!busy || !c.enabled} onClick={sync}>{busy === 'sync' ? <Loader2 size={13} className="spin" /> : <RefreshCw size={13} />}Collecter</button>}
            {admin && <span className="row" style={{ gap: 6 }} title="Activer / suspendre"><Power size={14} className="faint" /><Toggle on={c.enabled} onChange={toggle} /></span>}
          </div>
        </div>
      )}
      {(hookToken || c.hookUrl) && (
        <div className="card" style={{ padding: 14, marginBottom: 14, background: 'var(--card-2)' }}>
          <div className="faint" style={{ fontSize: 12 }}>URL à saisir dans {name}</div>
          <div className="row" style={{ gap: 8 }}><span className="mono" style={{ fontSize: 12.5, wordBreak: 'break-all' }}>{c.hookUrl}</span>{c.hookUrl && <button className="icon-btn" aria-label="Copier l'URL" onClick={() => void copy(c.hookUrl!)}><Copy size={14} /></button>}</div>
          {hookToken ? <div style={{ marginTop: 10, padding: 10, borderRadius: 10, background: 'var(--warn-soft)', fontSize: 12.5 }}>
            <b>Jeton secret (affiché une seule fois)</b> — à mettre dans le champ « secret / token » de {name} :
            <div className="row" style={{ gap: 8, marginTop: 4 }}><span className="mono" style={{ wordBreak: 'break-all' }}>{hookToken}</span><button className="icon-btn" aria-label="Copier le jeton" onClick={() => void copy(hookToken)}><Copy size={14} /></button></div>
          </div> : <div className="faint" style={{ fontSize: 12, marginTop: 6 }}>Jeton secret déjà généré (non réaffichable). Réenregistrez pour en générer un nouveau : l'ancien cessera de fonctionner.</div>}
        </div>
      )}
      <ol className="steps-mini">{c.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
      {c.docs && <p style={{ fontSize: 12.5, margin: '0 0 12px' }}><a href={c.docs} target="_blank" rel="noopener noreferrer">Documentation officielle <ExternalLink size={12} /></a></p>}
      {admin ? <>
        {c.fields.map(f => (
          <div className="field" key={f.k}>
            <label htmlFor={`cf-${f.k}`}>{f.label}{!f.required && <span className="faint"> (facultatif)</span>}</label>
            {f.type === 'select' ? <select id={`cf-${f.k}`} className="select" value={vals[f.k]} onChange={e => setVals(v => ({ ...v, [f.k]: e.target.value }))}><option value="">—</option>{f.options?.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
              : f.type === 'textarea' ? <textarea id={`cf-${f.k}`} className="input mono" rows={4} value={vals[f.k]} placeholder={f.set ? '•••••• (enregistré, laisser vide pour conserver)' : f.placeholder} onChange={e => setVals(v => ({ ...v, [f.k]: e.target.value }))} style={{ fontSize: 12 }} />
              : <input id={`cf-${f.k}`} className={`input ${f.type === 'secret' ? 'mono' : ''}`} type={f.type === 'secret' ? 'password' : 'text'} autoComplete="off" spellCheck={false} maxLength={2000} value={vals[f.k]} placeholder={f.type === 'secret' && f.set ? '•••••• (enregistré, laisser vide pour conserver)' : f.placeholder} onChange={e => setVals(v => ({ ...v, [f.k]: e.target.value }))} />}
            {f.help && <div className="faint" style={{ fontSize: 11.5, marginTop: 4 }}>{f.help}</div>}
          </div>
        ))}
        {c.mode === 'pull' && <div className="field"><label htmlFor="cf-int">Fréquence de collecte</label><select id="cf-int" className="select" value={interval} onChange={e => setInterval(Number(e.target.value))}>{[[1, 'Chaque minute'], [5, 'Toutes les 5 minutes'], [15, 'Toutes les 15 minutes'], [60, 'Chaque heure']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>}
        {result && <div className={`verdict ${result.ok ? 'ok' : 'ko'}`} style={{ marginBottom: 10 }}>{result.ok ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}<div><b>{result.message}</b>
          {result.sample?.map((x, i) => <div key={i} className="mono faint" style={{ fontSize: 11.5, marginTop: 4 }}>{new Date(x.at).toLocaleString('fr-FR')} · {x.host} · niv. {x.level} · {x.msg}</div>)}</div></div>}
        <div className="faint" style={{ fontSize: 12.5 }}>Accès en lecture seule suffisant{c.mode === 'action' ? ' (sauf création de tickets)' : ''}. Les secrets sont chiffrés (AES-256-GCM) sur le serveur et ne sont plus jamais affichés. Connexions en HTTPS uniquement.</div>
      </> : <div className="faint" style={{ fontSize: 12.5 }}>Configuration réservée aux administrateurs.</div>}
      {confirmDel && <Modal title={`Supprimer ${name}`} icon={<Trash2 size={18} />} critical onClose={() => setConfirmDel(false)} footer={<><button className="btn" onClick={() => setConfirmDel(false)}>Annuler</button><button className="btn danger" disabled={busy === 'del'} onClick={del}>Supprimer</button></>}>
        <p>La collecte s'arrête et les secrets enregistrés sont effacés. Les événements déjà reçus restent dans le SIEM selon la durée de rétention.</p>
      </Modal>}
    </Modal>
  );
}
