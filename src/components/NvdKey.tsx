// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Clé API NVD (NIST) : facultative, elle accélère ~10× la récupération des scores CVSS officiels.
// Espace réel : la clé est testée auprès de la NVD par le serveur, puis chiffrée ; elle n'est plus jamais affichée.
// Démo : rien n'est envoyé ni enregistré.
import { useState } from 'react';
import { KeyRound, Loader2, Check, ExternalLink, Trash2 } from 'lucide-react';
import { api, errorText } from '../data/api';
import { NVD_SIGNUP, type NvdState } from '../data/nvd';
import { DEMO } from '../data/mock';
import { remoteState } from '../data/remote';
import { record } from '../activity/journal';
import { toast } from './toast';

export function NvdKeyForm({ state, onChange }: { state: NvdState | null; onChange: (s: NvdState) => void }) {
  const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const admin = DEMO || remoteState().me?.role === 'admin';
  const save = () => {
    const k = key.trim();
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(k)) { setErr('Format de clé invalide : la clé NVD ressemble à 1a2b3c4d-1a2b-1a2b-1a2b-1a2b3c4d5e6f.'); return; }
    setErr(''); setBusy(true);
    if (DEMO) {
      setTimeout(() => { setBusy(false); setKey(''); onChange({ set: true, source: 'console', hint: '••••démo' }); record({ category: 'integration', action: 'Clé API NVD (démo : non envoyée, non enregistrée)', result: 'info' }); toast('Démo : la clé n\'est ni testée ni enregistrée.', 'info'); }, 700);
      return;
    }
    api<NvdState>('/api/vulns/nvd-key', { body: { key: k } }).then(s => { setKey(''); onChange(s); toast('Clé NVD vérifiée et enregistrée : les scores CVSS arrivent maintenant ~10× plus vite.'); }, e => setErr(errorText(e))).finally(() => setBusy(false));
  };
  const remove = () => {
    if (DEMO) { onChange({ set: false, source: null, hint: '' }); return; }
    api<NvdState>('/api/vulns/nvd-key/delete', { method: 'POST', body: {} }).then(s => { onChange(s); toast('Clé NVD supprimée', 'info'); }, e => toast(errorText(e), 'crit'));
  };
  if (state?.set) return (
    <div className="onb-ok" style={{ justifyContent: 'space-between' }}>
      <span className="row" style={{ gap: 8 }}><Check size={15} />Clé NVD active {state.hint && <span className="mono">{state.hint}</span>}{state.source === 'env' && <span className="faint">(définie par le serveur)</span>}</span>
      {admin && state.source === 'console' && <button className="btn sm ghost" onClick={remove}><Trash2 size={13} />Retirer</button>}
    </div>
  );
  return (
    <div className="col" style={{ gap: 10 }}>
      <form className="row wrap" style={{ gap: 10 }} onSubmit={e => { e.preventDefault(); save(); }}>
        <div className="search" style={{ flex: 1, minWidth: 280, maxWidth: 460 }}><KeyRound size={15} /><input value={key} onChange={e => setKey(e.target.value)} placeholder="1a2b3c4d-1a2b-1a2b-1a2b-1a2b3c4d5e6f" className="mono" type="password" autoComplete="off" spellCheck={false} maxLength={64} aria-label="Clé API NVD" disabled={!admin} /></div>
        <button className="btn primary" disabled={busy || !key.trim() || !admin}>{busy ? <><Loader2 size={15} className="spin" />Vérification…</> : 'Tester et enregistrer'}</button>
      </form>
      {!admin && <div className="faint" style={{ fontSize: 12.5 }}>Réservé aux administrateurs.</div>}
      {err && <div className="field-err">{err}</div>}
      <a className="row" style={{ gap: 6, fontSize: 13 }} href={NVD_SIGNUP} target="_blank" rel="noopener noreferrer"><ExternalLink size={13} />Demander une clé gratuite sur le site de la NVD</a>
    </div>
  );
}
