// Réponse active encadrée (CrowdSec) : réglage, blocages en cours et levée, fenêtre de blocage depuis un incident.
import { useEffect, useState } from 'react';
import { Ban, Loader2, ShieldAlert, ShieldCheck, Undo2, Power, Settings2 } from 'lucide-react';
import { Card, Modal, OtpInput, Segmented, Toggle } from './ui';
import { toast } from './toast';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';

interface Block { id: number; ip: string; duration: string; reason: string; incidentId: number | null; createdBy: string; createdAt: number; expiresAt: number; status: 'active' | 'expired' | 'revoked' | 'failed'; revokedBy: string | null; error: string | null }
interface State { configured: boolean; canAct: boolean; durations: string[]; settings: { url: string; machineId: string; protected: string[]; allowPrivate: boolean } | null; blocks: Block[] }

const DUR_LABEL: Record<string, string> = { '1h': '1 h', '4h': '4 h', '24h': '24 h', '168h': '7 jours' };
const STATUS: Record<Block['status'], [string, string]> = { active: ['Actif', 'crit'], expired: ['Expiré', ''], revoked: ['Levé', 'good'], failed: ['Échec', 'warn'] };
const fmt = (ms: number) => new Date(ms).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
const demoState = (): State => ({ configured: false, canAct: true, durations: ['1h', '4h', '24h', '168h'], settings: null, blocks: [] });

/** Carte des paramètres : connexion à CrowdSec et blocages décidés depuis Sygnx. */
export function ActiveResponseCard() {
  const [st, setSt] = useState<State | null>(() => (DEMO ? demoState() : null));
  const [cfg, setCfg] = useState(false);
  const [revoke, setRevoke] = useState<Block | null>(null);
  const load = () => { if (!DEMO) api<State>('/api/response').then(setSt, e => toast(errorText(e), 'crit')); };
  useEffect(load, []);
  if (!st) return <Card className="set-group"><div className="empty"><Loader2 size={16} className="spin" /> Chargement…</div></Card>;
  const active = st.blocks.filter(b => b.status === 'active');
  return (
    <Card className="set-group">
      <div className="gh"><b>Réponse active (CrowdSec)</b><div>Bloquer une adresse IP depuis un incident, sur décision humaine : Sygnx dépose une décision « ban » dans votre CrowdSec, appliquée par ses bouncers (pare-feu, nginx, Traefik…). Durées limitées, adresses protégées jamais bloquables, code TOTP à chaque action, tout est tracé.</div></div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
        <div><div className="lb">{st.configured ? <><span className="badge good" style={{ marginRight: 6 }}>Connecté</span>{st.settings?.url}</> : 'Non configurée'}</div>
          <div className="ds">{st.configured ? `Machine ${st.settings?.machineId ?? ''} · ${st.settings?.protected.length ?? 0} adresse(s) protégée(s) · adresses internes ${st.settings?.allowPrivate ? 'bloquables' : 'jamais bloquées'} · ${active.length} blocage(s) en cours` : <>Prérequis : CrowdSec installé avec un bouncer, et une machine déclarée pour Sygnx (<span className="mono">cscli machines add sygnx --password …</span>).</>}</div></div>
        {st.canAct && <div className="ctl"><button className="btn primary" onClick={() => setCfg(true)}><Settings2 size={14} />{st.configured ? 'Modifier' : 'Configurer'}</button></div>}
      </div>
      {st.blocks.length > 0 && <div className="tbl-wrap" style={{ marginTop: 8 }}><table className="tbl"><thead><tr><th>Adresse</th><th>Durée</th><th>Motif</th><th>Par</th><th>Jusqu'au</th><th>État</th><th /></tr></thead>
        <tbody>{st.blocks.map(b => <tr key={b.id}>
          <td className="mono">{b.ip}</td><td>{DUR_LABEL[b.duration] ?? b.duration}</td>
          <td style={{ maxWidth: 260 }}>{b.reason}{b.incidentId ? <span className="faint"> · incident #{b.incidentId}</span> : null}{b.error ? <div className="faint" style={{ fontSize: 11.5 }}>{b.error}</div> : null}</td>
          <td>{b.createdBy}</td><td className="mono faint">{fmt(b.expiresAt)}</td>
          <td><span className={`badge ${STATUS[b.status][1]}`}>{STATUS[b.status][0]}</span>{b.revokedBy ? <span className="faint" style={{ fontSize: 11.5 }}> par {b.revokedBy}</span> : null}</td>
          <td>{b.status === 'active' && st.canAct && <button className="btn sm" onClick={() => setRevoke(b)}><Undo2 size={13} />Lever</button>}</td>
        </tr>)}</tbody></table></div>}
      {cfg && <ConfigModal st={st} onClose={() => setCfg(false)} onSaved={() => { setCfg(false); load(); }} />}
      {revoke && <RevokeModal b={revoke} onClose={() => setRevoke(null)} onDone={() => { setRevoke(null); load(); }} />}
    </Card>
  );
}

function ConfigModal({ st, onClose, onSaved }: { st: State; onClose: () => void; onSaved: () => void }) {
  const s = st.settings;
  const [url, setUrl] = useState(s?.url ?? 'http://127.0.0.1:8080');
  const [machineId, setMachineId] = useState(s?.machineId ?? 'sygnx');
  const [password, setPassword] = useState('');
  const [prot, setProt] = useState((s?.protected ?? []).join('\n'));
  const [allowPrivate, setAllowPrivate] = useState(s?.allowPrivate ?? false);
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  const save = async (disable = false) => {
    setBusy(true);
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 600)); toast('Démonstration : réglage simulé, aucun CrowdSec contacté.', 'info'); onClose(); return; }
      await api('/api/response/settings', { body: disable ? { disable: true, otp } : { url: url.trim(), machineId: machineId.trim(), password, protected: prot.split(/[\s,;]+/).filter(Boolean), allowPrivate, otp } });
      toast(disable ? 'Réponse active désactivée · tracé' : 'CrowdSec joint, réglage enregistré · tracé', 'good'); onSaved();
    } catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };
  const valid = /^https?:\/\/\S+$/.test(url.trim()) && /^[A-Za-z0-9._-]{1,128}$/.test(machineId.trim()) && (password.length > 0 || (s?.url === url.trim() && s.machineId === machineId.trim())) && (DEMO || otp.length === 6);
  return (
    <Modal title="Réponse active : connexion à CrowdSec" icon={<ShieldAlert size={16} />} onClose={onClose}
      footer={<>{st.configured && <button className="btn danger" style={{ marginRight: 'auto' }} disabled={busy || (!DEMO && otp.length !== 6)} onClick={() => void save(true)}><Power size={14} />Désactiver</button>}
        <button className="btn" onClick={onClose}>Annuler</button>
        <button className="btn primary" disabled={!valid || busy} onClick={() => void save()}>{busy ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}Tester et enregistrer</button></>}>
      <p className="faint" style={{ marginTop: 0, fontSize: 12.5 }}>Sur le serveur CrowdSec : <span className="mono">cscli machines add sygnx --password '…'</span>. Sygnx s'y connecte comme une machine et ne fait qu'une chose : poser ou lever un « ban » sur une IP.</p>
      <div className="field"><label htmlFor="cs-url">API locale (LAPI)</label><input id="cs-url" className="input mono" value={url} onChange={e => setUrl(e.target.value)} maxLength={300} /><div className="faint" style={{ fontSize: 12 }}>HTTP accepté seulement sur le réseau interne ; HTTPS sinon.</div></div>
      <div className="row" style={{ gap: 12, flexWrap: 'wrap' }}>
        <div className="field" style={{ flex: 1, minWidth: 160 }}><label htmlFor="cs-id">Machine</label><input id="cs-id" className="input mono" value={machineId} onChange={e => setMachineId(e.target.value)} maxLength={128} autoComplete="off" /></div>
        <div className="field" style={{ flex: 1, minWidth: 160 }}><label htmlFor="cs-pw">Mot de passe {s && <span className="faint">(vide = conservé)</span>}</label><input id="cs-pw" className="input mono" type="password" value={password} onChange={e => setPassword(e.target.value)} maxLength={512} autoComplete="new-password" /></div>
      </div>
      <div className="field"><label htmlFor="cs-prot">Adresses protégées <span className="faint">(jamais bloquées : partenaires, fournisseurs, sauvegarde ; une IP ou un réseau CIDR par ligne)</span></label><textarea id="cs-prot" className="input mono" style={{ minHeight: 70 }} value={prot} onChange={e => setProt(e.target.value)} placeholder="198.51.100.0/24" /></div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto', padding: '6px 0' }}><div><div className="lb">Autoriser le blocage d'adresses internes</div><div className="ds">Désactivé par défaut : bloquer un poste interne au pare-feu peut couper un service. La console, votre propre adresse et les machines supervisées restent toujours protégées.</div></div><Toggle on={allowPrivate} onChange={setAllowPrivate} /></div>
      {!DEMO && <div className="field"><label>Votre code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
    </Modal>
  );
}

function RevokeModal({ b, onClose, onDone }: { b: Block; onClose: () => void; onDone: () => void }) {
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try { await api(`/api/response/${b.id}/revoke`, { body: { otp } }); toast(`Blocage de ${b.ip} levé · tracé`, 'good'); onDone(); }
    catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };
  return (
    <Modal title={`Lever le blocage de ${b.ip}`} icon={<Undo2 size={16} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={otp.length !== 6 || busy} onClick={() => void go()}>{busy ? <Loader2 size={14} className="spin" /> : <Undo2 size={14} />}Lever</button></>}>
      <p style={{ marginTop: 0 }}>Seule la décision posée par Sygnx est supprimée ; les décisions de CrowdSec lui-même sur cette adresse restent en place.</p>
      <div className="field"><label>Code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>
    </Modal>
  );
}

/** Fenêtre de blocage d'une adresse depuis un incident : garde-fous vérifiés d'abord, puis durée, motif et code. */
export function BlockIpModal({ ip, incidentId, title, onClose }: { ip: string; incidentId: number; title: string; onClose: () => void }) {
  const [check, setCheck] = useState<{ ok: boolean; reason?: string } | null>(() => (DEMO ? { ok: true } : null));
  const [duration, setDuration] = useState('4h');
  const [reason, setReason] = useState(`Incident #${incidentId} : ${title}`.slice(0, 200));
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (DEMO) return;
    let stop = false;
    api<{ ok: boolean; reason?: string }>('/api/response/check', { body: { ip } }).then(r => { if (!stop) setCheck(r); }, e => { if (!stop) setCheck({ ok: false, reason: errorText(e) }); });
    return () => { stop = true; };
  }, [ip]);
  const go = async () => {
    setBusy(true);
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 700)); toast(`Démonstration : blocage de ${ip} simulé, aucun pare-feu modifié.`, 'info'); onClose(); return; }
      await api('/api/response/block', { body: { ip, duration, reason: reason.trim(), incidentId, otp } });
      toast(`${ip} bloquée ${DUR_LABEL[duration]} par CrowdSec · tracé dans l'incident`, 'good'); onClose();
    } catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };
  return (
    <Modal title={`Bloquer ${ip}`} icon={<Ban size={16} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button>{check?.ok && <button className="btn danger" disabled={busy || reason.trim().length < 5 || (!DEMO && otp.length !== 6)} onClick={() => void go()}>{busy ? <Loader2 size={14} className="spin" /> : <Ban size={14} />}Bloquer {DUR_LABEL[duration]}</button>}</>}>
      {!check ? <div className="empty"><Loader2 size={16} className="spin" /> Vérification des garde-fous…</div>
        : !check.ok ? <div className="verdict warn"><ShieldCheck size={18} /><div><b>Blocage impossible.</b><div>{check.reason}</div></div></div>
        : <>
          <p style={{ marginTop: 0 }}>CrowdSec refusera tout trafic de cette adresse pendant la durée choisie, sur tous ses bouncers. Le blocage expire seul et peut être levé à tout moment (Paramètres › Règles &amp; alertes).</p>
          <div className="field"><label>Durée</label><Segmented<string> value={duration} onChange={setDuration} options={Object.entries(DUR_LABEL).map(([v, l]) => ({ v, l }))} /></div>
          <div className="field"><label htmlFor="blk-reason">Motif (tracé)</label><input id="blk-reason" className="input" value={reason} onChange={e => setReason(e.target.value)} maxLength={200} /></div>
          {DEMO ? <p className="faint">Démonstration : aucun blocage réel.</p> : <div className="field"><label>Code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
        </>}
    </Modal>
  );
}
