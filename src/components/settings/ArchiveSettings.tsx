// Archivage froid S3 compatible : réglage (essai d'écriture réel avant enregistrement), état et lancement manuel.
import { useEffect, useState } from 'react';
import { CloudUpload, Loader2, Play, Power, ShieldCheck } from 'lucide-react';
import { Card, Modal, OtpInput, Toggle } from '../ui';
import { toast } from '../toast';
import { api, errorText } from '../../data/api';
import { DEMO } from '../../data/mock';

interface St { configured: boolean; settings: { endpoint: string; region: string; bucket: string; prefix: string; accessKey: string; pathStyle: boolean } | null; archived: { days: number; events: number; bytes: number; last: string | null }; pending: number; running: boolean; lastRun: { at: number; parts: number; events: number; error?: string } | null }
const PRESETS = [
  { l: 'OVHcloud', endpoint: 'https://s3.gra.io.cloud.ovh.net', region: 'gra' },
  { l: 'Scaleway', endpoint: 'https://s3.fr-par.scw.cloud', region: 'fr-par' },
  { l: 'AWS', endpoint: 'https://s3.eu-west-3.amazonaws.com', region: 'eu-west-3' },
  { l: 'MinIO', endpoint: 'https://minio.exemple.lan:9000', region: 'us-east-1' },
];
const nf = (n: number) => n.toLocaleString('fr-FR');
const mb = (n: number) => (n > 1e9 ? `${(n / 1e9).toFixed(1)} Go` : `${(n / 1e6).toFixed(1)} Mo`);

export function ArchiveSettings() {
  const [st, setSt] = useState<St | null>(() => (DEMO ? { configured: false, settings: null, archived: { days: 0, events: 0, bytes: 0, last: null }, pending: 0, running: false, lastRun: null } : null));
  const [edit, setEdit] = useState(false);
  const [busy, setBusy] = useState(false);
  const load = () => { if (!DEMO) api<St>('/api/archive').then(setSt, e => toast(errorText(e), 'crit')); };
  useEffect(load, []);
  const run = async () => {
    setBusy(true);
    try { const r = await api<{ parts: number; events: number }>('/api/archive/run', { body: {} }); toast(r.parts ? `${nf(r.events)} événement(s) archivé(s) en ${r.parts} partie(s)` : 'Rien de nouveau à archiver', 'good'); load(); }
    catch (e) { toast(errorText(e), 'crit'); load(); }
    finally { setBusy(false); }
  };
  if (!st) return <Card className="set-group"><div className="empty"><Loader2 size={16} className="spin" /> Chargement…</div></Card>;
  const s = st.settings;
  return (
    <Card className="set-group">
      <div className="gh"><b>Archivage froid (S3 compatible)</b><div>Chaque jour terminé est copié vers votre stockage objet (OVHcloud, Scaleway, AWS, MinIO…) au format ECS, compressé, avec un manifeste d'empreintes SHA-256. Tant que l'archivage est actif, la rétention ne supprime que ce qui est déjà archivé.</div></div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
        <div>
          <div className="lb">{s ? <><span className={`badge ${st.lastRun?.error ? 'warn' : 'good'}`} style={{ marginRight: 6 }}>{st.lastRun?.error ? 'En erreur' : 'Actif'}</span><span className="mono">{s.bucket}/{s.prefix}</span></> : 'Désactivé'}</div>
          <div className="ds">{s ? <>{nf(st.archived.events)} événement(s) sur {st.archived.days} jour(s) ({mb(st.archived.bytes)} compressés){st.archived.last ? `, dernier jour ${st.archived.last}` : ''} · {st.pending ? `${nf(st.pending)} en attente` : 'à jour'}{st.lastRun?.error ? ` · dernière erreur : ${st.lastRun.error}` : ''}</> : 'Les événements anciens sont supprimés à l\'échéance de la rétention, sans copie.'}</div>
        </div>
        <div className="ctl row" style={{ gap: 6 }}>
          {s && <button className="btn" disabled={busy || st.running} onClick={() => void run()}>{busy || st.running ? <Loader2 size={14} className="spin" /> : <Play size={14} />}Archiver maintenant</button>}
          <button className="btn primary" onClick={() => setEdit(true)}><CloudUpload size={14} />{s ? 'Modifier' : 'Configurer'}</button>
        </div>
      </div>
      {edit && <ArchiveModal st={st} onClose={() => setEdit(false)} onSaved={() => { setEdit(false); load(); }} />}
    </Card>
  );
}

function ArchiveModal({ st, onClose, onSaved }: { st: St; onClose: () => void; onSaved: () => void }) {
  const s = st.settings;
  const [endpoint, setEndpoint] = useState(s?.endpoint ?? PRESETS[0].endpoint);
  const [region, setRegion] = useState(s?.region ?? PRESETS[0].region);
  const [bucket, setBucket] = useState(s?.bucket ?? '');
  const [prefix, setPrefix] = useState(s?.prefix ?? 'sygnx/');
  const [accessKey, setAccessKey] = useState(s?.accessKey ?? '');
  const [secret, setSecret] = useState('');
  const [pathStyle, setPathStyle] = useState(s?.pathStyle ?? true);
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  const save = async (disable = false) => {
    setBusy(true);
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 600)); toast('Démonstration : réglage simulé, aucun stockage contacté.', 'info'); onClose(); return; }
      await api('/api/archive/settings', { body: disable ? { disable: true, otp } : { endpoint: endpoint.trim(), region: region.trim(), bucket: bucket.trim(), prefix: prefix.trim(), accessKey: accessKey.trim(), secret, pathStyle, otp } });
      toast(disable ? 'Archivage désactivé · tracé' : 'Essai d\'écriture réussi, archivage activé · tracé', 'good'); onSaved();
    } catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };
  const valid = /^https?:\/\/\S+$/.test(endpoint.trim()) && /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket.trim()) && accessKey.trim().length >= 3 && (secret.length > 0 || Boolean(s)) && (DEMO || otp.length === 6);
  return (
    <Modal title="Archivage froid" icon={<CloudUpload size={16} />} onClose={onClose}
      footer={<>{st.configured && <button className="btn danger" style={{ marginRight: 'auto' }} disabled={busy || (!DEMO && otp.length !== 6)} onClick={() => void save(true)}><Power size={14} />Désactiver</button>}
        <button className="btn" onClick={onClose}>Annuler</button>
        <button className="btn primary" disabled={!valid || busy} onClick={() => void save()}>{busy ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}Tester l'écriture et enregistrer</button></>}>
      <div className="field"><label>Fournisseur</label><div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>{PRESETS.map(p => <button key={p.l} type="button" className={`btn sm ${endpoint === p.endpoint ? 'primary' : ''}`} onClick={() => { setEndpoint(p.endpoint); setRegion(p.region); setPathStyle(p.l !== 'AWS'); }}>{p.l}</button>)}</div></div>
      <div className="row" style={{ gap: 12, flexWrap: 'wrap' }}>
        <div className="field" style={{ flex: 2, minWidth: 240 }}><label htmlFor="s3-ep">Adresse du service</label><input id="s3-ep" className="input mono" value={endpoint} onChange={e => setEndpoint(e.target.value)} maxLength={200} /></div>
        <div className="field" style={{ flex: 1, minWidth: 120 }}><label htmlFor="s3-rg">Région</label><input id="s3-rg" className="input mono" value={region} onChange={e => setRegion(e.target.value)} maxLength={40} /></div>
      </div>
      <div className="row" style={{ gap: 12, flexWrap: 'wrap' }}>
        <div className="field" style={{ flex: 1, minWidth: 180 }}><label htmlFor="s3-bk">Compartiment (bucket)</label><input id="s3-bk" className="input mono" value={bucket} onChange={e => setBucket(e.target.value)} maxLength={63} /></div>
        <div className="field" style={{ flex: 1, minWidth: 140 }}><label htmlFor="s3-px">Préfixe</label><input id="s3-px" className="input mono" value={prefix} onChange={e => setPrefix(e.target.value)} maxLength={200} /></div>
      </div>
      <div className="row" style={{ gap: 12, flexWrap: 'wrap' }}>
        <div className="field" style={{ flex: 1, minWidth: 180 }}><label htmlFor="s3-ak">Clé d'accès</label><input id="s3-ak" className="input mono" value={accessKey} onChange={e => setAccessKey(e.target.value)} maxLength={128} autoComplete="off" /></div>
        <div className="field" style={{ flex: 1, minWidth: 180 }}><label htmlFor="s3-sk">Clé secrète {s && <span className="faint">(vide = conservée)</span>}</label><input id="s3-sk" className="input mono" type="password" value={secret} onChange={e => setSecret(e.target.value)} maxLength={256} autoComplete="new-password" /></div>
      </div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto', padding: '6px 0' }}><div><div className="lb">Adressage par chemin</div><div className="ds">« service/compartiment/objet » (MinIO, OVHcloud, Scaleway). Désactivez pour « compartiment.service/objet » (AWS).</div></div><Toggle on={pathStyle} onChange={setPathStyle} /></div>
      <p className="faint" style={{ fontSize: 12 }}>Conseil : une clé limitée à l'écriture sur ce compartiment, et le verrouillage d'objets (WORM) activé côté fournisseur pour que les archives ne puissent pas être effacées, même par un compte volé.</p>
      {!DEMO && <div className="field"><label>Votre code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
    </Modal>
  );
}
