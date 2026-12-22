// Paramètres › Sauvegarde & restauration : un fichier chiffré par phrase de passe contient toute la plateforme
// (comptes, réglages, agents, événements, journal d'audit, secrets scellés et clé maîtresse). Restaurer remplace tout,
// après vérification complète, puis redémarre Sygnx ; l'état précédent est conservé sur le serveur.
import { useEffect, useRef, useState, type ChangeEvent } from 'react';
import { DatabaseBackup, Download, Upload, Loader2, ShieldCheck, AlertTriangle, Eye, EyeOff } from 'lucide-react';
import { Card, Modal, OtpInput } from '../ui';
import { toast } from '../toast';
import { api, ApiError, csrfToken, errorText } from '../../data/api';
import { DEMO } from '../../data/mock';
import { VerdictMark } from '../VerifyFlow';

const MIN = 12;
const mb = (n: number) => `${(n / 2 ** 20).toFixed(n < 10 * 2 ** 20 ? 1 : 0)} Mo`;

function Passphrase({ value, onChange, confirm, onConfirm, label }: { value: string; onChange: (v: string) => void; confirm?: string; onConfirm?: (v: string) => void; label: string }) {
  const [show, setShow] = useState(false);
  return (
    <>
      <div className="field"><label htmlFor="bk-pass">{label}</label>
        <div className="row" style={{ gap: 6 }}><input id="bk-pass" className="input" type={show ? 'text' : 'password'} autoComplete="new-password" spellCheck={false} value={value} maxLength={1024} onChange={e => onChange(e.target.value)} style={{ flex: 1 }} />
          <button type="button" className="icon-btn" aria-label={show ? 'Masquer' : 'Afficher'} onClick={() => setShow(s => !s)}>{show ? <EyeOff size={15} /> : <Eye size={15} />}</button></div>
        {value.length > 0 && value.length < MIN && <div className="faint" style={{ fontSize: 11.5, marginTop: 4 }}>{MIN - value.length} caractère(s) de plus.</div>}
      </div>
      {onConfirm && <div className="field"><label htmlFor="bk-pass2">Confirmer la phrase de passe</label>
        <input id="bk-pass2" className="input" type={show ? 'text' : 'password'} autoComplete="new-password" spellCheck={false} value={confirm} maxLength={1024} onChange={e => onConfirm(e.target.value)} />
        {!!confirm && confirm !== value && <div className="faint" style={{ fontSize: 11.5, marginTop: 4 }}>Les deux phrases diffèrent.</div>}</div>}
    </>
  );
}

export function BackupSettings() {
  const [mode, setMode] = useState<'backup' | 'restore' | null>(null);
  return (
    <>
      <Card className="set-group">
        <div className="gh"><b>Sauvegarder</b><div>Toute la plateforme dans un seul fichier chiffré (AES-256-GCM, clé dérivée de votre phrase de passe par scrypt). Sygnx ne garde ni la phrase ni le fichier.</div></div>
        <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">Sauvegarde complète</div><div className="ds">Comptes, réglages, agents, événements, incidents, journal d'audit, certificats et secrets. À conserver hors du serveur (coffre, stockage externe).</div></div>
          <div className="ctl"><button className="btn primary" onClick={() => setMode('backup')}><Download size={14} />Créer une sauvegarde</button></div>
        </div>
      </Card>
      <Card className="set-group">
        <div className="gh"><b>Restaurer</b><div>Remplace toutes les données actuelles par celles de la sauvegarde, après vérification complète du fichier. Sygnx redémarre ; l'état actuel est conservé sur le serveur (dossier « avant-restauration »).</div></div>
        <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">Depuis un fichier .sygnx-backup</div><div className="ds">Installation neuve sans compte : <span className="mono">node server/restore-cli.ts fichier.sygnx-backup</span> (voir le README).</div></div>
          <div className="ctl"><button className="btn" onClick={() => setMode('restore')}><Upload size={14} />Restaurer…</button></div>
        </div>
      </Card>
      {mode === 'backup' && <BackupModal onClose={() => setMode(null)} />}
      {mode === 'restore' && <RestoreModal onClose={() => setMode(null)} />}
    </>
  );
}

function BackupModal({ onClose }: { onClose: () => void }) {
  const [pass, setPass] = useState(''), [pass2, setPass2] = useState(''), [otp, setOtp] = useState('');
  const [phase, setPhase] = useState<'form' | 'run' | 'done'>('form');
  const [size, setSize] = useState(0);
  const valid = pass.length >= MIN && pass === pass2 && (DEMO || otp.length === 6);
  const run = async () => {
    setPhase('run');
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 1800)); setSize(48 * 2 ** 20); setPhase('done'); return; }
      const r = await api<{ id: string; size: number }>('/api/backup', { method: 'POST', body: { passphrase: pass, otp } });
      const res = await fetch(`/api/backup/${r.id}`, { credentials: 'same-origin', cache: 'no-store' });
      if (!res.ok) throw new ApiError(res.status, 'telechargement');
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a'); a.href = url; a.download = `sygnx-sauvegarde-${new Date().toISOString().slice(0, 10)}.sygnx-backup`; a.rel = 'noopener';
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 5000);
      setSize(r.size); setPhase('done');
    } catch (e) { toast(errorText(e), 'crit'); setOtp(''); setPhase('form'); }
  };
  return (
    <Modal title="Créer une sauvegarde" icon={<DatabaseBackup size={16} />} onClose={phase === 'run' ? () => undefined : onClose}
      footer={phase === 'form' ? <><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!valid} onClick={() => void run()}><Download size={14} />Créer et télécharger</button></>
        : phase === 'done' ? <button className="btn primary" onClick={onClose}>Terminé</button> : null}>
      {phase === 'form' && <>
        <p>Choisissez une phrase de passe longue et notez-la dans un coffre : <b>sans elle, la sauvegarde est irrécupérable</b>, y compris par nous.</p>
        <Passphrase label="Phrase de passe (12 caractères au moins)" value={pass} onChange={setPass} confirm={pass2} onConfirm={setPass2} />
        {!DEMO && <div className="field"><label>Code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
      </>}
      {phase === 'run' && <div className="vf"><div className="vf-spin" aria-hidden /><p style={{ textAlign: 'center' }}>Instantané de la base, compression et chiffrement…</p></div>}
      {phase === 'done' && <div className="vf">
        <VerdictMark ok />
        {DEMO ? <p style={{ textAlign: 'center' }}><b>Sauvegarde simulée</b> (≈ {mb(size)} pour ce parc).<br /><span className="faint">Démonstration : aucun fichier n'est créé. Dans votre espace, le fichier chiffré se télécharge et il est effacé du serveur.</span></p>
          : <p style={{ textAlign: 'center' }}><b>Sauvegarde téléchargée</b> ({mb(size)}).<br />Le fichier a été effacé du serveur. Rangez-le hors de cette machine.</p>}
      </div>}
    </Modal>
  );
}

function RestoreModal({ onClose }: { onClose: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [pass, setPass] = useState(''), [otp, setOtp] = useState(''), [ack, setAck] = useState(false);
  const [phase, setPhase] = useState<'form' | 'upload' | 'restart' | 'down' | 'error'>('form');
  const [pct, setPct] = useState(0);
  const [err, setErr] = useState('');
  const xhr = useRef<XMLHttpRequest | null>(null);
  useEffect(() => () => xhr.current?.abort(), []);
  const valid = !!file && pass.length >= MIN && ack && (DEMO || otp.length === 6);
  const pick = (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0] ?? null;
    if (f && !/\.sygnx-backup$/i.test(f.name)) { toast('Choisissez un fichier .sygnx-backup', 'crit'); return; }
    setFile(f);
  };
  const waitRestart = async () => {
    setPhase('restart');
    let seenDown = false;
    for (let i = 0; i < 60; i++) {
      await new Promise(r => setTimeout(r, 1500));
      try {
        const r = await fetch('/healthz', { cache: 'no-store' });
        if (r.ok && (seenDown || i > 4)) { location.hash = ''; location.reload(); return; }
        if (!r.ok) seenDown = true;
      } catch { seenDown = true; }
    }
    setPhase('down');
  };
  const run = () => {
    if (!file) return;
    setPhase('upload'); setPct(0);
    if (DEMO) {
      let p = 0; const t = setInterval(() => { p += 12; setPct(Math.min(100, p)); if (p >= 100) { clearInterval(t); setPhase('restart'); setTimeout(() => { toast('Démonstration : rien n\'a été restauré', 'info'); onClose(); }, 2200); } }, 180);
      return;
    }
    const x = new XMLHttpRequest(); xhr.current = x;
    x.open('POST', '/api/restore');
    x.setRequestHeader('Content-Type', 'application/octet-stream');
    x.setRequestHeader('X-CSRF-Token', csrfToken());
    x.setRequestHeader('X-Sygnx-Passphrase', encodeURIComponent(pass));
    x.setRequestHeader('X-Sygnx-Otp', otp);
    x.upload.onprogress = e => { if (e.lengthComputable) setPct(Math.round((e.loaded / e.total) * 100)); };
    x.onload = () => {
      if (x.status === 200) { void waitRestart(); return; }
      let code = 'erreur';
      try { code = (JSON.parse(x.responseText) as { error?: string }).error ?? code; } catch { /* réponse non JSON */ }
      setErr(errorText(new ApiError(x.status, code))); setOtp(''); setPhase('error');
    };
    x.onerror = () => { setErr('Connexion interrompue pendant l\'envoi : rien n\'a été changé.'); setPhase('error'); };
    x.send(file);
  };
  const busy = phase === 'upload' || phase === 'restart';
  return (
    <Modal title="Restaurer une sauvegarde" icon={<Upload size={16} />} critical onClose={busy ? () => undefined : onClose}
      footer={phase === 'form' ? <><button className="btn" onClick={onClose}>Annuler</button><button className="btn danger" disabled={!valid} onClick={run}><Upload size={14} />Vérifier et restaurer</button></>
        : phase === 'error' ? <><button className="btn" onClick={onClose}>Fermer</button><button className="btn primary" onClick={() => setPhase('form')}>Réessayer</button></>
        : phase === 'down' ? <button className="btn primary" onClick={() => location.reload()}>Recharger la page</button> : null}>
      {phase === 'form' && <>
        <div className="warn-panel" style={{ display: 'flex', gap: 8, marginBottom: 12, padding: 12 }}><AlertTriangle size={16} style={{ flex: 'none', marginTop: 2 }} /><span>Toutes les données actuelles (comptes, réglages, événements, incidents) seront remplacées par celles de la sauvegarde. Les sessions ouvertes depuis seront fermées.</span></div>
        <div className="field"><label htmlFor="bk-file">Fichier de sauvegarde</label><input id="bk-file" className="input" type="file" accept=".sygnx-backup" onChange={pick} />
          {file && <div className="faint" style={{ fontSize: 11.5, marginTop: 4 }}>{file.name} · {mb(file.size)}</div>}</div>
        <Passphrase label="Phrase de passe de la sauvegarde" value={pass} onChange={setPass} />
        {!DEMO && <div className="field"><label>Code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
        <label className="row" style={{ gap: 8, marginTop: 6 }}><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} />J'ai compris que les données actuelles seront remplacées.</label>
      </>}
      {phase === 'upload' && <div className="vf"><div className="vf-spin" aria-hidden /><p style={{ textAlign: 'center' }}>{pct < 100 ? `Envoi du fichier… ${pct} %` : 'Déchiffrement et vérification de la sauvegarde…'}</p></div>}
      {phase === 'restart' && <div className="vf"><VerdictMark ok /><p style={{ textAlign: 'center' }}><b>Sauvegarde vérifiée.</b><br />Sygnx redémarre pour l'appliquer ; la page se rechargera d'elle-même.</p><Loader2 size={18} className="spin faint" /></div>}
      {phase === 'down' && <div className="vf"><ShieldCheck size={36} className="faint" /><p style={{ textAlign: 'center' }}>Sygnx ne répond pas encore. S'il ne redémarre pas seul (lancé à la main), relancez-le : la restauration s'appliquera au démarrage.<br /><span className="mono">docker compose restart sygnx</span> · <span className="mono">systemctl restart sygnx</span></p></div>}
      {phase === 'error' && <div className="vf"><VerdictMark ok={false} /><p style={{ textAlign: 'center' }}><b>Restauration refusée</b><br />{err}</p></div>}
    </Modal>
  );
}
