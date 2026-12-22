// Changement du nom ou de l'adresse IP d'une machine, appliqué par son agent : confirmation (code TOTP),
// suivi des tâches jusqu'au résultat, puis verdict animé. Démo : même parcours, sans aucune requête.
import { useEffect, useRef, useState } from 'react';
import { Server, Terminal, ShieldCheck, Info } from 'lucide-react';
import { Modal, OtpInput } from './ui';
import { VerdictMark } from './VerifyFlow';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { refresh } from '../data/remote';
import { record } from '../activity/journal';

type Job = { id: string; action: 'hostname' | 'ip' };
type JobState = { status: string; output: string | null; exitCode: number | null; lastSeen: number | null };
const STEP: Record<Job['action'], string> = { hostname: 'Nom de la machine', ip: 'Adresse IP' };
/** Au-delà, l'agent n'a pas répondu : il est arrêté, ou la machine a perdu le réseau sans revenir en arrière. */
const TIMEOUT = 6 * 60_000;
const ERR: Record<string, string> = {
  agent_obsolete: 'L’agent de cette machine est trop ancien : mettez-le à jour (sudo sygnx-agent install --force, ou réinstallez-le sous Windows), puis recommencez.',
  ip_utilisee: 'Cette adresse est déjà celle d’une autre machine supervisée.',
  changement_en_cours: 'Un changement est déjà en cours sur cette machine : attendez son résultat.',
  rien_a_changer: 'La machine a déjà ce nom et cette adresse.',
};

export function IdentityApply({ host, platform, agentId, from, to, onClose, onLabelOnly, onApplied }: {
  host: string; platform: string; agentId: string; from: { name: string; ip: string }; to: { name: string; ip: string };
  onClose: () => void; onLabelOnly: () => void; onApplied: () => void;
}) {
  const [otp, setOtp] = useState('');
  const [phase, setPhase] = useState<'confirm' | 'run' | 'done'>('confirm');
  const [err, setErr] = useState<string | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [states, setStates] = useState<Record<string, JobState>>({});
  const [timedOut, setTimedOut] = useState(false);
  const applied = useRef(onApplied);
  useEffect(() => { applied.current = onApplied; }, [onApplied]);
  const wantName = to.name !== from.name, wantIp = to.ip !== from.ip;
  const windows = platform === 'windows';

  const start = () => {
    setErr(null);
    if (DEMO) {
      const list: Job[] = [...(wantName ? [{ id: 'demo-n', action: 'hostname' as const }] : []), ...(wantIp ? [{ id: 'demo-i', action: 'ip' as const }] : [])];
      setJobs(list); setPhase('run');
      return;
    }
    api<{ jobs: Job[] }>(`/api/agents/${agentId}/identity`, { body: { ...(wantName ? { hostname: to.name } : {}), ...(wantIp ? { ip: to.ip } : {}), otp } })
      .then(r => { setJobs(r.jobs); setPhase('run'); }, e => { const code = (e as { code?: string }).code ?? ''; setErr(ERR[code] ?? errorText(e)); setOtp(''); });
  };

  useEffect(() => {
    if (phase !== 'run' || !jobs.length) return;
    let stop = false, timer = 0;
    const t0 = Date.now();
    const finish = (st: Record<string, JobState>) => {
      if (stop) return;
      setStates(st); setPhase('done');
      const ok = jobs.every(j => st[j.id]?.status === 'done');
      record({ category: 'inventory', action: `Changement d'identité ${ok ? 'appliqué' : 'en échec'} : ${from.name}`, target: to.name, result: ok ? 'success' : 'failed',
        changes: [wantName && `Nom : ${from.name} → ${to.name}`, wantIp && `Adresse IP : ${from.ip} → ${to.ip}`].filter((x): x is string => Boolean(x)) });
      if (ok) { void refresh().catch(() => undefined).then(() => applied.current()); }
    };
    if (DEMO) {
      timer = window.setTimeout(() => finish(Object.fromEntries(jobs.map(j => [j.id, { status: 'done', exitCode: 0, lastSeen: Date.now(),
        output: j.action === 'hostname' ? `Nom de la machine : ${from.name} → ${to.name}.` : `Adresse appliquée et vérifiée : la machine joint Sygnx avec ${to.ip}.` }]))), 3400);
      return () => { stop = true; window.clearTimeout(timer); };
    }
    const poll = () => {
      void Promise.all(jobs.map(j => api<JobState>(`/api/jobs/${j.id}`).catch(() => null))).then(rs => {
        if (stop) return;
        const st: Record<string, JobState> = {};
        rs.forEach((r, i) => { if (r) st[jobs[i].id] = r; });
        setStates(st);
        const over = jobs.every(j => st[j.id] && ['done', 'failed'].includes(st[j.id].status));
        if (over) finish(st);
        else if (Date.now() - t0 > TIMEOUT) { setTimedOut(true); finish(st); }
        else timer = window.setTimeout(poll, 3000);
      });
    };
    timer = window.setTimeout(poll, 2000);
    return () => { stop = true; window.clearTimeout(timer); };
    // Le suivi démarre une fois les tâches créées.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase, jobs]);

  const ok = phase === 'done' && jobs.every(j => states[j.id]?.status === 'done');
  const running = jobs.find(j => !['done', 'failed'].includes(states[j.id]?.status ?? ''));

  if (phase === 'confirm') return (
    <Modal title={`Appliquer sur ${host}`} onClose={onClose}
      footer={<><button className="btn" onClick={onLabelOnly} title="Le nom et l’adresse ne changent que dans l’affichage de Sygnx">Seulement dans Sygnx</button>
        <button className="btn primary" disabled={!DEMO && otp.length !== 6} onClick={start}><ShieldCheck size={15} />Appliquer sur la machine</button></>}>
      <p className="muted" style={{ marginTop: 0 }}>L’agent Sygnx change la configuration de la machine elle-même :</p>
      <div className="list">
        {wantName && <div className="list-row"><div className="grow"><div className="t">Nom de la machine</div><div className="s mono">{from.name} → {to.name}</div></div></div>}
        {wantIp && <div className="list-row"><div className="grow"><div className="t">Adresse IP</div><div className="s mono">{from.ip} → {to.ip}</div></div></div>}
      </div>
      <div className="fix-rollback" style={{ marginTop: 12 }}><Info size={15} /><div>
        <b>Sans risque de perdre la machine</b>
        <div className="muted">{wantIp && 'La passerelle et les DNS sont conservés ; l’adresse doit rester dans le même réseau et ne répondre nulle part. Si la machine ne joint plus Sygnx 30 secondes après le changement, l’agent revient seul à l’ancienne adresse. '}
          {wantName && (windows ? 'Sous Windows, le nouveau nom prend effet au prochain redémarrage ; une machine membre d’un domaine se renomme avec un compte du domaine.' : 'Sous Linux, /etc/hosts est mis à jour et l’ancien fichier conservé.')}</div>
      </div></div>
      {!DEMO && <div className="field" style={{ marginTop: 14 }}><label>Code de votre application d’authentification</label><OtpInput value={otp} onChange={setOtp} autoFocus /></div>}
      {err && <div className="onb-err" role="alert" style={{ marginTop: 10 }}>{err}</div>}
    </Modal>
  );

  return (
    <Modal title={`Appliquer sur ${host}`} onClose={onClose}
      footer={phase === 'done' ? <button className="btn primary" onClick={onClose}>{ok ? 'Terminé' : 'Fermer'}</button> : <button className="btn" onClick={onClose}>Continuer en arrière-plan</button>}>
      <div className="vf" aria-live="polite">
        {phase === 'run' ? <>
          <div className="vf-spin" role="progressbar" aria-label="Changement en cours" />
          <h4>{running ? `${STEP[running.action]} : l’agent applique le changement…` : 'Application en cours…'}</h4>
          <p className="faint vf-sub">L’agent reçoit la demande à sa prochaine remontée (30 s par défaut){wantIp ? ', puis vérifie qu’il joint toujours Sygnx avec la nouvelle adresse' : ''}.</p>
        </> : <>
          <VerdictMark ok={ok} />
          <h4>{ok ? 'Changement appliqué sur la machine' : timedOut ? 'Pas de réponse de l’agent' : 'Changement non appliqué'}</h4>
          <p className="muted">{ok ? `${to.name} · ${to.ip}` : timedOut ? 'L’agent n’a pas rendu compte du changement dans les 6 minutes.' : 'La machine garde sa configuration précédente.'}</p>
        </>}
      </div>
      {phase === 'done' && <div className="vf-report">
        <div className="vf-sec"><Server size={14} />Compte rendu de l’agent</div>
        {jobs.map(j => <div key={j.id} className="vf-cmd"><b>{STEP[j.action]}</b> — <span className={`badge ${states[j.id]?.status === 'done' ? 'good' : states[j.id]?.status === 'failed' ? 'crit' : 'warn'}`}>{states[j.id]?.status === 'done' ? 'appliqué' : states[j.id]?.status === 'failed' ? 'refusé' : 'sans réponse'}</span>
          {states[j.id]?.output && <pre className="vf-out">{states[j.id]!.output}</pre>}</div>)}
        {!ok && <><div className="vf-sec"><Terminal size={14} />Vérifier sur la machine</div>
          <div className="vf-cmd"><code>{windows ? 'Get-NetIPConfiguration; $env:COMPUTERNAME; Get-Content "$env:ProgramData\\Sygnx\\agent.log" -Tail 20' : 'ip -4 addr; hostnamectl; sudo journalctl -u sygnx-agent -u sygnx-pkg -n 30 --no-pager'}</code></div></>}
      </div>}
    </Modal>
  );
}
