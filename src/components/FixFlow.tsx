// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Parcours commun des correctifs : plan → simulation (dry-run) → autorisation → exécution, puis retour arrière.
// Utilisé par Posture, Audit Active Directory et Résilience rançongiciel.
import { currentUser } from '../data/remote';
import { useEffect, useState } from 'react';
import { Wand2, ShieldCheck, KeyRound, Smartphone, User, Crown, Lock, FlaskConical, Undo2, RotateCcw, AlertTriangle, Copy, CheckCircle2 } from 'lucide-react';
import { toast } from './toast';
import { machines } from '../data/mock';
import { api } from '../data/api';
import { Modal, Segmented, IconTile, OtpInput } from './ui';
import { record, type Category } from '../activity/journal';
import type { Plan } from '../data/remediation';

const RISK_CLS = { faible: 'good', modéré: 'warn', élevé: 'crit' } as const;

/** Terminal qui affiche des lignes « classe|texte » une à une, puis appelle `onEnd`. */
function useScript(lines: string[] | null, onEnd: () => void, delay = 380) {
  const [out, setOut] = useState<string[]>([]);
  useEffect(() => {
    if (!lines) return;
    let i = 0;
    const t = setInterval(() => { const l = lines[i]; i++; setOut(o => [...o, l]); if (i >= lines.length) { clearInterval(t); onEnd(); } }, delay);
    return () => clearInterval(t);
  }, [lines]); // eslint-disable-line react-hooks/exhaustive-deps
  return out;
}
export function Term({ lines, running }: { lines: string[]; running: boolean }) {
  return <div className="term">{lines.map((l, i) => { const [c, t] = l.split(/\|(.*)/s); return <div key={i} className={c}>{t}</div>; })}{running && <span className="pulse">▍</span>}</div>;
}

export function PlanView({ plan }: { plan: Plan }) {
  return (
    <>
      <div className="fix-meta">
        <div><span>Risque</span><b className={`badge ${RISK_CLS[plan.risk]}`}>{plan.risk}</b></div>
        <div><span>Interruption</span><b>{plan.downtime}</b></div>
        <div><span>Redémarrages</span><b>{plan.restart.length ? plan.restart.join(' · ') : 'aucun'}</b></div>
      </div>
      <div className="field"><label>Étapes exécutées par l'agent</label>
        <ol className="fix-steps">{plan.steps.map(s => <li key={s}>{s}</li>)}</ol>
      </div>
      <div className="field"><label>Changements prévus (avant → après)</label>
        {plan.changes.map(c => (
          <div key={c.target} className="fix-diff">
            <div className="fix-diff-t">{c.target}</div>
            <div className="code"><span className="del">- {c.before.split('\n').join('\n- ')}</span>{'\n'}<span className="add">+ {c.after.split('\n').join('\n+ ')}</span></div>
          </div>
        ))}
      </div>
      <div className="fix-rollback"><Undo2 size={15} /><div><b>Retour arrière prévu</b><div className="muted">{plan.rollback}</div></div></div>
    </>
  );
}

export interface FixSpec { key: string; title: string; assets: string[]; command: string; plan: Plan; needsRoot: boolean; category: Category; gain?: string }

export function FixModal({ spec, onClose, onApplied }: { spec: FixSpec; onClose: () => void; onApplied: (mode: string, account: string) => void }) {
  const [phase, setPhase] = useState<'plan' | 'dry' | 'auth' | 'run' | 'done'>('plan');
  const [mode, setMode] = useState<'user' | 'root'>(spec.needsRoot ? 'root' : 'user');
  const [account, setAccount] = useState(spec.needsRoot ? 'root' : currentUser().login);
  const [pwd, setPwd] = useState('');
  const [otp, setOtp] = useState('');
  const [dryLines, setDryLines] = useState<string[] | null>(null);
  const [runLines, setRunLines] = useState<string[] | null>(null);
  const ready = pwd.length >= 4 && (mode === 'user' || otp.length === 6);
  const modeLabel = mode === 'root' ? 'root + 2FA' : 'utilisateur';

  const dry = useScript(dryLines, () => setPhase('auth'));
  const run = useScript(runLines, () => { setPhase('done'); onApplied(modeLabel, account); });

  const startDry = () => {
    record({ category: spec.category, action: `Simulation (dry-run) : ${spec.title}`, target: spec.assets.join(', '), result: 'info' });
    setPhase('dry');
    setDryLines([
      `p|$ sygnx-fix --dry-run ${spec.key.replace(':', '/')}`,
      ...spec.assets.map(a => `|[${a}] agent joignable, droits suffisants, espace disque OK`),
      ...spec.plan.steps.map((s, i) => `|  étape ${i + 1} : ${s} … simulée`),
      ...spec.plan.changes.map(c => `w|  ~ ${c.target}`),
      spec.plan.restart.length ? `w|  redémarrage prévu : ${spec.plan.restart.join(', ')}` : '|  aucun redémarrage nécessaire',
      `ok|Simulation réussie : ${spec.plan.changes.length} changement(s), aucune erreur. Rien n'a été modifié.`,
    ]);
  };
  const startRun = () => {
    record({ category: spec.category, action: `Correctif appliqué (${modeLabel}) : ${spec.title}`, target: spec.assets.join(', '), command: `${mode === 'root' ? 'sudo ' : ''}${spec.command}  # sur ${spec.assets.join(', ')}`,
      changes: [`Compte d'exécution : ${account}`, `Commande : ${mode === 'root' ? 'sudo ' : ''}${spec.command}`, ...spec.plan.changes.map(c => `${c.target} : ${c.before.replace(/\n/g, ' ')} → ${c.after.replace(/\n/g, ' ')}`)] });
    setPwd(''); setOtp(''); setPhase('run');
    setRunLines([
      `p|$ ${mode === 'root' ? 'sudo ' : ''}${spec.command}`,
      `|point de restauration créé (retour arrière disponible)`,
      ...spec.assets.flatMap(a => [`|[${a}] connexion établie (agent Sygnx, TLS mutuel)`, `ok|[${a}] ✔ terminé (code 0)`]),
      'ok|Contrôle de vérification : point corrigé.', "|Action enregistrée dans le journal d'activité.",
    ]);
  };

  const stepIdx = { plan: 0, dry: 1, auth: 2, run: 3, done: 3 }[phase];
  return (
    <Modal wide critical={phase === 'auth' && mode === 'root'} title={spec.title} icon={<IconTile color="var(--accent)"><Wand2 size={17} /></IconTile>} onClose={onClose}
      steps={['Plan', 'Simulation', 'Autorisation', 'Exécution']} step={stepIdx}
      footer={phase === 'plan' ? <><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" onClick={startDry}><FlaskConical size={15} />Lancer la simulation</button></>
        : phase === 'auth' ? <><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!ready} onClick={startRun}><ShieldCheck size={15} />Appliquer sur {spec.assets.length} machine(s)</button></>
        : phase === 'done' ? <button className="btn primary" onClick={onClose}>Fermer</button> : undefined}>
      {phase === 'plan' && <>
        <p className="muted" style={{ marginTop: 0 }}>Voici exactement ce qui va changer. Rien n'est modifié tant que vous n'avez pas validé la simulation puis l'exécution.</p>
        <div className="field"><label>Commande</label><div className="code">{spec.command}</div></div>
        <PlanView plan={spec.plan} />
      </>}
      {(phase === 'dry' || phase === 'auth') && <Term lines={dry} running={phase === 'dry'} />}
      {phase === 'auth' && <div style={{ marginTop: 16 }}>
        <div className="field"><label>Mode d'exécution</label>
          <Segmented value={mode} onChange={v => { setMode(v); setAccount(v === 'root' ? 'root' : currentUser().login); }} options={[{ v: 'user', l: <span className="row" style={{ gap: 6 }}><User size={14} />Utilisateur</span> }, { v: 'root', l: <span className="row" style={{ gap: 6 }}><Crown size={14} />Root / Administrateur</span> }]} />
          {mode === 'user' && spec.needsRoot && <div className="badge warn" style={{ marginTop: 8, alignSelf: 'flex-start' }}>Ce correctif nécessite normalement des privilèges élevés : il risque d'échouer.</div>}
        </div>
        <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
          <div className="field"><label htmlFor="fx-acc">Compte</label><input id="fx-acc" className="input" value={account} maxLength={64} onChange={e => setAccount(e.target.value.replace(/[^\w.@\\-]/g, ''))} /></div>
          <div className="field"><label htmlFor="fx-pwd"><KeyRound size={12} style={{ verticalAlign: -1 }} /> Mot de passe du compte</label><input id="fx-pwd" className="input" type="password" value={pwd} onChange={e => setPwd(e.target.value)} autoComplete="off" maxLength={256} placeholder="••••••••" /></div>
          {mode === 'root' && <div className="field" style={{ gridColumn: '1 / -1' }}><label><Smartphone size={12} style={{ verticalAlign: -1 }} /> Code 2FA (TOTP)</label><OtpInput value={otp} onChange={setOtp} /></div>}
        </div>
        <div className="row" style={{ gap: 8, fontSize: 12.5, color: 'var(--text-3)' }}><Lock size={13} />{mode === 'root' ? 'Exécution privilégiée : double authentification obligatoire. ' : ''}Les identifiants ne sont jamais stockés ; l'action est tracée.</div>
      </div>}
      {(phase === 'run' || phase === 'done') && <Term lines={run} running={phase === 'run'} />}
      {phase === 'done' && <div className="fix-rollback" style={{ marginTop: 14 }}><RotateCcw size={15} /><div><b>Correctif en place{spec.gain ? ` · ${spec.gain}` : ''}</b><div className="muted">Vous pourrez l'annuler à tout moment depuis l'historique des correctifs (retour arrière en un clic).</div></div></div>}
    </Modal>
  );
}

export function RollbackModal({ title, plan, assets, category, onClose, onDone }: { title: string; plan: Plan; assets: string[]; category: Category; onClose: () => void; onDone: () => void }) {
  const [reason, setReason] = useState('');
  const [lines, setLines] = useState<string[] | null>(null);
  const [done, setDone] = useState(false);
  const out = useScript(lines, () => { setDone(true); onDone(); });
  const go = () => {
    record({ category, action: `Retour arrière : ${title}`, target: assets.join(', '), command: `sygnx-fix --rollback --hosts ${assets.join(',')}`, changes: [`Procédure : ${plan.rollback}`, ...(reason.trim() ? [`Motif : ${reason.trim()}`] : [])] });
    setLines([`p|$ sygnx-fix --rollback`, ...assets.map(a => `|[${a}] restauration du point enregistré avant le correctif`), `|${plan.rollback}`, ...plan.changes.map(c => `w|  ~ ${c.target} : retour à l'état initial`), 'ok|Retour arrière terminé, état initial rétabli.']);
  };
  return (
    <Modal title={`Annuler « ${title} »`} icon={<IconTile color="var(--warn)"><Undo2 size={17} /></IconTile>} onClose={onClose}
      footer={!lines ? <><button className="btn" onClick={onClose}>Garder le correctif</button><button className="btn danger" onClick={go}><Undo2 size={15} />Revenir en arrière</button></> : done ? <button className="btn primary" onClick={onClose}>Fermer</button> : undefined}>
      {!lines ? <>
        <div className="fix-rollback warn"><AlertTriangle size={15} /><div><b>Le point corrigé redeviendra vulnérable</b><div className="muted">Le score de sécurité sera recalculé. L'action est tracée dans le journal.</div></div></div>
        <div className="field" style={{ marginTop: 14 }}><label>Procédure</label><div className="code" style={{ whiteSpace: 'pre-wrap' }}>{plan.rollback}</div></div>
        <div className="field"><label htmlFor="rb-why">Motif (facultatif, conservé dans le journal)</label><input id="rb-why" className="input" maxLength={200} value={reason} onChange={e => setReason(e.target.value)} placeholder="ex. régression sur l'application de paie" /></div>
      </> : <Term lines={out} running={!done} />}
    </Modal>
  );
}

/** Ligne d'historique : correctif appliqué, avec bouton d'annulation. */
export function AppliedRow({ title, at, by, mode, rolledBack, onRollback }: { title: string; at: string; by: string; mode: string; rolledBack?: string; onRollback?: () => void }) {
  const d = (iso: string) => new Date(iso).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  return (
    <div className="list-row">
      <div className="grow"><div className="t">{title}</div><div className="s">{d(at)} · {by} · {mode}{rolledBack ? ` · annulé le ${d(rolledBack)}` : ''}</div></div>
      {rolledBack ? <span className="badge outline">annulé</span> : onRollback ? <button className="btn sm" onClick={onRollback}><Undo2 size={13} />Annuler</button> : <span className="badge good">en place</span>}
    </div>
  );
}

/**
 * Espace réel : aucune simulation. Sygnx n'exécute jamais de commande arbitraire sur une machine (les agents
 * n'acceptent qu'une liste blanche de tâches) : on donne la commande exacte à lancer, puis on demande aux agents
 * concernés une revérification. Le constat ne disparaît que lorsque l'agent confirme la correction.
 */
export function LiveFixModal({ title, detail, command, assets, needsRoot, onClose }: { title: string; detail?: string; command: string; assets: string[]; needsRoot: boolean; onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState<number | null>(null);
  const windows = assets.some(a => machines.find(m => m.name === a)?.os === 'windows');
  const recheck = () => {
    const targets = machines.filter(m => assets.includes(m.name));
    setBusy(true);
    void Promise.allSettled(targets.map(m => api(`/api/agents/${m.id}/jobs`, { body: { action: 'refresh' } }))).then(res => {
      const ok = res.filter(r => r.status === 'fulfilled').length;
      setSent(ok); setBusy(false);
      record({ category: 'remediation', action: `Revérification demandée : ${title}`, target: assets.join(', '), result: 'info' });
      if (!ok) toast('Revérification impossible (droits administrateur requis ou agents indisponibles).', 'crit');
    });
  };
  return (
    <Modal wide title={title} icon={<IconTile color="var(--accent)"><Wand2 size={17} /></IconTile>} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Fermer</button><button className="btn primary" disabled={busy || sent !== null} onClick={recheck}><ShieldCheck size={15} />{sent !== null ? 'Revérification demandée' : 'J’ai corrigé : revérifier'}</button></>}>
      {detail && <p className="muted" style={{ marginTop: 0 }}>{detail}</p>}
      <div className="field"><label>Machines concernées</label><div className="row wrap" style={{ gap: 6 }}>{assets.map(a => <span key={a} className="badge">{a}</span>)}</div></div>
      <div className="field"><label>Commande à exécuter {needsRoot ? (windows ? '(PowerShell administrateur)' : '(en root ou avec sudo)') : ''}</label>
        <div className="code" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{command}</div>
        <button className="btn sm" style={{ alignSelf: 'flex-start' }} onClick={() => navigator.clipboard?.writeText(command).then(() => toast('Commande copiée', 'info'), () => toast('Copie impossible', 'crit'))}><Copy size={13} />Copier la commande</button>
      </div>
      <div className="fix-rollback"><Lock size={15} /><div><b>Pourquoi Sygnx ne l’exécute pas lui-même</b><div className="muted">Par sécurité, les agents n’acceptent aucune commande arbitraire depuis la console : une console compromise ne peut pas prendre la main sur vos machines. Vérifiez la commande, appliquez-la, puis demandez la revérification.</div></div></div>
      {sent !== null && <div className="onb-ok" style={{ marginTop: 12 }}><CheckCircle2 size={15} />{sent} agent(s) vont refaire leurs contrôles : le constat disparaîtra d’ici une minute s’il est corrigé.</div>}
    </Modal>
  );
}
