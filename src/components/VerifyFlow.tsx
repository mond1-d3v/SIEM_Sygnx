// Revérification après correctif : fenêtre d'attente, puis verdict animé (coche ou croix) avec ce qu'il reste à faire.
import { useEffect, useRef, useState } from 'react';
import { Copy, RotateCcw, Terminal, Lightbulb, Server } from 'lucide-react';
import { Modal } from './ui';
import { toast } from './toast';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { refresh } from '../data/remote';
import { record } from '../activity/journal';

export type VerifyKind = 'check' | 'cve' | 'ad';
type MState = 'waiting' | 'fixed' | 'open' | 'failed' | 'unreachable' | 'reported';
export interface VerifyMachine { host: string; platform: string; state: MState; detail?: string; lastSeen: number | null }
export interface VerifyStatus {
  state: 'pending' | 'done'; ok: boolean; elapsed: number; timeout: number; machines: VerifyMachine[];
  verify: { cmd: string; expect: string }[]; hints: string[]; agentCommands: string[];
}

const LABEL: Record<MState, string> = { waiting: 'en attente', fixed: 'corrigé', open: 'toujours ouvert', failed: 'échec de l’agent', unreachable: 'injoignable', reported: 'contrôlé' };
const TONE: Record<MState, string> = { waiting: 'outline', fixed: 'good', open: 'crit', failed: 'crit', unreachable: 'warn', reported: 'good' };
const ERR: Record<string, string> = {
  aucun_agent: 'Aucun agent actif sur ces machines : installez l’agent Sygnx pour que la vérification puisse se faire.',
  trop_de_demandes: 'Trop de revérifications en une minute : patientez quelques secondes.',
};

/** Coche ou croix tracée à l'écran (SVG animé). */
export function VerdictMark({ ok }: { ok: boolean }) {
  return (
    <svg className={`vmark ${ok ? 'ok' : 'ko'}`} viewBox="0 0 52 52" aria-hidden>
      <circle className="ring" cx="26" cy="26" r="24" />
      {ok ? <path className="mark" d="M15 27 l7.5 7.5 L38 18.5" /> : <><path className="mark" d="M17 17 L35 35" /><path className="mark m2" d="M35 17 L17 35" /></>}
    </svg>
  );
}

function CopyLine({ cmd, expect }: { cmd: string; expect?: string }) {
  return (
    <div className="vf-cmd">
      <code>{cmd}</code>
      <button className="icon-btn" aria-label="Copier la commande" title="Copier" onClick={() => navigator.clipboard?.writeText(cmd).then(() => toast('Commande copiée', 'info'), () => toast('Copie impossible', 'crit'))}><Copy size={14} /></button>
      {expect && <div className="vf-expect">Résultat attendu : <b>{expect}</b></div>}
    </div>
  );
}

/** Démo : aucune requête, verdict calculé localement après un délai réaliste. */
function demoStatus(assets: string[]): VerifyStatus {
  return { state: 'done', ok: true, elapsed: 3200, timeout: 240_000, machines: assets.map(h => ({ host: h, platform: 'linux', state: 'fixed', lastSeen: Date.now() })), verify: [], hints: [], agentCommands: [] };
}

/**
 * Lance la revérification, attend la réponse des agents (interrogation toutes les 2,5 s), puis affiche le verdict.
 * `evaluate` sert aux cas où la conclusion se calcule dans la console (Active Directory).
 */
export function VerifyModal({ kind, fkey, title, assets, onClose, onDone, evaluate }: {
  kind: VerifyKind; fkey: string; title: string; assets: string[]; onClose: () => void;
  onDone?: (ok: boolean) => void; evaluate?: () => { ok: boolean; detail?: string };
}) {
  const [st, setSt] = useState<VerifyStatus | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [run, setRun] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const done = useRef(onDone);
  useEffect(() => { done.current = onDone; }, [onDone]);

  useEffect(() => {
    let stop = false, timer = 0;
    const started = Date.now();
    const tick = window.setInterval(() => setElapsed(Date.now() - started), 500);
    const finish = (s: VerifyStatus) => {
      if (stop) return;
      let res = s;
      if (evaluate && s.state === 'done' && s.machines.every(m => m.state === 'reported')) {
        const e = evaluate();
        res = { ...s, ok: e.ok, machines: s.machines.map(m => ({ ...m, state: e.ok ? 'fixed' : 'open', detail: e.ok ? undefined : e.detail })) };
      }
      setSt(res); window.clearInterval(tick);
      record({ category: 'remediation', action: `Revérification ${res.ok ? 'réussie' : 'en échec'} : ${title}`, target: assets.join(', '), result: res.ok ? 'success' : 'failed' });
      done.current?.(res.ok);
    };
    if (DEMO) { timer = window.setTimeout(() => finish(demoStatus(assets)), 3200); }
    else {
      void api<{ id: string }>('/api/verify', { body: { kind, key: fkey, assets, title } }).then(({ id }) => {
        const poll = () => {
          if (stop) return;
          api<VerifyStatus>(`/api/verify/${id}`).then(async s => {
            if (stop) return;
            if (s.state === 'done') { if (s.ok || evaluate) await refresh().catch(() => undefined); finish(s); }
            else { setSt(s); timer = window.setTimeout(poll, 2500); }
          }, e => { if (!stop) { setErr(errorText(e)); window.clearInterval(tick); } });
        };
        timer = window.setTimeout(poll, 1500);
      }, e => { if (!stop) { const code = (e as { code?: string }).code ?? ''; setErr(ERR[code] ?? errorText(e)); window.clearInterval(tick); } });
    }
    return () => { stop = true; window.clearTimeout(timer); window.clearInterval(tick); };
    // Une revérification par ouverture ou par clic sur « Relancer ».
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [run]);

  const finished = st?.state === 'done' || err !== null;
  const ok = !err && !!st?.ok && st.state === 'done';
  const waiting = st?.machines.filter(m => m.state === 'waiting').length ?? assets.length;
  const sec = Math.floor(elapsed / 1000);
  const again = () => { setSt(null); setErr(null); setElapsed(0); setRun(r => r + 1); };

  return (
    <Modal title="Revérification" onClose={onClose}
      footer={finished ? <>{!ok && <button className="btn" onClick={again}><RotateCcw size={14} />Relancer la vérification</button>}<button className="btn primary" onClick={onClose}>{ok ? 'Terminé' : 'Fermer'}</button></> : <button className="btn" onClick={onClose}>Continuer en arrière-plan</button>}>
      <div className="vf" aria-live="polite">
        {!finished ? <>
          <div className="vf-spin" role="progressbar" aria-label="Vérification en cours" />
          <h4>Vérification en cours…</h4>
          <p className="muted">{title}</p>
          <p className="faint vf-sub">{DEMO ? 'Les agents refont leurs contrôles.' : `Les agents refont leurs contrôles : ${waiting} machine(s) sur ${st?.machines.length ?? assets.length} en attente · ${sec} s`}</p>
          {!DEMO && sec > 40 && <p className="faint vf-sub">Un agent répond à sa prochaine remontée (30 s par défaut). Abandon au bout de 4 minutes sans réponse.</p>}
        </> : <>
          <VerdictMark ok={ok} />
          <h4>{ok ? 'Correctif vérifié' : err ? 'Vérification impossible' : 'Le problème est toujours présent'}</h4>
          <p className="muted">{err ?? (ok ? `${title} : les agents confirment la correction sur ${st?.machines.length} machine(s).` : title)}</p>
        </>}
      </div>

      {finished && st && !ok && <div className="vf-report">
        <div className="vf-sec"><Server size={14} />Résultat par machine</div>
        <div className="list">{st.machines.map(m => (
          <div key={m.host} className="list-row"><div className="grow"><div className="t">{m.host}</div>{m.detail && <div className="s">{m.detail}</div>}</div><span className={`badge ${TONE[m.state]}`}>{LABEL[m.state]}</span></div>
        ))}</div>
        {st.verify.length > 0 && <><div className="vf-sec"><Terminal size={14} />Vérifier vous-même sur la machine</div>{st.verify.map(v => <CopyLine key={v.cmd} cmd={v.cmd} expect={v.expect} />)}</>}
        {st.agentCommands.length > 0 && <><div className="vf-sec"><Terminal size={14} />Vérifier que l’agent fonctionne</div>{st.agentCommands.map(c => <CopyLine key={c} cmd={c} />)}</>}
        {st.hints.length > 0 && <><div className="vf-sec"><Lightbulb size={14} />Causes fréquentes</div><ul className="vf-hints">{st.hints.map(h => <li key={h}>{h}</li>)}</ul></>}
      </div>}
    </Modal>
  );
}
