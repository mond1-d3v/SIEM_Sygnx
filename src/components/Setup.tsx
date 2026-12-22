// Assistant de première connexion, en plein écran : animation du logo, puis une étape par page,
// chacune pouvant être passée. Remplace l'ancien onglet « Démarrage ».
import { useEffect, useState } from 'react';
import { ArrowLeft, ArrowRight, Check, Copy, Loader2, Lock, Radar, ShieldCheck, Sun, Moon, Monitor, Globe, CornerUpLeft, SkipForward, Timer } from 'lucide-react';
import { useCoverage } from '../data/coverage';
import { SygnxLogo, Segmented, Ring, BrandIcon } from './ui';
import { ThemePreview } from './ThemePreview';
import { scoreColor } from './meta';
import { toast } from './toast';
import { record } from '../activity/journal';
import { getThemePref, setTheme, THEME_LABEL, type ThemePref } from '../theme';
import { onboarding, useOnboarding, setup, useSetup, SETUP_STEPS, type Onb, type SetupStep } from '../data/onboarding';
import { setConnector, setPhotoSync, type PhotoSource } from '../data/identity';
import { useOpenFindings, scoreOf } from '../data/remediation';
import { DEMO, machines } from '../data/mock';
import { useRemote, refresh } from '../data/remote';
import { api } from '../data/api';
import { DeployButton } from './DeployAgents';
import { NvdKeyForm } from './NvdKey';
import { useNvdKey, type NvdState } from '../data/nvd';

const LABEL: Record<SetupStep, string> = { theme: 'Apparence', agent: 'Premier agent', idp: 'Identités', nvd: 'Clé NVD', scan: 'Premier scan', score: 'Votre score' };
const setOnb = (p: Partial<Onb>) => onboarding.set(o => ({ ...o, ...p }));

const IDPS: { id: NonNullable<Onb['idp']>; name: string; icon: string; connector: string; photo: PhotoSource; perms: string[] }[] = [
  { id: 'm365', name: 'Microsoft Entra ID (Azure)', icon: 'azure', connector: 'k5', photo: 'azure', perms: ['Lire les utilisateurs, groupes et photos (User.Read.All, Group.Read.All)', 'Lire les journaux de connexion (AuditLog.Read.All)', 'Lire les stratégies d’accès conditionnel (Policy.Read.All)'] },
  { id: 'ad', name: 'Active Directory sur site', icon: 'ad', connector: 'k1', photo: 'ad', perms: ['Agent en lecture seule sur un contrôleur de domaine', 'Lecture LDAP des comptes, groupes, ACL, GPO et de l’attribut thumbnailPhoto', 'Aucun droit d’écriture : les corrections passent par une validation explicite'] },
  { id: 'google', name: 'Google Workspace', icon: 'gcp', connector: 'k6', photo: 'gcp', perms: ['Lire l’annuaire (admin.directory.user.readonly)', 'Lire les rapports de connexion (admin.reports.audit.readonly)'] },
  { id: 'aws', name: 'Amazon Web Services', icon: 'aws', connector: 'k4', photo: 'aws', perms: ['Rôle IAM en lecture seule (SecurityAudit)', 'Lire les comptes IAM Identity Center et Cognito', 'Lire CloudTrail et Security Hub'] },
];

export function Setup({ onDone }: { onDone: () => void }) {
  const st = useSetup();
  const o = useOnboarding();
  const key = SETUP_STEPS[st.step];
  const last = st.step === SETUP_STEPS.length - 1;

  // Animation d'ouverture : logo en fondu au centre, puis il glisse en haut à gauche pour laisser place à l'étape.
  // Animation courte et unique, jouée même en « mouvement réduit » (demande explicite).
  // « wait » : l'assistant peut s'ouvrir dans un onglet en arrière-plan (synchronisation entre onglets) ;
  // l'animation attend alors que l'onglet soit visible et actif, pour ne pas se jouer sans témoin.
  const [phase, setPhase] = useState<'wait' | 'intro' | 'dock' | 'ready'>(() => (setup.get().step === 0 ? 'wait' : 'ready'));
  useEffect(() => {
    if (phase === 'ready') return;
    if (phase === 'wait') {
      const seen = () => document.visibilityState === 'visible' && document.hasFocus();
      // Petit délai de départ : laisse le temps à la page blanche de s'afficher avant le fondu.
      const start = () => { if (seen()) { cleanup(); t = setTimeout(() => setPhase('intro'), 250); } };
      let t: ReturnType<typeof setTimeout> | undefined;
      const cleanup = () => { window.removeEventListener('focus', start); document.removeEventListener('visibilitychange', start); };
      window.addEventListener('focus', start); document.addEventListener('visibilitychange', start);
      start();
      return () => { cleanup(); clearTimeout(t); };
    }
    const t = setTimeout(() => setPhase(phase === 'intro' ? 'dock' : 'ready'), phase === 'intro' ? 1700 : 1300); // 1,3 s : le contenu apparaît pendant la fin du glissement (1,6 s)
    return () => clearTimeout(t);
  }, [phase]);

  const [nvd, setNvd] = useNvdKey();
  const complete: Record<SetupStep, boolean> = { theme: true, agent: !!o.agent, idp: !!o.idp, nvd: !!nvd?.set, scan: o.scan, score: o.scan };
  const go = (step: number) => setup.set(s => ({ ...s, step }));
  const next = () => { setup.set(s => ({ ...s, step: s.step + 1, skipped: s.skipped.filter(k => k !== key) })); };
  const skip = () => {
    record({ category: 'onboarding', action: `Étape passée : ${LABEL[key]}`, result: 'info' });
    setup.set(s => ({ ...s, step: s.step + 1, skipped: s.skipped.includes(key) ? s.skipped : [...s.skipped, key] }));
  };
  const finish = (hash = 'overview') => {
    setup.set(s => ({ ...s, done: true }));
    if (o.scan) setOnb({ seen: true });
    record({ category: 'onboarding', action: 'Assistant de configuration terminé', changes: SETUP_STEPS.map(k => `${LABEL[k]} : ${st.skipped.includes(k) ? 'passée' : 'faite'}`) });
    history.replaceState(null, '', '#' + hash);
    onDone();
  };
  const later = () => {
    setup.set(s => ({ ...s, done: true }));
    record({ category: 'onboarding', action: 'Assistant de configuration reporté', result: 'info' });
    toast('Vous pourrez reprendre la configuration depuis le menu de votre compte.', 'info');
    history.replaceState(null, '', '#overview');
    onDone();
  };

  return (
    <div className={`setup ${phase}`}>
      {/* Deux couches : l'extérieure se déplace (transition), l'intérieure apparaît en fondu (animation) — sur un même élément, l'animation annulerait la transition. */}
      <div className={`setup-logo ${phase}`}><div className="setup-logo-in"><SygnxLogo height={150} on="auto" baseline /></div></div>

      <header className="setup-top">
        <ol className="setup-steps" aria-label="Étapes de configuration">
          {SETUP_STEPS.map((k, i) => (
            <li key={k} className={i === st.step ? 'on' : i < st.step ? (st.skipped.includes(k) ? 'skip' : 'done') : ''} aria-current={i === st.step ? 'step' : undefined}>
              <i>{i < st.step && !st.skipped.includes(k) ? <Check size={11} strokeWidth={3} /> : i + 1}</i><span>{LABEL[k]}</span>
            </li>
          ))}
        </ol>
        <button className="btn ghost sm" onClick={later}>Terminer plus tard</button>
      </header>

      <main className="setup-main" key={st.step}>
        <div className="setup-kicker">Étape {st.step + 1} sur {SETUP_STEPS.length} · {LABEL[key]}</div>
        {key === 'theme' && <ThemeStep />}
        {key === 'agent' && <AgentStep o={o} />}
        {key === 'idp' && <IdpStep o={o} />}
        {key === 'nvd' && <NvdStep state={nvd} onChange={setNvd} />}
        {key === 'scan' && <ScanStep o={o} goAgent={() => go(1)} />}
        {key === 'score' && <ScoreStep skipped={st.skipped} complete={complete} goTo={go} finish={finish} />}

        <footer className="setup-foot">
          {st.step > 0 && <button className="btn ghost" onClick={() => go(st.step - 1)}><ArrowLeft size={15} />Retour</button>}
          <span style={{ flex: 1 }} />
          {!last && <button className="btn ghost" onClick={skip}><SkipForward size={15} />Passer cette étape</button>}
          {last ? <button className="btn primary lg" onClick={() => finish()}>Accéder à la console<ArrowRight size={16} /></button>
            : <button className="btn primary lg" disabled={!complete[key]} onClick={next}>Continuer<ArrowRight size={16} /></button>}
        </footer>
      </main>
    </div>
  );
}

/* ------------------------------------------------------------------ Étapes */
function NvdStep({ state, onChange }: { state: NvdState | null; onChange: (s: NvdState) => void }) {
  return <>
    <h1>Accélérez les scores CVSS</h1>
    <p className="setup-lead">Sygnx récupère le score CVSS officiel de chaque vulnérabilité auprès de la NVD (base nationale américaine des vulnérabilités, NIST). Sans clé, la NVD limite à 5 requêtes toutes les 30 secondes : le catalogue complet met plusieurs heures à se remplir. Avec une clé gratuite, c'est environ 10 fois plus rapide.</p>
    <ol className="setup-howto">
      <li>Ouvrez le formulaire de la NVD (lien ci-dessous) et saisissez le nom de votre organisation, une adresse e-mail professionnelle et le type d'organisation.</li>
      <li>Cliquez sur le lien d'activation reçu par e-mail : la clé s'affiche (format <span className="mono">xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx</span>).</li>
      <li>Collez-la ici : Sygnx la teste auprès de la NVD, puis la conserve chiffrée sur votre serveur.</li>
    </ol>
    <NvdKeyForm state={state} onChange={onChange} />
    <div className="setup-note">Étape facultative : sans clé, tout fonctionne, simplement plus lentement. Vous pourrez l'ajouter plus tard dans <b>Plateforme › Services & mises à jour</b>.{DEMO && ' Démo : la clé saisie n\'est ni envoyée ni enregistrée.'}</div>
  </>;
}

function ThemeStep() {
  const [pref, setP] = useState<ThemePref>(getThemePref());
  const pick = (t: ThemePref) => { setP(t); setTheme(t); record({ category: 'config', action: `Thème choisi à la configuration : ${THEME_LABEL[t].toLowerCase()}` }); };
  return <>
    <h1>Bienvenue sur Sygnx</h1>
    <p className="setup-lead">Quelques réglages pour préparer votre espace. Chaque étape peut être passée et reprise plus tard. Commençons par l’apparence.</p>
    <div className="setup-themes">
      {(['light', 'dark', 'system'] as ThemePref[]).map(t => (
        <button key={t} className={`choice ${pref === t ? 'on' : ''}`} onClick={() => pick(t)} aria-pressed={pref === t}>
          <span className="ck">{pref === t && <Check size={11} strokeWidth={3} />}</span>
          <ThemePreview t={t} height={110} />
          <div className="row" style={{ marginTop: 10, fontWeight: 650 }}>{t === 'light' ? <Sun size={16} /> : t === 'dark' ? <Moon size={16} /> : <Monitor size={16} />}{THEME_LABEL[t]}</div>
          <div className="faint" style={{ fontSize: 12, marginTop: 2, textAlign: 'left' }}>{t === 'light' ? 'Fond blanc, idéal en journée' : t === 'dark' ? 'Fond bleu nuit, repose les yeux' : 'Suit le réglage de votre ordinateur'}</div>
        </button>
      ))}
    </div>
  </>;
}

function AgentStep({ o }: { o: Onb }) {
  if (!DEMO) return <LiveAgentStep o={o} />;
  return <DemoAgentStep o={o} />;
}

/** Espace réel : jeton et commandes réels ; l'étape se valide quand une machine remonte vraiment ses données. */
function LiveAgentStep({ o }: { o: Onb }) {
  useRemote();
  const first = machines[0];
  useEffect(() => {
    if (first && !o.agent) {
      setOnb({ agent: `${first.name} · ${first.osLabel}` });
      record({ category: 'onboarding', action: 'Premier agent connecté', target: first.name });
      toast('Agent détecté');
    }
  }, [first, o.agent]);
  return <>
    <h1>Installez votre premier agent</h1>
    <p className="setup-lead">L’agent est un petit programme qui remonte les journaux, les métriques et l’état de sécurité de la machine. Générez un jeton : la commande d’installation, prête à coller, s’affiche pour Linux et Windows.</p>
    <div className="row wrap" style={{ gap: 8 }}>
      <DeployButton primary label="Générer la commande d’installation" />
      <button className="btn" disabled={!!o.agent} onClick={() => void refresh()}><Radar size={15} />Vérifier maintenant</button>
    </div>
    {o.agent ? <div className="onb-ok"><ShieldCheck size={15} />Agent détecté : <b>{o.agent}</b></div>
      : <div className="setup-note row" style={{ gap: 8 }}><Loader2 size={14} className="spin" />En attente d’une première machine… la page se met à jour toute seule.</div>}
    <div className="faint row" style={{ gap: 6, fontSize: 12, marginTop: 14 }}><Lock size={12} />Le jeton est limité en nombre de machines et en durée, révocable, et ne donne aucun accès à la console.</div>
  </>;
}

function DemoAgentStep({ o }: { o: Onb }) {
  const [os, setOs] = useState<'linux' | 'windows'>('linux');
  const [waiting, setWaiting] = useState(false);
  const token = 'sgx_enr_' + o.token;
  const cmd = os === 'linux'
    ? `curl -fsSLO https://get.sygnx.example/agent/sygnx-agent_2.4.1_amd64.deb\necho "9c1e…b47a  sygnx-agent_2.4.1_amd64.deb" | sha256sum -c -\nsudo SYGNX_TOKEN=${token} apt install ./sygnx-agent_2.4.1_amd64.deb`
    : `Invoke-WebRequest https://get.sygnx.example/agent/sygnx-agent-2.4.1.msi -OutFile sygnx-agent.msi\n(Get-AuthenticodeSignature .\\sygnx-agent.msi).Status   # doit afficher Valid\nmsiexec /i sygnx-agent.msi TOKEN=${token} /qn`;
  const detect = () => {
    setWaiting(true);
    setTimeout(() => {
      setWaiting(false);
      setOnb({ agent: os === 'linux' ? 'web-front-01 · Ubuntu 24.04' : 'dc-ad-01 · Windows Server 2022' });
      record({ category: 'onboarding', action: 'Premier agent connecté', target: os === 'linux' ? 'web-front-01' : 'dc-ad-01' });
      toast('Agent détecté');
    }, 2200);
  };
  return <>
    <h1>Installez votre premier agent</h1>
    <p className="setup-lead">L’agent est un petit programme qui remonte les journaux et l’état de la machine. Lancez ces commandes sur un serveur, Sygnx le détecte automatiquement.</p>
    <Segmented value={os} onChange={setOs} options={[{ v: 'linux', l: 'Linux (Debian, Ubuntu)' }, { v: 'windows', l: 'Windows Server' }]} />
    <div className="code" style={{ marginTop: 12, whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{cmd}</div>
    <div className="row wrap" style={{ gap: 8, marginTop: 12 }}>
      <button className="btn" onClick={() => navigator.clipboard?.writeText(cmd).then(() => toast('Commandes copiées', 'info'), () => toast('Copie impossible', 'crit'))}><Copy size={14} />Copier</button>
      <button className="btn" disabled={waiting || !!o.agent} onClick={detect}>{waiting ? <><Loader2 size={14} className="spin" />En attente de l’agent…</> : 'J’ai lancé l’installation'}</button>
    </div>
    {o.agent && <div className="onb-ok"><ShieldCheck size={15} />Agent détecté : <b>{o.agent}</b></div>}
    <div className="faint row" style={{ gap: 6, fontSize: 12, marginTop: 14 }}><Lock size={12} />Le paquet est vérifié (empreinte ou signature) avant installation. Le jeton d’enrôlement est à usage unique et expire après 24 h.</div>
  </>;
}

function IdpStep({ o }: { o: Onb }) {
  if (!DEMO) return <>
    <h1>Connectez vos identités</h1>
    <p className="setup-lead">Sygnx peut lire vos comptes (Microsoft Entra ID, Okta, Google Workspace, Active Directory) pour repérer ceux sans double authentification, inactifs ou trop privilégiés. Ces connecteurs demandent un compte de service en lecture seule chez votre fournisseur.</p>
    <div className="setup-note">Configurez-les quand vous le souhaitez depuis <b>Plateforme › Connecteurs</b>. Vous pouvez passer cette étape.</div>
    {o.idp && <div className="onb-ok"><Check size={15} />Annuaire connecté</div>}
  </>;
  return <DemoIdpStep o={o} />;
}

function DemoIdpStep({ o }: { o: Onb }) {
  const [sel, setSel] = useState<typeof IDPS[number] | null>(null);
  const [photos, setPhotos] = useState(true);
  const authorize = (i: typeof IDPS[number]) => {
    setOnb({ idp: i.id });
    setConnector(i.connector, { status: 'connected', detail: 'Connecté depuis l’assistant · lecture seule · sync initiale en cours' });
    if (photos) setPhotoSync(i.photo);
    record({ category: 'integration', action: `Connexion de ${i.name} (lecture seule)`, changes: [...i.perms.map(p => `Autorisation : ${p}`), photos ? 'Photos de profil reprises depuis ce service' : 'Photos de profil non synchronisées'] });
    toast(`${i.name} connecté`);
    setSel(null);
  };
  return <>
    <h1>Connectez vos identités</h1>
    <p className="setup-lead">Sygnx lit vos comptes pour repérer ceux qui n’ont pas de double authentification, sont inactifs ou ont trop de droits. Il peut aussi reprendre la photo de profil de chacun. Accès en lecture seule.</p>
    <div className="col" style={{ gap: 8 }}>
      {IDPS.map(i => (
        <button key={i.id} className={`setup-opt ${o.idp === i.id ? 'done' : sel?.id === i.id ? 'on' : ''}`} onClick={() => setSel(i)}>
          <BrandIcon name={i.icon} size={34} /><b>{i.name}</b>
          {o.idp === i.id ? <span className="badge good" style={{ marginLeft: 'auto' }}><Check size={12} />Connecté</span> : <ArrowRight size={15} className="faint" style={{ marginLeft: 'auto' }} />}
        </button>
      ))}
    </div>
    {sel && (
      <div className="setup-consent">
        <b>Sygnx demande uniquement :</b>
        <ul className="perm-list">{sel.perms.map(p => <li key={p}><Check size={14} color="var(--good)" />{p}</li>)}</ul>
        <label className="row" style={{ gap: 8, fontSize: 13, cursor: 'pointer' }}><input type="checkbox" checked={photos} onChange={e => setPhotos(e.target.checked)} style={{ accentColor: 'var(--accent)' }} />Reprendre les photos de profil depuis ce service</label>
        <div className="row" style={{ gap: 8, marginTop: 12 }}>
          <button className="btn" onClick={() => setSel(null)}>Annuler</button>
          <button className="btn primary" onClick={() => authorize(sel)}><ShieldCheck size={15} />Autoriser en lecture seule</button>
        </div>
        <div className="faint" style={{ fontSize: 12, marginTop: 10 }}>Révocable à tout moment depuis votre fournisseur ou la page Connecteurs. Maquette : le consentement est simulé.</div>
      </div>
    )}
  </>;
}

function ScanStep({ o, goAgent }: { o: Onb; goAgent: () => void }) {
  const open = useOpenFindings();
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const run = () => {
    setScanning(true);
    record({ category: 'scan', action: 'Premier scan lancé (assistant de configuration)', result: 'info', command: 'sygnx scan run --profile baseline --all-agents' });
    if (!DEMO) {
      // Espace réel : chaque agent reçoit une tâche « refresh » (inventaire et contrôles complets). On suit chaque tâche
      // jusqu'à son compte rendu (3 min au plus : un agent éteint ne bloque pas l'assistant).
      void (async () => {
        const sent = await Promise.allSettled(machines.map(m => api<{ id: string }>(`/api/agents/${m.id}/jobs`, { body: { action: 'refresh' } })));
        const ids = sent.flatMap(r => (r.status === 'fulfilled' ? [r.value.id] : []));
        setProgress({ done: 0, total: ids.length });
        const end = Date.now() + 180_000;
        let pending = ids;
        while (pending.length && Date.now() < end) {
          await new Promise(r => setTimeout(r, 3000));
          const st = await Promise.allSettled(pending.map(id => api<{ status: string }>(`/api/jobs/${id}`)));
          pending = pending.filter((_, i) => { const r = st[i]; return r.status !== 'fulfilled' || !['done', 'failed'].includes(r.value.status); });
          setProgress({ done: ids.length - pending.length, total: ids.length });
        }
        await refresh();
        setScanning(false); setProgress(null); setOnb({ scan: true });
        record({ category: 'onboarding', action: 'Premier scan terminé', changes: [`${ids.length - pending.length} machine(s) sur ${ids.length} ont répondu`] });
        toast(pending.length ? `${pending.length} machine(s) n'ont pas encore répondu : leurs résultats arriveront à la prochaine remontée` : 'Analyse terminée', pending.length ? 'info' : 'good');
      })();
      return;
    }
    setTimeout(() => { setScanning(false); setOnb({ scan: true }); record({ category: 'onboarding', action: 'Premier scan terminé', changes: [`${open.length} point(s) à corriger`] }); toast('Scan terminé'); }, 2600);
  };
  return <>
    <h1>Lancez votre premier scan</h1>
    <p className="setup-lead">Vulnérabilités, configuration, ports ouverts et fichiers sensibles, sur les machines équipées d’un agent. Comptez quelques minutes.</p>
    <button className="btn primary lg" disabled={!o.agent || scanning || o.scan} onClick={run}>
      {scanning ? <><Loader2 size={16} className="spin" />Analyse en cours…</> : o.scan ? <><Check size={16} />Scan terminé</> : <><Radar size={16} />Lancer le scan</>}</button>
    {scanning && <div className="setup-scanbar"><i /></div>}
    {scanning && progress && <div className="setup-note">{progress.done} machine(s) sur {progress.total} ont rendu compte…</div>}
    {!o.agent && <div className="setup-note">Il faut au moins un agent pour lancer un scan. <button className="link" onClick={goAgent}><CornerUpLeft size={13} />Installer un agent</button> ou passez cette étape.</div>}
    {o.scan && <div className="onb-ok"><Check size={15} /><b>{open.length}</b> point(s) à corriger trouvés</div>}
  </>;
}

function ScoreStep({ skipped, complete, goTo, finish }: { skipped: SetupStep[]; complete: Record<SetupStep, boolean>; goTo: (i: number) => void; finish: (hash?: string) => void }) {
  const open = useOpenFindings();
  const score = scoreOf(open);
  const actions = [...open].sort((a, b) => b.impact - a.impact).slice(0, 4);
  const cov = useCoverage();
  const todo = SETUP_STEPS.slice(0, -1).filter(k => skipped.includes(k) || !complete[k]);
  return <>
    <h1>{complete.scan ? 'Votre espace est prêt' : 'Presque terminé'}</h1>
    <p className="setup-lead">{complete.scan ? 'Voici votre premier score et les actions qui rapportent le plus de points pour le moins d’effort.' : 'Votre score s’affichera après le premier scan. Vous pouvez reprendre les étapes passées maintenant ou plus tard.'}</p>
    {complete.scan && <>
      <div className="row" style={{ gap: 18, marginBottom: 14 }}>
        <Ring value={score} size={84} stroke={8} color={scoreColor(score)}><b style={{ fontSize: 22 }}>{score}</b></Ring>
        <div className="muted" style={{ fontSize: 13.5 }}>La plupart de ces actions se corrigent en un clic, après une simulation, et restent annulables.</div>
      </div>
      <ol className="onb-actions">
        {actions.map(f => <li key={f.id}><button onClick={() => finish('posture')}><span className="grow">{f.title}</span><span className="badge good">+{f.impact} pts</span><ArrowRight size={14} /></button></li>)}
        <li><button onClick={() => finish('exposure')}><span className="grow">Vérifier ce que votre domaine expose sur Internet</span><Globe size={14} /><ArrowRight size={14} /></button></li>
      </ol>
    </>}
    {cov && !DEMO && <div className="setup-note">
      {cov.milestones.minutesToValue !== null && <div className="row" style={{ gap: 6, marginBottom: 6 }}><Timer size={14} /><b>Première valeur en {cov.milestones.minutesToValue} min</b><span className="faint">(du compte créé aux premiers constats)</span></div>}
      <div><b>Couverture : {cov.score} %</b>{cov.gaps.length ? ' · à compléter ensuite :' : ' · aucun angle mort détecté'}</div>
      {cov.gaps.slice(0, 3).map(g => <div key={g.id} className="faint" style={{ fontSize: 13 }}>· {g.label} : {g.fix}</div>)}
    </div>}
    {todo.length > 0 && (
      <div className="setup-todo">
        <b>Étapes à reprendre</b>
        {todo.map(k => <div key={k} className="row"><span className="badge">passée</span>{LABEL[k]}<button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => goTo(SETUP_STEPS.indexOf(k))}>Reprendre</button></div>)}
      </div>
    )}
  </>;
}
