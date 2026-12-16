// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useEffect, useState } from 'react';
import { HardDriveDownload, Lock, Unlock, Cloud, ShieldCheck, ShieldAlert, PlayCircle, Wand2, History, CheckCircle2, XCircle, Timer, Download, Loader2, Plus, Trash2, ClipboardCheck } from 'lucide-react';
import { Card, Ring, Modal, IconTile, Help, ExportButton } from '../components/ui';
import { scoreColor } from '../components/meta';
import { toast } from '../components/toast';
import { FixModal, RollbackModal, AppliedRow, Term } from '../components/FixFlow';
import { applyFix, rollbackFix, useActiveFixes, useRemediationLog } from '../data/remediation';
import { BACKUP_FIXES, restoreTests, useResilience, TEST_VALID_DAYS, jobsStore, servicesStore, type BackupFix, type Service, type Job } from '../data/backup';
import { DEMO } from '../data/mock';
import { remoteState } from '../data/remote';
import { EmptyState } from '../components/DeployAgents';
import { getSession } from '../security/session';
import { record } from '../activity/journal';
import { downloadReport, esc, badge, type ReportFormat } from '../lib/report';
import { PAGE_HELP } from '../data/help';

const spec = (f: BackupFix) => ({ key: 'backup:' + f.id, title: f.title, assets: f.assets, command: f.command, plan: f.plan, needsRoot: true, category: 'resilience' as const });
const Flag = ({ on, yes, no }: { on: boolean; yes: string; no: string }) => <span className={`badge ${on ? 'good' : 'crit'}`}>{on ? <Lock size={11} /> : <Unlock size={11} />}{on ? yes : no}</span>;

export default function Resilience() {
  const { jobs, services, rules, hours, ok48, score } = useResilience();
  const active = useActiveFixes();
  const log = useRemediationLog().filter(a => a.source === 'backup');
  const [fixing, setFixing] = useState<BackupFix | null>(null);
  const [undo, setUndo] = useState<BackupFix | null>(null);
  const [testing, setTesting] = useState<(Service & { measured: number | null }) | null>(null);
  const openFixes = DEMO ? BACKUP_FIXES.filter(f => !active.has('backup:' + f.id)) : [];
  const admin = DEMO || remoteState().me?.role === 'admin';
  const [addJob, setAddJob] = useState(false);
  const [addSvc, setAddSvc] = useState(false);

  const exportIt = (fmt: ReportFormat) => {
    void downloadReport(fmt, 'resilience-rancongiciel', 'Résilience rançongiciel',
      `<h1>Pourriez-vous redémarrer en 48 h ?</h1><p class="sub">${esc(new Date().toLocaleString('fr-FR'))} · Sygnx</p>
      <div class="kpis"><div class="kpi">Verdict<b>${ok48 ? 'Oui' : 'Pas encore'}</b></div><div class="kpi">Temps de redémarrage estimé<b>${hours} h</b></div><div class="kpi">Score de résilience<b>${score}/100</b></div></div>
      <h2>Règle 3-2-1-1-0</h2><table>${rules.map(r => `<tr><td>${esc(r.k)}</td><td>${r.ok ? badge('respecté', 'ok') : badge('non respecté', 'ko')}</td><td>${esc(r.why)}</td></tr>`).join('')}</table>
      <h2>Services critiques</h2><table><tr><th>Service</th><th>Objectif</th><th>Mesuré</th><th>Dernier test</th></tr>${services.map(s => `<tr><td>${esc(s.name)}</td><td>${s.target} h</td><td>${s.measured ?? '—'} h</td><td>${s.test ? esc(new Date(s.test.at).toLocaleDateString('fr-FR')) : 'jamais'} ${s.fresh ? badge('valide', 'ok') : badge('à refaire', 'ko')}</td></tr>`).join('')}</table>
      <h2>Sauvegardes</h2><table><tr><th>Travail</th><th>Outil</th><th>Dernier succès</th><th>Immuable</th><th>Isolé de l'AD</th><th>Hors site</th></tr>${jobs.map(j => `<tr><td>${esc(j.name)}</td><td>${esc(j.tool)}</td><td>${esc(j.lastOk)}</td><td>${j.immutable ? 'oui' : 'non'}</td><td>${j.isolated ? 'oui' : 'non'}</td><td>${j.offsite ? 'oui' : 'non'}</td></tr>`).join('')}</table>`);
    record({ category: 'export', action: 'Export du rapport de résilience rançongiciel' });
  };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Résilience rançongiciel<Help text={PAGE_HELP.resilience} label="Résilience rançongiciel" /></h1><p className="page-sub">Vos sauvegardes survivraient-elles à une attaque, et en combien de temps redémarrez-vous ?</p></div>
        <div className="page-actions">{!DEMO && admin && <><button className="btn" onClick={() => setAddSvc(true)}><Plus size={15} />Service critique</button><button className="btn primary" onClick={() => setAddJob(true)}><Plus size={15} />Déclarer une sauvegarde</button></>}<ExportButton onExport={exportIt} icon={<Download size={15} />} label="Exporter le rapport" /></div>
      </div>
      {!DEMO && !jobs.length && !services.length && <Card style={{ marginBottom: 16 }}><EmptyState icon={<HardDriveDownload size={22} />} title="Aucune sauvegarde déclarée"
        text="Déclarez vos sauvegardes (outil, fréquence, copie immuable, hors site…) et vos services critiques : Sygnx calcule votre capacité à redémarrer en 48 h selon la règle 3-2-1-1-0, et vous rappelle de tester vos restaurations.">
        {admin && <button className="btn primary" onClick={() => setAddJob(true)}><Plus size={15} />Déclarer une sauvegarde</button>}</EmptyState></Card>}
      <div className="grid g-12">
        <Card className="c-5">
          <div className={`verdict ${ok48 ? 'ok' : 'ko'}`}>
            <IconTile size="xl" color={ok48 ? 'var(--good)' : 'var(--crit)'}>{ok48 ? <ShieldCheck size={28} /> : <ShieldAlert size={28} />}</IconTile>
            <div>
              <div className="faint" style={{ fontSize: 12.5, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.05em' }}>Pourriez-vous redémarrer en 48 h ?</div>
              <div style={{ fontSize: 30, fontWeight: 800, letterSpacing: '-.03em' }}>{ok48 ? 'Oui' : 'Pas encore'}</div>
              <div className="muted" style={{ fontSize: 13 }}>Redémarrage estimé : <b>{hours} h</b> (2 équipes en parallèle){!ok48 && ' · conditions ci-contre à remplir'}</div>
            </div>
          </div>
          <div style={{ display: 'grid', placeItems: 'center', marginTop: 16 }}>
            <Ring value={score} size={130} stroke={11} color={scoreColor(score)}><div><div style={{ fontSize: 34, fontWeight: 800, lineHeight: 1 }}>{score}</div><div className="faint" style={{ fontSize: 11 }}>résilience</div></div></Ring>
          </div>
        </Card>
        <Card className="c-7" title="Règle 3-2-1-1-0" sub="Référence des sauvegardes résistantes aux rançongiciels">
          <div className="list">{rules.map(r => (
            <div className="list-row" key={r.k}>{r.ok ? <CheckCircle2 size={18} color="var(--good)" /> : <XCircle size={18} color="var(--crit)" />}
              <div className="grow"><div className="t">{r.k}</div><div className="s" style={{ whiteSpace: 'normal' }}>{r.why}</div></div></div>))}
          </div>
        </Card>

        <Card className="c-12 flush" title="Services critiques et tests de restauration" sub={`Un test reste valable ${TEST_VALID_DAYS} jours. Il se fait dans un réseau isolé, sans toucher à la production.`} icon={<Timer size={18} className="faint" />} style={{ padding: 0 }}>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Service</th><th>Objectif (RTO)</th><th>Temps mesuré</th><th>Dernier test</th><th>Copie verrouillée</th><th /></tr></thead>
            <tbody>{services.map(s => (
              <tr key={s.id}>
                <td><b>{s.name}</b></td><td>{s.target} h</td>
                <td>{s.measured === null ? <span className="faint">estimé {s.rto} h</span> : <span className={`badge ${s.measured <= s.target ? 'good' : 'warn'}`}>{s.measured} h</span>}</td>
                <td>{s.test ? new Date(s.test.at).toLocaleDateString('fr-FR') : 'jamais'} {s.fresh ? <span className="badge good">valide</span> : <span className="badge crit">à refaire</span>}</td>
                <td>{s.covered ? <span className="badge good"><Lock size={11} />oui</span> : <span className="badge crit"><Unlock size={11} />non</span>}</td>
                <td style={{ textAlign: 'right' }}><div className="row-actions" style={{ justifyContent: 'flex-end' }}><button className="btn sm" onClick={() => setTesting(s)}>{DEMO ? <><PlayCircle size={13} />Tester la restauration</> : <><ClipboardCheck size={13} />Enregistrer un test</>}</button>
                  {!DEMO && admin && <button className="icon-btn" aria-label={`Supprimer ${s.name}`} onClick={() => servicesStore.set(l => l.filter(x => x.id !== s.id))}><Trash2 size={14} color="var(--crit)" /></button>}</div></td>
              </tr>))}</tbody>
          </table></div>
          {!services.length && <div className="empty" style={{ padding: 20 }}>{DEMO ? '' : 'Ajoutez vos services critiques (annuaire, ERP, fichiers…) avec leur objectif de redémarrage.'}</div>}
        </Card>

        <Card className="c-12 flush" title="Travaux de sauvegarde" icon={<HardDriveDownload size={18} className="faint" />} style={{ padding: 0 }}>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Sauvegarde</th><th>Outil</th><th>Fréquence</th><th>Dernier succès</th><th>Protection</th>{!DEMO && admin && <th aria-label="Actions" />}</tr></thead>
            <tbody>{jobs.map(j => (
              <tr key={j.id}>
                <td><b>{j.name}</b><div className="faint" style={{ fontSize: 12 }}>{j.scope}</div></td><td>{j.tool}<div className="faint" style={{ fontSize: 12 }}>{j.media}</div></td><td>{j.schedule}</td>
                <td><span className={`badge ${j.ageH > 48 ? 'crit' : 'good'}`}>{j.lastOk}</span></td>
                <td><div className="row wrap" style={{ gap: 4 }}><Flag on={j.immutable} yes="immuable" no="modifiable" /><Flag on={j.isolated} yes="isolée de l'AD" no="liée à l'AD" />{j.offsite && <span className="badge info"><Cloud size={11} />hors site</span>}{!j.encrypted && <span className="badge warn">non chiffrée</span>}</div></td>
              {!DEMO && admin && <td style={{ textAlign: 'right' }}><button className="icon-btn" aria-label={`Supprimer ${j.name}`} onClick={() => jobsStore.set(l => l.filter(x => x.id !== j.id))}><Trash2 size={14} color="var(--crit)" /></button></td>}
              </tr>))}</tbody>
          </table></div>
        </Card>

        {DEMO && <Card className="c-12" title={`Améliorations recommandées · ${openFixes.length}`} sub="Appliquées par l'agent après plan et simulation, annulables">
          <div className="list">{openFixes.map(f => (
            <div className="list-row" key={f.id} style={{ alignItems: 'flex-start', padding: '14px 0' }}>
              <div className="grow"><b style={{ fontSize: 13.5 }}>{f.title}</b><div className="muted" style={{ fontSize: 12.5, whiteSpace: 'normal', marginTop: 3 }}>{f.detail}</div></div>
              <button className="btn soft sm" onClick={() => setFixing(f)}><Wand2 size={14} />Simuler et appliquer</button>
            </div>))}
            {!openFixes.length && <div className="empty"><CheckCircle2 size={26} color="var(--good)" /><p>Toutes les recommandations sont appliquées.</p></div>}
          </div>
          {log.length > 0 && <>
            <div className="row" style={{ gap: 8, margin: '14px 0 4px', fontWeight: 650 }}><History size={15} />Historique</div>
            <div className="list">{[...log].reverse().map((a, idx) => { const f = BACKUP_FIXES.find(x => 'backup:' + x.id === a.key); const latest = log.map(x => x.key).lastIndexOf(a.key) === log.length - 1 - idx;
              return <AppliedRow key={a.at + a.key} title={a.title} at={a.at} by={a.by} mode={a.mode} rolledBack={a.rolledBack} onRollback={latest && f ? () => setUndo(f) : undefined} />; })}</div>
          </>}
        </Card>}
      </div>
      {testing && (DEMO ? <RestoreModal s={testing} onClose={() => setTesting(null)} /> : <RecordTestModal s={testing} onClose={() => setTesting(null)} />)}
      {addJob && <JobModal onClose={() => setAddJob(false)} />}
      {addSvc && <ServiceModal jobs={jobs} onClose={() => setAddSvc(false)} />}
      {fixing && <FixModal spec={spec(fixing)} onClose={() => setFixing(null)} onApplied={mode => { applyFix({ key: 'backup:' + fixing.id, title: fixing.title, source: 'backup', by: getSession()?.user ?? 'inconnu', mode }); toast('Amélioration appliquée'); }} />}
      {undo && <RollbackModal title={undo.title} plan={undo.plan} assets={undo.assets} category="resilience" onClose={() => setUndo(null)} onDone={() => { rollbackFix('backup:' + undo.id); toast('Retour arrière effectué', 'info'); }} />}
    </>
  );
}

function RestoreModal({ s, onClose }: { s: Service; onClose: () => void }) {
  const [lines, setLines] = useState<string[]>([]);
  const [state, setState] = useState<'idle' | 'run' | 'done'>('idle');
  // Résultat déterministe : le temps mesuré varie légèrement autour de l'estimation.
  const measured = Math.max(1, s.rto + ((s.id.charCodeAt(1) % 3) - 1));
  useEffect(() => {
    if (state !== 'run') return;
    const script = [`p|$ sygnx-restore-test --service "${s.name}" --sandbox vlan-999`, '|Création d\'une bulle réseau isolée (aucun accès à la production)', '|Montage de la dernière sauvegarde verrouillée', 'ok|Intégrité vérifiée : empreintes SHA-256 conformes', '|Démarrage des machines restaurées', '|Contrôle de santé applicatif (connexion, requête de test)', `ok|Service opérationnel · temps de restauration mesuré : ${measured} h (objectif ${s.target} h)`, '|Destruction de la bulle de test'];
    let i = 0;
    const t = setInterval(() => { const l = script[i]; i++; setLines(x => [...x, l]); if (i >= script.length) { clearInterval(t); setState('done');
      restoreTests.set(x => [...x, { service: s.id, at: new Date().toISOString(), rto: measured, ok: true }].slice(-500));
      record({ category: 'resilience', action: `Test de restauration réussi : ${s.name}`, changes: [`Temps mesuré : ${measured} h`, `Objectif : ${s.target} h`] }); } }, 450);
    return () => clearInterval(t);
  }, [state]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <Modal wide title={`Test de restauration · ${s.name}`} icon={<IconTile><PlayCircle size={17} /></IconTile>} onClose={onClose}
      footer={state === 'idle' ? <><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" onClick={() => { record({ category: 'resilience', action: `Test de restauration lancé : ${s.name}`, result: 'info' }); setState('run'); }}><PlayCircle size={15} />Lancer le test</button></> : state === 'done' ? <button className="btn primary" onClick={onClose}>Fermer</button> : <span className="faint row" style={{ gap: 6 }}><Loader2 size={14} className="spin" />Test en cours…</span>}>
      {state === 'idle' ? <p className="muted" style={{ marginTop: 0 }}>La dernière sauvegarde est restaurée dans un réseau isolé, démarrée et contrôlée, puis détruite. La production n'est jamais touchée. Le temps mesuré alimente le verdict « 48 h ».</p>
        : <Term lines={lines} running={state === 'run'} />}
    </Modal>
  );
}

const uid = () => [...crypto.getRandomValues(new Uint8Array(6))].map(b => b.toString(16).padStart(2, '0')).join('');
const Check = ({ on, set, label }: { on: boolean; set: (v: boolean) => void; label: string }) => <label className="check-line"><input type="checkbox" checked={on} onChange={e => set(e.target.checked)} /><span>{label}</span></label>;

/** Espace réel : déclaration d'une sauvegarde existante (Sygnx ne l'invente pas, il la vérifie avec vous). */
function JobModal({ onClose }: { onClose: () => void }) {
  const [j, setJ] = useState(() => ({ name: '', scope: '', tool: '', media: '', schedule: 'Chaque nuit', last: new Date().toISOString().slice(0, 16), immutable: false, isolated: false, offsite: false, encrypted: true }));
  const ok = j.name.trim() && j.tool.trim() && j.media.trim();
  const save = () => {
    const job: Job = { id: 'b' + uid(), name: j.name.trim().slice(0, 120), scope: j.scope.trim().slice(0, 200), tool: j.tool.trim().slice(0, 120), media: j.media.trim().slice(0, 120), schedule: j.schedule.slice(0, 80),
      lastAt: new Date(j.last).toISOString(), lastOk: '', ageH: 0, immutable: j.immutable, isolated: j.isolated, offsite: j.offsite, encrypted: j.encrypted };
    jobsStore.set(l => [...l, job]);
    record({ category: 'resilience', action: `Sauvegarde déclarée : ${job.name}`, changes: [`Outil : ${job.tool}`, `Support : ${job.media}`, `Immuable : ${job.immutable ? 'oui' : 'non'}`, `Hors site : ${job.offsite ? 'oui' : 'non'}`] });
    toast('Sauvegarde ajoutée au registre'); onClose();
  };
  const F = (k: 'name' | 'scope' | 'tool' | 'media', label: string, ph: string) => <div className="field"><label htmlFor={`bj-${k}`}>{label}</label><input id={`bj-${k}`} className="input" value={j[k]} maxLength={200} placeholder={ph} onChange={e => setJ({ ...j, [k]: e.target.value })} /></div>;
  return (
    <Modal title="Déclarer une sauvegarde" icon={<IconTile><HardDriveDownload size={17} /></IconTile>} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!ok} onClick={save}>Ajouter</button></>}>
      {F('name', 'Nom', 'Machines virtuelles de production')}{F('scope', 'Périmètre', '14 VM du cluster, partages de fichiers…')}{F('tool', 'Outil', 'Veeam, Proxmox Backup Server, restic…')}{F('media', 'Support', 'NAS, bande, stockage objet S3…')}
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="field"><label htmlFor="bj-sch">Fréquence</label><select id="bj-sch" className="select" value={j.schedule} onChange={e => setJ({ ...j, schedule: e.target.value })}>{['Toutes les heures', 'Chaque nuit', 'Hebdomadaire', 'Mensuelle'].map(x => <option key={x}>{x}</option>)}</select></div>
        <div className="field"><label htmlFor="bj-last">Dernier succès</label><input id="bj-last" className="input" type="datetime-local" value={j.last} onChange={e => setJ({ ...j, last: e.target.value })} /></div>
      </div>
      <Check on={j.immutable} set={v => setJ({ ...j, immutable: v })} label="Copie immuable (verrouillage de rétention, WORM, Object Lock) ou hors ligne" />
      <Check on={j.isolated} set={v => setJ({ ...j, isolated: v })} label="Isolée de l’Active Directory (comptes et réseau dédiés)" />
      <Check on={j.offsite} set={v => setJ({ ...j, offsite: v })} label="Copie hors site" />
      <Check on={j.encrypted} set={v => setJ({ ...j, encrypted: v })} label="Chiffrée" />
    </Modal>
  );
}

function ServiceModal({ jobs, onClose }: { jobs: Job[]; onClose: () => void }) {
  const [name, setName] = useState(''), [target, setTarget] = useState(12), [rto, setRto] = useState(8), [needs, setNeeds] = useState<string[]>([]);
  const save = () => {
    servicesStore.set(l => [...l, { id: 's' + uid(), name: name.trim().slice(0, 120), target, rto, needs }]);
    record({ category: 'resilience', action: `Service critique ajouté : ${name.trim()}`, changes: [`Objectif : ${target} h`, `Estimation : ${rto} h`] });
    toast('Service critique ajouté'); onClose();
  };
  return (
    <Modal title="Ajouter un service critique" icon={<IconTile><ShieldCheck size={17} /></IconTile>} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!name.trim()} onClick={save}>Ajouter</button></>}>
      <div className="field"><label htmlFor="sv-n">Service</label><input id="sv-n" className="input" value={name} maxLength={120} placeholder="ERP et paie" onChange={e => setName(e.target.value)} /></div>
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="field"><label htmlFor="sv-t">Objectif de redémarrage (h)</label><input id="sv-t" className="input" type="number" min={1} max={720} value={target} onChange={e => setTarget(Math.min(720, Math.max(1, Number(e.target.value) || 1)))} /></div>
        <div className="field"><label htmlFor="sv-r">Durée estimée (h)</label><input id="sv-r" className="input" type="number" min={1} max={720} value={rto} onChange={e => setRto(Math.min(720, Math.max(1, Number(e.target.value) || 1)))} /></div>
      </div>
      <div className="field"><label>Sauvegardes qui le protègent</label>
        {jobs.length ? jobs.map(j => <Check key={j.id} on={needs.includes(j.id)} set={v => setNeeds(n => (v ? [...n, j.id] : n.filter(x => x !== j.id)))} label={j.name} />) : <div className="faint" style={{ fontSize: 13 }}>Déclarez d’abord une sauvegarde.</div>}
      </div>
    </Modal>
  );
}

/** Espace réel : on enregistre un test effectivement réalisé (date, durée mesurée, résultat). */
function RecordTestModal({ s, onClose }: { s: Service; onClose: () => void }) {
  const [today] = useState(() => new Date().toISOString().slice(0, 10));
  const [at, setAt] = useState(today), [hours, setHours] = useState(s.rto), [ok, setOk] = useState(true);
  const save = () => {
    restoreTests.set(x => [...x, { service: s.id, at: new Date(at).toISOString(), rto: hours, ok }].slice(-500));
    record({ category: 'resilience', action: `Test de restauration enregistré : ${s.name}`, result: ok ? 'success' : 'failed', changes: [`Date : ${new Date(at).toLocaleDateString('fr-FR')}`, `Temps mesuré : ${hours} h`, `Objectif : ${s.target} h`] });
    toast('Test enregistré'); onClose();
  };
  return (
    <Modal title={`Test de restauration · ${s.name}`} icon={<IconTile><ClipboardCheck size={17} /></IconTile>} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" onClick={save}>Enregistrer</button></>}>
      <p className="muted" style={{ marginTop: 0 }}>Restaurez la dernière sauvegarde dans un réseau isolé, démarrez le service et chronométrez. Le test reste valable {TEST_VALID_DAYS} jours.</p>
      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div className="field"><label htmlFor="rt-d">Date du test</label><input id="rt-d" className="input" type="date" value={at} max={today} onChange={e => setAt(e.target.value)} /></div>
        <div className="field"><label htmlFor="rt-h">Temps mesuré (h)</label><input id="rt-h" className="input" type="number" min={0} max={720} value={hours} onChange={e => setHours(Math.min(720, Math.max(0, Number(e.target.value) || 0)))} /></div>
      </div>
      <Check on={ok} set={setOk} label="Restauration réussie (service démarré et données contrôlées)" />
    </Modal>
  );
}
