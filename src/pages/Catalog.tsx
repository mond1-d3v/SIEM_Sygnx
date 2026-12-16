// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useMemo, useState } from 'react';
import { Search, Download, CheckCircle2, BadgeCheck, Send, PackagePlus, Settings2, Flame, Trash2, Server, SlidersHorizontal, NotebookPen, ArrowLeft, ArrowRight } from 'lucide-react';
import { BrandIcon, Modal, IconTile, Help, Toggle, Segmented } from '../components/ui';
import { toast } from '../components/toast';
import { record, diff } from '../activity/journal';
import { machines } from '../data/mock';
import { PAGE_HELP, TOOL_HELP } from '../data/help';
import RealCatalog from '../components/RealCatalog';
import { isDemo } from '../security/storage';
import { catalog, CATEGORIES, COMMON_FIELDS, fieldsOf, defaults, installedStore, useInstalled, type CatalogItem, type Config, type Field } from '../data/catalog';

const online = machines.filter(m => m.status !== 'offline');
const machineName = (id: string) => machines.find(m => m.id === id)?.name ?? id;
const slug = (s: string) => s.toLowerCase().normalize('NFD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

/** Espace réel : catalogue réel (installations par l'agent). Démo : catalogue illustratif, rien n'est installé. */
export default function Catalog() { return isDemo() ? <DemoCatalog /> : <RealCatalog />; }

function DemoCatalog() {
  const installed = useInstalled();
  const [cat, setCat] = useState<string>('Tous');
  const [view, setView] = useState<'all' | 'installed' | 'popular'>('all');
  const [q, setQ] = useState('');
  const [installing, setInstalling] = useState<CatalogItem | null>(null);
  const [configuring, setConfiguring] = useState<CatalogItem | null>(null);
  const [req, setReq] = useState(false);

  const ql = q.trim().toLowerCase();
  const list = useMemo(() => catalog.filter(i => (cat === 'Tous' || i.category === cat)
    && (view === 'all' || (view === 'installed' ? !!installed[i.id] : i.popular))
    && (!ql || `${i.name} ${i.vendor} ${i.desc} ${i.category}`.toLowerCase().includes(ql))), [cat, view, ql, installed]);
  const counts = useMemo(() => Object.fromEntries(CATEGORIES.map(c => [c, catalog.filter(i => i.category === c).length])), []);
  const nInstalled = Object.keys(installed).length;

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Catalogue de services<Help text={PAGE_HELP.catalog} label="Catalogue de services" /></h1>
          <p className="page-sub">{catalog.length} services prêts à installer, puis à configurer selon les besoins de votre entreprise</p></div>
        <div className="page-actions"><button className="btn" onClick={() => setReq(true)}><PackagePlus size={16} />Proposer un service</button></div>
      </div>

      <div className="cat-layout">
        <nav className="cat-side" aria-label="Catégories">
          <button className={`cat-link ${cat === 'Tous' ? 'on' : ''}`} onClick={() => setCat('Tous')}>Toutes les catégories<span>{catalog.length}</span></button>
          {CATEGORIES.map(c => <button key={c} className={`cat-link ${cat === c ? 'on' : ''}`} onClick={() => setCat(c)}>{c}<span>{counts[c]}</span></button>)}
        </nav>

        <div style={{ minWidth: 0 }}>
          <div className="row wrap" style={{ gap: 10, marginBottom: 16 }}>
            <label className="search" style={{ flex: 1, minWidth: 220, maxWidth: 420 }}><Search size={15} /><input value={q} maxLength={100} onChange={e => setQ(e.target.value)} placeholder="Rechercher un service, un éditeur, un besoin…" /></label>
            <Segmented value={view} onChange={setView} options={[{ v: 'all', l: 'Tous' }, { v: 'popular', l: <><Flame size={13} />Les plus demandés</> }, { v: 'installed', l: `Installés · ${nInstalled}` }]} />
            <span className="faint" style={{ fontSize: 12.5, marginLeft: 'auto' }}>{list.length} résultat(s)</span>
          </div>

          <div className="cat-grid">
            {list.map(i => { const inst = installed[i.id]; return (
              <article key={i.id} className={`svc ${inst ? 'is-installed' : ''}`}>
                <div className="svc-top">
                  <BrandIcon name={i.icon} size={44} title={i.vendor} />
                  <div className="svc-id">
                    <div className="row" style={{ gap: 5 }}><b>{i.name}</b>{TOOL_HELP[i.id] && <Help label={i.name} text={TOOL_HELP[i.id]} />}{i.official && <BadgeCheck size={15} color="var(--accent)" aria-label="Validé par Sygnx" style={{ flex: 'none' }} />}</div>
                    <div className="faint">{i.vendor} · v{i.version}</div>
                  </div>
                  <span className={`tier t-${slug(i.tier)}`}>{i.tier}</span>
                </div>
                <p className="svc-desc">{i.desc}</p>
                <div className="svc-foot">
                  <span className="faint svc-meta">{i.popular && !inst && <><Flame size={12} color="var(--warn)" />Très demandé · </>}<Download size={12} />{i.installs.toLocaleString('fr-FR')}{!i.official && ' · Communauté'}</span>
                  {inst ? (
                    <div className="row" style={{ gap: 6 }}>
                      <span className="badge good"><CheckCircle2 size={12} />{inst.machines.length}</span>
                      <button className="btn sm" onClick={() => setConfiguring(i)}><Settings2 size={14} />Configurer</button>
                    </div>
                  ) : <button className="btn primary sm" onClick={() => setInstalling(i)}>Installer</button>}
                </div>
              </article>); })}
            {!list.length && <div className="empty" style={{ gridColumn: '1 / -1' }}>Aucun service ne correspond. Essayez un autre mot-clé ou proposez-le à l'équipe Sygnx.</div>}
          </div>
        </div>
      </div>

      {installing && <InstallWizard item={installing} onClose={() => setInstalling(null)} />}
      {configuring && <ConfigModal item={configuring} onClose={() => setConfiguring(null)} />}
      {req && (
        <Modal title="Proposer un service" icon={<IconTile><PackagePlus size={17} /></IconTile>} onClose={() => setReq(false)}
          footer={<><button className="btn" onClick={() => setReq(false)}>Annuler</button><button className="btn primary" onClick={() => { setReq(false); record({ category: 'catalog', action: 'Proposition d\'un nouveau service au catalogue', result: 'info' }); toast('Demande envoyée à l\'équipe Sygnx — vous serez notifié de la validation', 'info'); }}><Send size={15} />Envoyer</button></>}>
          <div className="field"><label>Nom du service</label><input className="input" maxLength={80} placeholder="ex : Uptime Kuma" /></div>
          <div className="field"><label>Lien du projet / documentation</label><input className="input" maxLength={300} placeholder="https://…" /></div>
          <div className="field"><label>Type de demande</label><select className="select"><option>Ajout officiel (optimisé et durci par l'équipe Sygnx)</option><option>Ajout privé (script d'installation personnalisé, visible par mon organisation)</option></select></div>
          <div className="field"><label>Pourquoi ce service ?</label><textarea className="input" rows={3} maxLength={1000} placeholder="Cas d'usage, nombre de machines concernées…" /></div>
        </Modal>
      )}
    </>
  );
}

// ---------------------------------------------------------------- Champs de configuration
function FieldInput({ f, value, onChange }: { f: Field; value: Config[string]; onChange: (v: Config[string]) => void }) {
  const id = 'cfg-' + f.k;
  return (
    <div className={`cfg-field ${f.type === 'textarea' ? 'wide' : ''} ${f.type === 'toggle' ? 'is-toggle' : ''}`}>
      <div className="cfg-label"><label htmlFor={id}>{f.label}</label>{f.help && <Help label={f.label} text={f.help} />}</div>
      {f.type === 'toggle' ? <Toggle on={!!value} onChange={onChange} />
        : f.type === 'select' ? <select id={id} className="select" value={String(value)} onChange={e => onChange(e.target.value)}>{f.options!.map(o => <option key={o}>{o}</option>)}</select>
        : f.type === 'textarea' ? <textarea id={id} className="input" rows={3} maxLength={4000} value={String(value)} placeholder={f.placeholder} onChange={e => onChange(e.target.value)} />
        : f.type === 'number' ? <input id={id} className="input" type="number" min={f.min} max={f.max} value={Number(value)} onChange={e => onChange(Math.max(f.min ?? 0, Math.min(f.max ?? 1e6, Number(e.target.value) || 0)))} />
        : <input id={id} className="input" maxLength={200} value={String(value)} placeholder={f.placeholder} onChange={e => onChange(e.target.value)} />}
    </div>
  );
}

function ConfigForm({ item, cfg, set }: { item: CatalogItem; cfg: Config; set: (k: string, v: Config[string]) => void }) {
  return (
    <>
      <div className="cfg-sec"><SlidersHorizontal size={14} />Réglages · {item.category}</div>
      <div className="cfg-grid">{fieldsOf(item).map(f => <FieldInput key={f.k} f={f} value={cfg[f.k]} onChange={v => set(f.k, v)} />)}</div>
      <div className="cfg-sec"><NotebookPen size={14} />Adapté à votre entreprise</div>
      <div className="cfg-grid">{COMMON_FIELDS.map(f => <FieldInput key={f.k} f={f} value={cfg[f.k]} onChange={v => set(f.k, v)} />)}</div>
    </>
  );
}

const labelsOf = (item: CatalogItem) => Object.fromEntries([...fieldsOf(item), ...COMMON_FIELDS].map(f => [f.k, f.label]));
const cliArgs = (keys: string[], cfg: Config) => keys.filter(k => k !== 'instructions').map(k => `--set ${k}=${JSON.stringify(cfg[k])}`).join(' ');

function MachinePicker({ sel, setSel }: { sel: string[]; setSel: (f: (s: string[]) => string[]) => void }) {
  return (
    <div className="col" style={{ gap: 6, maxHeight: 300, overflow: 'auto' }}>
      {online.map(m => (
        <label key={m.id} className={`pick-row ${sel.includes(m.id) ? 'on' : ''}`}>
          <input type="checkbox" checked={sel.includes(m.id)} onChange={() => setSel(s => (s.includes(m.id) ? s.filter(x => x !== m.id) : [...s, m.id]))} />
          <b>{m.name}</b><span className="faint">{m.osLabel}</span>
        </label>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- Installation en 2 étapes : machines, puis réglages
function InstallWizard({ item, onClose }: { item: CatalogItem; onClose: () => void }) {
  const [step, setStep] = useState(0);
  const [sel, setSel] = useState<string[]>(online.filter(m => ['vm', 'server'].includes(m.kind)).map(m => m.id));
  const [cfg, setCfg] = useState<Config>(() => defaults(item));
  const [busy, setBusy] = useState(false);
  const install = () => {
    setBusy(true);
    setTimeout(() => {
      installedStore.set(s => ({ ...s, [item.id]: { at: new Date().toISOString(), machines: sel, config: cfg } }));
      const base = defaults(item);
      const changed = Object.keys(cfg).filter(k => cfg[k] !== base[k]);
      record({ category: 'catalog', action: `Installation du service « ${item.name} »`, target: sel.map(machineName).join(', '),
        changes: [`${sel.length} machine(s)`, ...diff(base, cfg, labelsOf(item))],
        command: `sygnx-agent install ${slug(item.name)}@${item.version} --hosts ${sel.map(machineName).join(',')}${changed.length ? ' ' + cliArgs(changed, cfg) : ''}` });
      toast(`${item.name} installé et configuré sur ${sel.length} machine(s)`);
      onClose();
    }, 1400);
  };
  return (
    <Modal wide title={`Installer ${item.name}`} icon={<BrandIcon name={item.icon} size={36} />} onClose={onClose} steps={['Machines', 'Configuration']} step={step}
      footer={<>
        {step === 1 && <button className="btn" onClick={() => setStep(0)} disabled={busy}><ArrowLeft size={15} />Retour</button>}
        <span className="faint" style={{ fontSize: 12.5, marginRight: 'auto', marginLeft: step === 1 ? 8 : 0 }}>{sel.length} machine(s) sélectionnée(s)</span>
        <button className="btn" onClick={onClose} disabled={busy}>Annuler</button>
        {step === 0 ? <button className="btn primary" disabled={!sel.length} onClick={() => setStep(1)}>Configurer<ArrowRight size={15} /></button>
          : <button className="btn primary" disabled={busy} onClick={install}>{busy ? 'Installation…' : `Installer sur ${sel.length} machine(s)`}</button>}
      </>}>
      {step === 0 ? <>
        <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>Configuration durcie appliquée automatiquement : compte de service sans privilèges, TLS mutuel, journalisation vers Sygnx.</p>
        <MachinePicker sel={sel} setSel={setSel} />
      </> : <>
        <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>Les valeurs par défaut conviennent à la plupart des entreprises. Adaptez-les à votre contexte : tout reste modifiable après l'installation.</p>
        <ConfigForm item={item} cfg={cfg} set={(k, v) => setCfg(c => ({ ...c, [k]: v }))} />
      </>}
    </Modal>
  );
}

// ---------------------------------------------------------------- Configuration après installation
function ConfigModal({ item, onClose }: { item: CatalogItem; onClose: () => void }) {
  const inst = useInstalled()[item.id];
  const [tab, setTab] = useState<'config' | 'machines'>('config');
  const [cfg, setCfg] = useState<Config>(() => ({ ...defaults(item), ...inst?.config }));
  const [sel, setSel] = useState<string[]>(inst?.machines ?? []);
  const [confirmDel, setConfirmDel] = useState(false);
  if (!inst) return null;
  const before = { ...defaults(item), ...inst.config };
  const changes = diff(before, cfg, labelsOf(item));
  const machinesChanged = sel.slice().sort().join() !== inst.machines.slice().sort().join();
  const dirty = changes.length > 0 || machinesChanged;

  const save = () => {
    installedStore.set(s => ({ ...s, [item.id]: { ...inst, machines: sel, config: cfg, updatedAt: new Date().toISOString() } }));
    const keys = Object.keys(cfg).filter(k => cfg[k] !== before[k]);
    const added = sel.filter(m => !inst.machines.includes(m)), removed = inst.machines.filter(m => !sel.includes(m));
    record({ category: 'catalog', action: `Configuration du service « ${item.name} » modifiée`, target: item.name,
      changes: [...changes, ...(added.length ? [`Machines ajoutées : ${added.map(machineName).join(', ')}`] : []), ...(removed.length ? [`Machines retirées : ${removed.map(machineName).join(', ')}`] : [])],
      command: [keys.length && `sygnx-agent configure ${slug(item.name)} ${cliArgs(keys, cfg)}${keys.includes('instructions') ? ' --notes @consignes.md' : ''}`.trim(), added.length && `sygnx-agent install ${slug(item.name)} --hosts ${added.map(machineName).join(',')}`, removed.length && `sygnx-agent uninstall ${slug(item.name)} --hosts ${removed.map(machineName).join(',')}`].filter(Boolean).join(' && ') });
    toast(`Configuration de ${item.name} appliquée sur ${sel.length} machine(s)`);
    onClose();
  };
  const uninstall = () => {
    installedStore.set(s => { const n = { ...s }; delete n[item.id]; return n; });
    record({ category: 'catalog', action: `Désinstallation du service « ${item.name} »`, target: inst.machines.map(machineName).join(', '), result: 'info', command: `sygnx-agent uninstall ${slug(item.name)} --hosts ${inst.machines.map(machineName).join(',')} --keep-logs` });
    toast(`${item.name} désinstallé (journaux conservés)`, 'info'); onClose();
  };

  return (
    <Modal wide title={`Configurer ${item.name}`} icon={<BrandIcon name={item.icon} size={36} />} onClose={onClose}
      footer={confirmDel ? <>
        <span className="muted" style={{ fontSize: 13, marginRight: 'auto' }}>Désinstaller de {inst.machines.length} machine(s) ? Les journaux déjà collectés sont conservés.</span>
        <button className="btn" onClick={() => setConfirmDel(false)}>Annuler</button><button className="btn danger" onClick={uninstall}>Désinstaller</button>
      </> : <>
        <button className="btn ghost danger-text" style={{ marginRight: 'auto' }} onClick={() => setConfirmDel(true)}><Trash2 size={15} />Désinstaller</button>
        {dirty && <span className="faint" style={{ fontSize: 12.5 }}>{changes.length + (machinesChanged ? 1 : 0)} modification(s)</span>}
        <button className="btn" onClick={onClose}>Fermer</button>
        <button className="btn primary" disabled={!dirty || !sel.length} onClick={save}>Appliquer</button>
      </>}>
      <div className="row wrap" style={{ gap: 10, marginBottom: 14 }}>
        <Segmented value={tab} onChange={setTab} options={[{ v: 'config', l: <><SlidersHorizontal size={13} />Réglages</> }, { v: 'machines', l: <><Server size={13} />Machines · {sel.length}</> }]} />
        <span className="faint" style={{ fontSize: 12, marginLeft: 'auto' }}>Installé le {new Date(inst.at).toLocaleDateString('fr-FR')}{inst.updatedAt ? ` · modifié le ${new Date(inst.updatedAt).toLocaleDateString('fr-FR')}` : ''}</span>
      </div>
      {tab === 'config' ? <ConfigForm item={item} cfg={cfg} set={(k, v) => setCfg(c => ({ ...c, [k]: v }))} /> : <MachinePicker sel={sel} setSel={setSel} />}
      {changes.length > 0 && <div className="cfg-diff"><b>Changements à appliquer</b><ul>{changes.map(c => <li key={c}>{c}</li>)}</ul></div>}
    </Modal>
  );
}
