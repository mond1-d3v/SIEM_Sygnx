// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useEffect, useRef, useState } from 'react';
import { Upload, Wand2, GitPullRequest, BookOpen, FileCode2, Box } from "lucide-react";
import { Card, Ring, SevBadge, BrandIcon, Help, Segmented } from '../components/ui';
import { TrivyImages, type TrivyStatus } from '../components/TrivyImages';
import { DemoNotice } from '../components/DemoNotice';
import { demoRng } from '../lib/demo';
import { api, errorText } from '../data/api';
import { remoteState } from '../data/remote';
import { scoreColor } from '../components/meta';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { hardeningFiles, DEMO } from '../data/mock';
import { analyze, type IacIssue } from '../lib/iac';

type HFile = { file: string; repo: string; score: number; issues: IacIssue[]; local?: boolean };
import { EmptyState } from '../components/DeployAgents';
import { PAGE_HELP } from '../data/help';

const demoEngines = [
  { icon: 'trivy', name: 'Trivy', role: 'Images, SBOM, IaC, secrets', on: true },
  { icon: 'hadolint', name: 'Hadolint', role: 'Bonnes pratiques Dockerfile', on: true },
  { icon: 'kubescape', name: 'Kubescape', role: 'Manifests Kubernetes (NSA/CISA)', on: true },
  { icon: 'grype', name: 'Grype + Syft', role: 'Vulnérabilités & SBOM (alternative)', on: false },
  { icon: 'checkov', name: 'Checkov', role: 'Terraform, CloudFormation, Helm', on: true },
];

/** Démo : résultat factice (le fichier choisi n'est même pas lu). */
function demoIac(name: string): HFile {
  const r = demoRng(name);
  const pool: IacIssue[] = [
    { sev: 'high', rule: 'DEMO-01', title: 'Conteneur exécuté en root (exemple)', line: 'USER root', fix: 'USER 10001:10001' },
    { sev: 'medium', rule: 'DEMO-02', title: 'Image de base non épinglée (exemple)', line: 'FROM image:latest', fix: 'FROM image:1.2.3@sha256:…' },
    { sev: 'medium', rule: 'DEMO-03', title: 'Aucun HEALTHCHECK (exemple)', line: '—', fix: 'HEALTHCHECK CMD …' },
    { sev: 'low', rule: 'DEMO-04', title: 'Système de fichiers en écriture (exemple)', line: '—', fix: 'read_only: true' },
  ];
  const issues = pool.filter(() => r() < 0.7);
  return { file: name, repo: 'démo · résultat factice', score: Math.max(20, 100 - issues.length * 14), issues, local: true };
}
const TSEV: Record<string, IacIssue['sev']> = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', UNKNOWN: 'info' };
const PEN: Record<string, number> = { critical: 20, high: 12, medium: 6, low: 2, info: 0 };
type TrivyIssue = { id: string; title: string; message: string; fix: string; severity: string; file: string; line: number | null };

export default function Hardening() {
  const [tab, setTab] = useState<'iac' | 'images'>('iac');
  const [trivy, setTrivy] = useState<TrivyStatus | null>(DEMO ? { available: true, version: 'démo' } : null);
  useEffect(() => { if (!DEMO) void api<{ status: TrivyStatus }>('/api/trivy').then(r => setTrivy(r.status), () => setTrivy({ available: false, version: '' })); }, []);
  const admin = DEMO || remoteState().me?.role === 'admin';
  const [sel, setSel] = useState(0);
  const [files, setFiles] = useState<HFile[]>(hardeningFiles);
  const input = useRef<HTMLInputElement>(null);
  const f = files[sel];
  // Analyse réelle, entièrement dans le navigateur : le contenu du fichier n'est envoyé nulle part.
  const onFiles = async (list: FileList | null) => {
    if (!list?.length) return;
    const res: HFile[] = [];
    if (DEMO) {
      for (const file of [...list].slice(0, 20)) res.push(demoIac(file.name));
      record({ category: 'scan', action: `Analyse IaC (démo, résultat factice) : ${res.map(r => r.file).join(', ')}`, result: 'info' });
    } else {
      const texts: { name: string; content: string }[] = [];
      for (const file of [...list].slice(0, 20)) {
        if (file.size > 512_000) { toast(`${file.name} : fichier trop volumineux (500 Ko max)`, 'crit'); continue; }
        const content = await file.text();
        texts.push({ name: file.name, content });
        res.push({ ...analyze(file.name, content), local: true });
      }
      // Trivy (serveur) : règles officielles Aqua (Dockerfile, Kubernetes, Terraform, CloudFormation, Helm…), fusionnées avec l'analyse locale.
      if (texts.length && trivy?.available && admin) {
        try {
          const t = await api<{ result: { issues: TrivyIssue[] } }>('/api/trivy/config', { body: { files: texts } });
          for (const h of res) {
            const base = h.file.split(/[\\/]/).pop()!.replace(/[^A-Za-z0-9._-]/g, '_');
            const mine = t.result.issues.filter(i => i.file === base || i.file.endsWith('/' + base) || i.file.endsWith(base));
            for (const i of mine) if (!h.issues.some(x => x.rule === i.id)) h.issues.push({ sev: TSEV[i.severity] ?? 'medium', rule: i.id, title: i.title, line: `${i.line ? `ligne ${i.line} : ` : ''}${i.message}`, fix: i.fix });
            if (mine.length) { h.repo = `${h.repo} · Trivy ${trivy.version}`; h.score = Math.max(0, 100 - h.issues.reduce((a, x) => a + PEN[x.sev], 0)); }
          }
        } catch (e) { toast(`Trivy : ${errorText(e)}`, 'crit'); }
      }
      for (const h of res) record({ category: 'scan', action: `Analyse IaC : ${h.file}`, target: h.file, changes: [`Score : ${h.score}/100`, `${h.issues.length} point(s) relevé(s)`], command: trivy?.available ? `trivy config ${h.file}` : `sygnx iac scan ${h.file}` });
    }
    if (!res.length) return;
    setFiles(fs => [...res, ...fs.filter(x => !res.some(r => r.file === x.file))]);
    setSel(0);
    toast(res.length > 1 ? `${res.length} fichiers analysés` : `${res[0].file} analysé : ${res[0].score}/100`);
  };
  const engines = DEMO ? demoEngines : [
    { icon: 'trivy', name: 'Trivy', role: trivy?.available ? `v${trivy.version} · images, IaC, secrets` : 'Non installé sur le serveur', on: !!trivy?.available },
    { icon: 'sygnx', name: 'Règles Sygnx', role: 'Analyse locale dans le navigateur', on: true },
  ];
  const tabs = <div style={{ marginBottom: 14 }}><Segmented value={tab} onChange={setTab} options={[{ v: 'iac', l: <><FileCode2 size={13} />Fichiers IaC</> }, { v: 'images', l: <><Box size={13} />Images de conteneurs (Trivy)</> }]} /></div>;
  const head = (sub: string, actions?: React.ReactNode) => <div className="page-head">
    <div><h1 className="page-title">Hardening & analyse IaC<Help text={PAGE_HELP.hardening} label="Hardening & analyse IaC" /></h1><p className="page-sub">{sub}</p></div>{actions}</div>;
  if (tab === 'images') return <>{head('Vulnérabilités des images de conteneurs, analysées par Trivy')}{tabs}<TrivyImages status={trivy} /></>;
  const picker = <input ref={input} type="file" multiple hidden accept=".tf,.yml,.yaml,.json,Dockerfile,*" onChange={e => { void onFiles(e.target.files); e.target.value = ''; }} />;
  if (!f) return (
    <>
      {head('Analyse de vos Dockerfile, docker-compose, manifests Kubernetes et Terraform')}
      {tabs}
      <Card>{picker}
        <EmptyState icon={<FileCode2 size={22} />} title="Aucun fichier analysé" text={DEMO ? 'Démo : le fichier choisi n\'est pas lu, le résultat affiché est factice.' : trivy?.available ? 'Choisissez un Dockerfile, un docker-compose.yml, un manifest Kubernetes ou un fichier Terraform : analyse locale dans votre navigateur, complétée par Trivy sur votre serveur Sygnx (fichier effacé après analyse).' : 'Choisissez un Dockerfile, un docker-compose.yml, un manifest Kubernetes ou un fichier Terraform : l\'analyse se fait dans votre navigateur, rien n\'est envoyé.'}>
          <button className="btn primary" onClick={() => input.current?.click()}><Upload size={15} />Analyser des fichiers</button>
        </EmptyState>
      </Card>
    </>
  );
  return (
    <>
      {head('Analyse de vos Dockerfile, docker-compose, manifests Kubernetes et Terraform, avec correctifs proposés', <div className="page-actions">{picker}<button className="btn" onClick={() => input.current?.click()}><Upload size={15} />Analyser un fichier</button></div>)}
      {tabs}
      {DEMO && f.local && <DemoNotice what="Le fichier choisi n'a pas été lu : les constats affichés sont des exemples." />}
      <div className="grid g-12">
        <Card className="c-4 flush" style={{ padding: 8, alignSelf: 'start' }}>
          {files.map((h, i) => (
            <button key={h.file} className={`nav-item ${sel === i ? 'active' : ''}`} style={{ padding: 12, alignItems: 'center' }} onClick={() => setSel(i)}>
              <BrandIcon name={h.file.includes('Dockerfile') || h.file.includes('compose') ? 'docker' : h.file.includes('k8s') ? 'kubernetes' : 'terraform'} size={28} />
              <div style={{ minWidth: 0 }}><div style={{ fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis' }}>{h.file.split('/').pop()}</div><div style={{ fontSize: 11.5, opacity: .7 }}>{h.repo}</div></div>
              <b style={{ marginLeft: 'auto', color: scoreColor(h.score) }}>{h.score}</b>
            </button>
          ))}
          <div className="sep" style={{ margin: '8px 4px' }} />
          <div style={{ padding: '4px 10px 8px' }}>
            <div className="nav-group" style={{ padding: '4px 0 8px' }}>Moteurs d'analyse</div>
            {engines.map(e => <div key={e.name} className="row" style={{ padding: '6px 0' }}><BrandIcon name={e.icon} size={28} /><div style={{ minWidth: 0 }}><div style={{ fontWeight: 600, fontSize: 13 }}>{e.name}</div><div className="faint" style={{ fontSize: 11.5 }}>{e.role}</div></div>{e.on ? <span className="badge good" style={{ marginLeft: 'auto' }}>Actif</span> : <span className="badge" style={{ marginLeft: 'auto' }}>Option</span>}</div>)}
          </div>
        </Card>
        <div className="c-8 col" style={{ gap: 16 }}>
          <Card>
            <div className="row" style={{ gap: 18 }}>
              <Ring value={f.score} size={96} stroke={9} color={scoreColor(f.score)}><b style={{ fontSize: 24 }}>{f.score}</b></Ring>
              <div style={{ minWidth: 0 }}><div className="mono" style={{ fontWeight: 600 }}>{f.file}</div><div className="faint" style={{ fontSize: 12.5 }}>{f.repo}{f.local ? ' · analysé à l’instant, dans ce navigateur' : ' · branche main · analysé il y a 1 h'}</div>
                <div className="row" style={{ marginTop: 10 }}><span className="badge crit">{f.issues.filter(i => i.sev === 'high').length} élevée(s)</span><span className="badge warn">{f.issues.filter(i => i.sev === 'medium').length} moyenne(s)</span></div></div>
              <div className="col" style={{ marginLeft: 'auto', gap: 8 }}>
                {DEMO && !f.local && <button className="btn soft sm" onClick={() => { record({ category: 'remediation', action: 'Merge request de correctifs IaC créée' }); toast('Merge request créée avec les correctifs', 'good'); }}><GitPullRequest size={14} />Ouvrir une merge request</button>}
                <a className="btn sm" href="https://www.cisecurity.org/benchmark/docker" target="_blank" rel="noopener noreferrer"><BookOpen size={14} />Référentiel CIS</a>
              </div>
            </div>
          </Card>
          {f.issues.map(i => (
            <Card key={i.rule}>
              <div className="row" style={{ marginBottom: 12 }}><SevBadge sev={i.sev} /><b>{i.title}</b><span className="badge mono" style={{ marginLeft: 'auto' }}>{i.rule}</span></div>
              <div className="code"><span className="del">- {i.line}</span>{'\n'}<span className="add">+ {i.fix}</span></div>
              <div className="row" style={{ marginTop: 10 }}>{f.local || !DEMO
                ? <button className="btn ghost sm" onClick={() => navigator.clipboard?.writeText(i.fix).then(() => toast('Correctif copié', 'info'), () => toast('Copie impossible', 'crit'))}><Wand2 size={14} />Copier le correctif</button>
                : <button className="btn ghost sm" onClick={() => { record({ category: 'remediation', action: 'Correctif IaC appliqué au fichier' }); toast('Correctif appliqué au fichier', 'good'); }}><Wand2 size={14} />Appliquer ce correctif</button>}</div>
            </Card>
          ))}
          <Card title="Pourquoi Trivy ?" icon={<BrandIcon name="trivy" size={32} />}>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>Trivy reste le meilleur choix « tout-en-un » open source (images, systèmes de fichiers, IaC, secrets, SBOM, licences). Pour aller plus loin : <b>Grype + Syft</b> pour un SBOM plus fin, <b>Checkov</b> pour l'IaC multi-cloud, <b>Hadolint</b> pour le style Dockerfile et <b>Kubescape</b> pour Kubernetes. {DEMO ? 'Sygnx les combine et dédoublonne les résultats.' : 'Dans cette version, Sygnx combine Trivy (s\'il est installé sur le serveur) et ses propres règles.'}</p>
          </Card>
        </div>
      </div>
    </>
  );
}
