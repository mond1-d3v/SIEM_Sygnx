// Services & mises à jour : version de Sygnx, outils utilisés par le serveur (Trivy, base Trivy, flux KEV / EPSS)
// et mise à jour en un clic. Chaque mise à jour demande une confirmation explicite et est tracée dans le journal.
import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Download, Loader2, CheckCircle2, AlertTriangle, Package, KeyRound, ShieldCheck, Container, ExternalLink } from 'lucide-react';
import { Card, Modal, BrandIcon, Help } from '../components/ui';
import { DemoNotice } from '../components/DemoNotice';
import { NvdKeyForm } from '../components/NvdKey';
import { useNvdKey } from '../data/nvd';
import { toast } from '../components/toast';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { remoteState } from '../data/remote';
import { record } from '../activity/journal';
import { VERSION } from '../lib/version';
import { UpdateHowTo } from '../components/UpdateBanner';
import { useVersionInfo, KIND_LABEL } from '../data/version';

interface Job { running: boolean; step: string; by: string; startedAt: number; finishedAt?: number; error?: string; result?: string }
interface Tool { id: string; name: string; vendor: string; role: string; installed: string | null; latest: string | null; updateAvailable: boolean; canUpdate: boolean; detail: string; job: Job | null }

const ICON: Record<string, string> = { trivy: 'trivy', 'trivy-db': 'trivy' };
const isDate = (v: string | null) => !!v && /^\d{4}-\d{2}-\d{2}T/.test(v);
const fmt = (v: string | null) => (!v ? '—' : isDate(v) ? new Date(v).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }) : `v${v}`);

const DEMO_TOOLS: Tool[] = [
  { id: 'trivy', name: 'Trivy', vendor: 'Aqua Security (open source)', role: 'Analyse des images de conteneurs et des fichiers IaC', installed: '0.0.1', latest: '0.0.2', updateAvailable: true, canUpdate: true, detail: 'Démo : versions fictives', job: null },
  { id: 'trivy-db', name: 'Base de vulnérabilités Trivy', vendor: 'Aqua Security (trivy-db)', role: 'Données utilisées pour les analyses d\'images', installed: '2026-01-01T00:00:00Z', latest: null, updateAvailable: false, canUpdate: true, detail: 'Démo : dates fictives', job: null },
  { id: 'feeds', name: 'Flux CISA KEV et FIRST EPSS', vendor: 'CISA · FIRST', role: 'Failles activement exploitées et probabilité d\'exploitation', installed: '2026-01-01T00:00:00Z', latest: null, updateAvailable: true, canUpdate: true, detail: 'Démo : aucune donnée réelle', job: null },
  { id: 'geo', name: 'Pays et réputation des adresses IP', vendor: 'DB-IP Lite (CC BY 4.0) · Spamhaus DROP · abuse.ch · Emerging Threats', role: 'Pays d\'origine et adresses malveillantes connues, ajoutés à chaque journal', installed: '2026-01-01T00:00:00Z', latest: null, updateAvailable: false, canUpdate: true, detail: 'Démo : aucune donnée réelle', job: null },
];

export default function Services() {
  const [tools, setTools] = useState<Tool[] | null>(DEMO ? DEMO_TOOLS : null);
  const [docker, setDocker] = useState(false);
  const [confirm, setConfirm] = useState<Tool | null>(null);
  const [checking, setChecking] = useState(false);
  const [nvd, setNvd] = useNvdKey();
  const [ver, recheck] = useVersionInfo();
  const admin = DEMO || remoteState().me?.role === 'admin';

  const load = useCallback(() => {
    if (DEMO) return;
    void api<{ docker: boolean; tools: Tool[] }>('/api/tools').then(r => { setTools(r.tools); setDocker(r.docker); }, e => toast(errorText(e), 'crit'));
  }, []);
  useEffect(load, [load]);
  const running = tools?.some(t => t.job?.running);
  useEffect(() => { if (!running || DEMO) return; const t = setInterval(load, 2000); return () => clearInterval(t); }, [running, load]);
  // Fin d'une mise à jour : message de résultat.
  const [watch, setWatch] = useState<string | null>(null);
  useEffect(() => {
    const t = tools?.find(x => x.id === watch);
    if (!t?.job || t.job.running) return;
    const tm = setTimeout(() => { setWatch(null); if (t.job?.error) toast(`${t.name} : ${t.job.error}`, 'crit'); else toast(`${t.name} mis à jour${t.job?.result ? ` (${t.job.result})` : ''}`); }, 0);
    return () => clearTimeout(tm);
  }, [tools, watch]);

  const check = () => {
    if (DEMO) { toast('Démo : aucune vérification n\'est envoyée.', 'info'); return; }
    setChecking(true);
    void Promise.all([api<{ docker: boolean; tools: Tool[] }>('/api/tools/check', { method: 'POST', body: {} }).then(r => setTools(r.tools)), recheck()])
      .then(() => toast('Versions vérifiées', 'info'), e => toast(errorText(e), 'crit')).finally(() => setChecking(false));
  };
  const doUpdate = (t: Tool) => {
    setConfirm(null);
    if (DEMO) {
      record({ category: 'integration', action: `Mise à jour confirmée (démo, simulée) : ${t.name}`, result: 'info' });
      setTools(l => l!.map(x => x.id === t.id ? { ...x, job: { running: true, step: 'Simulation (démo)', by: 'visiteur-demo', startedAt: Date.now() } } : x));
      setTimeout(() => { setTools(l => l!.map(x => x.id === t.id ? { ...x, installed: x.latest && !isDate(x.latest) ? x.latest : new Date().toISOString(), updateAvailable: false, job: null } : x)); toast(`Démo : ${t.name} « mis à jour » (rien n'a été téléchargé)`, 'info'); }, 3000);
      return;
    }
    setWatch(t.id);
    api('/api/tools/' + t.id + '/update', { body: { confirm: true } }).then(load, e => { setWatch(null); toast(errorText(e), 'crit'); });
    setTools(l => l!.map(x => x.id === t.id ? { ...x, job: { running: true, step: 'Démarrage', by: '', startedAt: Date.now() } } : x));
  };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Services & mises à jour<Help text="Version de Sygnx et des outils utilisés par votre serveur (Trivy, bases de vulnérabilités). Les mises à jour se lancent en un clic, après confirmation, et sont inscrites dans le journal." label="Services & mises à jour" /></h1>
          <p className="page-sub">Version de la console et des outils installés sur votre serveur Sygnx</p></div>
        <div className="page-actions">{admin && <button className="btn" disabled={checking} onClick={check}>{checking ? <Loader2 size={15} className="spin" /> : <RefreshCw size={15} />}Vérifier les mises à jour</button>}</div>
      </div>
      {DEMO && <DemoNotice what="Les versions affichées sont fictives et les mises à jour sont simulées : rien n'est téléchargé." />}

      <div className="grid g-12">
        <Card className="c-12" title="Sygnx" icon={<ShieldCheck size={18} className="faint" />} sub="Console et serveur">
          <div className="row wrap" style={{ gap: 24 }}>
            <div className="stat-mini"><span className="l">Version installée</span><span className="v">v{DEMO ? VERSION : ver?.current ?? VERSION}</span></div>
            <div className="stat-mini"><span className="l">Dernière publiée</span><span className="v">{DEMO ? `v${VERSION}` : ver?.latest ? `v${ver.latest.version}` : '—'}</span></div>
            <div style={{ flex: 1, minWidth: 260, fontSize: 13 }}>
              {DEMO ? <span className="row" style={{ gap: 6 }}><CheckCircle2 size={15} color="var(--good)" />Démo : à jour.</span>
                : ver?.updateAvailable && ver.latest ? <span className="row" style={{ gap: 6 }}><Download size={15} color="var(--accent)" /><b>v{ver.latest.version}</b> disponible (mise à jour {KIND_LABEL[ver.kind ?? 'mineure']})</span>
                : ver?.error === 'aucune_publication' ? <span className="faint">Aucune version publiée pour l'instant.</span>
                : ver?.error === 'injoignable' ? <span className="faint">Serveur de publication injoignable : nouvel essai automatique toutes les 6 h.</span>
                : ver ? <span className="row" style={{ gap: 6 }}><CheckCircle2 size={15} color="var(--good)" />Vous utilisez la dernière version.</span> : null}
              <div className="faint" style={{ fontSize: 12, marginTop: 4 }}>Numérotation : v1.0.<b>x</b> mise à jour mineure · v1.<b>x</b>.0 mise à jour majeure · v<b>x</b>.0.0 refonte complète.</div>
            </div>
          </div>
          {!DEMO && ver?.updateAvailable && ver.latest && <div style={{ marginTop: 14 }}><UpdateHowTo info={ver} /></div>}
        </Card>

        <Card className="c-12 flush" title="Outils du serveur" icon={<Package size={18} className="faint" />} sub={docker ? 'Sygnx fonctionne dans un conteneur : les outils mis à jour ici sont conservés dans le volume de données.' : 'Mises à jour téléchargées depuis les publications officielles, empreinte vérifiée'}>
          <div className="svc-list">
            {(tools ?? []).map(t => {
              const busy = !!t.job?.running;
              return (
                <div key={t.id} className={`svc-row ${busy ? 'busy' : ''}`} aria-busy={busy}>
                  {ICON[t.id] ? <BrandIcon name={ICON[t.id]} size={34} /> : <div className="svc-ico"><RefreshCw size={17} /></div>}
                  <div className="grow" style={{ minWidth: 0 }}>
                    <div className="row" style={{ gap: 8 }}><b>{t.name}</b><span className="faint" style={{ fontSize: 12 }}>{t.vendor}</span></div>
                    <div className="muted" style={{ fontSize: 12.5 }}>{t.role}</div>
                    <div className="faint" style={{ fontSize: 12, marginTop: 2 }}>{busy ? <span className="row" style={{ gap: 6 }}><Loader2 size={12} className="spin" />{t.job!.step}…</span> : t.job?.error ? <span style={{ color: 'var(--crit-ink)' }}>Dernière tentative : {t.job.error}</span> : t.detail}</div>
                  </div>
                  <div className="svc-ver"><span className="l">Installé</span><b>{t.installed ? fmt(t.installed) : 'Non installé'}</b></div>
                  <div className="svc-ver"><span className="l">{t.id === 'trivy' ? 'Dernière version' : t.id === 'trivy-db' ? 'Prochaine publication' : 'Fréquence'}</span><b>{t.id === 'feeds' || t.id === 'geo' ? 'Quotidienne' : fmt(t.latest)}</b></div>
                  <div style={{ width: 170, textAlign: 'right' }}>
                    {busy ? <button className="btn" disabled><Loader2 size={15} className="spin" />En cours…</button>
                      : t.updateAvailable ? <button className="btn primary" disabled={!admin || !t.canUpdate} onClick={() => setConfirm(t)}><Download size={15} />{t.installed ? 'Mettre à jour' : 'Installer'}</button>
                      : <span className="badge good"><CheckCircle2 size={12} />À jour</span>}
                  </div>
                </div>);
            })}
            {!tools && <div className="empty"><Loader2 size={18} className="spin" /></div>}
          </div>
          {!admin && <div className="faint" style={{ padding: '0 16px 14px', fontSize: 12.5 }}>Mises à jour réservées aux administrateurs.</div>}
        </Card>

        <Card className="c-12" title="Clé API NVD" icon={<KeyRound size={18} className="faint" />} sub="Facultative : accélère ~10× la récupération des scores CVSS officiels (NIST)">
          <NvdKeyForm state={nvd} onChange={setNvd} />
        </Card>

        {!DEMO && docker && <Card className="c-12" title="Mettre à jour Sygnx dans Docker" icon={<Container size={18} className="faint" />}>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>Changez la version de l'image (balise) dans votre Dockerfile ou docker-compose.yml, puis recréez le conteneur : vos données (volume) sont conservées.</p>
        </Card>}
      </div>

      {confirm && (
        <Modal title={`${confirm.installed ? 'Mettre à jour' : 'Installer'} ${confirm.name} ?`} icon={<AlertTriangle size={20} color="var(--warn)" />} onClose={() => setConfirm(null)}
          footer={<><button className="btn" onClick={() => setConfirm(null)}>Annuler</button><button className="btn primary" onClick={() => doUpdate(confirm)}><Download size={15} />Oui, lancer la mise à jour</button></>}>
          <p style={{ marginTop: 0 }}>{confirm.id === 'trivy'
            ? <>Sygnx va télécharger <b>Trivy {confirm.latest ? `v${confirm.latest}` : ''}</b> depuis la publication officielle d'Aqua Security sur GitHub, vérifier son empreinte SHA-256, puis l'installer à la place de la version {confirm.installed ? `v${confirm.installed}` : 'actuelle'}. En cas de problème, la version précédente est conservée.</>
            : confirm.id === 'trivy-db' ? <>Sygnx va télécharger la dernière base de vulnérabilités de Trivy (quelques centaines de Mo).</>
            : <>Sygnx va télécharger les dernières versions du catalogue CISA KEV et des scores FIRST EPSS.</>}</p>
          <p className="muted" style={{ fontSize: 13 }}>Le service reste utilisable pendant le téléchargement ; le bouton est bloqué jusqu'à la fin. L'action est inscrite dans le journal d'audit à votre nom.</p>
          {confirm.id === 'trivy' && <a className="row" style={{ gap: 6, fontSize: 13 }} href="https://github.com/aquasecurity/trivy/releases" target="_blank" rel="noopener noreferrer"><ExternalLink size={13} />Notes de version de Trivy</a>}
        </Modal>
      )}
    </>
  );
}
