// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Bandeau « nouvelle version de Sygnx disponible », en haut de la console (espace réel uniquement).
// Masquable pour une version donnée ; il réapparaît à la publication suivante.
import { useState } from 'react';
import { Download, X, ExternalLink } from 'lucide-react';
import { Modal } from './ui';
import { useVersionInfo, KIND_LABEL, type VersionInfo } from '../data/version';
import { readRaw, writeRaw } from '../security/storage';
import { record } from '../activity/journal';

const HIDE_KEY = 'vigilo-update-hidden';

export function UpdateHowTo({ info }: { info: VersionInfo }) {
  const v = info.latest!.version;
  return (
    <div className="col" style={{ gap: 10, fontSize: 13 }}>
      {info.latest?.notes && <div><b>Nouveautés</b><pre className="update-notes">{info.latest.notes}</pre></div>}
      <div><b>{info.docker ? 'Sygnx en conteneur (Docker)' : 'Installation classique'}</b>
        {info.docker
          ? <ol className="setup-howto"><li>Dans votre <span className="mono">Dockerfile</span> ou <span className="mono">docker-compose.yml</span>, remplacez la version de l'image par <span className="mono">v{v}</span>.</li><li>Relancez le conteneur : <span className="mono">docker compose pull &amp;&amp; docker compose up -d</span> (ou <span className="mono">docker compose up -d --build</span>). Les données du volume sont conservées.</li></ol>
          : <ol className="setup-howto"><li>Téléchargez la version <span className="mono">v{v}</span>{info.latest?.url ? <> (<a href={info.latest.url} target="_blank" rel="noopener noreferrer">page de la publication <ExternalLink size={11} /></a>)</> : null} ou, dans le dossier de Sygnx : <span className="mono">git fetch --tags &amp;&amp; git checkout v{v}</span>.</li><li>Puis <span className="mono">npm ci &amp;&amp; npm run build</span> et redémarrez le service (<span className="mono">sudo systemctl restart sygnx</span>). Les données (<span className="mono">server-data</span>) sont conservées.</li></ol>}
      </div>
    </div>
  );
}

export function UpdateBanner() {
  const [info] = useVersionInfo();
  const [hidden, setHidden] = useState(() => readRaw(HIDE_KEY) ?? '');
  const [open, setOpen] = useState(false);
  if (!info?.updateAvailable || !info.latest || hidden === info.latest.version) return null;
  const v = info.latest.version;
  return (
    <>
      <div className="demo-bar update-bar" role="status">
        <Download size={15} />
        <span><b>Sygnx v{v} est disponible</b> · mise à jour {KIND_LABEL[info.kind ?? 'mineure']}{info.latest.name && info.latest.name !== `v${v}` ? ` : ${info.latest.name}` : ''} (vous utilisez v{info.current}).</span>
        <div className="row" style={{ gap: 6, marginLeft: 'auto' }}>
          <button className="btn sm primary" onClick={() => { setOpen(true); record({ category: 'config', action: `Consultation de la mise à jour Sygnx v${v}`, result: 'info' }); }}>Voir comment mettre à jour</button>
          <button className="icon-btn" aria-label="Masquer jusqu'à la prochaine version" onClick={() => { writeRaw(HIDE_KEY, v); setHidden(v); }}><X size={14} /></button>
        </div>
      </div>
      {open && <Modal wide title={`Sygnx v${v}`} icon={<Download size={20} />} onClose={() => setOpen(false)} footer={<button className="btn" onClick={() => setOpen(false)}>Fermer</button>}>
        <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>Mise à jour {KIND_LABEL[info.kind ?? 'mineure']}{info.latest.date ? `, publiée le ${new Date(info.latest.date).toLocaleDateString('fr-FR')}` : ''}. Version installée : v{info.current}.</p>
        <UpdateHowTo info={info} />
      </Modal>}
    </>
  );
}
