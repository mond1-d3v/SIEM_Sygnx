// Démo › « Créer mon espace » : Sygnx est auto-hébergé, l'espace se crée en l'installant sur un serveur de
// l'organisation. Commandes réelles, copiables ; aucune inscription ni donnée envoyée.
import { Copy, Server } from 'lucide-react';
import { Modal } from './ui';
import { toast } from './toast';

const REPO = 'https://github.com/mond1-d3v/SIEM_Sygnx';
const STEPS: [string, string][] = [
  ['Récupérer Sygnx (Linux avec Docker, 2 Go de mémoire)', `git clone ${REPO}.git && cd SIEM_Sygnx`],
  ['Démarrer la console', 'docker compose up -d && docker compose logs sygnx'],
];
const copy = (t: string) => { void navigator.clipboard.writeText(t).then(() => toast('Commande copiée', 'info'), () => toast('Copie impossible : sélectionnez le texte', 'crit')); };

export function InstallModal({ onClose }: { onClose: () => void }) {
  return (
    <Modal title="Créer votre espace Sygnx" icon={<Server size={16} />} onClose={onClose} footer={<button className="btn primary" onClick={onClose}>Fermer</button>}>
      <p>Sygnx s'installe <b>chez vous</b> : vos journaux ne quittent pas votre réseau. Il n'y a pas de compte à créer chez nous.</p>
      {STEPS.map(([t, cmd], i) => (
        <div key={cmd} style={{ marginTop: 12 }}>
          <div className="faint" style={{ fontSize: 12.5, marginBottom: 4 }}>{i + 1}. {t}</div>
          <div style={{ position: 'relative' }}><pre className="cmd-block" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all', paddingRight: 36 }}>{cmd}</pre>
            <button className="icon-btn" style={{ position: 'absolute', top: 6, right: 6, color: '#e2e8f0' }} aria-label="Copier la commande" onClick={() => copy(cmd)}><Copy size={13} /></button></div>
        </div>
      ))}
      <p style={{ marginTop: 12 }}>3. Ouvrez l'adresse affichée par le terminal, puis connectez-vous avec l'identifiant et le mot de passe à usage unique indiqués. L'assistant vous guide ensuite (double authentification, premier agent).</p>
      <p className="faint">Guide complet et accès réseau en HTTPS : <a href={REPO} target="_blank" rel="noopener noreferrer">README du projet</a>.</p>
    </Modal>
  );
}
