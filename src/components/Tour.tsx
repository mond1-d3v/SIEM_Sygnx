// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Visite guidée de la démo : une carte flottante qui fait défiler les pages clés en 2 minutes.
import { useEffect } from 'react';
import { ArrowLeft, ArrowRight, X, Compass } from 'lucide-react';
import { record } from '../activity/journal';

const TOUR = [
  { route: 'overview', t: 'Tout votre parc sur un écran', d: 'Alertes, agents, score de sécurité et événements des dernières 24 h, mis à jour en direct.' },
  { route: 'exposure', t: 'Ce que voit un attaquant', d: 'Cliquez sur « Analyser » à côté de groupe-horizon.example : sous-domaines, ports ouverts, messagerie et fuites en quelques secondes.' },
  { route: 'posture', t: 'Corriger sans crainte', d: 'Chaque correctif montre d\'abord ce qui va changer, passe par une simulation, puis reste annulable en un clic.' },
  { route: 'ad', t: 'Les chemins vers vos administrateurs', d: 'Comment un simple poste hameçonné mène au contrôle total du domaine, et quelle étape couper.' },
  { route: 'resilience', t: 'Redémarrer en 48 h ?', d: 'Sauvegardes immuables, tests de restauration et un verdict clair pour la direction.' },
  { route: 'compliance', t: 'NIS2 prouvé, pas déclaré', d: 'Vos contrôles techniques deviennent des preuves, exportables pour l\'auditeur, l\'ANSSI ou l\'assureur.' },
  { route: 'report', t: 'Une page pour la direction', d: 'Score, risques principaux et décisions attendues, imprimable en PDF.' },
  { route: 'audit', t: 'Tout est tracé', d: 'Chaque action de la visite est dans ce journal, chaîné par SHA-256. Merci d\'avoir essayé Sygnx !' },
];

export function Tour({ step, onStep, onEnd }: { step: number; onStep: (n: number) => void; onEnd: () => void }) {
  const s = TOUR[step];
  useEffect(() => { if (s && location.hash.slice(1) !== s.route) location.hash = s.route; }, [s]);
  if (!s) return null;
  const last = step === TOUR.length - 1;
  return (
    <div className="tour" role="dialog" aria-label="Visite guidée">
      <div className="tour-head"><Compass size={15} /><span>Visite guidée · {step + 1}/{TOUR.length}</span>
        <button className="icon-btn" aria-label="Fermer la visite" onClick={() => { record({ category: 'demo', action: `Visite guidée interrompue à l'étape ${step + 1}`, result: 'info' }); onEnd(); }}><X size={15} /></button></div>
      <b className="tour-t">{s.t}</b>
      <p className="tour-d">{s.d}</p>
      <div className="tour-dots">{TOUR.map((_, i) => <i key={i} className={i === step ? 'on' : i < step ? 'done' : ''} />)}</div>
      <div className="row" style={{ gap: 8 }}>
        <button className="btn sm" disabled={step === 0} onClick={() => onStep(step - 1)}><ArrowLeft size={13} />Précédent</button>
        <button className="btn sm primary" style={{ marginLeft: 'auto' }} onClick={() => { if (last) { record({ category: 'demo', action: 'Visite guidée terminée' }); onEnd(); } else onStep(step + 1); }}>{last ? 'Terminer' : <>Suivant<ArrowRight size={13} /></>}</button>
      </div>
    </div>
  );
}
