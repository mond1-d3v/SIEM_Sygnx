// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Filet de sécurité : une erreur dans une page n'affecte que cette page (le reste de la console reste utilisable).
import { Component, type ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

export class PageBoundary extends Component<{ children: ReactNode; name: string }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch(err: unknown) {
    // Pas de détail technique à l'écran (pas de pile d'appels exposée) : seulement dans la console de développement.
    if (import.meta.env.DEV) console.error(err);
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="page-error" role="alert">
        <AlertTriangle size={22} />
        <div><b>La page « {this.props.name} » n'a pas pu s'afficher.</b><div className="faint">Le reste de la console fonctionne normalement. Rechargez la page ; si le problème persiste, signalez-le avec l'heure ci-dessous.</div>
          <div className="faint mono" style={{ fontSize: 11.5, marginTop: 6 }}>{new Date().toLocaleString('fr-FR')}</div></div>
        <button className="btn" onClick={() => location.reload()}><RotateCcw size={14} />Recharger</button>
      </div>
    );
  }
}
