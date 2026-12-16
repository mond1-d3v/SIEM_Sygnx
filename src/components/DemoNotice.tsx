// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Bandeau affiché sur chaque résultat de service dans la démo : rien n'est réellement analysé.
import { FlaskConical } from 'lucide-react';

export function DemoNotice({ what }: { what: string }) {
  return (
    <div className="demo-notice" role="note">
      <FlaskConical size={16} />
      <span><b>Démo : résultat factice.</b> {what} Aucune requête n'est envoyée et aucune cible réelle n'est contactée, même si vous saisissez un vrai nom. Les vraies analyses ne sont disponibles que dans l'espace réel, après connexion.</span>
    </div>
  );
}

