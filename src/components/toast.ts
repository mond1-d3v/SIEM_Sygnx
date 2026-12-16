// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Bus de notifications : n'importe quel module appelle toast(), le composant <Toaster /> s'abonne.
export type ToastKind = 'good' | 'crit' | 'info';
export type ToastT = { id: number; text: string; kind: ToastKind };

type Listener = (t: Omit<ToastT, 'id'>) => void;
const listeners = new Set<Listener>();

export function subscribeToasts(l: Listener) { listeners.add(l); return () => { listeners.delete(l); }; }
export const toast = (text: string, kind: ToastKind = 'good') => { listeners.forEach(l => l({ text, kind })); };
