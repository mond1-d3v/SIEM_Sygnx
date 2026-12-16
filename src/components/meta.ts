// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Constantes et fonctions partagées par les composants (séparées des composants pour le rechargement à chaud).
import { AlertOctagon, AlertTriangle, AlertCircle, Info, CheckCircle2, Server, Monitor, ShieldHalf, HardDrive, Layers, Box, Cpu } from 'lucide-react';
import type { Kind } from '../data/mock';

/* ------------------------------------------------------------------ Gravité */
export const sevMeta: Record<string, { label: string; cls: string; Icon: typeof Info; color: string }> = {
  critical: { label: 'Critique', cls: 'crit', Icon: AlertOctagon, color: 'var(--crit)' },
  high: { label: 'Élevée', cls: 'serious', Icon: AlertTriangle, color: 'var(--serious)' },
  error: { label: 'Erreur', cls: 'serious', Icon: AlertTriangle, color: 'var(--serious)' },
  medium: { label: 'Moyenne', cls: 'warn', Icon: AlertCircle, color: 'var(--warn)' },
  warning: { label: 'Avertissement', cls: 'warn', Icon: AlertCircle, color: 'var(--warn)' },
  low: { label: 'Faible', cls: 'info', Icon: Info, color: 'var(--s1)' },
  info: { label: 'Info', cls: 'info', Icon: Info, color: 'var(--s1)' },
  debug: { label: 'Debug', cls: '', Icon: Info, color: 'var(--text-3)' },
  good: { label: 'OK', cls: 'good', Icon: CheckCircle2, color: 'var(--good)' },
};

/* ------------------------------------------------------------------ Couleurs de niveau */
export const levelColor = (v: number, warn = 70, crit = 88) => (v >= crit ? 'var(--crit)' : v >= warn ? 'var(--warn)' : 'var(--good)');
export const scoreColor = (s: number) => (s >= 80 ? 'var(--good)' : s >= 60 ? 'var(--warn)' : 'var(--crit)');
/** Niveau de règle de détection (0-15), code couleur par gravité. */
export const lvlColor = (l: number) => (l >= 15 ? 'var(--crit)' : l >= 12 ? 'var(--serious)' : l >= 7 ? 'var(--warn)' : 'var(--s1)');

/* ------------------------------------------------------------------ Types d'actifs */
export const KIND: Record<Kind, { Icon: typeof Server; label: string; color: string }> = {
  server: { Icon: Cpu, label: 'Serveur physique', color: 'var(--s7)' },
  vm: { Icon: Server, label: 'Machine virtuelle', color: 'var(--s1)' },
  workstation: { Icon: Monitor, label: 'Poste de travail', color: 'var(--s3)' },
  firewall: { Icon: ShieldHalf, label: 'Pare-feu', color: 'var(--s2)' },
  nas: { Icon: HardDrive, label: 'Stockage', color: 'var(--s4)' },
  hypervisor: { Icon: Layers, label: 'Hyperviseur', color: 'var(--s5)' },
  container: { Icon: Box, label: 'Conteneur', color: 'var(--s6)' },
};
export const kindMeta = (k: Kind) => KIND[k];

/* ------------------------------------------------------------------ Outils de scan */
export const toolLogo = (t: string) => t.startsWith('OpenVAS') ? 'openvas' : t.startsWith('Nmap') ? 'nmap' : t.startsWith('Lynis') ? 'lynis' : t.startsWith('Trivy') ? 'trivy' : t.startsWith('PingCastle') ? 'pingcastle' : t.startsWith('Nuclei') ? 'nuclei' : t.startsWith('Gitleaks') ? 'gitleaks' : 'linux';
