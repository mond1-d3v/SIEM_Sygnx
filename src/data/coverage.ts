// Indicateur de couverture : données (serveur, ou valeurs simulées en démo) et abonnement.
import { useEffect, useState } from 'react';
import { api } from './api';
import { DEMO } from './mock';

export interface Area { id: string; label: string; weight: number; state: 'ok' | 'partial' | 'missing'; value: number; detail: string; fix: string; route: string }
export interface Coverage { score: number; areas: Area[]; gaps: Area[]; milestones: { start: number | null; agent: number | null; data: number | null; findings: number | null; incident: number | null; minutesToValue: number | null } }

const DEMO_COV: Coverage = {
  score: 88,
  areas: [
    { id: 'agents', label: 'Postes et serveurs', weight: 25, state: 'ok', value: 0.92, detail: '11 agent(s) actif(s) sur 12', fix: 'Relancer les agents muets (Agents & actifs)', route: 'machines' },
    { id: 'posture', label: 'Vulnérabilités et configuration', weight: 15, state: 'ok', value: 1, detail: '12 machine(s) contrôlée(s) ces dernières 24 h', fix: '', route: 'posture' },
    { id: 'auth', label: 'Authentifications', weight: 20, state: 'ok', value: 1, detail: '48 213 événement(s) sur 7 j (windows-security, sshd, entra)', fix: '', route: 'logs' },
    { id: 'endpoint', label: 'Activité des processus', weight: 15, state: 'ok', value: 1, detail: '9 402 événement(s) sur 7 j (sysmon, defender)', fix: '', route: 'machines' },
    { id: 'network', label: 'Réseau et pare-feu', weight: 10, state: 'ok', value: 1, detail: '1 équipement(s) réseau actif(s)', fix: '', route: 'sources' },
    { id: 'cloud', label: 'Identités cloud et SaaS', weight: 10, state: 'partial', value: 0.5, detail: '1 connecteur(s) à jour', fix: 'Corriger le connecteur AWS en erreur', route: 'connectors' },
    { id: 'exposure', label: 'Exposition Internet', weight: 5, state: 'missing', value: 0, detail: 'Aucun domaine déclaré', fix: 'Déclarer votre domaine (Exposition externe)', route: 'exposure' },
  ],
  gaps: [],
  milestones: { start: Date.now() - 9 * 86_400_000, agent: Date.now() - 9 * 86_400_000 + 240_000, data: Date.now() - 9 * 86_400_000 + 300_000, findings: Date.now() - 9 * 86_400_000 + 420_000, incident: Date.now() - 8 * 86_400_000, minutesToValue: 7 },
};
DEMO_COV.gaps = DEMO_COV.areas.filter(a => a.state !== 'ok').sort((a, b) => b.weight * (1 - b.value) - a.weight * (1 - a.value));

export function useCoverage(): Coverage | null {
  const [c, setC] = useState<Coverage | null>(() => (DEMO ? DEMO_COV : null));
  useEffect(() => {
    if (DEMO) return;
    let alive = true;
    const load = () => api<Coverage>('/api/coverage').then(v => { if (alive) setC(v); }, () => undefined);
    void load();
    const t = setInterval(load, 60_000);
    return () => { alive = false; clearInterval(t); };
  }, []);
  return c;
}
