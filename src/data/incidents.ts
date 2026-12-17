// Incidents : types partagés, jeu de démonstration en mémoire, et incidents ouverts par machine (Cartographie).
import { useEffect, useState } from 'react';
import { api } from './api';
import { DEMO } from './mock';

export type Status = 'new' | 'in_progress' | 'resolved' | 'false_positive';
export interface Inc { id: number; title: string; host: string; technique: string | null; techniqueName: string | null; rule: string; status: Status; statusLabel: string; level: number; severity: string; assignee: string | null; users: string[]; ips: string[]; firstAt: number; lastAt: number; count: number }
export interface Note { id: number; ts: number; login: string; kind: string; text: string }
export interface Ev { id: number; at: number; host: string; source: string; msg: string; rule: string; rlevel: number; mitre?: string; fields: Record<string, string> }
export type Detail = Inc & { notes: Note[]; events: Ev[] };

// ---------------------------------------------------------------- Démo (en mémoire)
const H = 3_600_000, T = Date.now();
const demoSeed = (): Detail[] => [
  { id: 3, title: 'Connexion réussie après une série d\'échecs — dc-ad-01', host: 'dc-ad-01', technique: 'T1110', techniqueName: 'Force brute', rule: 'SX-COR-1004', status: 'new', statusLabel: 'Nouveau', level: 13, severity: 'critical', assignee: null, users: ['n.garnier'], ips: ['45.155.205.12'], firstAt: T - 2 * H, lastAt: T - H, count: 3,
    notes: [{ id: 1, ts: T - 2 * H, login: 'système', kind: 'created', text: 'Incident ouvert par la règle SX-COR-1001 · Force brute (T1110)' }, { id: 2, ts: T - H, login: 'système', kind: 'event', text: 'Gravité relevée à 13 : Connexion réussie après une série d\'échecs' }],
    events: [{ id: 1, at: T - H, host: 'dc-ad-01', source: 'correlation', msg: 'Connexion réussie après une série d\'échecs : 14 échecs puis une connexion réussie (compte n.garnier) depuis 45.155.205.12 sur dc-ad-01', rule: 'SX-COR-1004', rlevel: 13, mitre: 'T1110', fields: { src_ip: '45.155.205.12', user: 'n.garnier', count: '14' } },
      { id: 2, at: T - 2 * H, host: 'dc-ad-01', source: 'correlation', msg: 'Force brute Windows (≥ 10 échecs en 5 min) : 10 échecs de connexion Windows en moins de 5 minutes depuis 45.155.205.12', rule: 'SX-COR-1001', rlevel: 10, mitre: 'T1110', fields: { src_ip: '45.155.205.12', count: '10' } }] },
  { id: 2, title: 'Suppression des sauvegardes / clichés instantanés (rançongiciel) — pc-compta-07', host: 'pc-compta-07', technique: 'T1490', techniqueName: 'Neutralisation de la restauration du système', rule: 'SX-61001', status: 'in_progress', statusLabel: 'En cours', level: 15, severity: 'critical', assignee: 't.lefevre', users: ['c.rousseau'], ips: [], firstAt: T - 26 * H, lastAt: T - 26 * H, count: 1,
    notes: [{ id: 3, ts: T - 26 * H, login: 'système', kind: 'created', text: 'Incident ouvert par la règle SX-61001' }, { id: 4, ts: T - 25 * H, login: 't.lefevre', kind: 'assign', text: 'Assigné à t.lefevre' }, { id: 5, ts: T - 25 * H, login: 't.lefevre', kind: 'comment', text: 'Poste isolé du réseau. Sauvegarde hors ligne de la veille vérifiée : intacte.' }],
    events: [{ id: 3, at: T - 26 * H, host: 'pc-compta-07', source: 'windows-security', msg: 'A new process has been created.', rule: 'SX-61001', rlevel: 15, mitre: 'T1490', fields: { event_id: '4688', cmd: 'vssadmin.exe delete shadows /all /quiet', user: 'c.rousseau' } }] },
  { id: 1, title: 'Ajout à un groupe privilégié — dc-ad-01', host: 'dc-ad-01', technique: 'T1098', techniqueName: 'Manipulation de comptes', rule: 'SX-60154', status: 'false_positive', statusLabel: 'Faux positif', level: 12, severity: 'critical', assignee: 'l.moreau', users: ['e.lambert'], ips: [], firstAt: T - 72 * H, lastAt: T - 72 * H, count: 1,
    notes: [{ id: 6, ts: T - 72 * H, login: 'système', kind: 'created', text: 'Incident ouvert par la règle SX-60154' }, { id: 7, ts: T - 70 * H, login: 'l.moreau', kind: 'comment', text: 'Ajout prévu : ticket #4512 (arrivée de e.lambert à la DSI).' }, { id: 8, ts: T - 70 * H, login: 'l.moreau', kind: 'status', text: 'Statut : Nouveau → Faux positif' }],
    events: [{ id: 4, at: T - 72 * H, host: 'dc-ad-01', source: 'windows-security', msg: 'A member was added to a security-enabled global group.', rule: 'SX-60154', rlevel: 12, mitre: 'T1098', fields: { event_id: '4728', member: 'e.lambert', group: 'Admins du domaine', by: 'l.moreau' } }] },
];
let demoStore: Detail[] | null = null;
/** Incidents de la démo, en mémoire et partagés entre les pages (Incidents, Cartographie). */
export function demoIncidents(): Detail[] { return (demoStore ??= demoSeed()); }

/** Incidents ouverts (nouveaux ou en cours), rechargés toutes les 30 s dans l'espace réel. */
export function useOpenIncidents(): Inc[] {
  const [list, setList] = useState<Inc[]>([]);
  useEffect(() => {
    let stop = false;
    const load = async () => {
      if (DEMO) { if (!stop) setList(demoIncidents().filter(i => i.status === 'new' || i.status === 'in_progress')); return; }
      try { const r = await api<{ items: Inc[] }>('/api/incidents?status=open'); if (!stop) setList(r.items); } catch { /* droits insuffisants ou serveur indisponible : carte sans incidents */ }
    };
    const first = setTimeout(() => void load(), 0);
    const every = setInterval(() => void load(), 30_000);
    return () => { stop = true; clearTimeout(first); clearInterval(every); };
  }, []);
  return list;
}
