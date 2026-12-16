// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Métriques temps réel.
// - Démo : simulateur (marche aléatoire autour des valeurs de base de chaque machine).
// - Espace réel : valeurs et historiques envoyés par les agents (instantané de l'API, actualisé toutes les 15 s).
import { useSyncExternalStore } from 'react';
import { DEMO, machines, events24h } from './data/mock';
import { onRemote, remoteState } from './data/remote';

export interface Metrics { cpu: number; ram: number; gpu: number; disk: number; netIn: number; netOut: number; temp: number; }
export interface Series { cpu: number[]; ram: number[]; gpu: number[]; netIn: number[]; netOut: number[]; }

const HISTORY = 60;
const clamp = (v: number, a: number, b: number) => Math.max(a, Math.min(b, v));
const walk = (v: number, base: number, vol: number, min = 0, max = 100) =>
  clamp(v + (Math.random() - 0.5) * vol + (base - v) * 0.08, min, max);

type State = { tick: number; byId: Record<string, Metrics>; hist: Record<string, Series>; events: number[]; eps: number };

const byId: Record<string, Metrics> = {};
const hist: Record<string, Series> = {};
for (const m of machines) {
  const b = m.base;
  byId[m.id] = { cpu: b.cpu, ram: b.ram, gpu: b.gpu, disk: b.disk, netIn: b.net, netOut: b.net * 0.6, temp: b.temp };
  const s: Series = { cpu: [], ram: [], gpu: [], netIn: [], netOut: [] };
  let c = b.cpu, r = b.ram, g = b.gpu, ni = b.net, no = b.net * 0.6;
  for (let i = 0; i < HISTORY; i++) {
    if (m.status !== 'offline') {
      c = walk(c, b.cpu, 12); r = walk(r, b.ram, 3); g = b.gpu ? walk(g, b.gpu, 10) : 0;
      ni = walk(ni, b.net, b.net * 0.35, 0, 10000); no = walk(no, b.net * 0.6, b.net * 0.25, 0, 10000);
    }
    s.cpu.push(c); s.ram.push(r); s.gpu.push(g); s.netIn.push(ni); s.netOut.push(no);
  }
  hist[m.id] = s;
  Object.assign(byId[m.id], { cpu: c, ram: r, gpu: g, netIn: ni, netOut: no });
}

// Démo : courbe illustrative ; espace réel : zéro tant que le serveur n'a rien transmis.
let events: number[] = Array.from({ length: HISTORY }, () => (DEMO ? 1200 + Math.random() * 600 : 0));
let state: State = { tick: 0, byId: { ...byId }, hist, events, eps: events[events.length - 1] };
const listeners = new Set<() => void>();

function step() {
  if (!DEMO) return; // espace réel : aucune valeur inventée
  // Onglet en arrière-plan : rien n'est affiché, on ne calcule rien (économie de processeur et de batterie).
  if (document.hidden) return;
  const nextById: Record<string, Metrics> = {};
  for (const m of machines) {
    const p = state.byId[m.id];
    if (m.status === 'offline') { nextById[m.id] = p; continue; }
    const b = m.base;
    const n: Metrics = {
      cpu: walk(p.cpu, b.cpu, 14), ram: walk(p.ram, b.ram, 2.5), gpu: b.gpu ? walk(p.gpu, b.gpu, 9) : 0,
      disk: clamp(p.disk + (Math.random() - 0.48) * 0.05, 0, 100),
      netIn: walk(p.netIn, b.net, b.net * 0.4, 0, 10000), netOut: walk(p.netOut, b.net * 0.6, b.net * 0.3, 0, 10000),
      temp: b.temp ? walk(p.temp, b.temp, 2, 30, 95) : 0,
    };
    nextById[m.id] = n;
    const s = state.hist[m.id];
    hist[m.id] = {
      cpu: [...s.cpu.slice(1), n.cpu], ram: [...s.ram.slice(1), n.ram], gpu: [...s.gpu.slice(1), n.gpu],
      netIn: [...s.netIn.slice(1), n.netIn], netOut: [...s.netOut.slice(1), n.netOut],
    };
  }
  const eps = clamp(events[events.length - 1] + (Math.random() - 0.5) * 260 + (1500 - events[events.length - 1]) * 0.1, 400, 4000);
  events = [...events.slice(1), eps];
  state = { tick: state.tick + 1, byId: nextById, hist: { ...hist }, events, eps };
  listeners.forEach(l => l());
}

/** Espace réel : reconstruit l'état à partir des machines et historiques reçus de l'API. */
function fromRemote() {
  const h = remoteState().hist;
  const pad = (a: number[]) => (a.length >= HISTORY ? a.slice(-HISTORY) : [...Array<number>(HISTORY - a.length).fill(a[0] ?? 0), ...a]);
  const nextById: Record<string, Metrics> = {}; const nextHist: Record<string, Series> = {};
  for (const m of machines) {
    const b = m.base, s = h[m.id];
    nextById[m.id] = { cpu: b.cpu, ram: b.ram, gpu: b.gpu, disk: b.disk, netIn: s?.netIn.at(-1) ?? b.net, netOut: s?.netOut.at(-1) ?? 0, temp: b.temp };
    nextHist[m.id] = s ? { cpu: pad(s.cpu), ram: pad(s.ram), gpu: pad([]), netIn: pad(s.netIn), netOut: pad(s.netOut) }
      : { cpu: pad([b.cpu]), ram: pad([b.ram]), gpu: pad([]), netIn: pad([b.net]), netOut: pad([0]) };
  }
  // Événements par seconde : moyenne de la dernière heure.
  const last = events24h.at(-1); const eps = last ? (last.info + last.warning + last.critical) / 3600 : 0;
  events = Array<number>(HISTORY).fill(Math.round(eps * 100) / 100);
  state = { tick: state.tick + 1, byId: nextById, hist: nextHist, events, eps: events[events.length - 1] };
  listeners.forEach(l => l());
}
if (!DEMO) onRemote(fromRemote);

let timer: number | undefined;
function subscribe(l: () => void) {
  listeners.add(l);
  if (!timer) timer = window.setInterval(step, 1000);
  return () => { listeners.delete(l); if (!listeners.size && timer) { clearInterval(timer); timer = undefined; } };
}
export function useLive() { return useSyncExternalStore(subscribe, () => state); }

/** Moyennes pondérées sur toutes les machines en ligne. */
export function fleetAverage(s: State) {
  const on = machines.filter(m => m.status !== 'offline');
  const avg = (k: keyof Metrics) => (on.length ? on.reduce((a, m) => a + (s.byId[m.id]?.[k] ?? 0), 0) / on.length : 0);
  const gpuHosts = on.filter(m => m.base.gpu);
  return {
    cpu: avg('cpu'), ram: avg('ram'), disk: avg('disk'),
    gpu: gpuHosts.length ? gpuHosts.reduce((a, m) => a + (s.byId[m.id]?.gpu ?? 0), 0) / gpuHosts.length : 0,
    netIn: on.reduce((a, m) => a + (s.byId[m.id]?.netIn ?? 0), 0), netOut: on.reduce((a, m) => a + (s.byId[m.id]?.netOut ?? 0), 0),
  };
}
export function fleetSeries(s: State, k: keyof Series) {
  const on = machines.filter(m => m.status !== 'offline');
  return Array.from({ length: HISTORY }, (_, i) => on.reduce((a, m) => a + (s.hist[m.id]?.[k][i] ?? 0), 0) / (k.startsWith('net') ? 1 : Math.max(1, on.length)));
}
