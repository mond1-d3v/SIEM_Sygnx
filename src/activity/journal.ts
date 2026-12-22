// Journal d'activité : trace réellement ce que fait l'utilisateur dans la console.
//
// Chaque entrée est chaînée à la précédente par une empreinte SHA-256 (hash = SHA-256(prev + contenu)) :
// modifier, supprimer ou réordonner une entrée casse la chaîne, ce que « Vérifier l'intégrité » détecte.
// Phase 1 : stockage local (localStorage), plafonné. Phase 2 : envoi au serveur, stockage en ajout seul (WORM)
// et export vers le SIEM ; le navigateur ne sera plus la source de vérité.
import { sha256Hex } from '../lib/insecure';
import { useSyncExternalStore } from 'react';
import { isDemo, isPlainObject, readJson, writeJson } from '../security/storage';
import { api } from '../data/api';
import { getSession } from '../security/session';

export type Category = 'auth' | 'navigation' | 'config' | 'scan' | 'remediation' | 'pentest' | 'inventory' | 'topology' | 'integration' | 'export' | 'dashboard' | 'hunting' | 'incident'
  | 'exposure' | 'compliance' | 'identity' | 'resilience' | 'onboarding' | 'demo' | 'catalog' | 'access'
  | 'integrity' | 'privacy' | 'response' | 'security';
export type Result = 'success' | 'failed' | 'info';

export interface Entry {
  seq: number;
  ts: string; // ISO 8601
  login: string;
  session: string; // 8 premiers caractères de l'identifiant de session
  category: Category;
  action: string;
  target?: string;
  changes?: string[]; // « Champ : ancienne → nouvelle »
  command?: string; // commande réellement exécutée côté agent / API (traçabilité)
  route?: string; // page de la console d'où l'action a été lancée
  client?: string; // navigateur et système (sans identifiant unique)
  result: Result;
  prev: string;
  hash: string;
}

export const CATEGORY_LABEL: Record<Category, string> = {
  auth: 'Authentification', navigation: 'Navigation', config: 'Paramètres', scan: 'Scans', remediation: 'Correctifs',
  pentest: 'Pentest', inventory: 'Inventaire', topology: 'Cartographie', integration: 'Intégrations', export: 'Exports',
  dashboard: 'Tableaux de bord', hunting: 'Recherche', incident: 'Incidents',
  exposure: 'Exposition externe', compliance: 'Conformité', identity: 'Active Directory', resilience: 'Résilience', onboarding: 'Configuration initiale', demo: 'Démo', catalog: 'Catalogue', access: 'Droits & rôles',
  integrity: 'Intégrité & scellés', privacy: 'Données personnelles', response: 'Réponse active', security: 'Sécurité',
};

const KEY = 'vigilo-audit-log';
const MAX = 5000;
const GENESIS = '0'.repeat(64);
const CATS = new Set(Object.keys(CATEGORY_LABEL));

const isEntry = (v: unknown): v is Entry =>
  isPlainObject(v) && typeof v.seq === 'number' && typeof v.ts === 'string' && typeof v.login === 'string' && typeof v.session === 'string'
  && typeof v.category === 'string' && CATS.has(v.category) && typeof v.action === 'string' && (v.target === undefined || typeof v.target === 'string')
  && (v.changes === undefined || (Array.isArray(v.changes) && v.changes.every(c => typeof c === 'string')))
  && (v.command === undefined || typeof v.command === 'string') && (v.route === undefined || typeof v.route === 'string') && (v.client === undefined || typeof v.client === 'string')
  && (v.result === 'success' || v.result === 'failed' || v.result === 'info') && typeof v.prev === 'string' && typeof v.hash === 'string';
const isLog = (v: unknown): v is Entry[] => Array.isArray(v) && v.every(isEntry);

let entries: Entry[] = readJson(KEY, isLog, []);
const listeners = new Set<() => void>();
const emit = () => listeners.forEach(l => l());
window.addEventListener('storage', e => { if (e.key === KEY) { entries = readJson(KEY, isLog, []); emit(); } });

// Les champs de traçabilité ajoutés plus tard ne sont inclus que s'ils existent : les empreintes des anciennes entrées restent valides.
const canonical = (e: Omit<Entry, 'hash'>) => {
  const base: unknown[] = [e.seq, e.ts, e.login, e.session, e.category, e.action, e.target ?? null, e.changes ?? null, e.result, e.prev];
  if (e.command !== undefined || e.route !== undefined || e.client !== undefined) base.push(e.command ?? null, e.route ?? null, e.client ?? null);
  return JSON.stringify(base);
};

/** Navigateur et système, en clair et sans empreinte unique. */
function clientLabel() {
  const ua = navigator.userAgent;
  const b = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Navigateur';
  const o = /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : 'OS inconnu';
  return b + ' · ' + o;
}
const CLIENT = clientLabel();

const sha256 = sha256Hex; // natif en HTTPS / localhost, JavaScript en HTTP sur une autre adresse

// Espace réel : chaque action est aussi versée au journal du serveur (en ajout seul, chaîné, compte et IP posés par
// le serveur). La copie locale sert à l'affichage immédiat ; la référence, c'est le serveur.
// Les connexions et déconnexions sont journalisées par le serveur lui-même et ne sont donc pas renvoyées.
const MIRROR = !isDemo();

// Les écritures sont sérialisées : chaque entrée attend l'empreinte de la précédente.
let queue: Promise<void> = Promise.resolve();

export interface RecordInput { category: Category; action: string; target?: string; changes?: string[]; result?: Result; login?: string; command?: string }

/** Ajoute une entrée au journal. Les textes sont tronqués pour éviter qu'une saisie énorme sature le stockage. */
export function record(i: RecordInput) {
  const ts = new Date().toISOString();
  const s = getSession();
  const clip = (t: string, n = 300) => (t.length > n ? t.slice(0, n) + '…' : t);
  const route = location.hash.slice(1, 40) || 'overview';
  if (MIRROR && s && i.category !== 'auth') {
    void api('/api/audit', { body: { category: i.category, action: clip(i.action), target: i.target, changes: i.changes?.slice(0, 50), command: i.command, result: i.result ?? 'success', route, client: CLIENT } }).catch(() => { /* hors ligne : la copie locale reste */ });
  }
  queue = queue.then(async () => {
    const last = entries[entries.length - 1];
    const base: Omit<Entry, 'hash'> = {
      seq: (last?.seq ?? 0) + 1, ts, login: clip(i.login ?? s?.user ?? 'anonyme', 64), session: s ? s.id.slice(0, 8) : '—',
      category: i.category, action: clip(i.action), target: i.target ? clip(i.target, 120) : undefined,
      changes: i.changes?.length ? i.changes.slice(0, 50).map(c => clip(c)) : undefined, result: i.result ?? 'success', prev: last?.hash ?? GENESIS,
      command: i.command ? clip(i.command, 600) : undefined, route, client: CLIENT,
    };
    const e: Entry = { ...base, hash: await sha256(canonical(base)) };
    entries = [...entries, e].slice(-MAX);
    writeJson(KEY, entries);
    emit();
  }).catch(() => { /* SubtleCrypto indisponible (HTTP hors localhost) : on n'interrompt pas l'application */ });
}

/** Attend la fin des écritures en cours (avant une déconnexion ou un rechargement). */
export const flushJournal = () => queue;

/** Vérifie la chaîne d'empreintes. Après rotation (plafond atteint), la première entrée sert d'ancre. */
export async function verifyJournal(): Promise<{ ok: boolean; count: number; brokenAt?: number }> {
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (i > 0 && e.prev !== entries[i - 1].hash) return { ok: false, count: entries.length, brokenAt: e.seq };
    const { hash, ...rest } = e;
    if (await sha256(canonical(rest)) !== hash) return { ok: false, count: entries.length, brokenAt: e.seq };
  }
  return { ok: true, count: entries.length };
}

/** Tête de chaîne : nombre d'entrées et dernière empreinte (scellé des rapports de preuves). */
export const chainHead = () => ({ count: entries.length, hash: entries[entries.length - 1]?.hash ?? GENESIS, first: entries[0]?.ts });

export function useJournal(): Entry[] {
  return useSyncExternalStore(l => { listeners.add(l); return () => { listeners.delete(l); }; }, () => entries, () => entries);
}

/** Liste « Champ : avant → après » des différences entre deux objets, avec des libellés lisibles. */
export function diff(before: Record<string, unknown>, after: Record<string, unknown>, labels: Record<string, string> = {}): string[] {
  const fmt = (v: unknown) => (v === undefined || v === '' ? '∅' : typeof v === 'boolean' ? (v ? 'activé' : 'désactivé') : Array.isArray(v) ? v.join(', ') || '∅' : String(v).replace(/\n/g, ' ⏎ '));
  return [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .filter(k => JSON.stringify(before[k]) !== JSON.stringify(after[k]))
    .map(k => `${labels[k] ?? k} : ${fmt(before[k])} → ${fmt(after[k])}`);
}

/** Export CSV : neutralise l'injection de formules (cellules commençant par = + - @) et échappe les guillemets. */
export function toCsv(list: Entry[]): string {
  const cell = (v: string) => { const s = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v; return `"${s.replace(/"/g, '""')}"`; };
  const head = ['seq', 'horodatage', 'compte', 'session', 'catégorie', 'action', 'cible', 'modifications', 'commande', 'page', 'client', 'résultat', 'empreinte_précédente', 'empreinte'];
  return [head.join(';'), ...list.map(e => [String(e.seq), e.ts, e.login, e.session, CATEGORY_LABEL[e.category], e.action, e.target ?? '', (e.changes ?? []).join(' | '), e.command ?? '', e.route ?? '', e.client ?? '', e.result, e.prev, e.hash].map(cell).join(';'))].join('\r\n');
}

export function download(name: string, content: string, type = 'text/csv;charset=utf-8') {
  const url = URL.createObjectURL(new Blob(['﻿' + content], { type }));
  const a = document.createElement('a'); a.href = url; a.download = name; a.rel = 'noopener';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const fmtTs = (iso: string) => { const d = new Date(iso); return `${d.toLocaleDateString('fr-FR')} ${d.toLocaleTimeString('fr-FR')}`; };
