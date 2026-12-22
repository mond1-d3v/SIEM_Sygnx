// Mode crise NIS2 (article 23) : types, appels au serveur, jeu de démonstration en mémoire,
// et vérification des dossiers de preuves signés directement dans le navigateur (WebCrypto Ed25519, hors ligne).
import { useEffect, useState } from 'react';
import { api } from './api';
import { DEMO } from './mock';
import { demoIncidents, type Detail } from './incidents';
import { verifyStampInBrowser, type StampVerdict } from '../lib/tst';

export type Stage = 'early' | 'notification' | 'final';
export interface StageView { id: Stage; label: string; dueAt: number; sent: { sentAt: number; ref: string; by: string } | null; overdue: boolean }
export interface Nis2State {
  incidentId: number; awareAt: number; declaredAt: number; declaredBy: string; authority: string;
  criteria: Record<string, boolean>; info: Record<string, string>; closedAt: number | null; stages: StageView[];
}
export type Declaration = Nis2State & { title: string };

export const STAGE_LABEL: Record<Stage, string> = { early: 'Alerte précoce', notification: "Notification d'incident", final: 'Rapport final' };
export const STAGE_HINT: Record<Stage, string> = {
  early: '24 h après la prise de connaissance. Indiquez si un acte malveillant est suspecté et si un impact transfrontière est possible.',
  notification: '72 h après la prise de connaissance. Évaluation initiale : gravité, impact, indicateurs de compromission.',
  final: "Un mois après la notification. Description détaillée, cause première, mesures d'atténuation, impact transfrontière.",
};
export const CRITERIA: Record<string, string> = {
  disruption: 'Perturbation opérationnelle grave des services ou pertes financières importantes',
  harm: "Dommages matériels, corporels ou moraux considérables causés à d'autres personnes",
};
export const FIELDS: Record<string, string> = {
  summary: "Description de l'incident", malicious: 'Acte illicite ou malveillant suspecté', crossBorder: 'Impact transfrontière possible',
  services: 'Services et activités affectés', impact: 'Gravité et impact', users: 'Utilisateurs ou clients touchés', iocs: 'Indicateurs de compromission',
  measures: "Mesures d'atténuation prises", rootCause: 'Cause première (type de menace)', contact: "Contact pour l'autorité",
};
export const STAGES: Stage[] = ['early', 'notification', 'final'];

const H = 3_600_000;
const addMonth = (ms: number) => { const d = new Date(ms); const day = d.getUTCDate(); d.setUTCMonth(d.getUTCMonth() + 1); if (d.getUTCDate() < day) d.setUTCDate(0); return d.getTime(); };
function view(awareAt: number, sent: Partial<Record<Stage, StageView['sent']>>): StageView[] {
  const notif = awareAt + 72 * H;
  const due: Record<Stage, number> = { early: awareAt + 24 * H, notification: notif, final: addMonth(sent.notification?.sentAt ?? notif) };
  return STAGES.map(id => ({ id, label: STAGE_LABEL[id], dueAt: due[id], sent: sent[id] ?? null, overdue: !sent[id] && Date.now() > due[id] }));
}

/** Temps restant lisible : « 5 h 12 min », « 3 j 4 h », « en retard de 2 h ». */
export function left(ms: number): string {
  const d = ms - Date.now(), a = Math.abs(d);
  const s = a >= 48 * H ? `${Math.floor(a / (24 * H))} j ${Math.floor((a % (24 * H)) / H)} h` : a >= H ? `${Math.floor(a / H)} h ${String(Math.floor((a % H) / 60_000)).padStart(2, '0')} min` : `${Math.max(1, Math.floor(a / 60_000))} min`;
  return d < 0 ? `en retard de ${s}` : s;
}
/** Prochaine étape à transmettre (ou null si tout est envoyé). */
export const nextStage = (s: Nis2State) => s.stages.find(x => !x.sent) ?? null;

// ---------------------------------------------------------------- Démo (en mémoire, aucune requête)
const T = Date.now();
interface DemoDecl { incidentId: number; awareAt: number; declaredAt: number; declaredBy: string; authority: string; criteria: Record<string, boolean>; info: Record<string, string>; sent: Partial<Record<Stage, StageView['sent']>>; closedAt: number | null }
let demoStore: DemoDecl[] | null = null;
const demoDecls = () => (demoStore ??= [{
  incidentId: 2, awareAt: T - 26 * H, declaredAt: T - 25.5 * H, declaredBy: 't.lefevre', authority: 'ANSSI (CERT-FR)',
  criteria: { disruption: true, harm: false },
  info: { malicious: 'oui', crossBorder: 'non', summary: 'Tentative de chiffrement sur le poste pc-compta-07 : suppression des clichés instantanés (vssadmin) depuis le compte c.rousseau.', measures: 'Poste isolé du réseau, compte c.rousseau désactivé, sauvegarde hors ligne de la veille vérifiée intacte.', services: 'Comptabilité (fermée 4 h)', contact: 'Thomas Lefèvre, RSSI · 01 23 45 67 89' },
  sent: { early: { sentAt: T - 22 * H, ref: 'CERTFR-2026-INC-0412', by: 't.lefevre' } }, closedAt: null,
}]);
const demoState = (d: DemoDecl): Nis2State => ({ incidentId: d.incidentId, awareAt: d.awareAt, declaredAt: d.declaredAt, declaredBy: d.declaredBy, authority: d.authority, criteria: d.criteria, info: d.info, closedAt: d.closedAt, stages: view(d.awareAt, d.sent) });

// ---------------------------------------------------------------- API (réel) ou mémoire (démo)
export async function getNis2(id: number): Promise<Nis2State | null> {
  if (DEMO) { const d = demoDecls().find(x => x.incidentId === id); return d ? demoState(d) : null; }
  return (await api<{ state: Nis2State | null }>(`/api/incidents/${id}/nis2`)).state;
}
export async function listDeclarations(): Promise<Declaration[]> {
  if (DEMO) return demoDecls().map(d => ({ ...demoState(d), title: demoIncidents().find(i => i.id === d.incidentId)?.title ?? `Incident #${d.incidentId}` }));
  return (await api<{ items: Declaration[] }>('/api/nis2/declarations')).items;
}
export async function declare(id: number, body: { awareAt?: number; criteria?: Record<string, boolean>; info?: Record<string, string>; authority?: string }): Promise<Nis2State> {
  if (DEMO) {
    const list = demoDecls();
    let d = list.find(x => x.incidentId === id);
    if (!d) { d = { incidentId: id, awareAt: body.awareAt ?? Date.now(), declaredAt: Date.now(), declaredBy: 'visiteur-demo', authority: body.authority ?? 'ANSSI (CERT-FR)', criteria: body.criteria ?? {}, info: {}, sent: {}, closedAt: null }; list.push(d); }
    if (d.closedAt) throw new Error('Déclaration clôturée : le rapport final a été transmis.');
    const info = { ...d.info, ...body.info };
    for (const [k, v] of Object.entries(body.info ?? {})) if (!v.trim()) delete info[k];
    d.info = info; if (body.criteria) d.criteria = body.criteria; if (body.authority) d.authority = body.authority;
    return demoState(d);
  }
  return (await api<{ state: Nis2State }>(`/api/incidents/${id}/nis2`, { body })).state;
}
export async function markSent(id: number, stage: Stage, ref: string, sentAt?: number, undo = false): Promise<Nis2State> {
  if (DEMO) {
    const d = demoDecls().find(x => x.incidentId === id);
    if (!d) throw new Error("Incident non déclaré.");
    if (d.closedAt) throw new Error('Déclaration clôturée.');
    if (undo) delete d.sent[stage];
    else {
      if (STAGES.slice(0, STAGES.indexOf(stage)).some(p => !d.sent[p])) throw new Error("Transmettez d'abord les étapes précédentes.");
      d.sent[stage] = { sentAt: sentAt ?? Date.now(), ref, by: 'visiteur-demo' };
      if (stage === 'final') d.closedAt = Date.now();
    }
    return demoState(d);
  }
  return (await api<{ state: Nis2State }>(`/api/incidents/${id}/nis2/stage`, { body: { stage, ref, ...(sentAt ? { sentAt } : {}), ...(undo ? { undo: true } : {}) } })).state;
}

/** Échéances NIS2 ouvertes, rechargées chaque minute (bandeau de la barre d'application et page Crise NIS2). */
export function useDeclarations(): Declaration[] {
  const [list, setList] = useState<Declaration[]>([]);
  useEffect(() => {
    let stop = false;
    const load = async () => { try { const l = await listDeclarations(); if (!stop) setList(l); } catch { /* droits ou serveur indisponible */ } };
    const first = setTimeout(() => void load(), 0);
    const every = setInterval(() => { if (!document.hidden) void load(); }, 60_000);
    const again = () => void load();
    window.addEventListener('sygnx:nis2', again);
    return () => { stop = true; clearTimeout(first); clearInterval(every); window.removeEventListener('sygnx:nis2', again); };
  }, []);
  return list;
}
export const nis2Changed = () => window.dispatchEvent(new Event('sygnx:nis2'));

// ---------------------------------------------------------------- Rapports pré-remplis
const fr = (ms: number) => new Date(ms).toLocaleString('fr-FR', { dateStyle: 'long', timeStyle: 'short' });
/** Rapport de la démo, construit dans le navigateur (même structure que celui du serveur). */
export function demoDraft(d: Detail, s: Nis2State, stage: Stage, orgName: string): string {
  const v = (k: string, def = '_À compléter_') => s.info[k] || def;
  const due = s.stages.find(x => x.id === stage)!;
  const iocs = s.info.iocs || [...d.ips.map(x => `IP ${x}`), ...d.users.map(x => `compte ${x}`), d.technique ? `ATT&CK ${d.technique}` : ''].filter(Boolean).join(' ; ') || '_À compléter_';
  return [
    `# ${STAGE_LABEL[stage]} — incident important (NIS2, article 23)`, '',
    '| | |', '|---|---|', `| Entité | ${orgName} |`, `| Destinataire | ${s.authority} |`, `| Référence interne | Sygnx incident #${d.id} |`,
    `| Prise de connaissance | ${fr(s.awareAt)} |`, `| Échéance de ce rapport | ${fr(due.dueAt)} |`, `| Rédigé le | ${fr(Date.now())} |`, '',
    '## 1. Description', '', v('summary', d.title), '',
    '## 2. Gravité et impact', '', v('impact'), '', `- Services affectés : ${v('services')}`, `- Utilisateurs ou clients touchés : ${v('users')}`,
    `- Acte malveillant suspecté : ${v('malicious', 'inconnu')} · impact transfrontière : ${v('crossBorder', 'inconnu')}`, '',
    '## 3. Indicateurs de compromission', '', iocs, '',
    ...(stage === 'final' ? ['## 4. Cause première', '', v('rootCause'), ''] : []),
    `## ${stage === 'final' ? 5 : 4}. Mesures prises`, '', v('measures'), '',
    `## ${stage === 'final' ? 6 : 5}. Chronologie`, '', ...d.notes.map(n => `- ${fr(n.ts)} · ${n.login} · ${n.text}`), '',
    `## ${stage === 'final' ? 7 : 6}. Contact`, '', v('contact'), '',
    '---', 'Document pré-rempli par Sygnx (démo : données fictives).',
  ].join('\n') + '\n';
}

/** Markdown simple (titres, listes, tableaux, paragraphes) → HTML échappé, pour l'export PDF/HTML. */
export function mdToHtml(md: string, esc: (s: string) => string): string {
  const inline = (s: string) => esc(s).replace(/_(À compléter)_/g, '<em style="color:#b91c1c">$1</em>');
  const out: string[] = []; let list = false, table: string[][] | null = null;
  const flush = () => {
    if (list) { out.push('</ul>'); list = false; }
    if (table) { const rows = table.filter(r => !r.every(c => /^-+$/.test(c))); out.push('<table>' + rows.map(r => '<tr>' + r.map(c => `<td>${inline(c)}</td>`).join('') + '</tr>').join('') + '</table>'); table = null; }
  };
  for (const line of md.split('\n')) {
    if (/^\|.*\|$/.test(line)) { if (list) flush(); (table ??= []).push(line.slice(1, -1).split('|').map(c => c.trim())); continue; }
    if (table) flush();
    if (line.startsWith('- ')) { if (!list) { out.push('<ul>'); list = true; } out.push(`<li>${inline(line.slice(2))}</li>`); continue; }
    flush();
    if (line.startsWith('### ')) out.push(`<h3>${inline(line.slice(4))}</h3>`);
    else if (line.startsWith('## ')) out.push(`<h2>${inline(line.slice(3))}</h2>`);
    else if (line.startsWith('# ')) out.push(`<h1>${inline(line.slice(2))}</h1>`);
    else if (line === '---') out.push('<hr>');
    else if (line.trim()) out.push(`<p>${inline(line)}</p>`);
  }
  flush();
  return out.join('\n');
}

// ---------------------------------------------------------------- Dossiers de preuves (Ed25519)
export interface EvidencePack { format: 'sygnx-evidence/1'; algorithm: 'Ed25519'; publicKey: string; fingerprint: string; payloadSha256: string; signature: string; payload: string; timestamp?: { standard: 'RFC 3161'; imprint: string; tsa: string; genTime: string; token: string } }
const b64 = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const toB64 = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b)));
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const sha = async (data: Uint8Array<ArrayBuffer> | string) => hex(await crypto.subtle.digest('SHA-256', typeof data === 'string' ? new TextEncoder().encode(data) : data));
const fingerprint = async (spki: Uint8Array<ArrayBuffer>) => (await sha(spki)).slice(0, 32).toUpperCase().match(/.{4}/g)!.join('-');

export interface Verdict { ok: boolean; reason?: string; fingerprint?: string; payload?: Record<string, unknown>; stamp?: StampVerdict | null; tsa?: string }
/** Vérifie un dossier dans le navigateur, sans rien envoyer : empreinte du contenu, signature, et empreinte de clé attendue. */
export async function verifyPack(input: unknown, expected?: string): Promise<Verdict> {
  const doc = input && typeof input === 'object' && 'pack' in input ? (input as { pack: unknown }).pack : input;
  const p = doc as Partial<EvidencePack> | null;
  if (!p || p.format !== 'sygnx-evidence/1' || p.algorithm !== 'Ed25519' || typeof p.payload !== 'string' || typeof p.signature !== 'string' || typeof p.publicKey !== 'string')
    return { ok: false, reason: "Ce fichier n'est pas un dossier de preuves Sygnx (format sygnx-evidence/1)." };
  try {
    if (await sha(p.payload) !== p.payloadSha256) return { ok: false, reason: 'Le contenu ne correspond plus à son empreinte : il a été modifié.' };
    const spki = b64(p.publicKey);
    const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify({ name: 'Ed25519' }, key, b64(p.signature), new TextEncoder().encode(p.payload));
    const fp = await fingerprint(spki);
    if (!ok) return { ok: false, reason: 'Signature incorrecte : le dossier a été modifié ou signé par une autre clé.', fingerprint: fp };
    if (expected && expected.replace(/[^0-9A-F]/gi, '').toUpperCase() !== fp.replace(/-/g, '')) return { ok: false, reason: `Signé par une clé inattendue (${fp}).`, fingerprint: fp };
    const stamp = p.timestamp && typeof p.timestamp === 'object' ? await verifyStampInBrowser(p.signature, p.timestamp) : null;
    return { ok: true, fingerprint: fp, payload: JSON.parse(p.payload) as Record<string, unknown>, stamp, tsa: typeof p.timestamp?.tsa === 'string' ? p.timestamp.tsa.slice(0, 200) : undefined };
  } catch (e) {
    return { ok: false, reason: e instanceof DOMException && e.name === 'NotSupportedError' ? "Ce navigateur ne sait pas vérifier les signatures Ed25519 : utilisez une version récente, ou le script verify-evidence.mjs." : 'Dossier illisible.' };
  }
}

let demoKey: Promise<CryptoKeyPair> | null = null;
/** Démo : dossier signé par une clé éphémère du navigateur (rien n'est envoyé). */
export async function demoEvidence(d: Detail, s: Nis2State | null): Promise<EvidencePack> {
  demoKey ??= crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
  const k = await demoKey;
  const payload = JSON.stringify({ generator: 'Sygnx', version: 'démo', generatedAt: new Date().toISOString(), generatedBy: 'visiteur-demo', organisation: 'Groupe Horizon (démo)', incident: d, nis2: s, audit: { entries: [], chain: { intact: true, entries: 0, brokenAt: null, headSeq: 0, headHash: null } } });
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', k.publicKey));
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, k.privateKey, new TextEncoder().encode(payload));
  return { format: 'sygnx-evidence/1', algorithm: 'Ed25519', publicKey: toB64(spki.buffer), fingerprint: await fingerprint(spki), payloadSha256: await sha(payload), signature: toB64(sig), payload };
}
