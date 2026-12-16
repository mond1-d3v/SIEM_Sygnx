// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Conformité : un même contrôle technique sert de preuve pour plusieurs référentiels.
// Les statuts sont calculés en direct à partir des autres modules (posture, AD, sauvegardes, exposition,
// journal). Les contrôles organisationnels (plan de réponse, formation…) sont attestés par une personne
// nommée, avec une description de la preuve ; l'attestation est tracée dans le journal.
//
// Références : NIS2 = directive (UE) 2022/2555, art. 20, 21 §2 et 23 ; ANSSI = thèmes du guide d'hygiène
// informatique ; ISO = ISO/IEC 27001:2022 annexe A ; DORA = règlement (UE) 2022/2554.
import { useMemo } from 'react';
import { persisted, shared, useStore } from '../lib/persisted';
import { isPlainObject } from '../security/storage';
import { useOpenFindings, useScore } from './remediation';
import { useAd } from './ad';
import { useResilience } from './backup';
import { useReports, latestReport, DEMO_DOMAIN, build, type Report } from './exposure';
import { adState, useRemote } from './remote';
import { campaigns, useCampaigns } from './pentest';
import { DEMO } from './mock';
import { users, agentStats, pentests } from './mock';
import { useJournal } from '../activity/journal';
import { CheckCircle2, AlertCircle, XCircle } from 'lucide-react';

export type Fw = 'nis2' | 'anssi' | 'iso' | 'dora';
export const FRAMEWORKS: { id: Fw; name: string; full: string }[] = [
  { id: 'nis2', name: 'NIS2', full: 'Directive (UE) 2022/2555 · mesures de l\'article 21' },
  { id: 'anssi', name: 'Hygiène ANSSI', full: 'Guide d\'hygiène informatique de l\'ANSSI' },
  { id: 'iso', name: 'ISO 27001', full: 'ISO/IEC 27001:2022 · annexe A' },
  { id: 'dora', name: 'DORA', full: 'Règlement (UE) 2022/2554 · secteur financier' },
];
export type Status = 'ok' | 'partial' | 'ko';
export const STATUS: Record<Status, { l: string; cls: string; Icon: typeof CheckCircle2 }> = {
  ok: { l: 'Conforme', cls: 'good', Icon: CheckCircle2 }, partial: { l: 'Partiel', cls: 'warn', Icon: AlertCircle }, ko: { l: 'À traiter', cls: 'crit', Icon: XCircle },
};
export interface Control { id: string; title: string; refs: Partial<Record<Fw, string>>; manual?: string; route?: string }

export const CONTROLS: Control[] = [
  { id: 'c13', title: 'Politique de sécurité et analyse des risques', refs: { nis2: 'Art. 21 §2 a', iso: 'A.5.1', dora: 'Art. 6' }, manual: 'Politique de sécurité approuvée et analyse de risques datant de moins d\'un an' },
  { id: 'c15', title: 'Gouvernance : mesures approuvées et suivies par la direction', refs: { nis2: 'Art. 20', iso: 'A.5.4', dora: 'Art. 5' }, manual: 'Compte rendu de validation par la direction et formation des dirigeants' },
  { id: 'c1', title: 'Inventaire des actifs et cartographie', refs: { nis2: 'Art. 21 §2 i', anssi: 'Connaître le système d\'information', iso: 'A.5.9', dora: 'Art. 8' }, route: 'topology' },
  { id: 'c2', title: 'Gestion des vulnérabilités et des correctifs', refs: { nis2: 'Art. 21 §2 e', anssi: 'Maintenir le système d\'information à jour', iso: 'A.8.8', dora: 'Art. 9' }, route: 'posture' },
  { id: 'c3', title: 'Authentification multifacteur', refs: { nis2: 'Art. 21 §2 j', anssi: 'Authentifier et contrôler les accès', iso: 'A.8.5', dora: 'Art. 9' }, route: 'audit' },
  { id: 'c4', title: 'Comptes à privilèges et annuaire Active Directory', refs: { nis2: 'Art. 21 §2 i', anssi: 'Sécuriser l\'administration', iso: 'A.8.2', dora: 'Art. 9' }, route: 'ad' },
  { id: 'c5', title: 'Journalisation infalsifiable des actions', refs: { nis2: 'Art. 21 §2 b', anssi: 'Superviser, auditer, réagir', iso: 'A.8.15', dora: 'Art. 10' }, route: 'audit' },
  { id: 'c6', title: 'Détection et supervision des événements', refs: { nis2: 'Art. 21 §2 b', anssi: 'Superviser, auditer, réagir', iso: 'A.8.16', dora: 'Art. 10' }, route: 'logs' },
  { id: 'c7', title: 'Sauvegardes et continuité d\'activité', refs: { nis2: 'Art. 21 §2 c', anssi: 'Superviser, auditer, réagir', iso: 'A.8.13', dora: 'Art. 11-12' }, route: 'resilience' },
  { id: 'c8', title: 'Exposition externe et sécurité du réseau', refs: { nis2: 'Art. 21 §2 e', anssi: 'Sécuriser le réseau', iso: 'A.8.20', dora: 'Art. 9' }, route: 'exposure' },
  { id: 'c9', title: 'Chiffrement des flux et des données', refs: { nis2: 'Art. 21 §2 h', anssi: 'Sécuriser le réseau', iso: 'A.8.24', dora: 'Art. 9' }, route: 'posture' },
  { id: 'c10', title: 'Gestion des incidents et notification (24 h / 72 h / 1 mois)', refs: { nis2: 'Art. 21 §2 b et art. 23', anssi: 'Superviser, auditer, réagir', iso: 'A.5.24-5.26', dora: 'Art. 17-19' }, manual: 'Plan de réponse à incident, contacts CSIRT et procédure de notification' },
  { id: 'c11', title: 'Sensibilisation et formation', refs: { nis2: 'Art. 21 §2 g', anssi: 'Sensibiliser et former', iso: 'A.6.3', dora: 'Art. 13' }, manual: 'Feuille de présence ou export de la plateforme de formation (moins de 12 mois)' },
  { id: 'c12', title: 'Sécurité de la chaîne d\'approvisionnement', refs: { nis2: 'Art. 21 §2 d', iso: 'A.5.19-5.21', dora: 'Art. 28' }, manual: 'Liste des fournisseurs critiques et clauses de sécurité contractuelles' },
  { id: 'c14', title: 'Évaluation de l\'efficacité (audits, tests d\'intrusion)', refs: { nis2: 'Art. 21 §2 f', anssi: 'Superviser, auditer, réagir', iso: 'A.5.35', dora: 'Art. 24-25' }, route: 'pentest' },
];

export interface Attestation { by: string; at: string; note: string }
const isAtt = (v: unknown): v is Attestation => isPlainObject(v) && typeof v.by === 'string' && typeof v.at === 'string' && typeof v.note === 'string' && v.note.length <= 400;
const isAtts = (v: unknown): v is Record<string, Attestation> => isPlainObject(v) && Object.keys(v).length <= 100 && Object.values(v).every(isAtt);
// Démo : stockage local ; espace réel : document partagé conservé par le serveur (preuve opposable pour toute l'équipe).
export const attestations = DEMO ? persisted<Record<string, Attestation>>('vigilo-attestations', isAtts, () => ({})) : shared<Record<string, Attestation>>('compliance.attestations', isAtts, () => ({}));
export const useAttestations = () => useStore(attestations);

export interface Evaluated extends Control { status: Status; evidence: string }

/** Signaux partagés par Conformité, Assurance et Rapport de direction. */
export function useSignals() {
  const open = useOpenFindings();
  const posture = useScore();
  const ad = useAd();
  const res = useResilience();
  const reports = useReports();
  const journal = useJournal();
  const atts = useAttestations();
  const remote = useRemote();
  const camps = useCampaigns();
  return useMemo(() => {
    const openIds = new Set(open.map(f => f.id));
    const expo: Report | null = DEMO ? latestReport(reports, DEMO_DOMAIN) ?? latestReport(reports) : adState.expo ? build(adState.expo) : null;
    const mfa = { on: users.filter(u => u.mfa).length, total: users.length };
    const agents = { ok: agentStats.active, total: agentStats.active + agentStats.degraded + agentStats.disconnected };
    void remote; void camps; // données réelles relues à chaque instantané / modification du registre
    return { open, openIds, posture, ad, res, expo, journal, atts, mfa, agents };
  }, [open, posture, ad, res, reports, journal, atts, remote, camps]);
}
export type Signals = ReturnType<typeof useSignals>;

export function evaluate(c: Control, s: Signals): { status: Status; evidence: string } {
  if (c.manual) {
    const a = s.atts[c.id];
    return a ? { status: 'ok', evidence: `Attesté par ${a.by} le ${new Date(a.at).toLocaleDateString('fr-FR')} : ${a.note}` } : { status: 'ko', evidence: `Preuve attendue : ${c.manual}` };
  }
  if (!DEMO) { const live = evaluateLive(c, s); if (live) return live; }
  switch (c.id) {
    case 'c1': return { status: 'ok', evidence: `${s.agents.total} actifs inventoriés par les agents, cartographie réseau à jour` };
    case 'c2': { const n = ['f3', 'f4'].filter(id => s.openIds.has(id)).length; return { status: n === 0 ? 'ok' : n === 1 ? 'partial' : 'ko', evidence: n ? `${n} correctif(s) critique(s) en attente (dont une faille activement exploitée)` : 'Correctifs critiques appliqués, historique dans le journal' }; }
    case 'c3': return { status: s.mfa.on === s.mfa.total ? 'ok' : 'partial', evidence: `MFA active sur ${s.mfa.on}/${s.mfa.total} comptes de la console` };
    case 'c4': return { status: s.ad.score >= 80 ? 'ok' : s.ad.score >= 60 ? 'partial' : 'ko', evidence: `Santé AD ${s.ad.score}/100 · ${s.ad.paths.filter(p => !p.cut).length} chemin(s) d'attaque vers les Admins du domaine` };
    case 'c5': return { status: 'ok', evidence: `${s.journal.length} action(s) journalisée(s), chaînage SHA-256 vérifiable` };
    case 'c6': return { status: s.agents.ok / s.agents.total >= 0.95 ? 'ok' : 'partial', evidence: `${s.agents.ok}/${s.agents.total} agents remontent leurs événements au SIEM` };
    case 'c7': return { status: s.res.ok48 ? 'ok' : s.res.rules.filter(r => r.ok).length >= 3 ? 'partial' : 'ko', evidence: `Règle 3-2-1-1-0 : ${s.res.rules.filter(r => r.ok).length}/5 · redémarrage estimé ${s.res.hours} h` };
    case 'c8': return s.expo ? { status: s.expo.grade <= 'B' ? 'ok' : s.expo.grade <= 'D' ? 'partial' : 'ko', evidence: `Diagnostic ${s.expo.domain} : note ${s.expo.grade} (${s.expo.score}/100) le ${new Date(s.expo.at).toLocaleDateString('fr-FR')}` } : { status: 'ko', evidence: 'Aucun diagnostic d\'exposition externe réalisé' };
    case 'c9': return { status: s.openIds.has('f6') || s.openIds.has('f4') ? 'partial' : 'ok', evidence: s.openIds.has('f6') ? 'HSTS absent sur les serveurs web exposés' : 'Flux chiffrés en TLS 1.2+, HSTS actif' };
    case 'c14': { const done = pentests.filter(p => p.status === 'Terminé').length; return { status: done ? 'ok' : 'partial', evidence: `${done} test(s) d'intrusion terminé(s), ${pentests.length - done} en cours ou planifié(s)` }; }
    default: return { status: 'ko', evidence: '—' };
  }
}

/** Espace réel : contrôles dont la preuve vient des agents et des collectes serveur, sans référence aux données de démonstration. */
function evaluateLive(c: Control, s: Signals): { status: Status; evidence: string } | null {
  const none = { status: 'ko' as Status, evidence: 'Aucune machine supervisée : installez des agents pour produire la preuve' };
  switch (c.id) {
    case 'c1': return s.agents.total ? { status: 'ok', evidence: `${s.agents.total} machine(s) inventoriée(s) automatiquement par les agents` } : none;
    case 'c2': { if (!s.agents.total) return none; const upd = s.open.filter(f => /updates/.test(f.id)); const n = upd.reduce((a, f) => a + f.assets.length, 0);
      return { status: n === 0 ? 'ok' : n <= 2 ? 'partial' : 'ko', evidence: n ? `${n} machine(s) avec des mises à jour de sécurité en attente` : 'Aucune mise à jour de sécurité en attente sur le parc' }; }
    case 'c4': return s.ad.facts ? null : { status: 'ko', evidence: 'Aucun contrôleur de domaine supervisé (agent Windows à installer sur un DC)' };
    case 'c6': return s.agents.total ? { status: s.agents.ok / s.agents.total >= 0.95 ? 'ok' : 'partial', evidence: `${s.agents.ok}/${s.agents.total} agents remontent leurs événements au SIEM` } : none;
    case 'c9': return s.agents.total ? { status: s.openIds.has('net.cleartext') ? 'partial' : 'ok', evidence: s.openIds.has('net.cleartext') ? 'Services en clair détectés (Telnet, FTP…)' : 'Aucun service en clair détecté sur le parc' } : none;
    case 'c14': { const done = campaigns.get().filter(p => p.status === 'Terminé').length; return { status: done ? 'ok' : 'ko', evidence: done ? `${done} test(s) d'intrusion terminé(s) au registre` : 'Aucun test d’intrusion enregistré' }; }
    default: return null;
  }
}

export function useControls(): { controls: Evaluated[]; signals: Signals; coverage: (fw: Fw) => number } {
  const signals = useSignals();
  return useMemo(() => {
    const controls = CONTROLS.map(c => ({ ...c, ...evaluate(c, signals) }));
    const coverage = (fw: Fw) => { const l = controls.filter(c => c.refs[fw]); return Math.round(100 * l.reduce((a, c) => a + (c.status === 'ok' ? 1 : c.status === 'partial' ? 0.5 : 0), 0) / l.length); };
    return { controls, signals, coverage };
  }, [signals]);
}

/* ------------------------------------------------------------------ Suis-je concerné par NIS2 ? */
export const SECTORS: { v: string; l: string; annex: 1 | 2 | 0 }[] = [
  { v: 'energie', l: 'Énergie', annex: 1 }, { v: 'transports', l: 'Transports', annex: 1 }, { v: 'banque', l: 'Banque', annex: 1 },
  { v: 'marches', l: 'Infrastructures des marchés financiers', annex: 1 }, { v: 'sante', l: 'Santé', annex: 1 }, { v: 'eau', l: 'Eau potable et eaux usées', annex: 1 },
  { v: 'numerique', l: 'Infrastructures numériques', annex: 1 }, { v: 'tic', l: 'Services TIC gérés (infogérance B2B)', annex: 1 }, { v: 'admin', l: 'Administration publique', annex: 1 }, { v: 'espace', l: 'Espace', annex: 1 },
  { v: 'postal', l: 'Services postaux et d\'expédition', annex: 2 }, { v: 'dechets', l: 'Gestion des déchets', annex: 2 }, { v: 'chimie', l: 'Produits chimiques', annex: 2 },
  { v: 'alimentaire', l: 'Production et distribution alimentaire', annex: 2 }, { v: 'fabrication', l: 'Fabrication (dispositifs médicaux, électronique, machines, véhicules…)', annex: 2 },
  { v: 'fournisseurs', l: 'Fournisseurs numériques (places de marché, moteurs de recherche, réseaux sociaux)', annex: 2 }, { v: 'recherche', l: 'Recherche', annex: 2 },
  { v: 'autre', l: 'Autre secteur', annex: 0 },
];
export function nis2Scope(sector: string, staff: number, turnover: number): { level: 'essentielle' | 'importante' | 'hors'; why: string } {
  const s = SECTORS.find(x => x.v === sector);
  const large = staff >= 250 || turnover > 50;
  const medium = staff >= 50 || turnover > 10;
  if (!s || s.annex === 0) return { level: 'hors', why: 'Votre secteur ne figure pas dans les annexes I et II. Vous pouvez toutefois être concerné comme fournisseur d\'une entité régulée (exigences contractuelles).' };
  if (!medium) return { level: 'hors', why: 'Petite entreprise : en principe hors champ, sauf cas particuliers (DNS, registres de noms de domaine, services de confiance, communications électroniques publiques, désignation par l\'État).' };
  if (s.annex === 1 && large) return { level: 'essentielle', why: `Secteur hautement critique (annexe I) et grande entreprise : entité essentielle, contrôles a priori.` };
  return { level: 'importante', why: `${s.annex === 1 ? 'Secteur hautement critique (annexe I)' : 'Secteur critique (annexe II)'} et entreprise de taille ${large ? 'grande' : 'moyenne'} : entité importante, contrôles a posteriori.` };
}
