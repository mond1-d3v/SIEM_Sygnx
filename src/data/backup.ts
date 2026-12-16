// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Résilience face aux rançongiciels : sauvegardes, tests de restauration et verdict « redémarrer en 48 h ».
// Règle de référence 3-2-1-1-0 : 3 copies, 2 supports, 1 hors site, 1 immuable ou hors ligne, 0 erreur de restauration.
import { useMemo } from 'react';
import { persisted, shared, useStore } from '../lib/persisted';
import { isPlainObject, isDemo } from '../security/storage';
import { useActiveFixes, type Plan } from './remediation';

export interface Job { id: string; name: string; scope: string; tool: string; schedule: string; lastOk: string; ageH: number; immutable: boolean; isolated: boolean; offsite: boolean; encrypted: boolean; media: string; lastAt?: string }
const DEMO = isDemo();
const str = (v: unknown, max = 200) => typeof v === 'string' && v.length <= max;
const isJob = (v: unknown): v is Job => isPlainObject(v) && ['id', 'name', 'scope', 'tool', 'schedule', 'lastOk', 'media'].every(k => str(v[k])) && typeof v.ageH === 'number'
  && ['immutable', 'isolated', 'offsite', 'encrypted'].every(k => typeof v[k] === 'boolean') && (v.lastAt === undefined || str(v.lastAt, 40));
const isJobs = (v: unknown): v is Job[] => Array.isArray(v) && v.length <= 200 && v.every(isJob);
/** Espace réel : registre des sauvegardes déclarées par l'équipe (partagé, conservé par le serveur). */
export const jobsStore = shared<Job[]>('backup.jobs', isJobs, () => []);
/** Âge et libellé recalculés à partir de la date du dernier succès déclarée. */
export function withAge(j: Job, now = Date.now()): Job {
  if (!j.lastAt) return j;
  const ageH = Math.max(0, Math.round((now - Date.parse(j.lastAt)) / 3_600_000));
  return { ...j, ageH, lastOk: ageH < 24 ? `il y a ${ageH} h` : `il y a ${Math.round(ageH / 24)} j` };
}
const BASE: Job[] = [
  { id: 'b1', name: 'Machines virtuelles Proxmox', scope: 'pve-node-01, pve-node-02 (14 VM)', tool: 'Proxmox Backup Server', schedule: 'Chaque nuit 01:00', lastOk: "aujourd'hui 01:47", ageH: 9, immutable: false, isolated: false, offsite: false, encrypted: true, media: 'Disque (nas-backup-01)' },
  { id: 'b2', name: 'Instantanés des partages', scope: 'nas-backup-01 · 6 jeux de données', tool: 'TrueNAS (ZFS)', schedule: 'Toutes les heures', lastOk: 'il y a 34 min', ageH: 1, immutable: false, isolated: false, offsite: false, encrypted: false, media: 'Disque (ZFS)' },
  { id: 'b3', name: 'Copie externalisée', scope: 'Export PBS + partages', tool: 'Stockage objet S3 (Object Lock)', schedule: 'Chaque nuit 03:00', lastOk: "aujourd'hui 03:58", ageH: 7, immutable: true, isolated: true, offsite: true, encrypted: true, media: 'Objet (cloud, France)' },
  { id: 'b4', name: 'État système du contrôleur de domaine', scope: 'dc-ad-01', tool: 'Windows Server Backup', schedule: 'Hebdomadaire', lastOk: 'il y a 9 jours', ageH: 216, immutable: false, isolated: false, offsite: false, encrypted: false, media: 'Disque local' },
];

export interface BackupFix { id: string; title: string; detail: string; command: string; assets: string[]; plan: Plan; apply: (j: Job) => Partial<Job> | null }
export const BACKUP_FIXES: BackupFix[] = [
  { id: 'r1', title: 'Rendre les instantanés du NAS immuables (14 jours)', detail: 'Aujourd\'hui, un compte administrateur compromis peut supprimer tous les instantanés en une commande.', command: 'zfs set sygnx:retention-lock=14d tank/partages && sygnx-fix truenas --snapshot-lock 14d', assets: ['nas-backup-01'],
    plan: { steps: ['Vérifier l\'espace libre du pool (≥ 25 %)', 'Activer le verrouillage de rétention sur les 6 jeux de données', 'Retirer le droit de suppression des instantanés au compte d\'administration web'], changes: [{ target: 'nas-backup-01 · instantanés', before: 'supprimables par tout administrateur', after: 'verrouillés 14 jours (suppression impossible, même en administrateur)' }], restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Désactivation du verrouillage (effective après expiration des instantanés déjà verrouillés)' },
    apply: j => (j.id === 'b2' ? { immutable: true } : null) },
  { id: 'r2', title: 'Isoler la sauvegarde des VM de l\'Active Directory', detail: 'Proxmox Backup Server utilise des comptes du domaine : un attaquant devenu administrateur du domaine efface aussi les sauvegardes.', command: 'sygnx-fix pbs --local-realm-only --require-tfa && proxmox-backup-manager datastore update vm --verify-new true', assets: ['nas-backup-01', 'pve-node-01'],
    plan: { steps: ['Créer un compte local dédié avec MFA sur PBS', 'Retirer l\'authentification par le domaine (realm AD)', 'Isoler PBS dans un VLAN de sauvegarde (accès 8007 depuis les hyperviseurs uniquement)', 'Activer la vérification automatique des nouvelles sauvegardes'],
      changes: [{ target: 'PBS · authentification', before: 'realm AD corp.local (svc_backup)', after: 'compte local pbs-admin + TOTP' }, { target: 'Réseau · VLAN 90 sauvegarde', before: 'PBS joignable depuis tout le LAN', after: 'PBS joignable depuis pve-node-01/02 uniquement' }],
      restart: ['proxmox-backup-proxy'], downtime: '≈ 10 s (aucune sauvegarde en cours à cette heure)', risk: 'modéré', rollback: 'Réactivation du realm AD et suppression de la règle de VLAN' },
    apply: j => (j.id === 'b1' ? { isolated: true } : null) },
  { id: 'r3', title: 'Sauvegarder chaque nuit l\'état système du contrôleur de domaine', detail: 'Sans sauvegarde récente de l\'AD, une restauration fait perdre comptes, groupes et GPO créés depuis 9 jours.', command: 'wbadmin enable backup -systemState -schedule:02:00 -addtarget:\\\\nas-backup-01\\ad', assets: ['dc-ad-01'],
    plan: { steps: ['Créer la cible \\\\nas-backup-01\\ad (accès réservé au compte machine)', 'Planifier la sauvegarde de l\'état système à 02:00', 'Copier chaque sauvegarde vers le stockage objet verrouillé'], changes: [{ target: 'dc-ad-01 · planification', before: 'hebdomadaire, disque local', after: 'quotidienne 02:00, NAS + copie immuable hors site' }], restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Retour à la planification hebdomadaire' },
    apply: j => (j.id === 'b4' ? { schedule: 'Chaque nuit 02:00', lastOk: "aujourd'hui 02:21", ageH: 8, offsite: true, immutable: true } : null) },
];

export interface Service { id: string; name: string; needs: string[]; target: number; rto: number }
const isService = (v: unknown): v is Service => isPlainObject(v) && str(v.id) && str(v.name) && Array.isArray(v.needs) && v.needs.every(n => str(n)) && typeof v.target === 'number' && typeof v.rto === 'number';
const isServices = (v: unknown): v is Service[] => Array.isArray(v) && v.length <= 100 && v.every(isService);
export const servicesStore = shared<Service[]>('backup.services', isServices, () => []);
export const SERVICES: Service[] = [
  { id: 's1', name: 'Annuaire Active Directory', needs: ['b4'], target: 4, rto: 3 },
  { id: 's2', name: 'ERP et paie', needs: ['b1'], target: 12, rto: 9 },
  { id: 's3', name: 'Partages de fichiers', needs: ['b2', 'b3'], target: 12, rto: 7 },
  { id: 's4', name: 'Site web et API clients', needs: ['b1'], target: 8, rto: 5 },
  { id: 's5', name: 'Hyperviseurs et VM métiers', needs: ['b1', 'b3'], target: 24, rto: 14 },
];

export interface RestoreTest { service: string; at: string; rto: number; ok: boolean }
const isTest = (v: unknown): v is RestoreTest => isPlainObject(v) && typeof v.service === 'string' && typeof v.at === 'string' && typeof v.rto === 'number' && typeof v.ok === 'boolean';
const isTests = (v: unknown): v is RestoreTest[] => Array.isArray(v) && v.length <= 500 && v.every(isTest);
export const restoreTests = DEMO ? persisted<RestoreTest[]>('sygnx-restore-tests', isTests, () => [
  { service: 's2', at: '2026-11-18T21:00:00.000Z', rto: 11, ok: true },
  { service: 's4', at: '2026-10-02T21:00:00.000Z', rto: 5, ok: true },
]) : shared<RestoreTest[]>('backup.tests', isTests, () => []);
export const useRestoreTests = () => useStore(restoreTests);
export const TEST_VALID_DAYS = 90;
// Référence de date figée au chargement : la validité des tests ne change pas pendant la consultation.
const NOW = Date.now();

export function useResilience() {
  const active = useActiveFixes();
  const tests = useRestoreTests();
  const liveJobs = useStore(jobsStore), liveServices = useStore(servicesStore);
  return useMemo(() => {
    if (!DEMO) return compute(liveJobs.map(j => withAge(j)), liveServices, tests);
    const jobs = BASE.map(j => BACKUP_FIXES.reduce<Job>((acc, f) => (active.has('backup:' + f.id) ? { ...acc, ...(f.apply(acc) ?? {}) } : acc), j));
    return compute(jobs, SERVICES, tests);
  }, [active, tests, liveJobs, liveServices]);
}

/** Verdict « redémarrer en 48 h » : mêmes règles pour la démo et l'espace réel. */
function compute(jobs: Job[], svcList: Service[], tests: RestoreTest[]) {
    const now = NOW;
    const lastTest = (s: string) => [...tests].reverse().find(t => t.service === s) ?? null;
    const services = svcList.map(s => {
      const t = lastTest(s.id);
      const fresh = !!t && t.ok && now - Date.parse(t.at) < TEST_VALID_DAYS * 86_400_000;
      const covered = s.needs.some(n => { const j = jobs.find(x => x.id === n); return !!j && j.immutable && (j.isolated || j.offsite); });
      return { ...s, test: t, fresh, covered, measured: t?.rto ?? null };
    });
    const total = services.reduce((a, s) => a + (s.measured ?? s.rto), 0);
    // Restauration en parallèle par 2 équipes : on retient la plus longue des deux files.
    const sorted = [...services].sort((a, b) => (b.measured ?? b.rto) - (a.measured ?? a.rto));
    const lanes = [0, 0]; for (const s of sorted) { const i = lanes[0] <= lanes[1] ? 0 : 1; lanes[i] += s.measured ?? s.rto; }
    const hours = services.length ? Math.max(...lanes) : 0;
    const rules = [
      { k: '3 copies des données', ok: DEMO || jobs.length >= 2, why: DEMO ? 'Production + NAS + stockage objet' : `Production + ${jobs.length} sauvegarde(s) déclarée(s)` },
      { k: '2 supports différents', ok: DEMO || new Set(jobs.map(j => j.media.trim().toLowerCase())).size >= 2, why: DEMO ? 'Disque et stockage objet' : [...new Set(jobs.map(j => j.media))].join(', ') || 'Aucune sauvegarde déclarée' },
      { k: '1 copie hors site', ok: jobs.some(j => j.offsite), why: DEMO ? 'Stockage objet hébergé en France' : jobs.filter(j => j.offsite).map(j => j.name).join(', ') || 'Aucune copie hors site déclarée' },
      { k: '1 copie immuable ou isolée de l\'AD', ok: jobs.filter(j => j.immutable && j.isolated).length >= 1 && services.length > 0 && services.every(s => s.covered), why: services.every(s => s.covered) ? 'Chaque service critique a une copie verrouillée' : `${services.filter(s => !s.covered).length} service(s) sans copie verrouillée et isolée` },
      { k: '0 erreur aux tests de restauration récents', ok: services.length > 0 && services.every(s => s.fresh), why: `${services.filter(s => s.fresh).length}/${services.length} services testés depuis moins de ${TEST_VALID_DAYS} jours` },
    ];
    const ok48 = services.length > 0 && rules.every(r => r.ok) && hours <= 48;
    const score = Math.round(rules.filter(r => r.ok).length / rules.length * 60 + (services.length ? services.filter(s => s.fresh).length / services.length * 25 : 0) + (jobs.length ? (jobs.filter(j => j.immutable).length / jobs.length) * 15 : 0));
    return { jobs, services, rules, hours, total, ok48, score };
}
