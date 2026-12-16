// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Registre des correctifs appliqués, partagé par Posture, Audit Active Directory et Résilience rançongiciel.
// Chaque correctif a un plan d'exécution simulable (dry-run) et une procédure de retour arrière.
import { useMemo } from 'react';
import { findings, type Finding } from './mock';
import { persisted, useStore } from '../lib/persisted';
import { isPlainObject } from '../security/storage';

export interface Change { target: string; before: string; after: string }
export interface Plan {
  steps: string[];          // ce que l'agent va faire, dans l'ordre
  changes: Change[];        // différences de configuration attendues
  restart: string[];        // services redémarrés
  downtime: string;         // interruption estimée
  risk: 'faible' | 'modéré' | 'élevé';
  rollback: string;         // procédure de retour arrière
}
export interface Applied { key: string; title: string; source: 'posture' | 'ad' | 'backup'; at: string; by: string; mode: string; rolledBack?: string }

const isApplied = (v: unknown): v is Applied =>
  isPlainObject(v) && typeof v.key === 'string' && typeof v.title === 'string' && (v.source === 'posture' || v.source === 'ad' || v.source === 'backup')
  && typeof v.at === 'string' && typeof v.by === 'string' && typeof v.mode === 'string' && (v.rolledBack === undefined || typeof v.rolledBack === 'string');
const isList = (v: unknown): v is Applied[] => Array.isArray(v) && v.length < 2000 && v.every(isApplied);
export const remediation = persisted<Applied[]>('vigilo-remediation', isList, () => []);

/** Correctifs actuellement en place (appliqués et non annulés), par clé. */
export function activeFixes(list: Applied[]): Set<string> {
  const s = new Set<string>();
  for (const a of list) { if (a.rolledBack) s.delete(a.key); else s.add(a.key); }
  return s;
}
export function useActiveFixes() { const list = useStore(remediation); return useMemo(() => activeFixes(list), [list]); }
export const useRemediationLog = () => useStore(remediation);

export function applyFix(a: Omit<Applied, 'at'>) { remediation.set(l => [...l, { ...a, at: new Date().toISOString() }]); }
export function rollbackFix(key: string) {
  remediation.set(l => { const i = l.map(x => x.key).lastIndexOf(key); if (i < 0) return l; const c = [...l]; c[i] = { ...c[i], rolledBack: new Date().toISOString() }; return c; });
}

/* ------------------------------------------------------------------ Score de posture */
export function useOpenFindings(): Finding[] {
  const active = useActiveFixes();
  return useMemo(() => findings.filter(f => !active.has('posture:' + f.id)), [active]);
}
export const scoreOf = (open: Finding[]) => 100 - open.reduce((a, f) => a + f.impact, 0);
export function useScore() { return scoreOf(useOpenFindings()); }

/* ------------------------------------------------------------------ Plans des correctifs de posture */
export const POSTURE_PLANS: Record<string, Plan> = {
  f1: { steps: ['Sauvegarder la configuration pfSense (config.xml)', 'Remplacer la règle WAN « any → 22 » par « VPN-admin → 22 »', 'Recharger le filtre (pfctl)', 'Vérifier qu\'une session SSH via le VPN reste possible'],
    changes: [{ target: 'fw-edge-01 · règle WAN #4', before: 'pass in on wan proto tcp from any to 10.0.20.21 port 22', after: 'pass in on wan proto tcp from <vpn_admin> to 10.0.20.21 port 22' }],
    restart: [], downtime: 'Aucune (rechargement à chaud)', risk: 'modéré', rollback: 'Restauration automatique de config.xml sauvegardé à l\'étape 1' },
  f2: { steps: ['Copier le fichier dans le coffre de quarantaine chiffré', 'Supprimer le fichier du bureau', 'Forcer le changement du mot de passe VPN concerné', 'Notifier e.lambert'],
    changes: [{ target: 'pc-compta-07 · C:\\Users\\e.lambert\\Desktop\\acces_vpn.txt', before: 'présent (lisible par l\'utilisateur)', after: 'déplacé en quarantaine (AES-256)' }, { target: 'Compte VPN e.lambert', before: 'mot de passe inchangé depuis 412 j', after: 'changement exigé à la prochaine connexion' }],
    restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Restitution du fichier depuis la quarantaine (le mot de passe reste à changer)' },
  f3: { steps: ['Créer un point de restauration système', 'Télécharger KB5048661 depuis WSUS', 'Installer la mise à jour', 'Redémarrer pendant la fenêtre de maintenance (02:00)'],
    changes: [{ target: 'dc-ad-01, pc-compta-07 · niveau de correctifs', before: 'Build 20348.2849', after: 'Build 20348.2966 (KB5048661)' }],
    restart: ['Redémarrage complet des 2 machines'], downtime: '≈ 8 min par machine, hors heures de bureau', risk: 'modéré', rollback: 'Désinstallation de KB5048661 (wusa /uninstall) et redémarrage' },
  f4: { steps: ['Instantané LVM / VM avant mise à jour', 'apt-get install --only-upgrade openssl libssl3', 'Redémarrer nginx et postgresql', 'Contrôle de santé HTTP et SQL'],
    changes: [{ target: '3 hôtes · paquet openssl', before: '3.0.13-0ubuntu3.4', after: '3.0.13-0ubuntu3.5' }],
    restart: ['nginx (web-front-01, web-front-02)', 'postgresql (db-pg-primary)'], downtime: '≈ 5 s par service, en roulement', risk: 'faible', rollback: 'Réinstallation de la version précédente (apt) ou retour à l\'instantané' },
  f5: { steps: ['Lister les clients SMBv1 encore actifs (journal SMB 30 jours)', 'Désactiver SMBv1 côté serveur', 'Vérifier les partages SYSVOL et NETLOGON'],
    changes: [{ target: 'dc-ad-01 · EnableSMB1Protocol', before: 'True', after: 'False' }],
    restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Set-SmbServerConfiguration -EnableSMB1Protocol $true' },
  f6: { steps: ['Sauvegarder /etc/nginx/conf.d/security.conf', 'Ajouter les en-têtes HSTS et CSP', 'nginx -t puis rechargement', 'Contrôle des en-têtes en HTTPS'],
    changes: [{ target: 'web-front-0x · /etc/nginx/conf.d/security.conf', before: '(aucun en-tête de sécurité)', after: 'add_header Strict-Transport-Security "max-age=63072000" always;\nadd_header Content-Security-Policy "default-src \'self\'" always;' }],
    restart: ['nginx (rechargement sans coupure)'], downtime: 'Aucune', risk: 'modéré', rollback: 'Restauration du fichier sauvegardé et rechargement de nginx' },
  f7: { steps: ['Créer le compte de service géré svc_backup_gmsa', 'Autoriser nas-backup-01 à récupérer son mot de passe', 'Basculer la tâche de sauvegarde sur le gMSA', 'Désactiver svc_backup après 7 jours sans usage'],
    changes: [{ target: 'Tâche de sauvegarde · compte', before: 'CORP\\svc_backup (mot de passe fixe, 612 j)', after: 'CORP\\svc_backup_gmsa$ (rotation automatique 30 j)' }],
    restart: ['Service de sauvegarde'], downtime: 'Aucune (prochaine sauvegarde)', risk: 'modéré', rollback: 'Réactivation de svc_backup et retour de la tâche sur l\'ancien compte' },
  f8: { steps: ['Sauvegarder /etc/audit/rules.d', 'Déployer le profil CIS niveau 1', 'augenrules --load'],
    changes: [{ target: 'rh-app-01 · /etc/audit/rules.d/sygnx.rules', before: '3 règles', after: '41 règles (dont execve, sudoers, modules noyau)' }],
    restart: ['auditd'], downtime: 'Aucune', risk: 'faible', rollback: 'Restauration des règles sauvegardées et augenrules --load' },
  f9: { steps: ['Relever les permissions actuelles', 'chmod 600 sur les fichiers concernés'],
    changes: [{ target: 'web-front-02 · ~/.bash_history (2 comptes)', before: '-rw-r--r-- (0644)', after: '-rw------- (0600)' }],
    restart: [], downtime: 'Aucune', risk: 'faible', rollback: 'Remise des permissions relevées à l\'étape 1' },
};
