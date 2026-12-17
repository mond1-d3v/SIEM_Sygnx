// Schéma des Paramètres : onglets, groupes et champs.
// Espace réel : seuls les onglets réellement appliqués (serveur, navigateur ou comptes) sont affichés.
// Démo : tout est affiché, mais une fonctionnalité non encore développée est marquée « Prévu » (grisée, sans effet).
import type { ComponentType } from 'react';
import {
  Settings2, ShieldCheck, Users, KeyRound, Server, ShieldAlert, Archive, Bell, Radar, Bug, Swords, Wand2, FileCode2,
  Activity, Network, Lock, Scale, UserCircle,
} from 'lucide-react';
import { isDemo } from '../../security/storage';
import { org } from '../../data/mock';

export type V = string | number | boolean | string[];
export type Field = {
  k: string; label: string; desc?: string; def: V;
  type: 'toggle' | 'select' | 'seg' | 'number' | 'text' | 'textarea' | 'time' | 'days';
  opts?: string[]; unit?: string; min?: number; max?: number; step?: number;
  locked?: string; rec?: string; pro?: boolean;
  /** Fonctionnalité non encore développée : affichée grisée, sans effet. */
  planned?: boolean;
};
export type Group = { title: string; desc?: string; fields: Field[] };
export type Section = { id: string; label: string; icon: ComponentType<{ size?: number; className?: string }>; desc: string; groups: Group[]; extra?: 'general' | 'users' | 'api' | 'notifs' | 'retention' | 'profile' | 'https' | 'compliance' };

export const DAYS = ['lun.', 'mar.', 'mer.', 'jeu.', 'ven.', 'sam.', 'dim.'];
export const LOCK_POLICY = 'Imposé par la politique de sécurité';

const ALL_SECTIONS: { grp: string; items: Section[] }[] = [
  { grp: 'Plateforme', items: [
    { id: 'profile', label: 'Mon profil', icon: UserCircle, desc: 'Avatar et photo de profil', extra: 'profile', groups: [] },
    { id: 'general', label: 'Général', icon: Settings2, desc: 'Organisation, langue, fuseau horaire et affichage', extra: 'general', groups: [
      { title: 'Organisation', fields: [
        { k: 'orgName', label: "Nom de l'organisation", type: 'text', def: org.name },
        { k: 'tz', label: 'Fuseau horaire', desc: 'Utilisé pour les horodatages, les planifications et les heures de bureau', type: 'select', opts: ['Europe/Paris (UTC+1)', 'Europe/Brussels (UTC+1)', 'UTC', 'America/Montreal (UTC−5)'], def: 'Europe/Paris (UTC+1)', planned: true },
        { k: 'lang', label: 'Langue de la console', type: 'seg', opts: ['Français', 'English'], def: 'Français', planned: true },
        { k: 'dateFmt', label: 'Format de date', type: 'seg', opts: ['JJ/MM/AAAA', 'AAAA-MM-JJ'], def: 'JJ/MM/AAAA', planned: true },
      ] },
      { title: 'Affichage', fields: [
        { k: 'range', label: 'Période par défaut', desc: 'Appliquée à l’ouverture des tableaux de bord et du threat hunting', type: 'select', opts: ['15 dernières minutes', '1 heure', '24 heures', '7 jours'], def: '24 heures', planned: true },
        { k: 'refresh', label: 'Actualisation automatique', type: 'select', opts: ['Temps réel', '10 secondes', '30 secondes', '1 minute', 'Manuelle'], def: 'Temps réel', planned: true },
        { k: 'density', label: 'Densité des tableaux', type: 'seg', opts: ['Confortable', 'Compacte'], def: 'Confortable', planned: true },
        { k: 'motion', label: 'Animations de l’interface', desc: 'Jauges animées, transitions et reflets', type: 'toggle', def: true },
      ] },
    ] },
    { id: 'security', label: 'Sécurité & accès', icon: ShieldCheck, desc: 'Authentification, mots de passe, sessions et actions privilégiées', groups: [
      { title: 'Authentification', fields: [
        { k: 'mfa', label: 'MFA obligatoire pour tous les comptes', type: 'toggle', def: true, rec: 'ANSSI' },
        { k: 'mfaMethods', label: 'Méthodes acceptées', type: 'select', opts: ['TOTP et clé FIDO2 / passkey', 'TOTP uniquement', 'FIDO2 / passkey uniquement'], def: 'TOTP et clé FIDO2 / passkey', planned: true },
        { k: 'sso', label: 'Fournisseur SSO', desc: 'Les comptes sont créés et désactivés depuis l’annuaire', type: 'select', opts: ['Microsoft Entra ID (SAML)', 'Okta (OIDC)', 'Google Workspace (OIDC)', 'Désactivé'], def: 'Microsoft Entra ID (SAML)', planned: true },
        { k: 'local', label: 'Autoriser les comptes locaux', desc: 'À garder pour un compte de secours (« bris de glace »)', type: 'toggle', def: true },
      ] },
      { title: 'Mots de passe', fields: [
        { k: 'pwdMin', label: 'Longueur minimale', type: 'number', unit: 'caractères', min: 8, max: 64, def: 14 },
        { k: 'pwdRot', label: 'Renouvellement forcé', desc: 'Les recommandations NIST et ANSSI déconseillent la rotation périodique', type: 'select', opts: ['Jamais (recommandé)', '90 jours', '180 jours'], def: 'Jamais (recommandé)' },
        { k: 'hibp', label: 'Refuser les mots de passe compromis', desc: 'Vérification par k-anonymat : le mot de passe ne quitte pas le serveur', type: 'toggle', def: true, planned: true },
        { k: 'lockout', label: 'Verrouillage après échecs', type: 'number', unit: 'tentatives', min: 3, max: 20, def: 5 },
      ] },
      { title: 'Sessions', fields: [
        { k: 'idle', label: 'Expiration après inactivité', type: 'number', unit: 'min', min: 5, max: 240, def: 30 },
        { k: 'maxSess', label: 'Durée maximale d’une session', type: 'number', unit: 'h', min: 1, max: 24, def: 12 },
        { k: 'ipAllow', label: 'Adresses autorisées', desc: 'Une plage par ligne. Vide = aucune restriction', type: 'textarea', def: isDemo() ? '10.0.0.0/8\n203.0.113.10/32' : '' },
      ] },
      { title: 'Actions privilégiées', desc: 'Correctifs root, pentest, suppression de données', fields: [
        { k: 'rootMfa', label: 'MFA à chaque action root', type: 'toggle', def: true, locked: LOCK_POLICY },
        { k: 'fourEyes', label: 'Double validation (principe des 4 yeux)', desc: 'Un second administrateur approuve l’action', type: 'toggle', def: false, pro: true, planned: true },
        { k: 'reauth', label: 'Redemander le MFA après', type: 'number', unit: 'min', min: 0, max: 60, def: 10 },
      ] },
    ] },
    { id: 'users', label: 'Utilisateurs & rôles', icon: Users, desc: 'Comptes, rôles et matrice des droits', extra: 'users', groups: [] },
    { id: 'api', label: 'Clés API & webhooks', icon: KeyRound, desc: 'Accès programmatique et événements sortants', extra: 'api', groups: [
      { title: 'API REST', fields: [
        { k: 'apiOn', label: 'API activée', type: 'toggle', def: true, planned: true },
        { k: 'apiRate', label: 'Limite de débit', type: 'number', unit: 'req/min', min: 60, max: 10000, def: 600, planned: true },
        { k: 'keyTtl', label: 'Durée de vie des clés', type: 'select', opts: ['90 jours', '180 jours', '1 an', 'Sans expiration (déconseillé)'], def: '180 jours', planned: true },
        { k: 'hmac', label: 'Signer les webhooks (HMAC-SHA256)', type: 'toggle', def: true, planned: true },
      ] },
    ] },
  ] },
  { grp: 'Collecte & détection', items: [
    { id: 'agents', label: 'Agents & collecte', icon: Server, desc: 'Enrôlement, communication, mises à jour et modules des agents', groups: [
      { title: 'Enrôlement', fields: [
        { k: 'autoEnroll', label: 'Enrôlement automatique', desc: 'Les agents déployés avec le jeton rejoignent la console', type: 'toggle', def: true },
        { k: 'enrollApprove', label: 'Approbation manuelle des nouveaux agents', type: 'toggle', def: false, planned: true },
        { k: 'enrollGroup', label: 'Groupe par défaut', type: 'select', opts: ['default', 'prod', 'poste', 'dmz'], def: 'default' },
      ] },
      { title: 'Communication', fields: [
        { k: 'hb', label: 'Intervalle de heartbeat', type: 'number', unit: 's', min: 5, max: 300, def: 10 },
        { k: 'disc', label: 'Déclarer déconnecté après', type: 'number', unit: 'min', min: 1, max: 60, def: 5 },
        { k: 'metrics', label: 'Fréquence des métriques', desc: 'CPU, RAM, GPU, disque, réseau', type: 'seg', opts: ['1 s', '5 s', '15 s', '60 s'], def: '1 s' },
        { k: 'zstd', label: 'Compression du flux', type: 'toggle', def: true, planned: true },
      ] },
      { title: 'Mises à jour', fields: [
        { k: 'upd', label: 'Mise à jour des agents', type: 'seg', opts: ['Automatique', 'Fenêtre de maintenance', 'Manuelle'], def: 'Fenêtre de maintenance', planned: true },
        { k: 'chan', label: 'Canal', type: 'seg', opts: ['Stable', 'Bêta'], def: 'Stable', planned: true },
      ] },
      { title: 'Modules', fields: [
        { k: 'fim', label: 'Intégrité des fichiers (FIM)', type: 'toggle', def: true, planned: true },
        { k: 'fimPaths', label: 'Chemins surveillés', type: 'textarea', def: '/etc\n/usr/bin\nC:\\Windows\\System32', planned: true },
        { k: 'inv', label: 'Inventaire logiciel et matériel', type: 'select', opts: ['Toutes les heures', 'Toutes les 6 h', 'Toutes les 12 h', 'Tous les jours'], def: 'Toutes les 6 h' },
        { k: 'yara', label: 'Détection de malware (règles YARA)', type: 'toggle', def: true, planned: true },
        { k: 'rootcheck', label: 'Détection de rootkits', type: 'toggle', def: true, planned: true },
      ] },
    ] },
    { id: 'rules', label: 'Règles & alertes', icon: ShieldAlert, desc: 'Seuils, corrélation, jeux de règles et réponse active', groups: [
      { title: 'Seuils', fields: [
        { k: 'alertLvl', label: 'Niveau minimal enregistré comme alerte', desc: 'Échelle des règles de 0 à 15', type: 'number', min: 0, max: 15, def: 3 },
        { k: 'notifyLvl', label: 'Niveau minimal notifié', type: 'number', min: 0, max: 15, def: 10 },
        { k: 'critLvl', label: 'Niveau considéré comme critique', type: 'number', min: 10, max: 15, def: 15 },
      ] },
      { title: 'Corrélation', fields: [
        { k: 'dedup', label: 'Fenêtre de déduplication', desc: 'Les alertes identiques sont regroupées', type: 'number', unit: 's', min: 0, max: 3600, def: 120 },
        { k: 'mitre', label: 'Associer les techniques MITRE ATT&CK', type: 'toggle', def: true },
        { k: 'geo', label: 'Enrichissement GeoIP et réputation des IP', type: 'toggle', def: true, planned: true },
      ] },
      { title: 'Jeux de règles', fields: [
        { k: 'rsCore', label: 'Règles Sygnx (cœur)', type: 'toggle', def: true, locked: 'Toujours actives' },
        { k: 'rsEt', label: 'Emerging Threats Open (Suricata)', type: 'toggle', def: true, planned: true },
        { k: 'rsSigma', label: 'Règles Sigma communautaires', type: 'toggle', def: true, planned: true },
        { k: 'rsEtPro', label: 'ET Pro (Proofpoint)', type: 'toggle', def: false, pro: true, planned: true },
      ] },
      { title: 'Réponse active', fields: [
        { k: 'ar', label: 'Réponse active', desc: 'Blocage automatique des IP à l’origine d’attaques', type: 'toggle', def: true, planned: true },
        { k: 'arWhere', label: 'Point de blocage', type: 'select', opts: ['CrowdSec (bouncers)', 'pfSense', 'Pare-feu local de l’agent'], def: 'CrowdSec (bouncers)', planned: true },
        { k: 'arTtl', label: 'Durée du blocage', type: 'number', unit: 'min', min: 1, max: 10080, def: 240, planned: true },
      ] },
    ] },
    { id: 'retention', label: 'Rétention & indices', icon: Archive, desc: 'Durée de conservation, stockage, archivage et intégrité', extra: 'retention', groups: [
      { title: 'Stockage', fields: [
        { k: 'rotate', label: 'Rotation des indices', type: 'seg', opts: ['Quotidienne', 'Hebdomadaire'], def: 'Quotidienne', planned: true },
        { k: 'replicas', label: 'Répliques', type: 'number', min: 0, max: 3, def: 1, planned: true },
        { k: 'codec', label: 'Compression', type: 'select', opts: ['zstd (recommandé)', 'LZ4 (plus rapide)', 'Aucune'], def: 'zstd (recommandé)', planned: true },
        { k: 'cold', label: 'Archivage froid', type: 'select', opts: ['S3 compatible (OVHcloud, Scaleway)', 'Azure Blob Storage', 'NAS local (TrueNAS)', 'Désactivé'], def: 'S3 compatible (OVHcloud, Scaleway)', planned: true },
      ] },
      { title: 'Conformité', fields: [
        { k: 'pseudo', label: 'Pseudonymiser les données personnelles après', type: 'number', unit: 'jours', min: 7, max: 365, def: 90, rec: 'RGPD', planned: true },
        { k: 'sign', label: 'Signer les journaux (valeur probante)', type: 'toggle', def: true, planned: true },
        { k: 'hold', label: 'Gel légal (aucune suppression)', desc: 'À activer pendant une enquête ou un litige', type: 'toggle', def: false },
      ] },
    ] },
    { id: 'notifs', label: 'Notifications', icon: Bell, desc: 'Canaux d’alerte (e-mail, Teams, Slack…) et modèles de messages', extra: 'notifs', groups: [] },
    { id: 'https', label: 'Domaine & HTTPS', icon: Lock, desc: 'Adresse publique de la console et certificat pour la production', extra: 'https', groups: [] },
    { id: 'compliance', label: 'Conformité & documents', icon: Scale, desc: 'Référentiels suivis et identité de l’organisation sur les documents', extra: 'compliance', groups: [] },
  ] },
  { grp: 'Modules', items: [
    { id: 'scans', label: 'Scans', icon: Radar, desc: 'Créneaux, ressources et outils des scans de sécurité', groups: [
      { title: 'Créneaux', fields: [
        { k: 'scWin', label: 'Exécution des scans lourds', type: 'seg', opts: ['Hors heures de bureau', 'Toujours'], def: 'Hors heures de bureau' },
        { k: 'scDays', label: 'Jours ouvrés', type: 'days', def: ['lun.', 'mar.', 'mer.', 'jeu.', 'ven.'] },
        { k: 'scFrom', label: 'Début des heures de bureau', type: 'time', def: '08:00' },
        { k: 'scTo', label: 'Fin des heures de bureau', type: 'time', def: '19:00' },
      ] },
      { title: 'Ressources', fields: [
        { k: 'scConc', label: 'Scans simultanés', type: 'number', min: 1, max: 10, def: 3 },
        { k: 'scHosts', label: 'Hôtes en parallèle', type: 'number', min: 1, max: 256, def: 32 },
        { k: 'scBw', label: 'Bande passante maximale', type: 'number', unit: 'Mb/s', min: 10, max: 10000, def: 200 },
        { k: 'scTiming', label: 'Agressivité Nmap', type: 'select', opts: ['T2 — discret', 'T3 — normal', 'T4 — rapide'], def: 'T3 — normal' },
      ] },
      { title: 'Outils', fields: [
        { k: 'scTool', label: 'Scanner par défaut', type: 'select', opts: ['OpenVAS / Greenbone', 'Nmap + scripts NSE', 'Nuclei'], def: 'OpenVAS / Greenbone', planned: true },
        { k: 'scAuth', label: 'Scans authentifiés', desc: 'Utilise les identifiants du coffre (Vault)', type: 'toggle', def: true, planned: true },
        { k: 'scExcl', label: 'Exclusions', desc: 'Une IP ou plage par ligne', type: 'textarea', def: isDemo() ? '10.0.0.1\n10.0.100.0/24' : '' },
      ] },
    ] },
    { id: 'vulns', label: 'Vulnérabilités', icon: Bug, desc: 'Sources, priorisation et délais de correction', groups: [
      { title: 'Sources', fields: [
        { k: 'nvd', label: 'NVD (NIST)', type: 'toggle', def: true },
        { k: 'kev', label: 'CISA KEV (vulnérabilités exploitées)', type: 'toggle', def: true },
        { k: 'epss', label: 'EPSS (FIRST)', type: 'toggle', def: true },
        { k: 'certfr', label: 'Avis du CERT-FR', type: 'toggle', def: true, planned: true },
        { k: 'feed', label: 'Mise à jour des flux', type: 'seg', opts: ['1 h', '6 h', '24 h'], def: '6 h' },
      ] },
      { title: 'Priorisation', fields: [
        { k: 'cvssMin', label: 'CVSS minimal affiché', type: 'number', min: 0, max: 10, step: 0.1, def: 4 },
        { k: 'epssMin', label: 'EPSS considéré comme élevé', type: 'number', unit: '%', min: 1, max: 100, def: 10 },
        { k: 'kevFirst', label: 'Placer les CVE exploitées (KEV) en tête', type: 'toggle', def: true },
      ] },
      { title: 'Délais de correction (SLA)', fields: [
        { k: 'slaC', label: 'Critique', type: 'number', unit: 'jours', min: 1, max: 30, def: 3 },
        { k: 'slaH', label: 'Élevée', type: 'number', unit: 'jours', min: 1, max: 90, def: 14 },
        { k: 'slaM', label: 'Moyenne', type: 'number', unit: 'jours', min: 1, max: 180, def: 45 },
        { k: 'jira', label: 'Créer un ticket Jira automatiquement', type: 'toggle', def: false, planned: true },
      ] },
    ] },
    { id: 'pentest', label: 'Pentest', icon: Swords, desc: 'Sécurité, créneaux autorisés et limites des campagnes', groups: [
      { title: 'Sécurité', fields: [
        { k: 'ptMfa', label: 'MFA obligatoire avant tout lancement', type: 'toggle', def: true, locked: LOCK_POLICY },
        { k: 'ptLegal', label: 'Lettre d’autorisation exigée', type: 'toggle', def: true, locked: 'Obligation légale (art. 323-1 du Code pénal)' },
        { k: 'ptFour', label: 'Validation par un second administrateur', type: 'toggle', def: true, pro: true, planned: true },
        { k: 'ptKill', label: 'Arrêt d’urgence (kill switch)', type: 'toggle', def: true, locked: 'Toujours disponible' },
      ] },
      { title: 'Créneaux autorisés', desc: 'Un pentest consomme beaucoup de ressources sur le réseau et les cibles', fields: [
        { k: 'ptWin', label: 'Lancement autorisé', type: 'seg', opts: ['Nuits & week-ends', 'Hors heures de bureau', 'Sans restriction'], def: 'Hors heures de bureau' },
        { k: 'ptWarn', label: 'Avertir de la charge avant lancement', type: 'toggle', def: true },
        { k: 'ptNight', label: 'Créneau de nuit proposé', type: 'time', def: '22:00' },
        { k: 'ptWe', label: 'Créneau de week-end proposé', type: 'time', def: '02:00' },
      ] },
      { title: 'Limites', fields: [
        { k: 'ptRate', label: 'Débit maximal', type: 'number', unit: 'req/s', min: 10, max: 5000, def: 400 },
        { k: 'ptThreads', label: 'Threads', type: 'number', min: 1, max: 64, def: 16 },
        { k: 'ptMax', label: 'Durée maximale', type: 'number', unit: 'h', min: 1, max: 72, def: 8 },
        { k: 'ptBrute', label: 'Force brute contrôlée', desc: 'Limitée à 3 essais par compte pour éviter les verrouillages', type: 'toggle', def: true, planned: true },
        { k: 'ptExploit', label: 'Niveau d’exploitation', type: 'seg', opts: ['Preuve de concept', 'Exploitation complète'], def: 'Preuve de concept', planned: true },
        { k: 'ptExcl', label: 'Cibles exclues', type: 'textarea', def: isDemo() ? '10.0.40.5   # dc-ad-01, contrôleur de domaine\n10.0.30.10  # db-pg-primary' : '' },
      ] },
    ] },
    { id: 'fixes', label: 'Correctifs', icon: Wand2, desc: 'Exécution des correctifs en un clic', groups: [
      { title: 'Exécution', fields: [
        { k: 'fxMode', label: 'Mode', type: 'seg', opts: ['Immédiat', 'Approbation requise'], def: 'Immédiat' },
        { k: 'fxDry', label: 'Simulation (dry-run) avant exécution', type: 'toggle', def: true },
        { k: 'fxSnap', label: 'Snapshot de la VM avant correctif', desc: 'Via les connecteurs Proxmox et vSphere', type: 'toggle', def: true, planned: true },
        { k: 'fxRollback', label: 'Retour arrière automatique si échec', type: 'toggle', def: true },
        { k: 'fxRootMfa', label: 'MFA pour les correctifs root', type: 'toggle', def: true, locked: LOCK_POLICY },
      ] },
    ] },
    { id: 'hardening', label: 'Hardening & IaC', icon: FileCode2, desc: 'Moteurs d’analyse, référentiels et intégration CI', groups: [
      { title: 'Moteurs', fields: [
        { k: 'hTrivy', label: 'Trivy', type: 'toggle', def: true }, { k: 'hHadolint', label: 'Hadolint', type: 'toggle', def: true, planned: true },
        { k: 'hKube', label: 'Kubescape', type: 'toggle', def: true, planned: true }, { k: 'hCheckov', label: 'Checkov', type: 'toggle', def: true, planned: true },
        { k: 'hGrype', label: 'Grype + Syft', type: 'toggle', def: false, planned: true },
      ] },
      { title: 'Intégration', fields: [
        { k: 'hBench', label: 'Référentiel', type: 'select', opts: ['CIS Docker 1.6', 'CIS Kubernetes 1.9', 'ANSSI BP-028'], def: 'CIS Docker 1.6' },
        { k: 'hBlock', label: 'Bloquer la CI à partir de', type: 'seg', opts: ['Critique', 'Élevée', 'Jamais'], def: 'Critique' },
        { k: 'hMr', label: 'Ouvrir une merge request avec le correctif', type: 'toggle', def: true, planned: true },
        { k: 'hBranch', label: 'Branche analysée', type: 'text', def: 'main' },
      ] },
    ] },
    { id: 'apis', label: 'Santé des API', icon: Activity, desc: 'Sondes, seuils et contrôles de sécurité', groups: [
      { title: 'Sondes', fields: [
        { k: 'aInt', label: 'Intervalle', type: 'seg', opts: ['30 s', '1 min', '5 min'], def: '1 min' },
        { k: 'aTo', label: 'Délai d’expiration', type: 'number', unit: 'ms', min: 500, max: 30000, step: 500, def: 5000 },
        { k: 'aP95', label: 'Alerte si latence p95 au-dessus de', type: 'number', unit: 'ms', min: 50, max: 10000, def: 800 },
        { k: 'aSlo', label: 'Objectif de disponibilité', type: 'number', unit: '%', min: 90, max: 100, step: 0.01, def: 99.9 },
      ] },
      { title: 'Sécurité', fields: [
        { k: 'aTls', label: 'Alerte avant expiration TLS', type: 'number', unit: 'jours', min: 1, max: 90, def: 21 },
        { k: 'aOwasp', label: 'Contrôles OWASP API Top 10', type: 'toggle', def: true },
      ] },
    ] },
    { id: 'topology', label: 'Cartographie', icon: Network, desc: 'Découverte de l’infrastructure', groups: [
      { title: 'Découverte', fields: [
        { k: 'tInt', label: 'Fréquence', type: 'seg', opts: ['15 min', '1 h', '6 h'], def: '1 h' },
        { k: 'tPassive', label: 'Découverte passive uniquement', desc: 'ARP, LLDP et connecteurs, sans scan actif', type: 'toggle', def: false, planned: true },
        { k: 'tConn', label: 'Utiliser les connecteurs (Proxmox, vSphere, pfSense)', type: 'toggle', def: true, planned: true },
      ] },
    ] },
  ] },
];
const ALL_FLAT = ALL_SECTIONS.flatMap(g => g.items);
export const FIELDS = ALL_FLAT.flatMap(s => s.groups.flatMap(g => g.fields.map(f => ({ ...f, sec: s.id }))));


/** Onglets réellement appliqués dans l'espace réel. */
const REAL_IDS = new Set(['profile', 'general', 'users', 'notifs', 'https', 'compliance', 'rules', 'retention', 'scans', 'pentest']);
export const SECTIONS = isDemo() ? ALL_SECTIONS : ALL_SECTIONS.map(g => ({ ...g, items: g.items.filter(i => REAL_IDS.has(i.id)) })).filter(g => g.items.length);
export const ALL = SECTIONS.flatMap(g => g.items);

/** Feuille de route : fonctionnalités annoncées comme prévues, jamais présentées comme disponibles. */
export const ROADMAP: { t: string; d: string }[] = [
  { t: 'Authentification unique (SSO)', d: 'OpenID Connect avec Microsoft Entra ID en priorité, puis SAML.' },
  { t: 'Règles Sigma', d: 'Chargement des règles communautaires SigmaHQ, compilées vers le moteur Sygnx.' },
  { t: 'Enrichissement GeoIP et réputation des IP', d: 'Pays et réputation des adresses, à partir de bases téléchargées (aucune donnée envoyée).' },
  { t: 'Réponse active encadrée', d: "Blocage d'IP via un bouncer CrowdSec, depuis une liste blanche d'actions, avec validation humaine et trace." },
  { t: 'Archivage froid', d: 'Export compressé des événements anciens vers un stockage S3 compatible.' },
  { t: 'Pseudonymisation RGPD et scellement des journaux', d: 'Masquage des données personnelles après un délai, horodatage qualifié des journaux.' },
  { t: 'Clés API et webhooks sortants', d: 'Accès programmatique documenté (OpenAPI).' },
  { t: 'Interface en anglais', d: "La console reste en français d'abord." },
];
