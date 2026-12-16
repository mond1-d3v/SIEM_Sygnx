// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { currentUser } from '../data/remote';
import { Delegation } from '../components/Delegation';
import { PAGE_HELP } from '../data/help';
import { useEffect, useMemo, useState, type ComponentType, type ReactNode } from 'react';
import {
  Settings2, ShieldCheck, Users, KeyRound, CreditCard, Server, ShieldAlert, Archive, Bell, Radar, Bug, Swords, Wand2, FileCode2,
  Activity, Network, Search, Lock, RotateCcw, Scale, Check, Sun, Moon, Database, Sparkles, Copy, Plus, X, Info, UserCircle, Monitor,
} from 'lucide-react';
import { Card, Toggle, Segmented, Help } from '../components/ui';
import { toast } from '../components/toast';
import { record, diff } from '../activity/journal';
import { ProfileSettings, PhotoSyncCard } from '../components/ProfileSettings';
import { UserAvatar } from '../components/Avatar';
import { readRaw, remove, readJson, writeJson, isPlainObject, isStringArray, isDemo } from '../security/storage';
import { retentionOptions, users, org } from '../data/mock';
import { plans } from '../data/pricing';
import { getThemePref, setTheme, THEME_LABEL, type ThemePref } from '../theme';
import { ThemePreview } from '../components/ThemePreview';
import { HttpsSettings } from '../components/settings/HttpsSettings';
import { NotifySettings } from '../components/settings/NotifySettings';
import { ComplianceSettings } from '../components/settings/ComplianceSettings';
import { PlatformSection } from '../components/settings/PlatformSettings';

/** Espace réel : ces onglets sont servis par le serveur (réglages réellement appliqués). */
const SERVER_SECS = ['rules', 'retention', 'scans', 'pentest'] as const;
const serverSec = (id: string): id is typeof SERVER_SECS[number] => !isDemo() && (SERVER_SECS as readonly string[]).includes(id);

/* ------------------------------------------------------------------ Schéma */
type V = string | number | boolean | string[];
type Field = {
  k: string; label: string; desc?: string; def: V;
  type: 'toggle' | 'select' | 'seg' | 'number' | 'text' | 'textarea' | 'time' | 'days';
  opts?: string[]; unit?: string; min?: number; max?: number; step?: number;
  locked?: string; rec?: string; pro?: boolean;
};
type Group = { title: string; desc?: string; fields: Field[] };
type Section = { id: string; label: string; icon: ComponentType<{ size?: number; className?: string }>; desc: string; groups: Group[]; extra?: 'general' | 'users' | 'api' | 'billing' | 'notifs' | 'retention' | 'profile' | 'https' | 'compliance' };

const DAYS = ['lun.', 'mar.', 'mer.', 'jeu.', 'ven.', 'sam.', 'dim.'];
const LOCK_POLICY = 'Imposé par la politique de sécurité';

const SECTIONS: { grp: string; items: Section[] }[] = [
  { grp: 'Plateforme', items: [
    { id: 'profile', label: 'Mon profil', icon: UserCircle, desc: 'Avatar et photo de profil', extra: 'profile', groups: [] },
    { id: 'general', label: 'Général', icon: Settings2, desc: 'Organisation, langue, fuseau horaire et affichage', extra: 'general', groups: [
      { title: 'Organisation', fields: [
        { k: 'orgName', label: "Nom de l'organisation", type: 'text', def: org.name },
        { k: 'tz', label: 'Fuseau horaire', desc: 'Utilisé pour les horodatages, les planifications et les heures de bureau', type: 'select', opts: ['Europe/Paris (UTC+1)', 'Europe/Brussels (UTC+1)', 'UTC', 'America/Montreal (UTC−5)'], def: 'Europe/Paris (UTC+1)' },
        { k: 'lang', label: 'Langue de la console', type: 'seg', opts: ['Français', 'English'], def: 'Français' },
        { k: 'dateFmt', label: 'Format de date', type: 'seg', opts: ['JJ/MM/AAAA', 'AAAA-MM-JJ'], def: 'JJ/MM/AAAA' },
      ] },
      { title: 'Affichage', fields: [
        { k: 'range', label: 'Période par défaut', desc: 'Appliquée à l’ouverture des tableaux de bord et du threat hunting', type: 'select', opts: ['15 dernières minutes', '1 heure', '24 heures', '7 jours'], def: '24 heures' },
        { k: 'refresh', label: 'Actualisation automatique', type: 'select', opts: ['Temps réel', '10 secondes', '30 secondes', '1 minute', 'Manuelle'], def: 'Temps réel' },
        { k: 'density', label: 'Densité des tableaux', type: 'seg', opts: ['Confortable', 'Compacte'], def: 'Confortable' },
        { k: 'motion', label: 'Animations de l’interface', desc: 'Jauges animées, transitions et reflets', type: 'toggle', def: true },
      ] },
    ] },
    { id: 'security', label: 'Sécurité & accès', icon: ShieldCheck, desc: 'Authentification, mots de passe, sessions et actions privilégiées', groups: [
      { title: 'Authentification', fields: [
        { k: 'mfa', label: 'MFA obligatoire pour tous les comptes', type: 'toggle', def: true, rec: 'ANSSI' },
        { k: 'mfaMethods', label: 'Méthodes acceptées', type: 'select', opts: ['TOTP et clé FIDO2 / passkey', 'TOTP uniquement', 'FIDO2 / passkey uniquement'], def: 'TOTP et clé FIDO2 / passkey' },
        { k: 'sso', label: 'Fournisseur SSO', desc: 'Les comptes sont créés et désactivés depuis l’annuaire', type: 'select', opts: ['Microsoft Entra ID (SAML)', 'Okta (OIDC)', 'Google Workspace (OIDC)', 'Désactivé'], def: 'Microsoft Entra ID (SAML)' },
        { k: 'local', label: 'Autoriser les comptes locaux', desc: 'À garder pour un compte de secours (« bris de glace »)', type: 'toggle', def: true },
      ] },
      { title: 'Mots de passe', fields: [
        { k: 'pwdMin', label: 'Longueur minimale', type: 'number', unit: 'caractères', min: 8, max: 64, def: 14 },
        { k: 'pwdRot', label: 'Renouvellement forcé', desc: 'Les recommandations NIST et ANSSI déconseillent la rotation périodique', type: 'select', opts: ['Jamais (recommandé)', '90 jours', '180 jours'], def: 'Jamais (recommandé)' },
        { k: 'hibp', label: 'Refuser les mots de passe compromis', desc: 'Vérification par k-anonymat : le mot de passe ne quitte pas le serveur', type: 'toggle', def: true },
        { k: 'lockout', label: 'Verrouillage après échecs', type: 'number', unit: 'tentatives', min: 3, max: 20, def: 5 },
      ] },
      { title: 'Sessions', fields: [
        { k: 'idle', label: 'Expiration après inactivité', type: 'number', unit: 'min', min: 5, max: 240, def: 30 },
        { k: 'maxSess', label: 'Durée maximale d’une session', type: 'number', unit: 'h', min: 1, max: 24, def: 12 },
        { k: 'ipAllow', label: 'Adresses autorisées', desc: 'Une plage par ligne. Vide = aucune restriction', type: 'textarea', def: isDemo() ? '10.0.0.0/8\n203.0.113.10/32' : '' },
      ] },
      { title: 'Actions privilégiées', desc: 'Correctifs root, pentest, suppression de données', fields: [
        { k: 'rootMfa', label: 'MFA à chaque action root', type: 'toggle', def: true, locked: LOCK_POLICY },
        { k: 'fourEyes', label: 'Double validation (principe des 4 yeux)', desc: 'Un second administrateur approuve l’action', type: 'toggle', def: false, pro: true },
        { k: 'reauth', label: 'Redemander le MFA après', type: 'number', unit: 'min', min: 0, max: 60, def: 10 },
      ] },
    ] },
    { id: 'users', label: 'Utilisateurs & rôles', icon: Users, desc: 'Comptes, rôles et matrice des droits', extra: 'users', groups: [] },
    { id: 'api', label: 'Clés API & webhooks', icon: KeyRound, desc: 'Accès programmatique et événements sortants', extra: 'api', groups: [
      { title: 'API REST', fields: [
        { k: 'apiOn', label: 'API activée', type: 'toggle', def: true },
        { k: 'apiRate', label: 'Limite de débit', type: 'number', unit: 'req/min', min: 60, max: 10000, def: 600 },
        { k: 'keyTtl', label: 'Durée de vie des clés', type: 'select', opts: ['90 jours', '180 jours', '1 an', 'Sans expiration (déconseillé)'], def: '180 jours' },
        { k: 'hmac', label: 'Signer les webhooks (HMAC-SHA256)', type: 'toggle', def: true },
      ] },
    ] },
    { id: 'billing', label: 'Abonnement', icon: CreditCard, desc: 'Offre, modules et facturation', extra: 'billing', groups: [] },
  ] },
  { grp: 'Collecte & détection', items: [
    { id: 'agents', label: 'Agents & collecte', icon: Server, desc: 'Enrôlement, communication, mises à jour et modules des agents', groups: [
      { title: 'Enrôlement', fields: [
        { k: 'autoEnroll', label: 'Enrôlement automatique', desc: 'Les agents déployés avec le jeton rejoignent la console', type: 'toggle', def: true },
        { k: 'enrollApprove', label: 'Approbation manuelle des nouveaux agents', type: 'toggle', def: false },
        { k: 'enrollGroup', label: 'Groupe par défaut', type: 'select', opts: ['default', 'prod', 'poste', 'dmz'], def: 'default' },
      ] },
      { title: 'Communication', fields: [
        { k: 'hb', label: 'Intervalle de heartbeat', type: 'number', unit: 's', min: 5, max: 300, def: 10 },
        { k: 'disc', label: 'Déclarer déconnecté après', type: 'number', unit: 'min', min: 1, max: 60, def: 5 },
        { k: 'metrics', label: 'Fréquence des métriques', desc: 'CPU, RAM, GPU, disque, réseau', type: 'seg', opts: ['1 s', '5 s', '15 s', '60 s'], def: '1 s' },
        { k: 'zstd', label: 'Compression du flux', type: 'toggle', def: true },
      ] },
      { title: 'Mises à jour', fields: [
        { k: 'upd', label: 'Mise à jour des agents', type: 'seg', opts: ['Automatique', 'Fenêtre de maintenance', 'Manuelle'], def: 'Fenêtre de maintenance' },
        { k: 'chan', label: 'Canal', type: 'seg', opts: ['Stable', 'Bêta'], def: 'Stable' },
      ] },
      { title: 'Modules', fields: [
        { k: 'fim', label: 'Intégrité des fichiers (FIM)', type: 'toggle', def: true },
        { k: 'fimPaths', label: 'Chemins surveillés', type: 'textarea', def: '/etc\n/usr/bin\nC:\\Windows\\System32' },
        { k: 'inv', label: 'Inventaire logiciel et matériel', type: 'select', opts: ['Toutes les heures', 'Toutes les 6 h', 'Toutes les 12 h', 'Tous les jours'], def: 'Toutes les 6 h' },
        { k: 'yara', label: 'Détection de malware (règles YARA)', type: 'toggle', def: true },
        { k: 'rootcheck', label: 'Détection de rootkits', type: 'toggle', def: true },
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
        { k: 'geo', label: 'Enrichissement GeoIP et réputation des IP', type: 'toggle', def: true },
      ] },
      { title: 'Jeux de règles', fields: [
        { k: 'rsCore', label: 'Règles Sygnx (cœur)', type: 'toggle', def: true, locked: 'Toujours actives' },
        { k: 'rsEt', label: 'Emerging Threats Open (Suricata)', type: 'toggle', def: true },
        { k: 'rsSigma', label: 'Règles Sigma communautaires', type: 'toggle', def: true },
        { k: 'rsEtPro', label: 'ET Pro (Proofpoint)', type: 'toggle', def: false, pro: true },
      ] },
      { title: 'Réponse active', fields: [
        { k: 'ar', label: 'Réponse active', desc: 'Blocage automatique des IP à l’origine d’attaques', type: 'toggle', def: true },
        { k: 'arWhere', label: 'Point de blocage', type: 'select', opts: ['CrowdSec (bouncers)', 'pfSense', 'Pare-feu local de l’agent'], def: 'CrowdSec (bouncers)' },
        { k: 'arTtl', label: 'Durée du blocage', type: 'number', unit: 'min', min: 1, max: 10080, def: 240 },
      ] },
    ] },
    { id: 'retention', label: 'Rétention & indices', icon: Archive, desc: 'Durée de conservation, stockage, archivage et intégrité', extra: 'retention', groups: [
      { title: 'Stockage', fields: [
        { k: 'rotate', label: 'Rotation des indices', type: 'seg', opts: ['Quotidienne', 'Hebdomadaire'], def: 'Quotidienne' },
        { k: 'replicas', label: 'Répliques', type: 'number', min: 0, max: 3, def: 1 },
        { k: 'codec', label: 'Compression', type: 'select', opts: ['zstd (recommandé)', 'LZ4 (plus rapide)', 'Aucune'], def: 'zstd (recommandé)' },
        { k: 'cold', label: 'Archivage froid', type: 'select', opts: ['S3 compatible (OVHcloud, Scaleway)', 'Azure Blob Storage', 'NAS local (TrueNAS)', 'Désactivé'], def: 'S3 compatible (OVHcloud, Scaleway)' },
      ] },
      { title: 'Conformité', fields: [
        { k: 'pseudo', label: 'Pseudonymiser les données personnelles après', type: 'number', unit: 'jours', min: 7, max: 365, def: 90, rec: 'RGPD' },
        { k: 'sign', label: 'Signer les journaux (valeur probante)', type: 'toggle', def: true },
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
        { k: 'scTool', label: 'Scanner par défaut', type: 'select', opts: ['OpenVAS / Greenbone', 'Nmap + scripts NSE', 'Nuclei'], def: 'OpenVAS / Greenbone' },
        { k: 'scAuth', label: 'Scans authentifiés', desc: 'Utilise les identifiants du coffre (Vault)', type: 'toggle', def: true },
        { k: 'scExcl', label: 'Exclusions', desc: 'Une IP ou plage par ligne', type: 'textarea', def: isDemo() ? '10.0.0.1\n10.0.100.0/24' : '' },
      ] },
    ] },
    { id: 'vulns', label: 'Vulnérabilités', icon: Bug, desc: 'Sources, priorisation et délais de correction', groups: [
      { title: 'Sources', fields: [
        { k: 'nvd', label: 'NVD (NIST)', type: 'toggle', def: true },
        { k: 'kev', label: 'CISA KEV (vulnérabilités exploitées)', type: 'toggle', def: true },
        { k: 'epss', label: 'EPSS (FIRST)', type: 'toggle', def: true },
        { k: 'certfr', label: 'Avis du CERT-FR', type: 'toggle', def: true },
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
        { k: 'jira', label: 'Créer un ticket Jira automatiquement', type: 'toggle', def: false },
      ] },
    ] },
    { id: 'pentest', label: 'Pentest', icon: Swords, desc: 'Sécurité, créneaux autorisés et limites des campagnes', groups: [
      { title: 'Sécurité', fields: [
        { k: 'ptMfa', label: 'MFA obligatoire avant tout lancement', type: 'toggle', def: true, locked: LOCK_POLICY },
        { k: 'ptLegal', label: 'Lettre d’autorisation exigée', type: 'toggle', def: true, locked: 'Obligation légale (art. 323-1 du Code pénal)' },
        { k: 'ptFour', label: 'Validation par un second administrateur', type: 'toggle', def: true, pro: true },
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
        { k: 'ptBrute', label: 'Force brute contrôlée', desc: 'Limitée à 3 essais par compte pour éviter les verrouillages', type: 'toggle', def: true },
        { k: 'ptExploit', label: 'Niveau d’exploitation', type: 'seg', opts: ['Preuve de concept', 'Exploitation complète'], def: 'Preuve de concept' },
        { k: 'ptExcl', label: 'Cibles exclues', type: 'textarea', def: isDemo() ? '10.0.40.5   # dc-ad-01, contrôleur de domaine\n10.0.30.10  # db-pg-primary' : '' },
      ] },
    ] },
    { id: 'fixes', label: 'Correctifs', icon: Wand2, desc: 'Exécution des correctifs en un clic', groups: [
      { title: 'Exécution', fields: [
        { k: 'fxMode', label: 'Mode', type: 'seg', opts: ['Immédiat', 'Approbation requise'], def: 'Immédiat' },
        { k: 'fxDry', label: 'Simulation (dry-run) avant exécution', type: 'toggle', def: true },
        { k: 'fxSnap', label: 'Snapshot de la VM avant correctif', desc: 'Via les connecteurs Proxmox et vSphere', type: 'toggle', def: true },
        { k: 'fxRollback', label: 'Retour arrière automatique si échec', type: 'toggle', def: true },
        { k: 'fxRootMfa', label: 'MFA pour les correctifs root', type: 'toggle', def: true, locked: LOCK_POLICY },
      ] },
    ] },
    { id: 'hardening', label: 'Hardening & IaC', icon: FileCode2, desc: 'Moteurs d’analyse, référentiels et intégration CI', groups: [
      { title: 'Moteurs', fields: [
        { k: 'hTrivy', label: 'Trivy', type: 'toggle', def: true }, { k: 'hHadolint', label: 'Hadolint', type: 'toggle', def: true },
        { k: 'hKube', label: 'Kubescape', type: 'toggle', def: true }, { k: 'hCheckov', label: 'Checkov', type: 'toggle', def: true },
        { k: 'hGrype', label: 'Grype + Syft', type: 'toggle', def: false },
      ] },
      { title: 'Intégration', fields: [
        { k: 'hBench', label: 'Référentiel', type: 'select', opts: ['CIS Docker 1.6', 'CIS Kubernetes 1.9', 'ANSSI BP-028'], def: 'CIS Docker 1.6' },
        { k: 'hBlock', label: 'Bloquer la CI à partir de', type: 'seg', opts: ['Critique', 'Élevée', 'Jamais'], def: 'Critique' },
        { k: 'hMr', label: 'Ouvrir une merge request avec le correctif', type: 'toggle', def: true },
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
        { k: 'tPassive', label: 'Découverte passive uniquement', desc: 'ARP, LLDP et connecteurs, sans scan actif', type: 'toggle', def: false },
        { k: 'tConn', label: 'Utiliser les connecteurs (Proxmox, vSphere, pfSense)', type: 'toggle', def: true },
      ] },
    ] },
  ] },
];
const ALL = SECTIONS.flatMap(g => g.items);
const FIELDS = ALL.flatMap(s => s.groups.flatMap(g => g.fields.map(f => ({ ...f, sec: s.id }))));

const RET_KINDS = [['security', 'Journaux de sécurité', 'IDS, EDR, authentifications'], ['system', 'Journaux système', 'syslog, services, applications'], ['debug', 'Debug & métriques brutes', 'Données à forte volumétrie'], ['audit', 'Traçabilité de la plateforme', 'Connexions et actions des utilisateurs Sygnx']] as const;
const ROLES = ['Administrateur', 'Analyste', 'Utilisateur', 'Lecture seule'];
const PERMS: [string, boolean[]][] = [['Voir les tableaux de bord et les alertes', [true, true, true, true]], ['Threat hunting et export', [true, true, false, false]], ['Créer et lancer des scans', [true, true, false, false]], ['Correctifs en tant qu’utilisateur', [true, true, true, false]], ['Correctifs root (avec MFA)', [true, false, false, false]], ['Lancer un pentest (avec MFA)', [true, false, false, false]], ['Gérer les connecteurs et le catalogue', [true, false, false, false]], ['Voir la traçabilité de tous les comptes', [true, false, false, false]]];

function defaults(): Record<string, V> {
  const d: Record<string, V> = Object.fromEntries(FIELDS.map(f => [f.k, f.def]));
  RET_KINDS.forEach(([k], i) => { d['ret.' + k] = ['1y', '90d', '7d', '3y'][i]; });
  users.forEach(u => { d['role.' + u.login] = u.role === 'admin' ? 'Administrateur' : u.role === 'sudoer' ? 'Analyste' : 'Utilisateur'; });
  return d;
}
/** Réglages enregistrés : on ne garde que les clés connues, du même type que leur valeur par défaut, et les nombres dans leurs bornes. */
function loadSettings(): Record<string, V> {
  const d = defaults(); const raw = readJson('vigilo-settings', isPlainObject, {});
  for (const [k, v] of Object.entries(raw)) {
    if (!Object.hasOwn(d, k)) continue;
    const def = d[k]; const f = FIELDS.find(x => x.k === k);
    if (Array.isArray(def)) { if (isStringArray(v)) d[k] = v; continue; }
    if (typeof v !== typeof def) continue;
    if (typeof v === 'number') { if (Number.isFinite(v)) d[k] = Math.min(f?.max ?? Infinity, Math.max(f?.min ?? -Infinity, v)); continue; }
    if (typeof v === 'string') { if (v.length <= 4000 && (!f?.opts || f.opts.includes(v))) d[k] = v; continue; }
    d[k] = v as V;
  }
  return d;
}
const same = (a: V | undefined, b: V | undefined) => JSON.stringify(a) === JSON.stringify(b);
const secOf = (k: string) => FIELDS.find(f => f.k === k)?.sec ?? (k.startsWith('ret.') ? 'retention' : k.startsWith('role.') ? 'users' : 'general');

/* ------------------------------------------------------------------ Page */
export default function SettingsPage() {
  // L'onglet demandé est lu sans être effacé ici (React peut appeler cet initialiseur deux fois) : il l'est dans l'effet ci-dessous.
  const [tab, setTab] = useState(() => { const t = readRaw('vigilo-settings-tab', 'session'); return t && ALL.some(s => s.id === t) ? t : 'general'; });
  useEffect(() => { remove('vigilo-settings-tab', 'session'); }, []);
  useEffect(() => {
    // Ouverture d'un onglet précis depuis le menu du compte alors que la page est déjà affichée.
    const go = (e: Event) => { const t = (e as CustomEvent<string>).detail; if (ALL.some(s => s.id === t)) { remove('vigilo-settings-tab', 'session'); setTab(t); } };
    window.addEventListener('sygnx:settings-tab', go);
    return () => window.removeEventListener('sygnx:settings-tab', go);
  }, []);
  const [saved, setSaved] = useState<Record<string, V>>(loadSettings);
  const [vals, setVals] = useState<Record<string, V>>(saved);
  const [q, setQ] = useState('');
  const dirty = useMemo(() => Object.keys(vals).filter(k => !same(vals[k], saved[k])), [vals, saved]);
  const dirtySecs = new Set(dirty.map(secOf));
  const set = (k: string, v: V) => setVals(x => ({ ...x, [k]: v }));
  const sec = ALL.find(s => s.id === tab)!;
  const ql = q.trim().toLowerCase();
  const hits = ql ? FIELDS.filter(f => !serverSec(f.sec) && `${f.label} ${f.desc ?? ''}`.toLowerCase().includes(ql)) : [];

  const save = () => {
    const label = (k: string) => FIELDS.find(f => f.k === k)?.label ?? k;
    record({ category: 'config', action: `Modification des paramètres (${dirty.length})`, target: [...new Set(dirty.map(k => ALL.find(s => s.id === secOf(k))?.label ?? secOf(k)))].join(', '),
      changes: diff(Object.fromEntries(dirty.map(k => [label(k), saved[k]])), Object.fromEntries(dirty.map(k => [label(k), vals[k]]))) });
    setSaved(vals); writeJson('vigilo-settings', vals); toast(`${dirty.length} paramètre(s) enregistré(s) · modification tracée`); };
  const reset = () => { const d = defaults(); setVals(v => ({ ...v, ...Object.fromEntries(Object.keys(d).filter(k => secOf(k) === tab).map(k => [k, d[k]])) })); };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Paramètres<Help text={PAGE_HELP.settings} label="Paramètres" /></h1><p className="page-sub">Chaque fonctionnalité a son onglet : tout se règle au même endroit</p></div>
        <div className="page-actions"><label className="search" style={{ width: 320 }}><Search size={15} /><input value={q} onChange={e => setQ(e.target.value)} placeholder="Rechercher un paramètre…" />{q && <X size={14} style={{ cursor: 'pointer' }} onClick={() => setQ('')} />}</label></div>
      </div>
      <div className="set-layout">
        <nav className="set-nav">
          {SECTIONS.map(g => (
            <div key={g.grp} style={{ display: 'contents' }}>
              <div className="grp">{g.grp}</div>
              {g.items.map(s => (
                <button key={s.id} className={tab === s.id && !ql ? 'on' : ''} onClick={() => { setTab(s.id); setQ(''); }}>
                  <s.icon size={16} className="si" />{s.label}{dirtySecs.has(s.id) && <span className="mod-dot" title="Modifications non enregistrées" />}
                </button>
              ))}
            </div>
          ))}
        </nav>

        <div style={{ minWidth: 0 }}>
          {ql ? (
            <>
              <div className="set-head"><div><h2 style={{ margin: 0, fontSize: 18 }}>Résultats pour « {q} »</h2><div className="faint">{hits.length} paramètre(s)</div></div></div>
              {hits.length ? <Card className="set-group">{hits.map(f => <Row key={f.k} f={f} v={vals[f.k]} dirty={!same(vals[f.k], saved[f.k])} onChange={v => set(f.k, v)} crumb={ALL.find(s => s.id === f.sec)!.label} onCrumb={() => { setTab(f.sec); setQ(''); }} />)}</Card>
                : <Card><div className="empty">Aucun paramètre ne correspond.</div></Card>}
            </>
          ) : (
            <div key={tab} style={{ animation: 'rise .25s ease both' }}>
              <div className="set-head">
                <div className="icon-tile lg"><sec.icon size={20} /></div>
                <div><h2 style={{ margin: 0, fontSize: 19, letterSpacing: '-.02em' }}>{sec.label}</h2><div className="faint">{sec.desc}</div></div>
                {!['billing', 'notifs', 'https', 'compliance', 'profile'].includes(sec.id) && !serverSec(sec.id) && <button className="btn sm" style={{ marginLeft: 'auto' }} onClick={reset}><RotateCcw size={13} />Valeurs par défaut</button>}
              </div>
              {sec.extra === 'profile' && <ProfileSettings />}
              {sec.extra === 'general' && <ThemePicker />}
              {serverSec(sec.id) && <PlatformSection sec={sec.id} />}
              {sec.extra === 'retention' && !serverSec(sec.id) && <Retention vals={vals} set={set} saved={saved} />}
              {sec.extra === 'notifs' && <NotifySettings />}
              {sec.extra === 'https' && <HttpsSettings />}
              {sec.extra === 'compliance' && <ComplianceSettings />}
              {sec.extra === 'users' && (isDemo() ? <UsersRoles vals={vals} set={set} saved={saved} /> : <UsersReal />)}
              {sec.extra === 'api' && <ApiKeys />}
              {sec.extra === 'billing' && <Billing />}
              {!serverSec(sec.id) && sec.groups.map(g => (
                <Card key={g.title} className="set-group">
                  <div className="gh"><b>{g.title}</b>{g.desc && <div>{g.desc}</div>}</div>
                  {g.fields.map(f => <Row key={f.k} f={f} v={vals[f.k]} dirty={!same(vals[f.k], saved[f.k])} onChange={v => set(f.k, v)} />)}
                </Card>
              ))}
            </div>
          )}
          {dirty.length > 0 && (
            <div className="set-save">
              <Info size={17} color="var(--warn)" /><div><b>{dirty.length} modification(s) non enregistrée(s)</b><div style={{ fontSize: 12, color: 'var(--ink-muted)' }}>Dans : {[...dirtySecs].map(id => ALL.find(s => s.id === id)?.label).join(', ')}</div></div>
              <div className="row" style={{ marginLeft: 'auto', gap: 8 }}><button className="btn" onClick={() => setVals(saved)}>Annuler</button><button className="btn primary" onClick={save}><Check size={15} />Enregistrer</button></div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}

/* ------------------------------------------------------------------ Ligne de réglage */
function Row({ f, v, dirty, onChange, crumb, onCrumb }: { f: Field; v: V; dirty: boolean; onChange: (v: V) => void; crumb?: string; onCrumb?: () => void }) {
  const dis = !!f.locked;
  let ctl: ReactNode = null;
  if (f.type === 'toggle') ctl = dis ? <span className="row" style={{ gap: 8, opacity: .7 }} title={f.locked}><Lock size={13} className="faint" /><Toggle on={!!v} onChange={() => toast(f.locked!, 'info')} /></span> : <Toggle on={!!v} onChange={onChange} />;
  if (f.type === 'select') ctl = <select className="select" value={String(v)} onChange={e => onChange(e.target.value)} disabled={dis}>{f.opts!.map(o => <option key={o}>{o}</option>)}</select>;
  if (f.type === 'seg') ctl = <Segmented value={String(v)} onChange={onChange} options={f.opts!.map(o => ({ v: o, l: o }))} />;
  if (f.type === 'number') ctl = <div className="unit-input"><input type="number" value={Number(v)} min={f.min} max={f.max} step={f.step ?? 1} onChange={e => onChange(Math.max(f.min ?? -Infinity, Math.min(f.max ?? Infinity, Number(e.target.value))))} />{f.unit && <span>{f.unit}</span>}</div>;
  if (f.type === 'text') ctl = <input className="input" value={String(v)} onChange={e => onChange(e.target.value)} />;
  if (f.type === 'time') ctl = <input className="input" type="time" value={String(v)} onChange={e => onChange(e.target.value)} style={{ width: 130 }} />;
  if (f.type === 'textarea') ctl = <textarea className="input mono" rows={3} value={String(v)} onChange={e => onChange(e.target.value)} style={{ fontSize: 12 }} />;
  if (f.type === 'days') { const a = v as string[]; ctl = <div className="chips" style={{ justifyContent: 'flex-end' }}>{DAYS.map(d => <button key={d} className={`chip ${a.includes(d) ? 'on' : ''}`} onClick={() => onChange(a.includes(d) ? a.filter(x => x !== d) : [...a, d])}>{d}</button>)}</div>; }
  return (
    <div className={`set-row ${dirty ? 'dirty' : ''}`}>
      <div>
        <div className="lb">{f.label}{f.rec && <span className="badge good">{f.rec}</span>}{f.pro && <span className="badge accent">Pro</span>}{f.locked && <span className="lock-note"><Lock size={10} />{f.locked}</span>}{crumb && <button className="badge outline" style={{ cursor: 'pointer' }} onClick={onCrumb}>{crumb}</button>}</div>
        {f.desc && <div className="ds">{f.desc}</div>}
      </div>
      <div className="ctl">{ctl}</div>
    </div>
  );
}

/* ------------------------------------------------------------------ Blocs spécifiques */
function ThemePicker() {
  const [pref, setP] = useState<ThemePref>(getThemePref());
  useEffect(() => { const f = () => setP(getThemePref()); window.addEventListener('vigilo-theme', f); return () => window.removeEventListener('vigilo-theme', f); }, []);
  const pick = (t: ThemePref) => { if (t === pref) return; setTheme(t); record({ category: 'config', action: `Thème : ${THEME_LABEL[t].toLowerCase()}` }); };
  return (
    <Card className="set-group">
      <div className="gh"><b>Thème</b><div>Appliqué immédiatement, mémorisé sur ce navigateur. « Système » suit le réglage clair / sombre de votre ordinateur.</div></div>
      <div className="grid" style={{ gridTemplateColumns: 'repeat(3, 1fr)', gap: 14, padding: 18 }}>
        {(['light', 'dark', 'system'] as ThemePref[]).map(t => (
          <button key={t} onClick={() => pick(t)} className={`choice ${pref === t ? 'on' : ''}`}>
            <span className="ck">{pref === t && <Check size={11} strokeWidth={3} />}</span>
            <ThemePreview t={t} />
            <div className="row" style={{ marginTop: 8, fontWeight: 650 }}>{t === 'light' ? <Sun size={16} /> : t === 'dark' ? <Moon size={16} /> : <Monitor size={16} />}{THEME_LABEL[t]}</div>
          </button>
        ))}
      </div>
    </Card>
  );
}

function Retention({ vals, set, saved }: { vals: Record<string, V>; set: (k: string, v: V) => void; saved: Record<string, V> }) {
  return (
    <Card className="set-group">
      <div className="gh"><b>Durée de conservation</b><div>Au-delà, les données sont supprimées ou archivées à froid</div></div>
      {RET_KINDS.map(([k, t, s]) => (
        <div key={k} className={`set-row ${vals['ret.' + k] !== saved['ret.' + k] ? 'dirty' : ''}`} style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">{t}</div><div className="ds">{s} · {retentionOptions.find(o => o.id === vals['ret.' + k])!.note}</div></div>
          <div className="ctl"><Segmented value={String(vals['ret.' + k])} onChange={v => set('ret.' + k, v)} options={retentionOptions.map(o => ({ v: o.id, l: o.label }))} /></div>
        </div>
      ))}
      <div className="row" style={{ gap: 10, padding: '12px 20px', background: 'var(--card-2)', fontSize: 13, borderTop: '1px solid var(--border)' }}><Database size={16} className="faint" />Stockage estimé : <b>≈ 3,6 To</b> (chaud 1,1 To · froid compressé 2,5 To)</div>
    </Card>
  );
}

function UsersRoles({ vals, set, saved }: { vals: Record<string, V>; set: (k: string, v: V) => void; saved: Record<string, V> }) {
  return (
    <>
      <Card className="set-group">
        <div className="gh row"><div><b>Comptes</b><div>{users.length} comptes · synchronisés depuis Active Directory</div></div><button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => toast('Invitation : phase 2', 'info')}><Plus size={13} />Inviter</button></div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>Utilisateur</th><th>Rôle</th><th>MFA</th><th>Dernière connexion</th></tr></thead>
          <tbody>{users.map(u => (
            <tr key={u.login} style={vals['role.' + u.login] !== saved['role.' + u.login] ? { boxShadow: 'inset 3px 0 0 var(--warn)' } : undefined}>
              <td><div className="row"><UserAvatar login={u.login} name={u.name} size={30} me={u.login === currentUser().login} /><div><b>{u.name}</b><div className="faint mono" style={{ fontSize: 11 }}>{u.login}</div></div></div></td>
              <td><select className="select" style={{ width: 170, height: 32 }} value={String(vals['role.' + u.login])} onChange={e => set('role.' + u.login, e.target.value)}>{ROLES.map(r => <option key={r}>{r}</option>)}</select></td>
              <td>{u.mfa ? <span className="badge good"><ShieldCheck size={12} />Activé</span> : <span className="badge crit">Non configuré</span>}</td>
              <td className="mono faint">{u.last}</td>
            </tr>))}</tbody>
        </table></div>
      </Card>
      <Delegation />
      <PhotoSyncCard />
      <Card className="set-group">
        <div className="gh"><b>Matrice des droits</b><div>Un utilisateur ne voit que sa propre traçabilité ; un administrateur voit celle de tous les comptes</div></div>
        <div className="table-wrap"><table className="matrix">
          <thead><tr><th>Permission</th>{ROLES.map(r => <th key={r}>{r}</th>)}</tr></thead>
          <tbody>{PERMS.map(([p, a]) => <tr key={p}><td>{p}</td>{a.map((x, i) => <td key={i}>{x ? <Check size={16} color="var(--good)" strokeWidth={2.6} /> : <span className="faint">—</span>}</td>)}</tr>)}</tbody>
        </table></div>
      </Card>
    </>
  );
}

function UsersReal() {
  return (
    <Card className="set-group">
      <div className="gh"><b>Comptes et rôles</b><div>La gestion des comptes (invitation, rôle, désactivation, réinitialisation, sessions, revue des accès) se fait dans Accès &amp; traçabilité, où chaque action est tracée.</div></div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
        <div><div className="lb">Deux rôles</div><div className="ds">Administrateur : gestion complète (comptes, sources, canaux, réglages). Utilisateur : consultation et actions courantes ; ne voit que sa propre traçabilité. Double authentification (TOTP) obligatoire pour tous.</div></div>
        <div className="ctl"><button className="btn primary" onClick={() => { location.hash = 'audit'; }}><Users size={14} />Gérer les comptes</button></div>
      </div>
    </Card>
  );
}

function ApiKeys() {
  return (
    <Card className="set-group">
      <div className="gh row"><div><b>Clés actives</b><div>Une clé n’est affichée qu’une seule fois, à sa création</div></div><button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => toast('Création de clé : phase 2', 'info')}><Plus size={13} />Nouvelle clé</button></div>
      {[['Intégration GitLab CI', 'vgl_••••••••3f9a', 'lecture + scans', '12/03/2027'], ['Tableau de bord Grafana (lecture)', 'vgl_••••••••a71c', 'lecture seule', '02/06/2027']].map(([n, k, s, e]) => (
        <div className="set-row" key={n} style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">{n}</div><div className="ds"><span className="mono">{k}</span> · {s} · expire le {e}</div></div>
          <div className="ctl"><button className="icon-btn" aria-label="Copier l’identifiant" onClick={() => toast('Identifiant copié', 'info')}><Copy size={15} /></button><button className="btn sm danger" onClick={() => toast('Révocation : phase 2', 'info')}>Révoquer</button></div>
        </div>
      ))}
    </Card>
  );
}


function Billing() {
  return (
    <>
      <Card className="set-group">
        <div className="gh"><b>Offre actuelle</b></div>
        <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">Édition Communauté <span className="badge">Gratuite</span></div><div className="ds">41 agents · open source · support communautaire</div></div>
          <div className="ctl"><span className="faint" style={{ fontSize: 12.5 }}>Tarifs indicatifs pour la maquette</span></div>
        </div>
      </Card>
      <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 16, marginBottom: 16 }}>
        {plans.map(p => (
          <Card key={p.name} style={p.featured ? { borderColor: 'var(--accent)', boxShadow: '0 0 0 3px var(--accent-soft)' } : undefined}>
            <div className="row"><b style={{ fontSize: 17 }}>{p.name}</b>{p.featured && <span className="badge accent" style={{ marginLeft: 'auto' }}><Sparkles size={11} />Recommandé</span>}</div>
            <div className="faint" style={{ fontSize: 12.5 }}>{p.desc}</div>
            <div style={{ margin: '14px 0' }}><span style={{ fontSize: 30, fontWeight: 800, letterSpacing: '-.03em' }}>{p.price}</span><span className="faint"> {p.per}</span></div>
            <div className="col" style={{ gap: 8, marginBottom: 16 }}>{p.features.map(f => <div key={f} className="row" style={{ gap: 8, fontSize: 13 }}><Check size={15} color="var(--good)" />{f}</div>)}</div>
            <button className={`btn ${p.featured ? 'primary' : ''}`} style={{ width: '100%', justifyContent: 'center' }} onClick={() => toast('Paiement non actif dans la maquette', 'info')}>{p.price === 'Sur devis' ? 'Contacter l’équipe' : 'Choisir ' + p.name}</button>
          </Card>
        ))}
      </div>
    </>
  );
}
