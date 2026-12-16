// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Catalogue de services (phase 1 : données fictives). Chaque service s'installe sur des machines choisies,
// puis se configure « à la sauce » de l'entreprise : réglages propres à sa catégorie, réglages communs,
// consignes internes. L'état installé + configuré est persistant et chaque changement est tracé au journal.
import { persisted, useStore } from '../lib/persisted';
import { isPlainObject, isDemo } from '../security/storage';

export type Tier = 'Gratuit' | 'Pro' | 'Entreprise';
export interface Field {
  k: string; label: string; type: 'text' | 'textarea' | 'select' | 'toggle' | 'number';
  def: string | boolean | number; options?: string[]; help?: string; placeholder?: string; min?: number; max?: number;
}
export interface CatalogItem {
  id: string; name: string; vendor: string; icon: string; category: Category; desc: string;
  official: boolean; installs: number; tier: Tier; popular?: boolean; version: string;
}

// ---------------------------------------------------------------- Catégories et leurs réglages
export const CATEGORIES = [
  'Postes & serveurs (EDR)', 'Réponse aux incidents & renseignement', 'Réseau & pare-feu', 'Vulnérabilités', 'Identités & accès', 'Secrets & certificats',
  'Sauvegarde & PRA', 'Messagerie', 'Cloud & conteneurs', 'DevSecOps', 'Observabilité', 'Conformité & audit', 'Gestion de parc', 'Protection des données',
] as const;
export type Category = typeof CATEGORIES[number];

const sel = (k: string, label: string, options: string[], help?: string): Field => ({ k, label, type: 'select', options, def: options[0], help });
const tog = (k: string, label: string, def: boolean, help?: string): Field => ({ k, label, type: 'toggle', def, help });
const txt = (k: string, label: string, def: string, placeholder?: string, help?: string): Field => ({ k, label, type: 'text', def, placeholder, help });
const area = (k: string, label: string, placeholder: string, help?: string): Field => ({ k, label, type: 'textarea', def: '', placeholder, help });
const num = (k: string, label: string, def: number, min: number, max: number, help?: string): Field => ({ k, label, type: 'number', def, min, max, help });

export const CATEGORY_FIELDS: Record<Category, Field[]> = {
  'Postes & serveurs (EDR)': [
    sel('mode', 'Mode de réponse', ['Détection seule', 'Blocage automatique', 'Blocage + isolement réseau'], 'En blocage, une menace confirmée est stoppée sans attendre un analyste.'),
    area('exclusions', 'Exclusions (chemins, processus)', 'C:\\ERP\\cache\\\n/opt/backup/tmp/', 'Une ligne par élément. À limiter au strict nécessaire.'),
    tog('fim', 'Surveillance d\'intégrité des fichiers', true), tog('tamper', 'Protection contre la désinstallation', true),
  ],
  'Réponse aux incidents & renseignement': [
    sel('sensitivity', 'Alertes Sygnx transmises', ['Critiques uniquement', 'Élevées et critiques', 'Toutes'], 'Les alertes de Sygnx ouvrent un cas ou enrichissent les indicateurs.'),
    area('feeds', 'Flux d\'indicateurs partagés', 'CERT-FR\nCERT sectoriel\nPartenaires'),
    tog('mitre', 'Étiquetage MITRE ATT&CK', true),
  ],
  'Réseau & pare-feu': [
    txt('homenet', 'Réseaux internes (HOME_NET)', '10.0.0.0/8, 192.168.0.0/16', '10.0.0.0/8'),
    sel('action', 'Action sur menace', ['Alerter', 'Bloquer 4 h', 'Bloquer 24 h', 'Bloquer définitivement']),
    area('allowlist', 'Liste blanche (IP, domaines)', '203.0.113.10  # partenaire EDI'),
    tog('geo', 'Bloquer les pays hors liste autorisée', false),
  ],
  'Vulnérabilités': [
    sel('frequency', 'Fréquence des scans', ['Quotidienne', 'Hebdomadaire', 'Mensuelle']),
    txt('window', 'Plage horaire autorisée', '22:00 – 05:00', '22:00 – 05:00', 'Les scans ne démarrent jamais en dehors de cette plage.'),
    sel('depth', 'Profondeur', ['Non intrusif', 'Authentifié (recommandé)', 'Complet']),
    tog('kevFirst', 'Prioriser les failles exploitées (KEV)', true),
  ],
  'Identités & accès': [
    txt('domain', 'Domaine d\'entreprise', isDemo() ? 'groupe-horizon.example' : '', 'votre-domaine.fr'),
    sel('mfa', 'Double authentification', ['Obligatoire pour tous', 'Obligatoire pour les admins', 'Facultative']),
    num('session', 'Durée de session (heures)', 8, 1, 24),
    area('groups', 'Groupes synchronisés', 'GG_Tous_Salaries\nGG_Admins_IT\nGG_RH'),
  ],
  'Secrets & certificats': [
    num('rotation', 'Rotation automatique (jours)', 90, 7, 365),
    sel('backend', 'Stockage', ['Chiffré local (HSM logiciel)', 'HSM matériel', 'KMS du fournisseur cloud']),
    tog('audit', 'Journaliser chaque lecture de secret', true),
    area('owners', 'Responsables par coffre', 'erp/* → équipe ERP\npki/* → équipe sécurité'),
  ],
  'Sauvegarde & PRA': [
    sel('schedule', 'Fréquence', ['Toutes les 4 h', 'Quotidienne (nuit)', 'Hebdomadaire']),
    num('keep', 'Rétention (jours)', 30, 7, 3650),
    txt('target', 'Cible', 'nas-backup-01:/volume1/sygnx', 'nas:/chemin'),
    tog('immutable', 'Copie immuable (WORM)', true, 'Une sauvegarde immuable ne peut être ni modifiée ni supprimée par un rançongiciel.'),
    tog('offsite', 'Copie hors site', true),
  ],
  'Messagerie': [
    sel('quarantine', 'Messages suspects', ['Quarantaine', 'Bandeau d\'avertissement', 'Rejet']),
    tog('dmarc', 'Appliquer la politique DMARC', true),
    area('vip', 'Personnes à protéger en priorité (usurpation)', 'Direction générale\nDirection financière\nComptabilité fournisseurs'),
    tog('links', 'Réécriture et analyse des liens', true),
  ],
  'Cloud & conteneurs': [
    area('accounts', 'Comptes / abonnements / clusters', 'aws: prod-123456789012\nk8s: cluster-a'),
    sel('policy', 'Référentiel', ['CIS Benchmarks', 'ANSSI', 'NIST 800-53']),
    tog('admission', 'Bloquer les déploiements non conformes', false),
  ],
  'DevSecOps': [
    area('repos', 'Dépôts surveillés', 'gitlab/erp-backend\ngitlab/infra'),
    sel('gate', 'Blocage des pipelines', ['Jamais (rapport seul)', 'Sur faille critique', 'Sur faille haute ou critique']),
    tog('mr', 'Commenter les merge requests', true),
  ],
  'Observabilité': [
    num('interval', 'Intervalle de collecte (secondes)', 15, 5, 300),
    num('keepDays', 'Rétention des métriques (jours)', 30, 7, 400),
    area('dashboards', 'Tableaux de bord à importer', 'Linux — Node Exporter Full\nWindows — Vue d\'ensemble'),
  ],
  'Conformité & audit': [
    sel('framework', 'Référentiel principal', ['NIS2', 'ISO 27001', 'Guide d\'hygiène ANSSI', 'RGPD', 'PCI DSS']),
    sel('report', 'Rapport automatique', ['Mensuel', 'Trimestriel', 'Désactivé']),
    txt('recipient', 'Destinataire du rapport', isDemo() ? 'rssi@groupe-horizon.fr' : '', 'rssi@votre-domaine.fr'),
  ],
  'Gestion de parc': [
    sel('updates', 'Mises à jour du système', ['Automatiques (fenêtre de maintenance)', 'Validation manuelle', 'Différées de 7 jours']),
    tog('encrypt', 'Chiffrement du disque obligatoire', true),
    tog('usb', 'Bloquer les clés USB inconnues', false),
    area('apps', 'Logiciels autorisés en plus', 'Visual Studio Code\nPostman'),
  ],
  'Protection des données': [
    area('patterns', 'Données sensibles à repérer', 'IBAN\nNuméro de sécurité sociale\nFiches de paie'),
    sel('dlpAction', 'Action en cas de fuite', ['Alerter', 'Bloquer et alerter', 'Chiffrer automatiquement']),
    tog('classify', 'Classification automatique des documents', true),
  ],
};

/** Réglages communs à tous les services. */
export const COMMON_FIELDS: Field[] = [
  sel('logLevel', 'Niveau de journalisation', ['Normal', 'Détaillé', 'Minimal']),
  tog('autoUpdate', 'Mises à jour automatiques du service', true),
  txt('maintenance', 'Fenêtre de maintenance', 'Dimanche 02:00 – 05:00', 'Dimanche 02:00 – 05:00'),
  txt('owner', 'Responsable interne', '', 'ex : Camille Rousseau (équipe sécurité)'),
  area('instructions', 'Consignes et informations internes', 'Procédure à suivre en cas d\'alerte, contacts, particularités de votre environnement…', 'Visible par toute l\'équipe. Reprise dans les alertes et les rapports de ce service.'),
];

export const fieldsOf = (i: CatalogItem) => CATEGORY_FIELDS[i.category];
export function defaults(i: CatalogItem): Config {
  return Object.fromEntries([...fieldsOf(i), ...COMMON_FIELDS].map(f => [f.k, f.def]));
}

// ---------------------------------------------------------------- Les services
type Row = [id: string, name: string, vendor: string, icon: string, category: Category, desc: string, tier: Tier, installs: number, flags?: string];
const R: Row[] = [
  // Postes & serveurs
  ['c13', 'Microsoft Defender for Endpoint', 'Microsoft', 'microsoft', 'Postes & serveurs (EDR)', 'EDR Windows, macOS et Linux piloté depuis Sygnx, avec isolement à distance.', 'Entreprise', 7120, 'p'],
  ['c14', 'Bitdefender GravityZone', 'Bitdefender', 'bitdefender', 'Postes & serveurs (EDR)', 'Antivirus nouvelle génération et EDR, faible empreinte sur les postes.', 'Pro', 3980],
  ['c15', 'Kaspersky Endpoint Security', 'Kaspersky', 'kaspersky', 'Postes & serveurs (EDR)', 'Protection des postes et serveurs avec contrôle des applications.', 'Pro', 2140],
  ['c16', 'Trend Micro Apex One', 'Trend Micro', 'trendmicro', 'Postes & serveurs (EDR)', 'Protection des terminaux et correctifs virtuels des failles.', 'Entreprise', 1690],
  ['c17', 'Malwarebytes EDR', 'Malwarebytes', 'malwarebytes', 'Postes & serveurs (EDR)', 'Détection, remédiation et retour arrière après rançongiciel (72 h).', 'Pro', 1820],
  ['c18', 'osquery', 'Linux Foundation', 'osquery', 'Postes & serveurs (EDR)', 'Interrogez vos machines en SQL : processus, ports, logiciels, comptes.', 'Gratuit', 2650],
  ['c19', 'Velociraptor', 'Rapid7', 'velociraptor', 'Postes & serveurs (EDR)', 'Investigation à distance et collecte de preuves sur tout le parc.', 'Gratuit', 960],
  ['c20', 'Sysmon (configuration durcie)', 'Microsoft', 'windows', 'Postes & serveurs (EDR)', 'Journalisation Windows détaillée avec la configuration de référence.', 'Gratuit', 5310, 'p'],
  ['c21', 'Lynis', 'CISOfy', 'lynis', 'Postes & serveurs (EDR)', 'Audit de durcissement des serveurs Linux, score et recommandations.', 'Gratuit', 2440],
  // Réponse aux incidents & renseignement (en complément de la détection Sygnx)
  ['c27', 'TheHive', 'StrangeBee', 'thehive', 'Réponse aux incidents & renseignement', 'Gestion des incidents de sécurité et travail collaboratif des analystes.', 'Pro', 870],
  ['c28', 'MISP', 'CIRCL', 'misp', 'Réponse aux incidents & renseignement', 'Partage d\'indicateurs de compromission avec votre CERT et vos pairs.', 'Gratuit', 640],
  ['c29', 'OpenCTI', 'Filigran', 'opencti', 'Réponse aux incidents & renseignement', 'Plateforme de renseignement sur la menace (CTI) reliée à vos alertes.', 'Pro', 590],
  ['c30', 'Zeek', 'Zeek Project', 'zeek', 'Réponse aux incidents & renseignement', 'Analyse comportementale du trafic réseau et journaux de connexions.', 'Gratuit', 1110],
  // Réseau
  ['c2', 'Suricata IDS', 'OISF', 'suricata', 'Réseau & pare-feu', 'IDS/IPS réseau avec règles ET Open préconfigurées.', 'Gratuit', 6120, 'p'],
  ['c6', 'CrowdSec', 'CrowdSec', 'crowdsec', 'Réseau & pare-feu', 'Blocage collaboratif d\'IP malveillantes.', 'Gratuit', 3890, 'p'],
  ['c10', 'WireGuard VPN', 'WireGuard', 'wireguard', 'Réseau & pare-feu', 'VPN d\'administration moderne et rapide.', 'Gratuit', 3320],
  ['c12', 'Fail2ban', 'Communauté', 'fail2ban', 'Réseau & pare-feu', 'Bannissement automatique après échecs répétés.', 'Gratuit', 2875, 'c'],
  ['c31', 'pfSense — supervision', 'Netgate', 'pfsense', 'Réseau & pare-feu', 'Remontée des règles, journaux et alertes de vos pare-feu pfSense.', 'Gratuit', 2310],
  ['c32', 'OPNsense — supervision', 'Deciso', 'opnsense', 'Réseau & pare-feu', 'Remontée des règles, journaux et alertes de vos pare-feu OPNsense.', 'Gratuit', 1460],
  ['c33', 'Fortinet FortiGate', 'Fortinet', 'fortinet', 'Réseau & pare-feu', 'Collecte des journaux FortiGate et audit des règles trop ouvertes.', 'Pro', 2720, 'p'],
  ['c34', 'Cisco ASA / Firepower', 'Cisco', 'cisco', 'Réseau & pare-feu', 'Journaux, VPN et règles des équipements Cisco.', 'Pro', 1980],
  ['c35', 'Cloudflare WAF', 'Cloudflare', 'cloudflare', 'Réseau & pare-feu', 'Pare-feu applicatif et anti-DDoS devant vos sites publics.', 'Pro', 2560, 'p'],
  ['c36', 'MikroTik RouterOS', 'MikroTik', 'mikrotik', 'Réseau & pare-feu', 'Supervision et durcissement des routeurs MikroTik des sites distants.', 'Gratuit', 740],
  ['c37', 'Ubiquiti UniFi', 'Ubiquiti', 'ubiquiti', 'Réseau & pare-feu', 'Inventaire Wi-Fi, appareils inconnus et réseaux invités.', 'Gratuit', 1190],
  ['c38', 'HAProxy durci', 'HAProxy', 'haproxy', 'Réseau & pare-feu', 'Répartiteur de charge avec TLS moderne et limitation de débit.', 'Gratuit', 1350],
  // Vulnérabilités
  ['c9', 'OpenVAS / Greenbone', 'Greenbone', 'openvas', 'Vulnérabilités', 'Scanner de vulnérabilités réseau complet.', 'Gratuit', 4470, 'p'],
  ['c39', 'Nuclei', 'ProjectDiscovery', 'nuclei', 'Vulnérabilités', 'Détection rapide des failles web à partir de modèles communautaires.', 'Gratuit', 2380],
  ['c40', 'Qualys Cloud Agent', 'Qualys', 'qualys', 'Vulnérabilités', 'Inventaire logiciel et failles en continu, sans scan réseau.', 'Entreprise', 2010],
  ['c41', 'Nmap — cartographie', 'Nmap Project', 'nmap', 'Vulnérabilités', 'Découverte des services exposés et des machines inconnues.', 'Gratuit', 3390],
  ['c42', 'OWASP ZAP', 'OWASP', 'owasp', 'Vulnérabilités', 'Test automatisé des applications web (injections, XSS, en-têtes).', 'Gratuit', 1740],
  ['c43', 'Burp Suite Enterprise', 'PortSwigger', 'burp', 'Vulnérabilités', 'Scans web planifiés à grande échelle sur vos applications.', 'Entreprise', 830],
  ['c44', 'PingCastle', 'Netwrix', 'pingcastle', 'Vulnérabilités', 'Audit de sécurité Active Directory et score de risque.', 'Gratuit', 2950, 'p'],
  // Identités
  ['c8', 'Keycloak SSO', 'Red Hat', 'keycloak', 'Identités & accès', 'SSO / OIDC / SAML avec MFA pour vos apps internes.', 'Pro', 1980],
  ['c45', 'Microsoft Entra ID — protection', 'Microsoft', 'azure', 'Identités & accès', 'Connexions à risque, accès conditionnel et comptes inactifs.', 'Entreprise', 4620, 'p'],
  ['c46', 'Okta Workforce', 'Okta', 'okta', 'Identités & accès', 'Authentification unique et MFA pour les applications SaaS.', 'Entreprise', 2230],
  ['c47', 'Auth0', 'Okta', 'auth0', 'Identités & accès', 'Authentification de vos applications clients (CIAM).', 'Pro', 1090],
  ['c48', 'Bitwarden Entreprise', 'Bitwarden', 'bitwarden', 'Identités & accès', 'Gestionnaire de mots de passe d\'équipe, auto-hébergeable.', 'Pro', 3410, 'p'],
  ['c49', '1Password Business', '1Password', 'onepassword', 'Identités & accès', 'Coffres partagés et alertes de mots de passe compromis.', 'Pro', 1870],
  ['c50', 'Keeper', 'Keeper Security', 'keeper', 'Identités & accès', 'Gestion des mots de passe et des accès privilégiés.', 'Pro', 760],
  ['c51', 'Bastion d\'administration (PAM)', 'Sygnx', 'sygnx', 'Identités & accès', 'Accès admin enregistrés et approuvés, sans mot de passe partagé.', 'Entreprise', 1240, 'p'],
  // Secrets
  ['c7', 'HashiCorp Vault', 'HashiCorp', 'vault', 'Secrets & certificats', 'Coffre-fort de secrets, rotation automatique.', 'Pro', 2210],
  ['c52', 'Gitleaks', 'Gitleaks', 'gitleaks', 'Secrets & certificats', 'Repère les mots de passe et clés oubliés dans le code.', 'Gratuit', 2690],
  ['c53', 'Gestion des certificats TLS (ACME)', 'Sygnx', 'sygnx', 'Secrets & certificats', 'Renouvellement automatique et alerte avant expiration.', 'Gratuit', 3960, 'p'],
  ['c54', 'Consul', 'HashiCorp', 'consul', 'Secrets & certificats', 'Découverte de services et chiffrement mTLS entre applications.', 'Pro', 640],
  // Sauvegarde
  ['c11', 'Veeam Agent', 'Veeam', 'veeam', 'Sauvegarde & PRA', 'Sauvegarde des postes et serveurs vers votre NAS.', 'Entreprise', 1460, 'p'],
  ['c55', 'Synology Active Backup', 'Synology', 'synology', 'Sauvegarde & PRA', 'Sauvegarde des postes, serveurs et Microsoft 365 sur NAS Synology.', 'Gratuit', 2870, 'p'],
  ['c56', 'QNAP Hybrid Backup Sync', 'QNAP', 'qnap', 'Sauvegarde & PRA', 'Sauvegarde et réplication vers le cloud depuis un NAS QNAP.', 'Gratuit', 980],
  ['c57', 'Backblaze B2 (copie hors site)', 'Backblaze', 'backblaze', 'Sauvegarde & PRA', 'Stockage objet immuable pour la copie hors site.', 'Pro', 1340],
  ['c58', 'Wasabi (copie hors site)', 'Wasabi', 'wasabi', 'Sauvegarde & PRA', 'Stockage objet compatible S3 avec verrouillage des objets.', 'Pro', 870],
  ['c59', 'TrueNAS — supervision', 'iXsystems', 'truenas', 'Sauvegarde & PRA', 'Santé des disques, instantanés et réplication de vos TrueNAS.', 'Gratuit', 1150],
  ['c60', 'Sauvegarde Microsoft 365', 'Sygnx', 'microsoft', 'Sauvegarde & PRA', 'Boîtes mail, OneDrive, SharePoint et Teams, restaurables en 1 clic.', 'Pro', 2340, 'p'],
  // Messagerie
  ['c61', 'Protection de la messagerie', 'Sygnx', 'sygnx', 'Messagerie', 'Anti-hameçonnage, pièces jointes en bac à sable, usurpation d\'identité.', 'Pro', 3720, 'p'],
  ['c62', 'DMARC / SPF / DKIM — supervision', 'Sygnx', 'sygnx', 'Messagerie', 'Rapports DMARC lisibles et alerte en cas d\'usurpation de votre domaine.', 'Gratuit', 4150, 'p'],
  ['c63', 'Simulation d\'hameçonnage', 'Sygnx', 'sygnx', 'Messagerie', 'Campagnes de sensibilisation réalistes et suivi par service.', 'Pro', 1960, 'p'],
  ['c64', 'Google Workspace — sécurité', 'Google', 'gws', 'Messagerie', 'Règles de partage, connexions suspectes et applications tierces.', 'Pro', 1480],
  // Cloud & conteneurs
  ['c3', 'Trivy', 'Aqua Security', 'trivy', 'Cloud & conteneurs', 'Scan des images, IaC, SBOM et secrets.', 'Gratuit', 9310, 'p'],
  ['c65', 'Kubescape', 'ARMO', 'kubescape', 'Cloud & conteneurs', 'Conformité des clusters Kubernetes (NSA, CIS, MITRE).', 'Gratuit', 1720],
  ['c66', 'Grype', 'Anchore', 'grype', 'Cloud & conteneurs', 'Failles des images et des systèmes de fichiers, très rapide.', 'Gratuit', 1310],
  ['c67', 'AWS Security Hub', 'Amazon', 'aws', 'Cloud & conteneurs', 'Alertes de configuration et menaces sur vos comptes AWS.', 'Pro', 2050],
  ['c68', 'Defender for Cloud', 'Microsoft', 'azure', 'Cloud & conteneurs', 'Posture de sécurité de vos abonnements Azure.', 'Pro', 1890],
  ['c69', 'Google Security Command Center', 'Google', 'gcp', 'Cloud & conteneurs', 'Inventaire et menaces de vos projets Google Cloud.', 'Pro', 820],
  ['c70', 'Docker Bench Security', 'Docker', 'docker', 'Cloud & conteneurs', 'Vérifie la configuration Docker selon le CIS Benchmark.', 'Gratuit', 1950],
  // DevSecOps
  ['c71', 'SonarQube', 'SonarSource', 'sonarqube', 'DevSecOps', 'Qualité et sécurité du code à chaque merge request.', 'Pro', 2860, 'p'],
  ['c72', 'Snyk', 'Snyk', 'snyk', 'DevSecOps', 'Dépendances vulnérables et correctifs proposés automatiquement.', 'Pro', 2140],
  ['c73', 'Checkov', 'Prisma Cloud', 'checkov', 'DevSecOps', 'Analyse de Terraform, Kubernetes et CloudFormation avant déploiement.', 'Gratuit', 1670],
  ['c74', 'Hadolint', 'Communauté', 'hadolint', 'DevSecOps', 'Bonnes pratiques des Dockerfile.', 'Gratuit', 1250, 'c'],
  ['c75', 'GitLab CI — sécurité', 'GitLab', 'gitlab', 'DevSecOps', 'Ajoute SAST, scan de secrets et de conteneurs à vos pipelines.', 'Gratuit', 2030],
  ['c76', 'GitHub Advanced Security', 'GitHub', 'github', 'DevSecOps', 'Dependabot, scan de code et secrets sur vos dépôts GitHub.', 'Entreprise', 1580],
  // Observabilité
  ['c4', 'Grafana', 'Grafana Labs', 'grafana', 'Observabilité', 'Tableaux de bord avancés branchés sur vos métriques.', 'Gratuit', 5402],
  ['c5', 'Prometheus Node Exporter', 'CNCF', 'prometheus', 'Observabilité', 'Métriques système haute fréquence.', 'Gratuit', 7015],
  ['c77', 'Zabbix Agent 2', 'Zabbix', 'zabbix', 'Observabilité', 'Supervision des serveurs, équipements réseau et applications.', 'Gratuit', 3260, 'p'],
  ['c79', 'Sentry', 'Sentry', 'sentry', 'Observabilité', 'Erreurs applicatives et performances, auto-hébergeable.', 'Pro', 1120],
  // Conformité
  ['c80', 'Pack NIS2', 'Sygnx', 'sygnx', 'Conformité & audit', 'Contrôles, preuves et rapport de conformité NIS2 tenus à jour.', 'Pro', 2480, 'p'],
  ['c81', 'Pack ISO 27001', 'Sygnx', 'sygnx', 'Conformité & audit', 'Déclaration d\'applicabilité et suivi des mesures de l\'annexe A.', 'Entreprise', 1390],
  ['c82', 'Registre RGPD', 'Sygnx', 'sygnx', 'Conformité & audit', 'Registre des traitements et suivi des violations de données.', 'Pro', 1670, 'p'],
  // Gestion de parc
  ['c83', 'Microsoft Intune — conformité', 'Microsoft', 'windows', 'Gestion de parc', 'Postes et mobiles conformes : chiffrement, mises à jour, verrouillage.', 'Entreprise', 2950, 'p'],
  ['c84', 'Gestion des correctifs Linux', 'Sygnx', 'linux', 'Gestion de parc', 'Mises à jour planifiées Debian, Ubuntu et RHEL avec retour arrière.', 'Gratuit', 3480, 'p'],
  ['c85', 'Gestion des correctifs Windows', 'Sygnx', 'windows', 'Gestion de parc', 'Correctifs Windows et logiciels tiers (navigateurs, Adobe, Java).', 'Pro', 3870, 'p'],
  ['c86', 'Gestion des appareils Apple', 'Sygnx', 'apple', 'Gestion de parc', 'Inventaire et politiques de sécurité des Mac, iPhone et iPad.', 'Pro', 1040],
  ['c87', 'Gestion des appareils Android', 'Sygnx', 'android', 'Gestion de parc', 'Profil professionnel, verrouillage et effacement à distance.', 'Pro', 930],
  ['c88', 'TeamViewer — contrôle des accès', 'TeamViewer', 'teamviewer', 'Gestion de parc', 'Journalise et limite les prises en main à distance.', 'Pro', 1180],
  // Données
  ['c89', 'Prévention des fuites de données (DLP)', 'Sygnx', 'sygnx', 'Protection des données', 'Repère les données sensibles qui sortent par mail, cloud ou USB.', 'Entreprise', 1260, 'p'],
  ['c90', 'Chiffrement des postes (BitLocker / LUKS)', 'Sygnx', 'windows', 'Protection des données', 'Active et vérifie le chiffrement, conserve les clés de secours.', 'Gratuit', 3560, 'p'],
  ['c91', 'Surveillance des partages de fichiers', 'Sygnx', 'sygnx', 'Protection des données', 'Liens publics, partages externes et accès anormaux aux dossiers.', 'Pro', 1430],
];

export const catalog: CatalogItem[] = R.map(([id, name, vendor, icon, category, desc, tier, installs, flags = '']) => ({
  id, name, vendor, icon, category, desc, tier, installs, official: !flags.includes('c'), popular: flags.includes('p') || undefined,
  version: `${(installs % 7) + 1}.${installs % 13}.${installs % 5}`,
}));

// ---------------------------------------------------------------- État installé + configuration
export type Config = Record<string, string | boolean | number>;
export interface Installed { at: string; machines: string[]; config: Config; updatedAt?: string; updatedBy?: string }
type State = Record<string, Installed>;

const isConfig = (v: unknown): v is Config => isPlainObject(v) && Object.values(v).every(x => ['string', 'boolean', 'number'].includes(typeof x) && (typeof x !== 'string' || x.length <= 4000));
const isInstalled = (v: unknown): v is Installed => isPlainObject(v) && typeof v.at === 'string' && Array.isArray(v.machines) && v.machines.every(m => typeof m === 'string') && isConfig(v.config);
const isState = (v: unknown): v is State => isPlainObject(v) && Object.keys(v).length <= 500 && Object.entries(v).every(([k, x]) => /^c\d{1,3}$/.test(k) && isInstalled(x));

const SEEDED = ['c2', 'c3', 'c5', 'c9', 'c20', 'c53', 'c62'];
const seed = (): State => Object.fromEntries(SEEDED.map(id => {
  const item = catalog.find(c => c.id === id)!;
  return [id, { at: '2026-11-20T09:00:00.000Z', machines: ['m1', 'm2', 'm4', 'm6'], config: defaults(item) }];
}));
export const installedStore = persisted<State>('vigilo-catalog', isState, seed);
export const useInstalled = () => useStore(installedStore);

/** Champs modifiés entre deux configurations (pour le journal). */
export function diffConfig(before: Config, after: Config) {
  return Object.keys(after).filter(k => before[k] !== after[k]);
}
