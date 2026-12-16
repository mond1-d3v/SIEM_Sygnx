// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// ============================================================================
// Données de la console.
// - Mode démo : jeux de données FACTICES ci-dessous (aucune machine réelle).
// - Espace réel : tableaux vides au chargement, remplis sur place par src/data/remote.ts à partir de l'API
//   (/api/console/snapshot) avec les données envoyées par les agents. Sans agent connecté, tout reste vide.
// ============================================================================
import { isDemo } from '../security/storage';

/** Espace figé au chargement de la page (voir security/storage.ts). */
export const DEMO = isDemo();

export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type OS = 'ubuntu' | 'debian' | 'redhat' | 'rocky' | 'windows' | 'proxmox' | 'vmware' | 'pfsense' | 'truenas' | 'linux';
export type Kind = 'server' | 'vm' | 'workstation' | 'firewall' | 'nas' | 'hypervisor' | 'container';

export interface Machine {
  id: string; name: string; ip: string; os: OS; osLabel: string; kind: Kind;
  site: string; role: string; cores: number; ramGb: number; gpu?: string;
  status: 'online' | 'warning' | 'offline'; uptime: string; score: number;
  base: { cpu: number; ram: number; gpu: number; disk: number; net: number; temp: number };
  tags: string[];
  /** Espace réel : informations de l'agent installé sur la machine. */
  agent?: { id: string; version: string; lastSeen: number | null; enrolledAt: number; platform: string; kernel: string };
  ports?: { port: number; addr: string }[];
  updates?: { pending: number; security: number };
  packages?: number;
}

export const machines: Machine[] = DEMO ? [
  { id: 'm1', name: 'pve-node-01', ip: '10.0.10.11', os: 'proxmox', osLabel: 'Proxmox VE 8.3', kind: 'hypervisor', site: 'Paris DC1', role: 'Hyperviseur', cores: 64, ramGb: 512, status: 'online', uptime: '142 j', score: 88, base: { cpu: 46, ram: 71, gpu: 0, disk: 58, net: 420, temp: 54 }, tags: ['prod', 'cluster-a'] },
  { id: 'm2', name: 'pve-node-02', ip: '10.0.10.12', os: 'proxmox', osLabel: 'Proxmox VE 8.3', kind: 'hypervisor', site: 'Paris DC1', role: 'Hyperviseur', cores: 64, ramGb: 512, status: 'online', uptime: '142 j', score: 86, base: { cpu: 38, ram: 64, gpu: 0, disk: 52, net: 360, temp: 51 }, tags: ['prod', 'cluster-a'] },
  { id: 'm3', name: 'esxi-lyon-01', ip: '10.20.0.5', os: 'vmware', osLabel: 'VMware ESXi 8.0 U3', kind: 'hypervisor', site: 'Lyon DC2', role: 'Hyperviseur', cores: 48, ramGb: 384, status: 'online', uptime: '61 j', score: 79, base: { cpu: 55, ram: 77, gpu: 0, disk: 66, net: 280, temp: 57 }, tags: ['prod', 'vsphere'] },
  { id: 'm4', name: 'web-front-01', ip: '10.0.20.21', os: 'ubuntu', osLabel: 'Ubuntu 24.04 LTS', kind: 'vm', site: 'Paris DC1', role: 'Serveur web (nginx)', cores: 8, ramGb: 16, status: 'online', uptime: '38 j', score: 74, base: { cpu: 31, ram: 58, gpu: 0, disk: 41, net: 190, temp: 0 }, tags: ['prod', 'dmz'] },
  { id: 'm5', name: 'web-front-02', ip: '10.0.20.22', os: 'ubuntu', osLabel: 'Ubuntu 24.04 LTS', kind: 'vm', site: 'Paris DC1', role: 'Serveur web (nginx)', cores: 8, ramGb: 16, status: 'warning', uptime: '38 j', score: 61, base: { cpu: 82, ram: 79, gpu: 0, disk: 44, net: 240, temp: 0 }, tags: ['prod', 'dmz'] },
  { id: 'm6', name: 'db-pg-primary', ip: '10.0.30.10', os: 'debian', osLabel: 'Debian 12', kind: 'vm', site: 'Paris DC1', role: 'PostgreSQL 16', cores: 16, ramGb: 64, status: 'online', uptime: '96 j', score: 83, base: { cpu: 42, ram: 83, gpu: 0, disk: 72, net: 130, temp: 0 }, tags: ['prod', 'data'] },
  { id: 'm7', name: 'dc-ad-01', ip: '10.0.40.5', os: 'windows', osLabel: 'Windows Server 2022', kind: 'vm', site: 'Paris DC1', role: 'Contrôleur de domaine AD', cores: 4, ramGb: 16, status: 'warning', uptime: '27 j', score: 58, base: { cpu: 22, ram: 61, gpu: 0, disk: 49, net: 60, temp: 0 }, tags: ['prod', 'identity'] },
  { id: 'm8', name: 'ml-gpu-01', ip: '10.0.50.8', os: 'rocky', osLabel: 'Rocky Linux 9.4', kind: 'server', site: 'Paris DC1', role: 'Calcul IA', cores: 32, ramGb: 256, gpu: 'NVIDIA L40S ×2', status: 'online', uptime: '12 j', score: 81, base: { cpu: 64, ram: 69, gpu: 87, disk: 61, net: 520, temp: 71 }, tags: ['r&d'] },
  { id: 'm9', name: 'fw-edge-01', ip: '10.0.0.1', os: 'pfsense', osLabel: 'pfSense Plus 24.11', kind: 'firewall', site: 'Paris DC1', role: 'Pare-feu périmétrique', cores: 8, ramGb: 16, status: 'online', uptime: '210 j', score: 92, base: { cpu: 18, ram: 34, gpu: 0, disk: 22, net: 940, temp: 48 }, tags: ['edge'] },
  { id: 'm10', name: 'nas-backup-01', ip: '10.0.60.4', os: 'truenas', osLabel: 'TrueNAS SCALE 24.10', kind: 'nas', site: 'Lyon DC2', role: 'Sauvegardes', cores: 8, ramGb: 64, status: 'online', uptime: '88 j', score: 90, base: { cpu: 12, ram: 48, gpu: 0, disk: 81, net: 310, temp: 44 }, tags: ['backup'] },
  { id: 'm11', name: 'rh-app-01', ip: '10.20.10.14', os: 'redhat', osLabel: 'RHEL 9.5', kind: 'vm', site: 'Lyon DC2', role: 'ERP interne', cores: 8, ramGb: 32, status: 'online', uptime: '54 j', score: 77, base: { cpu: 27, ram: 52, gpu: 0, disk: 38, net: 80, temp: 0 }, tags: ['prod'] },
  { id: 'm12', name: 'pc-compta-07', ip: '10.0.100.57', os: 'windows', osLabel: 'Windows 11 Pro 24H2', kind: 'workstation', site: 'Siège Paris', role: 'Poste utilisateur', cores: 8, ramGb: 16, status: 'offline', uptime: '—', score: 49, base: { cpu: 0, ram: 0, gpu: 0, disk: 63, net: 0, temp: 0 }, tags: ['poste'] },
] : [];

// ---------------------------------------------------------------- Security score
export interface Finding {
  id: string; title: string; detail: string; sev: Sev; impact: number; category: string;
  assets: string[]; fix: string; command: string; needsRoot: boolean; auto: boolean;
}
export const findings: Finding[] = DEMO ? [
  { id: 'f1', title: 'Port 22 (SSH) exposé publiquement', detail: 'fw-edge-01 redirige 0.0.0.0/0:22 vers web-front-01. Brute-force observé (1 240 tentatives / 24 h).', sev: 'critical', impact: 6, category: 'Réseau', assets: ['fw-edge-01', 'web-front-01'], fix: "Restreindre SSH au VPN d'administration", command: 'pfctl -t admin_vpn -T add 10.8.0.0/24 && sygnx-fw rule set wan-ssh --source admin_vpn', needsRoot: true, auto: true },
  { id: 'f2', title: 'Identifiants en clair dans un fichier', detail: 'C:\\Users\\e.lambert\\Desktop\\acces_vpn.txt contient un couple identifiant / mot de passe (pc-compta-07 — 10.0.100.57).', sev: 'critical', impact: 5, category: 'Données sensibles', assets: ['pc-compta-07'], fix: 'Mettre le fichier en quarantaine et forcer le changement de mot de passe', command: 'sygnx-agent quarantine --path "C:\\Users\\e.lambert\\Desktop\\acces_vpn.txt" && Set-ADUser e.lambert -ChangePasswordAtLogon $true', needsRoot: true, auto: true },
  { id: 'f3', title: 'Mise à jour cumulative Windows manquante (KB5048661)', detail: 'dc-ad-01 et pc-compta-07 n\'ont pas reçu le correctif de décembre — corrige CVE-2026-21307 (RCE, exploitée).', sev: 'high', impact: 4, category: 'Mises à jour', assets: ['dc-ad-01', 'pc-compta-07'], fix: 'Installer KB5048661 et planifier le redémarrage', command: 'Install-WindowsUpdate -KBArticleID KB5048661 -AcceptAll -ScheduleReboot "02:00"', needsRoot: true, auto: true },
  { id: 'f4', title: 'Paquet OpenSSL vulnérable', detail: 'openssl 3.0.13 sur 3 hôtes Ubuntu/Debian (CVE-2026-0115).', sev: 'high', impact: 2, category: 'Paquets', assets: ['web-front-01', 'web-front-02', 'db-pg-primary'], fix: 'Mettre à jour openssl et redémarrer les services dépendants', command: 'apt-get update && apt-get install --only-upgrade -y openssl libssl3 && needrestart -r a', needsRoot: true, auto: true },
  { id: 'f5', title: 'SMBv1 activé', detail: 'Protocole obsolète actif sur dc-ad-01.', sev: 'medium', impact: 1, category: 'Configuration', assets: ['dc-ad-01'], fix: 'Désactiver SMBv1', command: 'Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force', needsRoot: true, auto: true },
  { id: 'f6', title: 'En-têtes HTTP de sécurité absents', detail: 'HSTS et Content-Security-Policy manquants sur api.exemple.fr.', sev: 'medium', impact: 1, category: 'Web', assets: ['web-front-01', 'web-front-02'], fix: 'Ajouter HSTS + CSP dans nginx', command: 'sygnx-fix nginx-headers --hsts --csp default && nginx -t && systemctl reload nginx', needsRoot: true, auto: true },
  { id: 'f7', title: 'Compte de service sans expiration de mot de passe', detail: 'svc_backup : mot de passe inchangé depuis 612 jours.', sev: 'medium', impact: 1, category: 'Identités', assets: ['dc-ad-01'], fix: 'Basculer svc_backup en gMSA', command: 'New-ADServiceAccount -Name svc_backup_gmsa -DNSHostName dc-ad-01.corp.local', needsRoot: true, auto: false },
  { id: 'f8', title: 'Journalisation auditd incomplète', detail: 'Règles execve non configurées sur rh-app-01.', sev: 'low', impact: 1, category: 'Journalisation', assets: ['rh-app-01'], fix: 'Appliquer le profil auditd CIS niveau 1', command: 'sygnx-fix auditd --profile cis-l1', needsRoot: true, auto: true },
  { id: 'f9', title: 'Historique shell lisible par le groupe', detail: '~/.bash_history en 0644 pour 2 utilisateurs.', sev: 'low', impact: 1, category: 'Fichiers', assets: ['web-front-02'], fix: 'Restreindre les permissions à 0600', command: 'chmod 600 /home/*/.bash_history', needsRoot: false, auto: true },
] : [];

export const scoreHistory: number[] = DEMO ? [71, 72, 72, 74, 73, 75, 76, 74, 77, 78, 77, 79, 80, 78] : [];

// ---------------------------------------------------------------- CVE
export interface Cve { id: string; title: string; cvss: number; epss: number; kev: boolean; pkg: string; fixed: string; machines: string[]; published: string; }
export const cves: Cve[] = DEMO ? [
  { id: 'CVE-2026-21307', title: 'Windows SMB Client — exécution de code à distance', cvss: 9.8, epss: 0.947, kev: true, pkg: 'Windows (KB5048661)', fixed: 'KB5048661', machines: ['dc-ad-01', 'pc-compta-07'], published: '10/12/2026' },
  { id: 'CVE-2026-0115', title: 'OpenSSL — dépassement de tampon dans X.509', cvss: 8.1, epss: 0.412, kev: false, pkg: 'openssl 3.0.13', fixed: '3.0.15', machines: ['web-front-01', 'web-front-02', 'db-pg-primary'], published: '02/12/2026' },
  { id: 'CVE-2026-3891', title: 'nginx — corruption mémoire module HTTP/3', cvss: 7.5, epss: 0.188, kev: false, pkg: 'nginx 1.26.1', fixed: '1.26.3', machines: ['web-front-01', 'web-front-02'], published: '21/11/2026' },
  { id: 'CVE-2026-1442', title: 'Proxmox VE — élévation de privilèges via API', cvss: 8.8, epss: 0.071, kev: false, pkg: 'pve-manager 8.3.1', fixed: '8.3.2', machines: ['pve-node-01', 'pve-node-02'], published: '18/11/2026' },
  { id: 'CVE-2026-2210', title: 'VMware ESXi — évasion de VM (VMCI)', cvss: 9.3, epss: 0.356, kev: true, pkg: 'ESXi 8.0 U3', fixed: '8.0 U3c', machines: ['esxi-lyon-01'], published: '05/11/2026' },
  { id: 'CVE-2026-0981', title: 'PostgreSQL — injection SQL via extension', cvss: 6.5, epss: 0.024, kev: false, pkg: 'postgresql 16.3', fixed: '16.5', machines: ['db-pg-primary'], published: '29/10/2026' },
  { id: 'CVE-2026-4470', title: 'sudo — contournement chroot', cvss: 7.8, epss: 0.093, kev: false, pkg: 'sudo 1.9.15', fixed: '1.9.17', machines: ['rh-app-01', 'ml-gpu-01'], published: '14/10/2026' },
  { id: 'CVE-2026-5532', title: 'NVIDIA GPU driver — déni de service', cvss: 5.5, epss: 0.006, kev: false, pkg: 'nvidia-driver 550.90', fixed: '550.127', machines: ['ml-gpu-01'], published: '08/10/2026' },
  { id: 'CVE-2026-0042', title: 'curl — fuite d\'identifiants sur redirection', cvss: 4.3, epss: 0.011, kev: false, pkg: 'curl 8.5.0', fixed: '8.11.1', machines: ['web-front-01', 'rh-app-01', 'db-pg-primary', 'ml-gpu-01'], published: '30/09/2026' },
] : [];

// ---------------------------------------------------------------- Logs
export interface LogLine { id: number; ts: string; host: string; source: string; level: 'critical' | 'error' | 'warning' | 'info' | 'debug'; msg: string; fields: Record<string, string>; }
const L = (id: number, ts: string, host: string, source: string, level: LogLine['level'], msg: string, fields: Record<string, string>): LogLine => ({ id, ts, host, source, level, msg, fields });
export const logs: LogLine[] = DEMO ? [
  L(1, '14:06:52', 'fw-edge-01', 'suricata', 'critical', 'ET EXPLOIT tentative d\'exploitation Log4Shell détectée', { src_ip: '185.220.101.44', dest_ip: '10.0.20.21', dest_port: '443', signature_id: '2034647', action: 'blocked', country: 'DE' }),
  L(2, '14:06:44', 'web-front-01', 'auth', 'info', 'Connexion SSH acceptée pour t.lefevre', { user: 't.lefevre', src_ip: '10.8.0.14', method: 'publickey', session: 'a91f' }),
  L(3, '14:06:31', 'web-front-01', 'sshd', 'warning', '312 échecs d\'authentification SSH en 5 min', { src_ip: '45.155.205.12', user: 'root', count: '312', country: 'NL' }),
  L(4, '14:05:58', 'dc-ad-01', 'windows-security', 'warning', 'Compte verrouillé : n.garnier (Event 4740)', { event_id: '4740', user: 'n.garnier', caller: 'PC-COMPTA-07' }),
  L(5, '14:05:40', 'db-pg-primary', 'postgresql', 'error', 'Échec d\'authentification par mot de passe pour l\'utilisateur « app_ro »', { db: 'erp', user: 'app_ro', client: '10.0.20.22' }),
  L(6, '14:05:12', 'ml-gpu-01', 'kernel', 'warning', 'GPU 1 : température élevée (84 °C), throttling activé', { gpu: '1', temp_c: '84', model: 'L40S' }),
  L(7, '14:04:55', 'web-front-02', 'nginx', 'error', 'upstream timed out (110) lors de la lecture de la réponse', { upstream: '10.0.30.10:5432', uri: '/api/v2/orders', status: '504', latency_ms: '30001' }),
  L(8, '14:04:21', 'pve-node-01', 'pve', 'info', 'Sauvegarde VM 104 terminée (32,4 Go en 6 min 12 s)', { vmid: '104', size: '32.4G', target: 'nas-backup-01' }),
  L(9, '14:03:47', 'fw-edge-01', 'suricata', 'warning', 'ET SCAN balayage Nmap SYN détecté', { src_ip: '91.92.248.7', ports: '1-1024', action: 'alert' }),
  L(10, '14:03:10', 'dc-ad-01', 'windows-security', 'info', 'Ajout de membre au groupe « Admins du domaine »', { event_id: '4728', member: 'svc_deploy', by: 't.lefevre' }),
  L(11, '14:02:33', 'rh-app-01', 'systemd', 'info', 'erp-worker.service redémarré avec succès', { unit: 'erp-worker.service', result: 'success' }),
  L(12, '14:01:59', 'esxi-lyon-01', 'vpxa', 'debug', 'Synchronisation inventaire vCenter', { objects: '148', duration_ms: '842' }),
  L(13, '14:01:20', 'nas-backup-01', 'zfs', 'info', 'Scrub du pool « tank » terminé, 0 erreur', { pool: 'tank', errors: '0' }),
  L(14, '14:00:48', 'web-front-01', 'modsecurity', 'error', 'Injection SQL bloquée (règle 942100)', { src_ip: '103.75.190.11', uri: '/search?q=1%27%20OR%201=1', rule: '942100' }),
  L(15, '14:00:02', 'pc-compta-07', 'defender', 'critical', 'Fichier malveillant détecté : Trojan:Win32/AgentTesla', { path: 'C:\\Users\\e.lambert\\Downloads\\facture_1207.exe', action: 'quarantined' }),
] : [];

// ---------------------------------------------------------------- Scans
export interface Scan { id: string; name: string; type: string; tool: string; schedule: string; targets: string[]; last: string; status: 'success' | 'running' | 'failed' | 'scheduled'; findings: { c: number; h: number; m: number; l: number }; duration: string; }
export const scans: Scan[] = DEMO ? [
  { id: 's1', name: 'Audit hebdo vulnérabilités', type: 'Vulnérabilités', tool: 'OpenVAS / Greenbone', schedule: 'Lundi 02:00', targets: ['web-front-01', 'web-front-02', 'db-pg-primary', 'rh-app-01', 'ml-gpu-01', 'dc-ad-01'], last: 'il y a 2 j', status: 'success', findings: { c: 2, h: 5, m: 11, l: 23 }, duration: '47 min' },
  { id: 's2', name: 'Découverte réseau complète', type: 'Découverte', tool: 'Nmap', schedule: 'Toutes les 6 h', targets: machines.map(m => m.name), last: 'il y a 38 min', status: 'running', findings: { c: 0, h: 1, m: 3, l: 9 }, duration: '—' },
  { id: 's3', name: 'Conformité CIS Linux', type: 'Conformité', tool: 'Lynis + CIS-CAT', schedule: 'Quotidien 03:30', targets: ['web-front-01', 'web-front-02', 'db-pg-primary', 'rh-app-01', 'ml-gpu-01'], last: 'il y a 10 h', status: 'success', findings: { c: 0, h: 3, m: 14, l: 31 }, duration: '12 min' },
  { id: 's4', name: 'Scan images conteneurs', type: 'Conteneurs', tool: 'Trivy', schedule: 'À chaque build', targets: ['pve-node-01', 'pve-node-02'], last: 'il y a 1 h', status: 'success', findings: { c: 1, h: 4, m: 8, l: 2 }, duration: '3 min' },
  { id: 's5', name: 'Audit Active Directory', type: 'Identités', tool: 'PingCastle', schedule: 'Mensuel', targets: ['dc-ad-01'], last: 'il y a 12 j', status: 'failed', findings: { c: 0, h: 0, m: 0, l: 0 }, duration: '—' },
  { id: 's6', name: 'Recherche de secrets', type: 'Données sensibles', tool: 'Gitleaks + agent Sygnx', schedule: 'Quotidien 01:00', targets: ['pc-compta-07', 'web-front-01', 'rh-app-01'], last: 'il y a 13 h', status: 'success', findings: { c: 1, h: 0, m: 2, l: 0 }, duration: '6 min' },
  { id: 's7', name: 'Scan hyperviseurs', type: 'Vulnérabilités', tool: 'OpenVAS / Greenbone', schedule: 'Dimanche 04:00', targets: ['pve-node-01', 'pve-node-02', 'esxi-lyon-01'], last: '—', status: 'scheduled', findings: { c: 0, h: 0, m: 0, l: 0 }, duration: '—' },
] : [];

// ---------------------------------------------------------------- APIs
export interface Api { id: string; name: string; url: string; method: string; status: 'up' | 'degraded' | 'down'; p50: number; p95: number; uptime: number; tls: string; grade: string; issues: string[]; }
export const apis: Api[] = DEMO ? [
  { id: 'a1', name: 'API Commandes', url: 'https://api.exemple.fr/v2/orders', method: 'GET', status: 'up', p50: 84, p95: 212, uptime: 99.98, tls: 'TLS 1.3', grade: 'A', issues: [] },
  { id: 'a2', name: 'API Authentification', url: 'https://auth.exemple.fr/oauth/token', method: 'POST', status: 'up', p50: 121, p95: 340, uptime: 99.95, tls: 'TLS 1.3', grade: 'A-', issues: ['Pas de rate-limit sur /token'] },
  { id: 'a3', name: 'API Paiements', url: 'https://pay.exemple.fr/v1/charges', method: 'POST', status: 'degraded', p50: 412, p95: 1840, uptime: 99.41, tls: 'TLS 1.2', grade: 'B', issues: ['Latence p95 > 1 s', 'TLS 1.2 uniquement', 'CORS trop permissif (*)'] },
  { id: 'a4', name: 'API Catalogue', url: 'https://api.exemple.fr/v2/products', method: 'GET', status: 'up', p50: 63, p95: 158, uptime: 100, tls: 'TLS 1.3', grade: 'A+', issues: [] },
  { id: 'a5', name: 'API ERP interne', url: 'http://erp.corp.local/api/', method: 'GET', status: 'down', p50: 0, p95: 0, uptime: 97.2, tls: 'Aucun (HTTP)', grade: 'F', issues: ['Service injoignable depuis 14:04', 'Trafic non chiffré', 'Version serveur divulguée'] },
  { id: 'a6', name: 'Webhook Facturation', url: 'https://hooks.exemple.fr/billing', method: 'POST', status: 'up', p50: 145, p95: 290, uptime: 99.9, tls: 'TLS 1.3', grade: 'B+', issues: ['Signature HMAC non vérifiée'] },
] : [];

// ---------------------------------------------------------------- Users / audit
export interface User { login: string; name: string; role: 'admin' | 'sudoer' | 'user'; roleLabel: string; mfa: boolean; last: string; }
export const users: User[] = DEMO ? [
  { login: 't.lefevre', name: 'Thomas Lefèvre', role: 'admin', roleLabel: 'admin', mfa: true, last: '14/12/2026 14:06' },
  { login: 'c.rousseau', name: 'Camille Rousseau', role: 'sudoer', roleLabel: 'user « sudoer »', mfa: true, last: '14/12/2026 11:42' },
  { login: 'l.moreau', name: 'Léa Moreau', role: 'user', roleLabel: 'user « no sudoer »', mfa: false, last: '14/12/2026 09:15' },
  { login: 'n.garnier', name: 'Nicolas Garnier', role: 'user', roleLabel: 'user « no sudoer »', mfa: true, last: '13/12/2026 17:58' },
  { login: 'e.lambert', name: 'Emma Lambert', role: 'user', roleLabel: 'user « no sudoer »', mfa: false, last: '12/12/2026 16:20' },
] : [];
export interface Audit { ts: string; login: string; action: string; target?: string; result: 'success' | 'failed' | 'info'; ip: string; }
export const audit: Audit[] = DEMO ? [
  { ts: '14/12/2026 14:06:44', login: 't.lefevre', action: 'Connexion', result: 'success', ip: '10.8.0.14' },
  { ts: '14/12/2026 14:07:10', login: 't.lefevre', action: 'Consultation du score de sécurité', result: 'info', ip: '10.8.0.14' },
  { ts: '14/12/2026 14:09:31', login: 't.lefevre', action: 'Correctif lancé (root + 2FA) : Désactiver SMBv1', target: 'dc-ad-01', result: 'success', ip: '10.8.0.14' },
  { ts: '14/12/2026 14:12:02', login: 't.lefevre', action: 'Modification du scan « Audit hebdo vulnérabilités »', result: 'success', ip: '10.8.0.14' },
  { ts: '14/12/2026 11:42:18', login: 'c.rousseau', action: 'Connexion', result: 'success', ip: '10.8.0.22' },
  { ts: '14/12/2026 11:50:03', login: 'c.rousseau', action: 'Installation catalogue : Suricata IDS', target: 'rh-app-01', result: 'success', ip: '10.8.0.22' },
  { ts: '14/12/2026 09:15:40', login: 'l.moreau', action: 'Connexion', result: 'success', ip: '10.0.100.31' },
  { ts: '14/12/2026 09:21:12', login: 'l.moreau', action: 'Export CSV des logs (filtre : nginx)', result: 'info', ip: '10.0.100.31' },
  { ts: '14/12/2026 09:24:55', login: 'l.moreau', action: 'Tentative de correctif root — refusée (droits insuffisants)', target: 'web-front-02', result: 'failed', ip: '10.0.100.31' },
  { ts: '13/12/2026 17:58:02', login: 'n.garnier', action: 'Connexion', result: 'success', ip: '10.0.100.44' },
  { ts: '13/12/2026 17:56:41', login: 'n.garnier', action: 'Connexion', result: 'failed', ip: '10.0.100.44' },
  { ts: '13/12/2026 17:56:12', login: 'n.garnier', action: 'Connexion', result: 'failed', ip: '10.0.100.44' },
  { ts: '12/12/2026 16:20:09', login: 'e.lambert', action: 'Connexion', result: 'success', ip: '10.0.100.57' },
  { ts: '12/12/2026 16:31:47', login: 'e.lambert', action: 'Création d\'un tableau de bord « Mes postes »', result: 'success', ip: '10.0.100.57' },
  { ts: '15/02/2027 17:00:34', login: 'l.moreau', action: 'Connexion', result: 'failed', ip: '10.0.100.31' },
] : [];

// ---------------------------------------------------------------- Connectors
export interface Connector { id: string; name: string; icon: string; desc: string; status: 'connected' | 'error' | 'available'; detail?: string; cat?: string; }
export const connectors: Connector[] = [
  { id: 'k1', name: 'Active Directory', icon: 'ad', desc: 'Utilisateurs, groupes, GPO, comptes à privilèges.', status: 'connected', detail: 'corp.local · 412 comptes · sync il y a 4 min' },
  { id: 'k2', name: 'Proxmox VE', icon: 'proxmox', desc: 'Inventaire des nœuds, VM, conteneurs LXC et sauvegardes.', status: 'connected', detail: 'cluster-a · 2 nœuds · 38 VM' },
  { id: 'k3', name: 'VMware vSphere', icon: 'vmware', desc: 'vCenter, hôtes ESXi, datastores, réseaux distribués.', status: 'connected', detail: 'vcenter-lyon · 1 hôte · 24 VM' },
  { id: 'k4', name: 'Amazon Web Services', icon: 'aws', desc: 'EC2, S3, IAM, Security Hub, CloudTrail.', status: 'error', detail: 'Clé IAM expirée — renouveler' },
  { id: 'k5', name: 'Microsoft Azure', icon: 'azure', desc: 'Entra ID, VM, Defender for Cloud, journaux d\'activité.', status: 'available' },
  { id: 'k6', name: 'Google Cloud', icon: 'gcp', desc: 'Compute Engine, IAM, Security Command Center.', status: 'available' },
  { id: 'k7', name: 'Kubernetes', icon: 'kubernetes', desc: 'Clusters, pods, RBAC, politiques réseau.', status: 'available' },
  { id: 'k8', name: 'Okta', icon: 'okta', desc: 'Journaux d\'authentification et MFA.', status: 'available' },
  { id: 'k9', name: 'pfSense / OPNsense', icon: 'pfsense', desc: 'Règles de pare-feu, NAT, VPN, journaux.', status: 'connected', detail: 'fw-edge-01 · 128 règles' },
  { id: 'k10', name: 'GitLab', icon: 'gitlab', desc: 'Analyse des Dockerfile, IaC et pipelines CI.', status: 'connected', detail: '14 dépôts surveillés' },
  { id: 'k11', name: 'GitHub', icon: 'github', desc: 'Dépôts, Dependabot, secrets exposés.', status: 'available' },
  { id: 'k12', name: 'Slack', icon: 'slack', desc: 'Notifications d\'alertes et validation de correctifs.', status: 'available' },
  { id: 'k13', name: "Microsoft 365", icon: 'microsoft', desc: "Journaux d'audit unifiés, Exchange Online, SharePoint et Teams.", status: 'connected', detail: "groupe-horizon.example · 412 boîtes · sync il y a 6 min", cat: "Annuaires & identités" },
  { id: 'k14', name: "Keycloak", icon: 'keycloak', desc: "Royaumes, clients et événements de connexion.", status: 'available', cat: "Annuaires & identités" },
  { id: 'k15', name: "Auth0", icon: 'auth0', desc: "Connexions de vos clients, attaques par bourrage d'identifiants.", status: 'available', cat: "Annuaires & identités" },
  { id: 'k16', name: "JumpCloud", icon: 'jumpcloud', desc: "Annuaire cloud, appareils et politiques MFA.", status: 'available', cat: "Annuaires & identités" },
  { id: 'k17', name: "Bitwarden", icon: 'bitwarden', desc: "Événements du coffre d'équipe, comptes sans 2FA.", status: 'available', cat: "Annuaires & identités" },
  { id: 'k18', name: "OVHcloud", icon: 'ovh', desc: "Instances Public Cloud, serveurs dédiés, IP exposées.", status: 'available', cat: "Cloud" },
  { id: 'k19', name: "Scaleway", icon: 'scaleway', desc: "Instances, buckets, groupes de sécurité.", status: 'available', cat: "Cloud" },
  { id: 'k20', name: "Hetzner Cloud", icon: 'hetzner', desc: "Serveurs, pare-feu et réseaux privés.", status: 'available', cat: "Cloud" },
  { id: 'k21', name: "DigitalOcean", icon: 'digitalocean', desc: "Droplets, Spaces, bases managées.", status: 'available', cat: "Cloud" },
  { id: 'k22', name: "Oracle Cloud", icon: 'oracle', desc: "Compartiments, IAM et Cloud Guard.", status: 'available', cat: "Cloud" },
  { id: 'k23', name: "Cloudflare", icon: 'cloudflare', desc: "Zones DNS, WAF, tunnels et accès Zero Trust.", status: 'connected', detail: "3 zones · WAF actif", cat: "Cloud" },
  { id: 'k24', name: "OpenStack", icon: 'openstack', desc: "Projets, instances et groupes de sécurité.", status: 'available', cat: "Virtualisation" },
  { id: 'k25', name: "Microsoft Hyper-V", icon: 'windows', desc: "Hôtes, machines virtuelles et points de contrôle.", status: 'available', cat: "Virtualisation" },
  { id: 'k26', name: "Nutanix AHV", icon: 'nutanix', desc: "Clusters, VM et instantanés Prism.", status: 'available', cat: "Virtualisation" },
  { id: 'k27', name: "Citrix", icon: 'citrix', desc: "Sessions VDI et passerelles NetScaler.", status: 'available', cat: "Virtualisation" },
  { id: 'k28', name: "Fortinet FortiGate", icon: 'fortinet', desc: "Règles, VPN SSL, journaux et version du firmware.", status: 'available', cat: "Réseau & sécurité" },
  { id: 'k29', name: "Cisco Meraki", icon: 'cisco', desc: "Réseaux, clients Wi-Fi et événements de sécurité.", status: 'available', cat: "Réseau & sécurité" },
  { id: 'k30', name: "Ubiquiti UniFi", icon: 'ubiquiti', desc: "Points d'accès, commutateurs, appareils inconnus.", status: 'available', cat: "Réseau & sécurité" },
  { id: 'k31', name: "MikroTik", icon: 'mikrotik', desc: "Routeurs des sites distants, règles et versions.", status: 'available', cat: "Réseau & sécurité" },
  { id: 'k32', name: "F5 BIG-IP", icon: 'f5', desc: "Répartiteurs, profils TLS et WAF.", status: 'available', cat: "Réseau & sécurité" },
  { id: 'k33', name: "CrowdStrike Falcon", icon: 'crowdstrike', desc: "Détections EDR, hôtes et incidents.", status: 'available', cat: "Outils de sécurité" },
  { id: 'k34', name: "SentinelOne", icon: 'sentinelone', desc: "Menaces, agents et actions de remédiation.", status: 'available', cat: "Outils de sécurité" },
  { id: 'k35', name: "Microsoft Defender", icon: 'microsoft', desc: "Alertes Defender for Endpoint et vulnérabilités.", status: 'connected', detail: "298 postes · 2 alertes ouvertes", cat: "Outils de sécurité" },
  { id: 'k36', name: "Tenable", icon: 'tenable', desc: "Résultats Nessus / Tenable.io importés et dédoublonnés.", status: 'available', cat: "Outils de sécurité" },
  { id: 'k37', name: "Qualys", icon: 'qualys', desc: "Vulnérabilités et inventaire des agents Qualys.", status: 'available', cat: "Outils de sécurité" },
  { id: 'k41', name: "Veeam Backup & Replication", icon: 'veeam', desc: "Travaux, résultats et copies immuables.", status: 'connected', detail: "24 travaux · dernier échec il y a 3 j", cat: "Sauvegarde & stockage" },
  { id: 'k42', name: "Synology", icon: 'synology', desc: "Santé des NAS, instantanés et Active Backup.", status: 'available', cat: "Sauvegarde & stockage" },
  { id: 'k43', name: "TrueNAS", icon: 'truenas', desc: "Pools, réplication et alertes disques.", status: 'available', cat: "Sauvegarde & stockage" },
  { id: 'k44', name: "Backblaze B2", icon: 'backblaze', desc: "Buckets, verrouillage d'objets, clés d'application.", status: 'available', cat: "Sauvegarde & stockage" },
  { id: 'k45', name: "Jira", icon: 'jira', desc: "Création automatique de tickets pour chaque correctif.", status: 'connected', detail: "projet SEC · 12 tickets ouverts", cat: "Tickets & astreinte" },
  { id: 'k46', name: "ServiceNow", icon: 'servicenow', desc: "Incidents et changements ITIL synchronisés.", status: 'available', cat: "Tickets & astreinte" },
  { id: 'k47', name: "Zendesk", icon: 'zendesk', desc: "Tickets du support liés aux incidents.", status: 'available', cat: "Tickets & astreinte" },
  { id: 'k48', name: "PagerDuty", icon: 'pagerduty', desc: "Astreinte : escalade des alertes critiques.", status: 'available', cat: "Tickets & astreinte" },
  { id: 'k49', name: "Opsgenie", icon: 'opsgenie', desc: "Plannings d'astreinte et accusés de réception.", status: 'available', cat: "Tickets & astreinte" },
  { id: 'k50', name: "Microsoft Teams", icon: 'teams', desc: "Alertes dans un canal, validation des correctifs.", status: 'available', cat: "Messagerie & alertes" },
  { id: 'k51', name: "Mattermost", icon: 'mattermost', desc: "Notifications sur votre messagerie auto-hébergée.", status: 'available', cat: "Messagerie & alertes" },
  { id: 'k52', name: "Discord", icon: 'discord', desc: "Webhooks pour les petites équipes.", status: 'available', cat: "Messagerie & alertes" },
  { id: 'k53', name: "E-mail (SMTP)", icon: 'sygnx', desc: "Alertes par e-mail via votre serveur d'envoi, avec un modèle HTML personnalisable.", status: 'connected', detail: "smtp.groupe-horizon.example · TLS", cat: "Messagerie & alertes" },
  { id: 'k54', name: "Webhook générique", icon: 'sygnx', desc: "Envoyez chaque événement signé (HMAC) vers n'importe quel outil.", status: 'available', cat: "Messagerie & alertes" },
  { id: 'k55', name: "Bitbucket", icon: 'bitbucket', desc: "Dépôts, pipelines et secrets exposés.", status: 'available', cat: "DevOps" },
  { id: 'k56', name: "Jenkins", icon: 'jenkins', desc: "Résultats de sécurité des pipelines.", status: 'available', cat: "DevOps" },
  { id: 'k57', name: "Terraform Cloud", icon: 'terraform', desc: "Plans, dérive de configuration et politiques.", status: 'available', cat: "DevOps" },
  { id: 'k58', name: "Ansible AWX", icon: 'ansible', desc: "Exécution des correctifs via vos playbooks.", status: 'available', cat: "DevOps" },
  { id: 'k59', name: "Docker Hub", icon: 'docker', desc: "Images publiées et failles des tags.", status: 'available', cat: "DevOps" },
];

/** Catégorie des premiers connecteurs (les suivants la portent directement). */
const FIRST_CAT: Record<string, string> = { k1: 'Annuaires & identités', k2: 'Virtualisation', k3: 'Virtualisation', k4: 'Cloud', k5: 'Cloud', k6: 'Cloud', k7: 'Virtualisation', k8: 'Annuaires & identités', k9: 'Réseau & sécurité', k10: 'DevOps', k11: 'DevOps', k12: 'Messagerie & alertes' };
for (const c of connectors) {
  c.cat ??= FIRST_CAT[c.id];
  // Espace réel : aucun connecteur n'est branché tant que l'administrateur ne l'a pas configuré.
  if (!DEMO) { c.status = 'available'; delete c.detail; }
}
export const CONNECTOR_CATS = [...new Set(connectors.map(c => c.cat!))];

// ---------------------------------------------------------------- Hardening
const hardeningFilesDemo = [
  { file: 'services/api/Dockerfile', repo: 'gitlab/erp-backend', score: 54, issues: [
    { sev: 'high' as Sev, rule: 'DS002', title: 'Conteneur exécuté en root', line: 'USER root', fix: 'USER 10001:10001' },
    { sev: 'high' as Sev, rule: 'DS001', title: 'Image de base non épinglée (:latest)', line: 'FROM node:latest', fix: 'FROM node:22.12-alpine@sha256:…' },
    { sev: 'medium' as Sev, rule: 'DS026', title: 'Aucun HEALTHCHECK défini', line: '—', fix: 'HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1' },
    { sev: 'medium' as Sev, rule: 'SECRET', title: 'Secret dans une variable ENV', line: 'ENV DB_PASSWORD=Sup3rS3cret!', fix: 'Utiliser --secret au build / Vault au runtime' },
  ] },
  { file: 'infra/docker-compose.yml', repo: 'gitlab/infra', score: 68, issues: [
    { sev: 'high' as Sev, rule: 'DC-PRIV', title: 'privileged: true sur le service monitoring', line: 'privileged: true', fix: 'cap_add: [SYS_PTRACE] uniquement' },
    { sev: 'medium' as Sev, rule: 'DC-RO', title: 'Système de fichiers en écriture', line: '—', fix: 'read_only: true + tmpfs: /tmp' },
  ] },
  { file: 'k8s/deployment-web.yaml', repo: 'gitlab/infra', score: 81, issues: [
    { sev: 'medium' as Sev, rule: 'KSV-011', title: 'Limites CPU non définies', line: 'resources: {}', fix: 'resources.limits.cpu: "500m"' },
  ] },
  { file: 'terraform/aws/s3.tf', repo: 'gitlab/infra', score: 72, issues: [
    { sev: 'high' as Sev, rule: 'AVD-AWS-0088', title: 'Bucket S3 sans chiffrement par défaut', line: 'resource "aws_s3_bucket" "logs"', fix: 'aws_s3_bucket_server_side_encryption_configuration' },
  ] },
];
export const hardeningFiles: typeof hardeningFilesDemo = DEMO ? hardeningFilesDemo : [];

// ---------------------------------------------------------------- Pentest
const pentestsDemo = [
  { id: 'p1', name: 'Test externe — périmètre Internet', scope: 'IP publiques + *.exemple.fr', method: 'Boîte noire', progress: 100, status: 'Terminé', date: '02/12/2026', results: { c: 1, h: 3, m: 6, l: 8 } },
  { id: 'p2', name: 'Test interne — mouvement latéral AD', scope: 'VLAN 40, 100', method: 'Boîte grise', progress: 64, status: 'En cours', date: '14/12/2026', results: { c: 0, h: 2, m: 1, l: 0 } },
  { id: 'p3', name: 'Application web — ERP', scope: 'erp.corp.local', method: 'OWASP WSTG', progress: 0, status: 'Planifié', date: '20/12/2026', results: { c: 0, h: 0, m: 0, l: 0 } },
];
export const pentests: typeof pentestsDemo = DEMO ? pentestsDemo : [];
const killChainDemo = [
  { step: 'Reconnaissance', state: 'done', note: '42 hôtes, 118 services' },
  { step: 'Accès initial', state: 'done', note: 'Mot de passe faible (n.garnier)' },
  { step: 'Élévation de privilèges', state: 'done', note: 'GPO modifiable par Utilisateurs authentifiés' },
  { step: 'Mouvement latéral', state: 'running', note: 'Pass-the-hash vers rh-app-01…' },
  { step: 'Exfiltration simulée', state: 'todo', note: '—' },
];
export const killChain: typeof killChainDemo = DEMO ? killChainDemo : [];

// ---------------------------------------------------------------- Events (24h)
export const events24h = Array.from({ length: 24 }, (_, h) => {
  if (!DEMO) return { h: (new Date().getHours() + h + 1) % 24, info: 0, warning: 0, critical: 0 };
  const base = 1800 + Math.round(900 * Math.sin((h - 6) / 24 * Math.PI * 2) + (h * 37) % 300);
  return { h, info: base, warning: Math.round(base * 0.12 + ((h * 13) % 40)), critical: Math.round(4 + ((h * 7) % 11) + (h === 14 ? 22 : 0)) };
});

const alertsRecentDemo = [
  { t: 'il y a 1 min', sev: 'critical' as Sev, title: 'Tentative Log4Shell bloquée', host: 'fw-edge-01 → web-front-01', src: 'Suricata' },
  { t: 'il y a 6 min', sev: 'critical' as Sev, title: 'Trojan AgentTesla mis en quarantaine', host: 'pc-compta-07', src: 'Defender' },
  { t: 'il y a 8 min', sev: 'high' as Sev, title: 'Brute-force SSH (312 tentatives)', host: 'web-front-01', src: 'sshd' },
  { t: 'il y a 11 min', sev: 'high' as Sev, title: 'Ajout au groupe Admins du domaine', host: 'dc-ad-01', src: 'AD' },
  { t: 'il y a 15 min', sev: 'medium' as Sev, title: 'GPU 1 en throttling thermique', host: 'ml-gpu-01', src: 'Agent' },
];
export const alertsRecent: typeof alertsRecentDemo = DEMO ? alertsRecentDemo : [];

export const retentionOptions = [
  { id: '7d', label: '7 jours', note: 'Débogage, logs debug', size: '≈ 40 Go' },
  { id: '30d', label: '30 jours', note: 'Exploitation courante', size: '≈ 170 Go' },
  { id: '90d', label: '90 jours', note: 'Recommandé ANSSI (journaux d\'événements)', size: '≈ 510 Go' },
  { id: '6m', label: '6 mois', note: 'Investigation post-incident', size: '≈ 1 To' },
  { id: '1y', label: '1 an', note: 'Conformité PCI DSS, LPM (OIV)', size: '≈ 2 To' },
  { id: '3y', label: '3 ans', note: 'Archivage froid compressé', size: '≈ 1,4 To (froid)' },
];

// ---------------------------------------------------------------- Organisation & agents
export const org = DEMO ? { name: 'Groupe Horizon', short: 'GH', env: 'Production', sites: 3 } : { name: 'Mon organisation', short: 'MO', env: 'Production', sites: 0 };
export const agentId = (m: Machine) => m.agent ? m.agent.id : String(machines.indexOf(m) + 1).padStart(3, '0');
export const agentVersion = (m: Machine) => m.agent ? `v${m.agent.version}` : (m.kind === 'firewall' || m.kind === 'nas' ? 'syslog' : m.status === 'warning' ? 'v2.3.8' : 'v2.4.1');
/** Mis à jour sur place par remote.ts dans l'espace réel. */
export const agentStats = DEMO ? {
  active: machines.filter(m => m.status === 'online').length + 26,
  degraded: machines.filter(m => m.status === 'warning').length,
  disconnected: machines.filter(m => m.status === 'offline').length + 1,
  pending: 2,
} : { active: 0, degraded: 0, disconnected: 0, pending: 0 };

// ---------------------------------------------------------------- Règles de détection (niveau 0-15, MITRE ATT&CK)
export const ruleMeta: Record<number, { level: number; rule: string; mitre?: string; tactic?: string }> = !DEMO ? {} : {
  1: { level: 15, rule: '86601', mitre: 'T1190', tactic: 'Accès initial' },
  2: { level: 3, rule: '5715', mitre: 'T1078', tactic: 'Accès initial' },
  3: { level: 10, rule: '5763', mitre: 'T1110', tactic: 'Accès aux identifiants' },
  4: { level: 9, rule: '60115', mitre: 'T1110', tactic: 'Accès aux identifiants' },
  5: { level: 7, rule: '50520', mitre: 'T1078' },
  6: { level: 6, rule: '100210' },
  7: { level: 6, rule: '31301' },
  8: { level: 3, rule: '100340' },
  9: { level: 8, rule: '86602', mitre: 'T1046', tactic: 'Découverte' },
  10: { level: 12, rule: '60154', mitre: 'T1098', tactic: 'Persistance' },
  11: { level: 3, rule: '40704' },
  12: { level: 2, rule: '100500' },
  13: { level: 3, rule: '100610' },
  14: { level: 11, rule: '31103', mitre: 'T1190', tactic: 'Accès initial' },
  15: { level: 14, rule: '62123', mitre: 'T1204', tactic: 'Exécution' },
};
export const logSource: Record<string, string> = {
  suricata: 'suricata', auth: 'linux', sshd: 'linux', 'windows-security': 'windows', postgresql: 'postgresql', kernel: 'linux',
  nginx: 'nginx', pve: 'proxmox', systemd: 'linux', vpxa: 'vmware', zfs: 'truenas', modsecurity: 'owasp', defender: 'microsoft', agent: 'linux',
};
const mitreTopDemo = [
  { id: 'T1110', name: 'Force brute', tactic: 'Accès aux identifiants', n: 1412 },
  { id: 'T1190', name: 'Exploitation d\'application exposée', tactic: 'Accès initial', n: 386 },
  { id: 'T1046', name: 'Découverte de services réseau', tactic: 'Découverte', n: 214 },
  { id: 'T1078', name: 'Comptes valides', tactic: 'Persistance', n: 97 },
  { id: 'T1098', name: 'Manipulation de comptes', tactic: 'Persistance', n: 12 },
  { id: 'T1204', name: 'Exécution par l\'utilisateur', tactic: 'Exécution', n: 4 },
];
export const mitreTop: typeof mitreTopDemo = DEMO ? mitreTopDemo : [];
export const alertLevels24h = DEMO ? { critical: 7, high: 58, medium: 412, low: 3871 } : { critical: 0, high: 0, medium: 0, low: 0 };

const notificationsDemo = [
  { t: 'il y a 1 min', sev: 'critical' as Sev, title: 'Log4Shell bloqué sur web-front-01', body: 'Règle 86601 · niveau 15 · source 185.220.101.44' },
  { t: 'il y a 6 min', sev: 'critical' as Sev, title: 'Malware mis en quarantaine', body: 'pc-compta-07 · Trojan:Win32/AgentTesla' },
  { t: 'il y a 22 min', sev: 'high' as Sev, title: 'Connecteur AWS en erreur', body: 'Clé IAM expirée — synchronisation interrompue' },
  { t: 'il y a 1 h', sev: 'info' as Sev, title: 'Scan « Conformité CIS Linux » terminé', body: '5 machines · 3 constats élevés' },
  { t: 'hier', sev: 'low' as Sev, title: 'Agent v2.4.1 disponible', body: '2 agents à mettre à jour' },
];
export const notifications: typeof notificationsDemo = DEMO ? notificationsDemo : [];
