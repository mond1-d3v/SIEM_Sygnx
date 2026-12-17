// Sources collectées par syslog ou par l'agent : la fiche explique la configuration côté équipement.
import { type Driver } from './common.ts';

const viaSyslog = (id: string, what: string, steps: string[]): Driver => ({ id, mode: 'syslog', what, fields: [], steps });
const viaAgent = (id: string, what: string, steps: string[]): Driver => ({ id, mode: 'agent', what, fields: [], steps });
export const OTHER: Driver[] = [
  viaSyslog('k9', 'Journaux du pare-feu pfSense / OPNsense (règles bloquées, VPN, authentifications).', ['Plateforme › Sources de journaux › Ajouter une source syslog (adresse du pare-feu).', 'Status › System Logs › Settings › Remote Logging : adresse de Sygnx, port 5514.']),
  viaSyslog('k28', 'Journaux FortiGate (trafic refusé, IPS, VPN, administration).', ['Sources de journaux › Ajouter (type FortiGate).', 'CLI : config log syslogd setting › set status enable › set server <Sygnx> › set port 5514.']),
  viaSyslog('k29', 'Journaux Cisco IOS / ASA / Meraki (connexions, ACL, VPN).', ['Sources de journaux › Ajouter (type Cisco).', 'logging host <Sygnx> transport udp port 5514 (Meraki : Network-wide › General › Syslog servers).']),
  viaSyslog('k30', 'Journaux UniFi (contrôleur et passerelles).', ['Sources de journaux › Ajouter (type UniFi).', 'UniFi › Settings › System › Remote Syslog Server : adresse de Sygnx, port 5514.']),
  viaSyslog('k31', 'Journaux MikroTik RouterOS (connexions, pare-feu, VPN).', ['Sources de journaux › Ajouter (type MikroTik).', '/system logging action add name=sygnx target=remote remote=<Sygnx> remote-port=5514.']),
  viaSyslog('k3', 'Journaux VMware ESXi (connexions, shell, modifications de configuration).', ['Sources de journaux › Ajouter (type ESXi).', 'Host › Manage › System › Advanced settings › Syslog.global.logHost = udp://<Sygnx>:5514.']),
  viaSyslog('k42', 'Journaux Synology DSM (connexions, partages, sauvegardes).', ['Sources de journaux › Ajouter (type NAS).', 'Centre de journaux › Envoyer les journaux › serveur Sygnx, port 5514, format BSD.']),
  viaSyslog('k43', 'Journaux TrueNAS (connexions, pools, réplication).', ['Sources de journaux › Ajouter (type NAS).', 'System › Advanced › Syslog Server : <Sygnx>:5514.']),
  viaSyslog('k27', 'Journaux Citrix NetScaler (ADC / Gateway) : connexions VPN, échecs d\'authentification, administration.', ['Sources de journaux › Ajouter (type Autre).', 'NetScaler › System › Auditing › Syslog › Servers : adresse de Sygnx, port 5514, puis lier la politique globalement.']),
  viaSyslog('k32', 'Journaux F5 BIG-IP (ASM/WAF, APM, administration).', ['Sources de journaux › Ajouter (type Autre).', 'System › Logs › Configuration › Remote Logging : adresse de Sygnx, port 5514.']),
  viaSyslog('k41', 'Événements Veeam Backup & Replication 12 : sauvegardes en échec, restaurations, suppressions de points de restauration.', ['Sources de journaux › Ajouter (type Autre) avec l\'adresse du serveur Veeam.', 'Veeam › Options générales › Event Forwarding › Syslog servers : <Sygnx>, port 5514, UDP.']),
  viaSyslog('k24', 'Journaux des services OpenStack (Keystone, Nova, Neutron) : authentifications, actions d\'administration.', ['Sources de journaux › Ajouter (type Linux) avec l\'adresse des contrôleurs.', 'Dans chaque service : use_syslog = true, puis rsyslog *.* @@<Sygnx>:5514.']),
  viaAgent('k1', 'Audit Active Directory (comptes à privilèges, mots de passe, délégations, GPO) par l\'agent Windows installé sur un contrôleur de domaine.', ['Agents & actifs › Déployer un agent › Windows, sur un contrôleur de domaine.', 'L\'audit apparaît automatiquement dans Sécurité › Active Directory.']),
  viaAgent('k25', 'Hyper-V : événements des journaux Hyper-V (VMMS, Worker) collectés par l\'agent Windows installé sur l\'hôte.', ['Agents & actifs › Déployer un agent › Windows, sur chaque hôte Hyper-V.']),
  viaAgent('k18', 'Serveurs OVHcloud (VPS, dédiés, Public Cloud) surveillés de l\'intérieur par l\'agent Sygnx.', ['Agents & actifs › Déployer un agent › Linux ou Windows, sur chaque serveur.']),
  viaAgent('k20', 'Serveurs Hetzner Cloud surveillés de l\'intérieur par l\'agent Sygnx.', ['Agents & actifs › Déployer un agent › Linux, sur chaque serveur (ou cloud-init).']),
];
