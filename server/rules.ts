// Règles de détection appliquées aux journaux reçus (agents, syslog, Beats, connecteurs), et catalogue des contrôles de sécurité.
// Niveaux 0-15 (convention Wazuh) et techniques MITRE ATT&CK.
// Un événement peut déclencher plusieurs règles : la plus grave devient la règle principale, les autres restent attachées (champ « rules »).
// Les règles à état (seuils, séquences, comptage distinct) sont dans correlation.ts.

export type Level = 'critical' | 'error' | 'warning' | 'info' | 'debug';
export interface Rule { id: string; level: number; mitre?: string; tactic?: string; title?: string }

type F = Record<string, string>;
interface Pattern { test: (msg: string, source: string, f: F) => boolean; rule: Rule; extract?: RegExp }

/** Adresse IP routable sur Internet (hors RFC 1918, boucle locale, lien local, CGNAT, ULA IPv6). */
export function isPublicIp(ip: string | undefined): boolean {
  if (!ip) return false;
  const v = ip.replace(/^::ffff:/i, '').trim();
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(v);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if ([a, b, Number(m[3]), Number(m[4])].some(n => n > 255)) return false;
    return !(a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224);
  }
  if (!v.includes(':')) return false;
  const l = v.toLowerCase();
  return !(l === '::1' || l === '::' || l.startsWith('fe80:') || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('ff'));
}
const win = (s: string, f: F, ...ids: string[]) => s === 'windows-security' && ids.includes(f.event_id);
/** Ligne de commande : champ dédié (4688, Sysmon 1, Beats) ou, à défaut, le message (commande sudo, journal PowerShell). */
const cmdOf = (m: string, f: F) => f.cmd ?? f.command_line ?? f.CommandLine ?? m;
const SHADOW_DELETE = /vssadmin(?:\.exe)?["']?\s+(?:delete\s+shadows|resize\s+shadowstorage)|wmic(?:\.exe)?["']?\s+shadowcopy\s+delete|wbadmin(?:\.exe)?["']?\s+delete\s+(?:catalog|systemstatebackup|backup)|bcdedit(?:\.exe)?["']?.*recoveryenabled\s+no|win32_shadowcopy.*\.delete\(|Get-CimInstance\s+Win32_ShadowCopy\s*\|\s*Remove-CimInstance/i;
const ENCODED_PS = /\b(?:powershell|pwsh)(?:\.exe)?["']?\s.*?\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+["']?[A-Za-z0-9+/=]{20,}/i;
const LOG_TAMPER = /COMMAND=.*(?:\brm\b.*(?:\/var\/log\/|\.bash_history)|\btruncate\b.*\/var\/log\/|\bshred\b.*\/var\/log\/|journalctl\s+--vacuum|history\s+-c)/i;

const P: Pattern[] = [
  { test: (m, s) => /sshd/.test(s) && /Failed password|Invalid user|authentication failure/i.test(m), rule: { id: 'SX-5710', level: 5, mitre: 'T1110', tactic: 'Accès aux identifiants', title: 'Échec d\'authentification SSH' },
    extract: /(?:for (?:invalid user )?(?<user>\S+) )?from (?<src_ip>[0-9a-f.:]+)/i },
  { test: (m, s) => /sshd/.test(s) && /Accepted (password|publickey)/i.test(m), rule: { id: 'SX-5715', level: 3, mitre: 'T1078', tactic: 'Accès initial', title: 'Connexion SSH réussie' },
    extract: /Accepted (?<method>\S+) for (?<user>\S+) from (?<src_ip>[0-9a-f.:]+)/i },
  { test: (m, s) => /sudo/.test(s) && /incorrect password|authentication failure|NOT in sudoers/i.test(m), rule: { id: 'SX-5401', level: 8, mitre: 'T1548', tactic: 'Élévation de privilèges', title: 'Échec sudo' } },
  { test: (m, s) => /useradd|adduser/.test(s) || /new user: name=/i.test(m), rule: { id: 'SX-5902', level: 8, mitre: 'T1136', tactic: 'Persistance', title: 'Création de compte local' } },
  { test: (m, s) => /usermod|gpasswd|groupmod/.test(s) && /\b(sudo|wheel|admin|root)\b/.test(m) && /add|append/i.test(m)
      || /COMMAND=.*(?:usermod\s+.*-a?G\s*(?:sudo|wheel|admin)|gpasswd\s+-a\s+\S+\s+(?:sudo|wheel|admin))/.test(m),
    rule: { id: 'SX-5903', level: 10, mitre: 'T1098', tactic: 'Persistance', title: 'Compte ajouté au groupe sudo / wheel' } },
  { test: m => LOG_TAMPER.test(m), rule: { id: 'SX-5501', level: 12, mitre: 'T1070', tactic: 'Évasion', title: 'Effacement de journaux ou de l\'historique (Linux)' } },
  { test: m => /Out of memory|oom-kill/i.test(m), rule: { id: 'SX-1002', level: 7, title: 'Mémoire saturée (OOM)' } },
  { test: (_, s, f) => s === 'sygnx-health' && f.check === 'temperature' && Number(f.temp_c) >= 95, rule: { id: 'SX-1011', level: 12, title: 'Température critique' } },
  { test: (_, s, f) => s === 'sygnx-health' && f.check === 'temperature', rule: { id: 'SX-1010', level: 8, title: 'Température élevée' } },
  { test: m => /segfault/i.test(m), rule: { id: 'SX-1003', level: 5, title: 'Plantage de processus' } },
  { test: (_, s, f) => win(s, f, '4625'), rule: { id: 'SX-60122', level: 5, mitre: 'T1110', tactic: 'Accès aux identifiants', title: 'Échec de connexion Windows' } },
  { test: (_, s, f) => win(s, f, '4624') && f.logon_type === '10' && isPublicIp(f.src_ip), rule: { id: 'SX-60125', level: 11, mitre: 'T1133', tactic: 'Accès initial', title: 'Connexion Bureau à distance depuis Internet' } },
  { test: (_, s, f) => win(s, f, '4624'), rule: { id: 'SX-60124', level: 3, mitre: 'T1078', tactic: 'Accès initial', title: 'Connexion Windows réussie' } },
  { test: (_, s, f) => win(s, f, '4740'), rule: { id: 'SX-60115', level: 9, mitre: 'T1110', tactic: 'Accès aux identifiants', title: 'Compte verrouillé' } },
  { test: (_, s, f) => win(s, f, '4720'), rule: { id: 'SX-60109', level: 8, mitre: 'T1136', tactic: 'Persistance', title: 'Compte créé' } },
  { test: (_, s, f) => win(s, f, '4724'), rule: { id: 'SX-60110', level: 6, mitre: 'T1098', tactic: 'Persistance', title: 'Mot de passe réinitialisé par un tiers' } },
  { test: (_, s, f) => win(s, f, '4728', '4732', '4756'), rule: { id: 'SX-60154', level: 12, mitre: 'T1098', tactic: 'Persistance', title: 'Ajout à un groupe privilégié' } },
  { test: (_, s, f) => win(s, f, '4698'), rule: { id: 'SX-60160', level: 8, mitre: 'T1053', tactic: 'Persistance', title: 'Tâche planifiée créée' } },
  { test: (_, s, f) => win(s, f, '1102'), rule: { id: 'SX-60201', level: 14, mitre: 'T1070', tactic: 'Évasion', title: 'Journal de sécurité effacé' } },
  { test: (_, s, f) => f.event_id === '104' && (s === 'system' || /eventlog/i.test(f.provider ?? '')), rule: { id: 'SX-60202', level: 12, mitre: 'T1070', tactic: 'Évasion', title: 'Journal système effacé' } },
  { test: (_, __, f) => f.event_id === '7045', rule: { id: 'SX-60301', level: 10, mitre: 'T1543', tactic: 'Persistance', title: 'Service installé' } },
  { test: (m, _, f) => SHADOW_DELETE.test(cmdOf(m, f)), rule: { id: 'SX-61001', level: 15, mitre: 'T1490', tactic: 'Impact', title: 'Suppression des sauvegardes / clichés instantanés (rançongiciel)' } },
  { test: (m, _, f) => ENCODED_PS.test(cmdOf(m, f)), rule: { id: 'SX-61002', level: 10, mitre: 'T1059', tactic: 'Exécution', title: 'PowerShell avec commande encodée' } },
  { test: (m, s) => s === 'suricata' && /severite 1$/.test(m), rule: { id: 'SX-IDS-1', level: 12, mitre: 'T1190', tactic: 'Accès initial', title: 'Alerte IDS Suricata (gravité 1)' } },
  { test: (m, s) => s === 'suricata' && /severite 2$/.test(m), rule: { id: 'SX-IDS-2', level: 9, title: 'Alerte IDS Suricata (gravité 2)' } },
  { test: (m, s) => s === 'suricata' && /^Alerte IDS/.test(m) && !/severite [12]$/.test(m), rule: { id: 'SX-IDS-3', level: 6, title: 'Alerte IDS Suricata (gravité 3)' } },
  { test: (m, s) => s === 'fail2ban' && / Ban /.test(m), rule: { id: 'SX-F2B-BAN', level: 7, mitre: 'T1110', tactic: 'Accès aux identifiants', title: 'IP bannie par Fail2ban' },
    extract: /\[(?<jail>[^\]]+)\] Ban (?<src_ip>[0-9a-f.:]+)/i },
  { test: (_, s, f) => s === 'sysmon' && f.event_id === '8', rule: { id: 'SX-SYSMON-8', level: 10, mitre: 'T1055', tactic: 'Évasion', title: 'Injection de thread distant (Sysmon)' } },
  { test: (_, s, f) => s === 'sysmon' && f.event_id === '25', rule: { id: 'SX-SYSMON-25', level: 12, mitre: 'T1562', tactic: 'Évasion', title: 'Altération de processus (Sysmon)' } },
  { test: (_, s, f) => s === 'defender' && ['1116', '1117'].includes(f.event_id), rule: { id: 'SX-62123', level: 14, mitre: 'T1204', tactic: 'Exécution', title: 'Logiciel malveillant détecté' } },
  { test: (_, s, f) => s === 'defender' && ['5001', '5010', '5012'].includes(f.event_id), rule: { id: 'SX-62001', level: 13, mitre: 'T1562', tactic: 'Évasion', title: 'Protection Microsoft Defender désactivée' } },
];
const BY_LEVEL: Record<Level, number> = { critical: 12, error: 7, warning: 5, info: 3, debug: 1 };

// Règles appliquées APRÈS l'enrichissement (pays et réputation des adresses, geoip.ts).
const PE: Pattern[] = [
  { test: (_, __, f) => !!f.dst_reputation, rule: { id: 'SX-90012', level: 12, mitre: 'T1071', tactic: 'Commande et contrôle', title: 'Communication avec une adresse malveillante connue (serveur de commande, botnet)' } },
  { test: (_, __, f) => !!f.src_reputation, rule: { id: 'SX-90011', level: 6, mitre: 'T1595', tactic: 'Reconnaissance', title: 'Activité depuis une adresse malveillante connue' } },
];
let enricher: ((f: F) => void) | null = null;
let sigma: ((msg: string, source: string, f: F) => Rule[]) | null = null;
/** Branché par sigma-store.ts : règles Sigma actives (compilées, indexées par source). */
export function setSigmaMatcher(fn: ((msg: string, source: string, f: F) => Rule[]) | null) { sigma = fn; }
/** Branché par geoip.ts : ajoute src_country / src_reputation (et dst_*) aux champs avant les règles PE. */
export function setEnricher(fn: (f: F) => void) { enricher = fn; }

/** Règles intégrées (liste affichée dans Paramètres › Règles & alertes). */
export const BUILTIN_RULES = [...P, ...PE].map(p => p.rule);

// ---------------------------------------------------------------- Personnalisation (Paramètres › Règles & alertes)
export interface CustomRule { id: string; title: string; level: number; mitre?: string; tactic?: string; source?: RegExp; msg?: RegExp; field?: string; fieldRe?: RegExp }
let disabled = new Set<string>();
let overrides = new Map<string, number>();
let custom: CustomRule[] = [];
/** Appelé par settings.ts au démarrage et à chaque modification. */
export function setRuleConfig(c: { disabled: string[]; overrides: Record<string, number>; custom: CustomRule[] }) {
  disabled = new Set(c.disabled); overrides = new Map(Object.entries(c.overrides)); custom = c.custom;
}
const hits = new Map<string, number>();
/** Déclenchements par règle depuis la dernière lecture (cumulés en base par settings.ts). */
export function takeHits() { const h = new Map(hits); hits.clear(); return h; }

/** Une règle personnalisée correspond-elle à ce message ? (sans effet de bord) */
export function matchCustom(r: CustomRule, msg: string, source: string, fields: Record<string, string>): boolean {
  if (!r.source && !r.msg && !r.field) return false;
  if (r.source && !r.source.test(source)) return false;
  if (r.msg && !r.msg.test(msg.slice(0, 8000))) return false;
  if (r.field && !(r.fieldRe ?? /./).test(fields[r.field] ?? '')) return false;
  return true;
}
const groups = (re: RegExp | undefined, msg: string) => {
  const g = re?.exec(msg.slice(0, 8000))?.groups;
  return g ? Object.fromEntries(Object.entries(g).filter(([, v]) => v)) as Record<string, string> : {};
};

export interface Classified { rule: Rule; rules: Rule[]; fields: Record<string, string> }
/**
 * Applique toutes les règles à un événement. Toutes les règles qui correspondent sont retenues (règles de l'organisation, puis
 * règles intégrées) ; la plus grave devient la règle principale. Sans correspondance : niveau déduit de la source.
 */
export function classify(msg: string, source: string, level: Level, fields: Record<string, string>): Classified {
  const { sygnx_level: fl, sygnx_rule: fr, sygnx_mitre: fm, ...rest } = fields;
  const found: Rule[] = [];
  let extracted: Record<string, string> = {};
  // 1. Règles de l'organisation.
  for (const r of custom) {
    if (!matchCustom(r, msg, source, rest)) continue;
    hits.set(r.id, (hits.get(r.id) ?? 0) + 1);
    found.push({ id: r.id, level: r.level, mitre: r.mitre, tactic: r.tactic, title: r.title });
    extracted = { ...groups(r.msg, msg), ...extracted };
  }
  // 2. Règles intégrées (désactivables, niveau ajustable).
  for (const p of P) {
    if (disabled.has(p.rule.id) || !p.test(msg, source, rest)) continue;
    hits.set(p.rule.id, (hits.get(p.rule.id) ?? 0) + 1);
    const lv = overrides.get(p.rule.id);
    found.push(lv === undefined ? p.rule : { ...p.rule, level: lv });
    extracted = { ...groups(p.extract, msg), ...extracted };
  }
  // 3. Niveau fixé par un connecteur (champs internes « sygnx_* »).
  const forced = Number(fl);
  if (fl !== undefined && Number.isInteger(forced) && forced >= 0 && forced <= 15 && !(fr && disabled.has(fr))) {
    const lv = overrides.get(fr ?? '') ?? forced;
    found.push({ id: fr || `SX-L${lv}`, level: lv, mitre: fm || undefined });
  }
  const out = { ...extracted, ...rest };
  // 4. Enrichissement (pays, réputation) puis règles qui en dépendent.
  if (enricher) {
    try { enricher(out); } catch { /* un enrichissement en échec ne doit jamais bloquer la collecte */ }
    for (const p of PE) {
      if (disabled.has(p.rule.id) || !p.test(msg, source, out)) continue;
      hits.set(p.rule.id, (hits.get(p.rule.id) ?? 0) + 1);
      const lv = overrides.get(p.rule.id);
      found.push(lv === undefined ? p.rule : { ...p.rule, level: lv });
    }
  }
  // 5. Règles Sigma importées (après enrichissement : elles voient aussi pays et réputation).
  if (sigma) {
    let got: Rule[] = [];
    try { got = sigma(msg, source, out); } catch { /* jamais bloquant */ }
    for (const r of got) { hits.set(r.id, (hits.get(r.id) ?? 0) + 1); found.push(r); }
  }
  if (!found.length) { const r = { id: `SX-L${BY_LEVEL[level]}`, level: BY_LEVEL[level] }; return { rule: r, rules: [r], fields: out }; }
  // Tri stable par gravité décroissante : à égalité, l'ordre de déclaration (organisation d'abord) est conservé.
  const rules = found.map((r, i) => ({ r, i })).sort((a, b) => b.r.level - a.r.level || a.i - b.i).map(x => x.r);
  return { rule: rules[0], rules, fields: out };
}
export const sevOfLevel = (n: number) => (n >= 12 ? 'critical' : n >= 8 ? 'high' : n >= 5 ? 'medium' : 'low');
export const MITRE_NAMES: Record<string, string> = {
  T1110: 'Force brute', T1078: 'Comptes valides', T1548: 'Abus de mécanisme d\'élévation', T1136: 'Création de compte',
  T1098: 'Manipulation de comptes', T1190: 'Exploitation d\'une application exposée', T1055: 'Injection de processus', T1562: 'Neutralisation des défenses',
  T1133: 'Services distants externes', T1053: 'Tâche planifiée', T1059: 'Interpréteur de commandes', T1490: 'Neutralisation de la restauration du système', T1021: 'Services distants',
  T1552: 'Identifiants non sécurisés', T1555: 'Identifiants des gestionnaires de mots de passe', T1609: 'Commande dans un conteneur', T1485: 'Destruction de données', T1070: 'Effacement de traces', T1543: 'Service système créé ou modifié', T1204: 'Exécution par l\'utilisateur',
};

// ---------------------------------------------------------------- Contrôles de sécurité remontés par les agents → constats
export type Sev = 'critical' | 'high' | 'medium' | 'low';
interface CheckDef { title: string; sev: Sev; category: string; fix: string; command: string; needsRoot: boolean }
export const CHECKS: Record<string, CheckDef> = {
  'lnx.ssh.root': { title: 'Connexion SSH en root autorisée', sev: 'high', category: 'Configuration', fix: 'Interdire la connexion root (PermitRootLogin no)', command: "sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload ssh || systemctl reload sshd", needsRoot: true },
  'lnx.ssh.password': { title: 'Authentification SSH par mot de passe active', sev: 'medium', category: 'Identités', fix: 'Imposer les clés SSH (PasswordAuthentication no)', command: "sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl reload ssh || systemctl reload sshd", needsRoot: true },
  'lnx.firewall': { title: 'Aucun pare-feu local actif', sev: 'high', category: 'Réseau', fix: 'Activer un pare-feu (ufw, firewalld ou nftables)', command: 'ufw default deny incoming && ufw allow OpenSSH && ufw --force enable', needsRoot: true },
  'lnx.updates.security': { title: 'Mises à jour de sécurité en attente', sev: 'high', category: 'Mises à jour', fix: 'Installer les mises à jour de sécurité', command: 'apt-get update && apt-get -y upgrade || dnf -y upgrade --security', needsRoot: true },
  'lnx.autoupdates': { title: 'Mises à jour automatiques désactivées', sev: 'low', category: 'Mises à jour', fix: 'Activer unattended-upgrades / dnf-automatic', command: 'apt-get install -y unattended-upgrades && dpkg-reconfigure -f noninteractive unattended-upgrades || (dnf install -y dnf-automatic && systemctl enable --now dnf-automatic.timer)', needsRoot: true },
  'lnx.auditd': { title: 'Journalisation auditd inactive', sev: 'low', category: 'Journalisation', fix: 'Installer et activer auditd', command: 'apt-get install -y auditd || dnf install -y audit; systemctl enable --now auditd', needsRoot: true },
  'lnx.reboot': { title: 'Redémarrage requis (noyau ou bibliothèques mis à jour)', sev: 'medium', category: 'Mises à jour', fix: 'Planifier un redémarrage', command: 'shutdown -r +5 "Redémarrage planifié (mises à jour)"', needsRoot: true },
  'lnx.uid0': { title: 'Compte supplémentaire avec UID 0', sev: 'critical', category: 'Identités', fix: 'Supprimer ou renuméroter le compte', command: "awk -F: '$3==0{print $1}' /etc/passwd", needsRoot: true },
  'lnx.shadow': { title: 'Permissions trop larges sur /etc/shadow', sev: 'high', category: 'Fichiers', fix: 'Restreindre les permissions à 0640 root:shadow', command: 'chmod 640 /etc/shadow && chown root:shadow /etc/shadow', needsRoot: true },
  'win.defender': { title: 'Protection en temps réel Defender désactivée', sev: 'critical', category: 'Antivirus', fix: 'Réactiver la protection en temps réel', command: 'Set-MpPreference -DisableRealtimeMonitoring $false', needsRoot: true },
  'win.firewall': { title: 'Pare-feu Windows désactivé sur un profil', sev: 'high', category: 'Réseau', fix: 'Activer le pare-feu sur tous les profils', command: 'Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True', needsRoot: true },
  'win.smb1': { title: 'SMBv1 activé', sev: 'medium', category: 'Configuration', fix: 'Désactiver SMBv1', command: 'Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force', needsRoot: true },
  'win.rdp.nla': { title: 'Bureau à distance sans authentification NLA', sev: 'high', category: 'Configuration', fix: 'Exiger l\'authentification au niveau du réseau', command: "Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1", needsRoot: true },
  'win.updates': { title: 'Mises à jour Windows en attente', sev: 'high', category: 'Mises à jour', fix: 'Installer les mises à jour', command: 'UsoClient StartInstall', needsRoot: true },
  'win.bitlocker': { title: 'Disque système non chiffré (BitLocker)', sev: 'medium', category: 'Données sensibles', fix: 'Activer BitLocker sur C:', command: 'Enable-BitLocker -MountPoint C: -TpmProtector -EncryptionMethod XtsAes256', needsRoot: true },
  'win.uac': { title: 'Contrôle de compte d\'utilisateur (UAC) désactivé', sev: 'medium', category: 'Configuration', fix: 'Réactiver l\'UAC', command: "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1", needsRoot: true },
  'win.guest': { title: 'Compte Invité activé', sev: 'medium', category: 'Identités', fix: 'Désactiver le compte Invité', command: 'Disable-LocalUser -SID (Get-LocalUser | Where-Object SID -like "*-501").SID', needsRoot: true },
  'win.reboot': { title: 'Redémarrage en attente', sev: 'medium', category: 'Mises à jour', fix: 'Planifier un redémarrage', command: 'shutdown /r /t 300 /c "Redémarrage planifié (mises à jour)"', needsRoot: true },
  'net.cleartext': { title: 'Service en clair en écoute (Telnet / FTP)', sev: 'high', category: 'Réseau', fix: 'Arrêter le service ou le remplacer par SSH / SFTP', command: 'ss -tlnp | grep -E ":(21|23) "', needsRoot: true },
  'net.db.exposed': { title: 'Base de données en écoute sur toutes les interfaces', sev: 'medium', category: 'Réseau', fix: 'Restreindre l\'écoute à 127.0.0.1 ou au réseau applicatif', command: 'ss -tlnp | grep -E ":(3306|5432|6379|27017|9200) "', needsRoot: true },
};
export const IMPACT: Record<Sev, number> = { critical: 15, high: 8, medium: 4, low: 2 };

/** Contrôles déduits des ports en écoute (aucune action de l'agent nécessaire). */
export function portChecks(ports: { port: number; addr: string }[]): { id: string; status: 'fail' | 'pass'; detail: string }[] {
  const any = (p: { addr: string }) => p.addr === '0.0.0.0' || p.addr === '::' || p.addr === '*' || p.addr === '[::]';
  const clear = ports.filter(p => p.port === 21 || p.port === 23);
  const db = ports.filter(p => [3306, 5432, 6379, 27017, 9200].includes(p.port) && any(p));
  return [
    { id: 'net.cleartext', status: clear.length ? 'fail' : 'pass', detail: clear.length ? `Ports ${[...new Set(clear.map(p => p.port))].join(', ')} en écoute.` : '' },
    { id: 'net.db.exposed', status: db.length ? 'fail' : 'pass', detail: db.length ? `Ports ${[...new Set(db.map(p => p.port))].join(', ')} ouverts sur toutes les interfaces.` : '' },
  ];
}
