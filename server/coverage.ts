// Indicateur de couverture : ce que Sygnx voit réellement de l'entreprise, mesuré sur les données reçues (et non
// sur ce qui est configuré). Sept domaines pondérés, chacun avec son état, sa preuve chiffrée et l'action qui comble
// le manque. Plus les jalons du démarrage (« première valeur »), datés à la minute près.
import { db, getSetting, setSetting } from './db.ts';
import { route } from './http.ts';
import { requireUser } from './auth.ts';

const DAY = 86_400_000;
const STALE_MS = 15 * 60_000; // un agent muet depuis 15 min n'est plus compté comme actif

/** Jalon daté à sa première occurrence (agent, constats…), jamais réécrit ensuite. */
export function milestone(k: 'report' | 'findings', at = Date.now()) {
  const key = `milestone.${k}`;
  if (!getSetting(key)) setSetting(key, String(at));
}

// Familles de sources, reconnues sur le nom de source des événements (agents, syslog, beats, connecteurs).
const FAMILIES = {
  auth: /sshd|sudo|pam|login|auth|security|windows-security|entra|okta|keycloak|jumpcloud|google|bitwarden|duo|radius/i,
  endpoint: /sysmon|auditd|audit$|powershell|defender|crowdstrike|sentinelone|osquery|edr|xdr|wazuh|clamav/i,
  network: /firewall|pfsense|opnsense|filterlog|fortigate|cisco|asa|meraki|mikrotik|unifi|stormshield|paloalto|suricata|zeek|snort|dnsmasq|named|bind|dhcp|vpn|openvpn|wireguard|ipsec|netflow/i,
  cloud: /aws|cloudtrail|azure|gcp|oci-|m365|office|exchange|entra|google|github|gitlab|cloudflare|kubernetes|okta/i,
};
const NETWORK_DEVICES = new Set(['pfsense', 'fortigate', 'cisco', 'mikrotik', 'unifi', 'stormshield', 'paloalto']);

export interface Area { id: string; label: string; weight: number; state: 'ok' | 'partial' | 'missing'; value: number; detail: string; fix: string; route: string }

export function coverage(now = Date.now()) {
  const since = now - 7 * DAY;
  const sources = db.prepare("SELECT key, SUM(n) AS n FROM event_stats WHERE dim = 'source' AND hour >= ? GROUP BY key").all(Math.floor(since / 3_600_000) * 3_600_000) as { key: string; n: number }[];
  const fam = (re: RegExp) => sources.filter(s => re.test(s.key));
  const sum = (l: { n: number }[]) => l.reduce((a, x) => a + x.n, 0);
  const nf = (n: number) => n.toLocaleString('fr-FR');
  const areas: Area[] = [];

  const ag = db.prepare('SELECT COUNT(*) AS total, SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS live, SUM(CASE WHEN platform = \'windows\' THEN 1 ELSE 0 END) AS win FROM agents WHERE revoked = 0').get(now - STALE_MS) as { total: number; live: number | null; win: number | null };
  const live = ag.live ?? 0;
  // Machines qui envoient des journaux (syslog, beats) sans agent : vues, mais sans inventaire ni contrôles.
  const bare = (db.prepare("SELECT COUNT(DISTINCT key) AS n FROM event_stats WHERE dim = 'host' AND hour >= ? AND key NOT IN (SELECT hostname FROM agents WHERE revoked = 0) AND key NOT IN (SELECT name FROM log_sources)").get(Math.floor(since / 3_600_000) * 3_600_000) as { n: number }).n;
  const machinesVal = ag.total ? live / (ag.total + bare) : 0;
  areas.push({ id: 'agents', label: 'Postes et serveurs', weight: 25, value: machinesVal, state: !ag.total ? 'missing' : machinesVal >= 0.9 ? 'ok' : 'partial',
    detail: ag.total ? `${live} agent(s) actif(s) sur ${ag.total}${bare ? `, ${bare} machine(s) qui envoient des journaux sans agent` : ''}` : 'Aucun agent installé',
    fix: !ag.total ? 'Installer un agent sur un premier serveur' : live < ag.total ? 'Relancer les agents muets (Agents & actifs)' : 'Équiper les machines vues sans agent', route: 'machines' });

  const vulnAgents = (db.prepare('SELECT COUNT(DISTINCT agent_id) AS n FROM checks WHERE updated_at >= ?').get(now - DAY) as { n: number }).n;
  const vVal = ag.total ? Math.min(1, vulnAgents / ag.total) : 0;
  areas.push({ id: 'posture', label: 'Vulnérabilités et configuration', weight: 15, value: vVal, state: !vulnAgents ? 'missing' : vVal >= 0.9 ? 'ok' : 'partial',
    detail: vulnAgents ? `${vulnAgents} machine(s) contrôlée(s) ces dernières 24 h` : 'Aucun contrôle reçu', fix: 'Lancer une analyse depuis Score & correctifs', route: 'posture' });

  const auth = fam(FAMILIES.auth);
  areas.push({ id: 'auth', label: 'Authentifications', weight: 20, value: auth.length ? 1 : 0, state: auth.length ? 'ok' : 'missing',
    detail: auth.length ? `${nf(sum(auth))} événement(s) sur 7 j (${auth.slice(0, 3).map(s => s.key).join(', ')})` : 'Aucune connexion ni échec de connexion reçu',
    fix: ag.win ? 'Vérifier l\'audit des ouvertures de session Windows (stratégie d\'audit)' : 'Installer un agent ou relier l\'annuaire (Connecteurs)', route: auth.length ? 'logs' : 'connectors' });

  const ep = fam(FAMILIES.endpoint);
  areas.push({ id: 'endpoint', label: 'Activité des processus', weight: 15, value: ep.length ? 1 : 0, state: ep.length ? 'ok' : 'missing',
    detail: ep.length ? `${nf(sum(ep))} événement(s) sur 7 j (${ep.slice(0, 3).map(s => s.key).join(', ')})` : 'Ni Sysmon, ni auditd, ni antivirus remonté',
    fix: ag.win ? 'Installer Sysmon (Microsoft Sysinternals) sur les postes Windows : l\'agent le collecte seul' : 'Relier votre antivirus ou EDR (Defender, CrowdStrike…) dans les Connecteurs', route: ag.win ? 'machines' : 'connectors' });

  const net = fam(FAMILIES.network);
  const netSrc = (db.prepare('SELECT device, last_seen FROM log_sources WHERE enabled = 1').all() as { device: string; last_seen: number | null }[]).filter(s => NETWORK_DEVICES.has(s.device) && (s.last_seen ?? 0) >= since);
  const netOk = net.length > 0 || netSrc.length > 0;
  areas.push({ id: 'network', label: 'Réseau et pare-feu', weight: 10, value: netOk ? 1 : 0, state: netOk ? 'ok' : 'missing',
    detail: netOk ? `${netSrc.length ? `${netSrc.length} équipement(s) réseau actif(s)` : ''}${net.length ? `${netSrc.length ? ', ' : ''}${nf(sum(net))} événement(s) réseau sur 7 j` : ''}` : 'Aucun pare-feu, VPN ou DNS ne remonte',
    fix: 'Brancher le syslog du pare-feu (Sources de journaux)', route: 'sources' });

  const cloudConn = (db.prepare('SELECT id FROM connectors WHERE enabled = 1 AND last_ok >= ?').all(now - DAY) as { id: string }[]);
  const cloud = fam(FAMILIES.cloud);
  const cloudOk = cloudConn.length > 0 || cloud.length > 0;
  areas.push({ id: 'cloud', label: 'Identités cloud et SaaS', weight: 10, value: cloudOk ? 1 : 0, state: cloudOk ? 'ok' : 'missing',
    detail: cloudOk ? `${cloudConn.length} connecteur(s) à jour${cloud.length ? `, ${nf(sum(cloud))} événement(s) sur 7 j` : ''}` : 'Microsoft 365, Google Workspace, AWS… non reliés',
    fix: 'Relier Microsoft 365 ou Google Workspace (Connecteurs)', route: 'connectors' });

  const dom = db.prepare('SELECT COUNT(*) AS n, MAX(verified_at) AS v FROM expo_domains').get() as { n: number; v: number | null };
  const lastExpo = (db.prepare('SELECT MAX(at) AS at FROM expo_scans').get() as { at: number | null }).at;
  const expoVal = !dom.n ? 0 : lastExpo && lastExpo >= now - 8 * DAY ? 1 : 0.5;
  areas.push({ id: 'exposure', label: 'Exposition Internet', weight: 5, value: expoVal, state: expoVal === 1 ? 'ok' : expoVal ? 'partial' : 'missing',
    detail: dom.n ? (lastExpo ? `${dom.n} domaine(s), dernier diagnostic le ${new Date(lastExpo).toLocaleDateString('fr-FR')}` : `${dom.n} domaine(s), jamais analysé(s)`) : 'Aucun domaine déclaré',
    fix: dom.n ? 'Relancer le diagnostic d\'exposition' : 'Déclarer votre domaine (Exposition externe)', route: 'exposure' });

  const total = areas.reduce((a, x) => a + x.weight, 0);
  const score = Math.round(areas.reduce((a, x) => a + x.weight * x.value, 0) / total * 100);

  // Jalons du démarrage.
  const t0 = (db.prepare('SELECT MIN(created_at) AS t FROM users').get() as { t: number | null }).t;
  const firstAgent = (db.prepare('SELECT MIN(enrolled_at) AS t FROM agents').get() as { t: number | null }).t;
  const num = (k: string) => { const v = getSetting(k); return v ? Number(v) : null; };
  const firstIncident = (db.prepare('SELECT MIN(created_at) AS t FROM incidents').get() as { t: number | null }).t;
  const firstValue = num('milestone.findings');
  return {
    score, areas,
    gaps: areas.filter(a => a.state !== 'ok').sort((a, b) => b.weight * (1 - b.value) - a.weight * (1 - a.value)),
    milestones: { start: t0, agent: firstAgent, data: num('milestone.report'), findings: firstValue, incident: firstIncident, minutesToValue: t0 && firstValue ? Math.max(0, Math.round((firstValue - t0) / 60_000)) : null },
  };
}

export function registerCoverageRoutes() {
  route('GET', '/api/coverage', c => { requireUser(c); return coverage(); });
}
