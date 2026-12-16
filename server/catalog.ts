// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Catalogue : installation réelle d'outils de sécurité sur les machines, par l'agent Sygnx.
// Seuls les noms d'outils de la liste ci-dessous peuvent être demandés ; l'agent applique sa propre liste blanche
// (paquets officiels de la distribution sous Linux, téléchargement signé Microsoft ou réglages natifs sous Windows).
// Réservé aux administrateurs, chaque demande est tracée ; le résultat (sortie de l'installation) revient dans la tâche.
import { db } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { token } from './security.ts';

export const RECIPES: Record<string, { label: string; platforms: ('linux' | 'windows')[]; removable: boolean; note: string }> = {
  suricata: { label: 'Suricata IDS', platforms: ['linux'], removable: true, note: 'Paquet officiel de la distribution ; les alertes (eve.json) sont remontées dans Sygnx.' },
  fail2ban: { label: 'Fail2ban', platforms: ['linux'], removable: true, note: 'Bannit les IP après des échecs répétés (SSH par défaut) ; les bannissements sont remontés.' },
  crowdsec: { label: 'CrowdSec', platforms: ['linux'], removable: true, note: 'Paquet Debian / Ubuntu ; détection collaborative des IP malveillantes.' },
  lynis: { label: 'Lynis', platforms: ['linux'], removable: true, note: 'Installe Lynis et lance un audit rapide : l\'indice de durcissement figure dans le résultat de la tâche.' },
  auditd: { label: 'auditd', platforms: ['linux'], removable: true, note: 'Journalisation d\'audit du noyau (lève le contrôle « auditd inactif »).' },
  clamav: { label: 'ClamAV', platforms: ['linux'], removable: true, note: 'Antivirus et mise à jour automatique des signatures (freshclam).' },
  'node-exporter': { label: 'Prometheus Node Exporter', platforms: ['linux'], removable: true, note: 'Métriques système exposées sur le port 9100 pour Prometheus / Grafana.' },
  'zabbix-agent2': { label: 'Zabbix Agent 2', platforms: ['linux'], removable: true, note: 'À relier ensuite à votre serveur Zabbix (Server= dans zabbix_agent2.conf).' },
  nmap: { label: 'Nmap', platforms: ['linux'], removable: true, note: 'Outil de cartographie réseau, à utiliser sur vos propres réseaux.' },
  gitleaks: { label: 'Gitleaks', platforms: ['linux'], removable: true, note: 'Recherche de secrets dans les dépôts Git (Debian 12+, Ubuntu 23.04+).' },
  rkhunter: { label: 'rkhunter', platforms: ['linux'], removable: true, note: 'Détection de rootkits ; la base de référence est initialisée à l\'installation.' },
  autoupdates: { label: 'Mises à jour automatiques', platforms: ['linux'], removable: true, note: 'unattended-upgrades (Debian / Ubuntu) ou dnf-automatic (RHEL / Fedora).' },
  sysmon: { label: 'Sysmon', platforms: ['windows'], removable: true, note: 'Téléchargé chez Microsoft (Sysinternals), signature vérifiée avant installation.' },
  'defender-hardening': { label: 'Durcissement Microsoft Defender', platforms: ['windows'], removable: false, note: 'Protection cloud avancée, PUA, protection réseau, temps réel.' },
  'audit-policy': { label: 'Stratégie d\'audit Windows', platforms: ['windows'], removable: false, note: 'Audit des connexions, comptes, groupes, processus (ligne de commande) ; journal Sécurité à 1 Go.' },
};

interface JobRow { id: string; agent_id: string; action: string; status: string; created_by: string; created_at: number; finished_at: number | null; exit_code: number | null; output: string | null }

export function registerCatalogRoutes() {
  route('GET', '/api/catalog', c => {
    requireUser(c);
    const agents = (db.prepare('SELECT id, hostname, display_name, platform, os_name, agent_version, last_seen FROM agents WHERE revoked = 0 ORDER BY hostname').all() as { id: string; hostname: string; display_name: string | null; platform: string; os_name: string | null; agent_version: string | null; last_seen: number | null }[])
      .map(a => ({ id: a.id, name: a.display_name || a.hostname, platform: a.platform, os: a.os_name, version: a.agent_version, online: !!a.last_seen && Date.now() - a.last_seen < 5 * 60_000 }));
    // Dernière tâche du catalogue par machine et par outil.
    const jobs = db.prepare("SELECT * FROM jobs WHERE action LIKE 'install:%' OR action LIKE 'remove:%' ORDER BY created_at").all() as unknown as JobRow[];
    const state: Record<string, Record<string, { action: string; status: string; at: number; finishedAt: number | null; exitCode: number | null; output: string; by: string }>> = {};
    for (const j of jobs) {
      const recipe = j.action.split(':')[1];
      (state[recipe] ??= {})[j.agent_id] = { action: j.action.split(':')[0], status: j.status, at: j.created_at, finishedAt: j.finished_at, exitCode: j.exit_code, output: (j.output ?? '').slice(-3000), by: j.created_by };
    }
    return { recipes: RECIPES, agents, state };
  });

  route('POST', '/api/catalog/jobs', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 8192);
    const recipe = String(b.recipe ?? ''); const r = RECIPES[recipe];
    if (!r) throw new HttpError(400, 'outil_inconnu');
    const action = b.action === 'remove' ? 'remove' : 'install';
    if (action === 'remove' && !r.removable) throw new HttpError(400, 'retrait_impossible', 'Ce réglage ne se retire pas automatiquement.');
    const ids = Array.isArray(b.agents) ? b.agents.map(String).slice(0, 200) : [];
    if (!ids.length) throw new HttpError(400, 'aucune_machine');
    const created: string[] = []; const skipped: string[] = [];
    for (const id of ids) {
      const a = db.prepare('SELECT hostname, platform, revoked FROM agents WHERE id = ?').get(id) as { hostname: string; platform: 'linux' | 'windows'; revoked: number } | undefined;
      if (!a || a.revoked) { skipped.push(id); continue; }
      if (!r.platforms.includes(a.platform)) { skipped.push(`${a.hostname} (${a.platform})`); continue; }
      const pending = db.prepare("SELECT 1 FROM jobs WHERE agent_id = ? AND action = ? AND status IN ('queued', 'sent')").get(id, `${action}:${recipe}`);
      if (pending) { skipped.push(`${a.hostname} (déjà en cours)`); continue; }
      const jid = 'jb_' + token(9);
      db.prepare("INSERT INTO jobs (id, agent_id, action, dry_run, status, created_by, created_at) VALUES (?, ?, ?, 0, 'queued', ?, ?)").run(jid, id, `${action}:${recipe}`, s.user.login, Date.now());
      created.push(a.hostname);
    }
    if (created.length) audit({ login: s.user.login, ip: c.ip, category: 'remediation', action: `Catalogue : ${action === 'install' ? 'installation' : 'retrait'} de ${r.label} demandé(e)`, target: created.join(', '), changes: [r.note, ...(skipped.length ? [`Ignoré : ${skipped.join(', ')}`] : [])], result: 'success', command: `sygnx-agent job ${action}:${recipe}` });
    return { created, skipped };
  });
}
