// Revérification après correctif : la console demande aux agents concernés de refaire leurs contrôles,
// puis suit la demande jusqu'à ce que chaque machine ait répondu (corrigé, toujours ouvert, échec ou injoignable).
import { db } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { allow, token } from './security.ts';
import { audit } from './audit.ts';
import { requireUser } from './auth.ts';
import { CHECKS } from './rules.ts';
import { vulns } from './vulns.ts';

type Kind = 'check' | 'cve' | 'ad';
type MState = 'waiting' | 'fixed' | 'open' | 'failed' | 'unreachable' | 'reported';
interface Target { agentId: string; host: string; platform: string; job: string }
interface Run { id: string; kind: Kind; key: string; title: string; by: string; started: number; targets: Target[] }

/** Délai au-delà duquel une machine qui n'a pas répondu est déclarée injoignable. */
export const VERIFY_TIMEOUT = 4 * 60_000;
const runs = new Map<string, Run>();
const logged = new Set<string>();
const KEY_RE = /^[A-Za-z0-9._:-]{1,80}$/;

/** Commandes pour vérifier soi-même, par contrôle (Linux / Windows). */
const HOW: Record<string, { cmd: string; expect: string; hints?: string[] }> = {
  'lnx.ssh.root': { cmd: "sudo sshd -T | grep -i '^permitrootlogin'", expect: 'permitrootlogin no', hints: ['Un fichier de /etc/ssh/sshd_config.d/ peut réactiver l’option : vérifiez-les avec « grep -ri permitrootlogin /etc/ssh/ ».', 'Le service SSH doit être rechargé : « sudo systemctl reload ssh » (ou sshd).'] },
  'lnx.ssh.password': { cmd: "sudo sshd -T | grep -i '^passwordauthentication'", expect: 'passwordauthentication no', hints: ['Un fichier de /etc/ssh/sshd_config.d/ (souvent 50-cloud-init.conf) peut réactiver l’option.', 'Le service SSH doit être rechargé : « sudo systemctl reload ssh » (ou sshd).'] },
  'lnx.firewall': { cmd: 'sudo ufw status verbose || sudo firewall-cmd --state || sudo nft list ruleset | head -20', expect: 'Status: active (ufw) ou running (firewalld)' },
  'lnx.updates.security': { cmd: 'apt list --upgradable 2>/dev/null | grep -i security || sudo dnf updateinfo list --security', expect: 'aucune ligne', hints: ['Certaines mises à jour sont retenues (« kept back ») : « sudo apt-get dist-upgrade » les installe.'] },
  'lnx.autoupdates': { cmd: 'systemctl is-enabled apt-daily-upgrade.timer unattended-upgrades dnf-automatic.timer 2>/dev/null', expect: 'enabled' },
  'lnx.auditd': { cmd: 'systemctl is-active auditd', expect: 'active' },
  'lnx.reboot': { cmd: 'ls /var/run/reboot-required 2>/dev/null; sudo needs-restarting -r 2>/dev/null', expect: 'aucun fichier, « No core libraries … need restart »', hints: ['Le redémarrage n’est pris en compte qu’une fois la machine réellement redémarrée.'] },
  'lnx.uid0': { cmd: "awk -F: '$3==0{print $1}' /etc/passwd", expect: 'root uniquement' },
  'lnx.shadow': { cmd: "stat -c '%a %U:%G' /etc/shadow", expect: '640 root:shadow (ou plus strict)' },
  'win.defender': { cmd: 'Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled', expect: 'True', hints: ['Une stratégie de groupe ou un autre antivirus peut désactiver Defender : vérifiez « gpresult /h rapport.html ».'] },
  'win.firewall': { cmd: 'Get-NetFirewallProfile | Select-Object Name, Enabled', expect: 'Enabled = True sur les trois profils', hints: ['Une stratégie de groupe peut forcer l’état du pare-feu : vérifiez « gpresult /r ».'] },
  'win.smb1': { cmd: 'Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol', expect: 'False' },
  'win.rdp.nla': { cmd: "(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').UserAuthentication", expect: '1' },
  'win.updates': { cmd: "(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0').Updates.Count", expect: '0', hints: ['Certaines mises à jour ne s’appliquent qu’après redémarrage.'] },
  'win.bitlocker': { cmd: 'Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus, ProtectionStatus', expect: 'FullyEncrypted / On', hints: ['Le chiffrement initial peut prendre plusieurs heures : relancez la vérification une fois terminé.'] },
  'win.uac': { cmd: "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA", expect: '1', hints: ['La réactivation de l’UAC n’est effective qu’après redémarrage.'] },
  'win.guest': { cmd: "Get-LocalUser | Where-Object SID -like '*-501' | Select-Object Name, Enabled", expect: 'Enabled = False' },
  'win.reboot': { cmd: "Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'", expect: 'False' },
  'net.cleartext': { cmd: "sudo ss -tlnp | grep -E ':(21|23) '   # Windows : Get-NetTCPConnection -State Listen -LocalPort 21,23", expect: 'aucune ligne', hints: ['Arrêter le service ne suffit pas s’il redémarre au boot : désactivez-le (« systemctl disable --now »).'] },
  'net.db.exposed': { cmd: "sudo ss -tlnp | grep -E ':(3306|5432|6379|27017|9200) '", expect: 'écoute sur 127.0.0.1 ou une adresse interne uniquement', hints: ['Le service doit être redémarré pour prendre en compte la nouvelle adresse d’écoute.'] },
};

const agentHints = (platform: string) => platform === 'windows'
  ? ["Get-ScheduledTask -TaskName 'Sygnx Agent' | Select-Object State", "Get-Content \"$env:ProgramData\\Sygnx\\agent.log\" -Tail 30"]
  : ['sudo systemctl status sygnx-agent', 'sudo journalctl -u sygnx-agent -n 30 --no-pager'];

function cveCommands(key: string, platform: string): { cmd: string; expect: string } {
  if (platform === 'windows') return /^KB\d+$/i.test(key) ? { cmd: `Get-HotFix -Id ${key}`, expect: 'le correctif est listé' } : { cmd: "(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0').Updates | Select-Object Title", expect: 'la mise à jour n’apparaît plus' };
  return /^CVE-/.test(key) ? { cmd: `apt list --upgradable 2>/dev/null; sudo dnf updateinfo list --cve ${key} 2>/dev/null`, expect: 'le paquet concerné n’apparaît plus' } : { cmd: 'apt list --upgradable 2>/dev/null || sudo dnf check-update', expect: 'le paquet concerné n’apparaît plus' };
}

function prune(now = Date.now()) {
  for (const [id, r] of runs) if (now - r.started > 60 * 60_000) { runs.delete(id); logged.delete(id); }
  while (runs.size > 500) { const first = runs.keys().next().value; if (first === undefined) break; runs.delete(first); }
}

function machineState(r: Run, t: Target, now: number, openCves: Map<string, Set<string>> | null) {
  const job = db.prepare('SELECT status, output, finished_at AS fin FROM jobs WHERE id = ?').get(t.job) as { status: string; output: string | null; fin: number | null } | undefined;
  const ag = db.prepare('SELECT last_seen AS seen, revoked FROM agents WHERE id = ?').get(t.agentId) as { seen: number | null; revoked: number } | undefined;
  const base = { host: t.host, platform: t.platform, lastSeen: ag?.seen ?? null };
  if (!job || !ag || ag.revoked) return { ...base, state: 'unreachable' as MState, detail: 'Agent révoqué ou supprimé.' };
  if (job.status === 'failed') return { ...base, state: 'failed' as MState, detail: job.output?.slice(0, 500) || 'L’agent a signalé un échec.' };
  if (job.status !== 'done') {
    if (now - r.started > VERIFY_TIMEOUT) return { ...base, state: 'unreachable' as MState, detail: ag.seen ? `Aucune réponse de l’agent depuis ${Math.round((now - ag.seen) / 60_000)} min.` : 'L’agent n’a jamais remonté de données.' };
    return { ...base, state: 'waiting' as MState };
  }
  if (r.kind === 'ad') return { ...base, state: 'reported' as MState };
  if (r.kind === 'cve') {
    const open = openCves?.get(r.key)?.has(t.host) ?? false;
    return { ...base, state: (open ? 'open' : 'fixed') as MState, detail: open ? 'La mise à jour corrigeant cette vulnérabilité est toujours disponible (donc pas encore installée).' : undefined };
  }
  const c = db.prepare('SELECT status, detail FROM checks WHERE agent_id = ? AND check_id = ?').get(t.agentId, r.key) as { status: string; detail: string } | undefined;
  if (c?.status === 'fail') return { ...base, state: 'open' as MState, detail: c.detail || 'Le contrôle échoue toujours.' };
  return { ...base, state: 'fixed' as MState };
}

export function verifyStatus(id: string, now = Date.now()) {
  const r = runs.get(id);
  if (!r) throw new HttpError(404, 'introuvable');
  const openCves = r.kind === 'cve' ? new Map(vulns().map(v => [v.id, new Set(v.machines)])) : null;
  const machines = r.targets.map(t => machineState(r, t, now, openCves));
  const done = machines.every(m => m.state !== 'waiting');
  const how = r.kind === 'check' ? HOW[r.key] : null;
  const platforms = [...new Set(r.targets.map(t => t.platform))];
  return {
    id: r.id, kind: r.kind, key: r.key, title: r.title, started: r.started, elapsed: now - r.started, timeout: VERIFY_TIMEOUT,
    state: done ? 'done' : 'pending', ok: done && machines.every(m => m.state === 'fixed' || m.state === 'reported'),
    machines,
    verify: how ? [{ cmd: how.cmd, expect: how.expect }] : r.kind === 'cve' ? platforms.map(p => cveCommands(r.key, p)) : [],
    hints: [
      ...(how?.hints ?? []),
      ...(machines.some(m => m.state === 'open') ? ['Vérifiez que la commande a été lancée avec les droits administrateur (sudo / PowerShell administrateur) et sans erreur.'] : []),
    ],
    agentCommands: machines.some(m => m.state === 'unreachable' || m.state === 'failed') ? platforms.flatMap(agentHints) : [],
  };
}

export function registerVerifyRoutes() {
  route('POST', '/api/verify', async c => {
    const s = requireUser(c, 'incidents.write');
    if (!allow(`verify:${s.user.login}`, 20, 60_000)) throw new HttpError(429, 'trop_de_demandes');
    const b = await readJson(c, 16 * 1024);
    const kind = String(b.kind ?? '') as Kind;
    const key = String(b.key ?? '');
    if (!['check', 'cve', 'ad'].includes(kind)) throw new HttpError(400, 'type_invalide');
    if (!KEY_RE.test(key)) throw new HttpError(400, 'cle_invalide');
    if (kind === 'check' && !(key in CHECKS)) throw new HttpError(400, 'controle_inconnu');
    const hosts = (Array.isArray(b.assets) ? b.assets : []).slice(0, 200).map(x => String(x).slice(0, 253));
    type A = { id: string; hostname: string; platform: string };
    let agents: A[];
    if (kind === 'ad') {
      // L'audit Active Directory vient de l'agent installé sur le contrôleur de domaine.
      agents = db.prepare('SELECT id, hostname, platform FROM agents WHERE revoked = 0 AND ad IS NOT NULL ORDER BY ad_at DESC LIMIT 1').all() as A[];
    } else {
      if (!hosts.length) throw new HttpError(400, 'machines_manquantes');
      const q = db.prepare('SELECT id, hostname, platform FROM agents WHERE revoked = 0 AND hostname = ?');
      agents = hosts.map(h => q.get(h) as A | undefined).filter((x): x is A => Boolean(x));
    }
    if (!agents.length) throw new HttpError(404, 'aucun_agent');
    const now = Date.now();
    const action = kind === 'cve' ? 'updates-check' : 'refresh';
    const ins = db.prepare("INSERT INTO jobs (id, agent_id, action, dry_run, status, created_by, created_at) VALUES (?, ?, ?, 0, 'queued', ?, ?)");
    const targets = agents.map(a => { const job = 'jb_' + token(9); ins.run(job, a.id, action, s.user.login, now); return { agentId: a.id, host: a.hostname, platform: a.platform, job }; });
    const title = kind === 'check' ? CHECKS[key].title : String(b.title ?? key).slice(0, 200);
    prune(now);
    const id = 'vf_' + token(12);
    runs.set(id, { id, kind, key, title, by: s.user.login, started: now, targets });
    audit({ login: s.user.login, ip: c.ip, category: 'remediation', action: `Revérification demandée : ${title}`, target: targets.map(t => t.host).join(', ').slice(0, 300), result: 'info', command: `sygnx verify ${kind} ${key}` });
    return { id, machines: targets.length, timeout: VERIFY_TIMEOUT };
  });

  route('GET', '/api/verify/:id', c => {
    const s = requireUser(c, 'incidents.write');
    const r = runs.get(c.params.id);
    if (!r || r.by !== s.user.login) throw new HttpError(404, 'introuvable');
    const st = verifyStatus(r.id);
    if (st.state === 'done' && !logged.has(r.id)) {
      logged.add(r.id);
      audit({ login: s.user.login, ip: c.ip, category: 'remediation', action: `Revérification ${st.ok ? 'réussie' : 'en échec'} : ${r.title}`, target: st.machines.map(m => `${m.host} (${m.state})`).join(', ').slice(0, 300), result: st.ok ? 'success' : 'failed' });
    }
    return st;
  });
}
