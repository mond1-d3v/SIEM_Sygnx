// Déploiement des agents : jeton d'enrôlement, commandes prêtes à coller, installeurs préconfigurés, déploiement de masse.
import { useEffect, useState, type ReactNode } from 'react';
import { Rocket, Copy, Download, KeyRound, ShieldCheck, Loader2, Check, Server, Ban, AlertTriangle, Terminal, Layers } from 'lucide-react';
import { Modal, BrandIcon } from './ui';
import { toast } from './toast';
import { record } from '../activity/journal';
import { api, errorText } from '../data/api';
import { useRemote } from '../data/remote';
import { DEMO, machines } from '../data/mock';

interface Created { id: string; token: string; expiresAt: number; server: string; publicUrlSet: boolean; sha256?: { linux: string | null; windows: string | null }; httpAgents?: boolean }
interface TokenRow { id: string; label: string; site: string; createdBy: string; createdAt: number; expiresAt: number; maxUses: number; uses: number; revoked: number }
type Tab = 'linux' | 'windows' | 'mass';

const VALIDITY = [{ h: 1, l: '1 heure' }, { h: 24, l: '24 heures' }, { h: 24 * 7, l: '7 jours' }, { h: 24 * 30, l: '30 jours' }];
const fmt = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short', timeStyle: 'short' });
const slug = (s: string) => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'deploiement';

/** Bloc de commande avec bouton « Copier ». */
export function CommandBlock({ text, label }: { text: string; label: string }) {
  const [ok, setOk] = useState(false);
  return (
    <div className="cmd-copy">
      <pre aria-label={label}>{text}</pre>
      <button type="button" className="icon-btn" aria-label={`Copier : ${label}`} onClick={() => navigator.clipboard?.writeText(text).then(() => { setOk(true); setTimeout(() => setOk(false), 1500); }, () => toast('Copie impossible', 'crit'))}>
        {ok ? <Check size={14} /> : <Copy size={14} />}
      </button>
    </div>
  );
}

/** État vide réutilisable. */
export function EmptyState({ icon, title, text, children, compact }: { icon: ReactNode; title: string; text: ReactNode; children?: ReactNode; compact?: boolean }) {
  return (
    <div className={`empty-state ${compact ? 'compact' : ''}`}>
      <div className="es-ico">{icon}</div>
      <h3>{title}</h3>
      <p>{text}</p>
      {children && <div className="row wrap" style={{ gap: 8, justifyContent: 'center' }}>{children}</div>}
    </div>
  );
}

/** Bouton qui ouvre la fenêtre de déploiement. */
export function DeployButton({ primary, label = 'Déployer des agents', small }: { primary?: boolean; label?: string; small?: boolean }) {
  const [open, setOpen] = useState(false);
  return <>
    <button className={`btn ${primary ? 'primary' : ''} ${small ? 'sm' : ''}`} onClick={() => setOpen(true)}><Rocket size={small ? 13 : 15} />{label}</button>
    {open && <DeployAgents onClose={() => setOpen(false)} />}
  </>;
}

/** État vide « aucune machine » avec appel à l'action. */
export function EmptyFleet({ what = 'données', compact }: { what?: string; compact?: boolean }) {
  return (
    <EmptyState compact={compact} icon={<Server size={compact ? 18 : 22} />} title="Aucune machine connectée"
      text={<>Les {what} apparaîtront ici dès qu'un agent Sygnx enverra ses premières remontées (moins d'une minute après l'installation).</>}>
      <DeployButton primary small={compact} />
    </EmptyState>
  );
}

function shellQuote(s: string) { return `'${s.replace(/'/g, `'\\''`)}'`; }

function commands(c: Created) {
  const http = c.server.startsWith('http://');
  const allow = http ? 'SYGNX_ALLOW_HTTP=1 ' : '';
  const linux = `curl -fsSL ${c.server}/agent/install.sh | sudo ${allow}SYGNX_URL=${shellQuote(c.server)} SYGNX_TOKEN=${shellQuote(c.token)} bash -s -- install`;
  const windows = `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; $env:SYGNX_URL='${c.server}'; $env:SYGNX_TOKEN='${c.token}';${http ? " $env:SYGNX_ALLOW_HTTP='1';" : ''} irm ${c.server}/agent/install.ps1 | iex`;
  const ssh = `# hosts.txt : une machine par ligne (utilisateur@hôte). Le jeton est lu depuis l'environnement, pas écrit sur le disque.\nexport SYGNX_TOKEN=${shellQuote(c.token)}\nwhile read -r h; do\n  ssh -o BatchMode=yes "$h" "curl -fsSL ${c.server}/agent/install.sh | sudo ${allow}SYGNX_URL=${c.server} SYGNX_TOKEN=$SYGNX_TOKEN bash -s -- install" </dev/null \\\n    && echo "OK  $h" || echo "ÉCHEC  $h"\ndone < hosts.txt`;
  const ansible = `# sygnx.yml — idempotent : ne réinstalle pas une machine déjà enrôlée.\n# ansible-playbook -i inventaire.ini sygnx.yml -e sygnx_token=<jeton>   (ou via ansible-vault)\n- name: Déployer l'agent Sygnx\n  hosts: all\n  become: true\n  tasks:\n    - name: Installer et enrôler l'agent\n      ansible.builtin.shell: curl -fsSL ${c.server}/agent/install.sh | bash -s -- install\n      args:\n        creates: /etc/sygnx/agent.conf\n      environment:\n        SYGNX_URL: "${c.server}"\n        SYGNX_TOKEN: "{{ sygnx_token }}"${http ? '\n        SYGNX_ALLOW_HTTP: "1"' : ''}\n      no_log: true`;
  // Variantes vérifiées : le script est téléchargé, son empreinte SHA-256 comparée à celle calculée par le serveur, puis exécuté.
  const hl = c.sha256?.linux, hw = c.sha256?.windows;
  const linuxVerified = hl ? `curl -fsSLo sygnx-install.sh ${c.server}/agent/install.sh && echo '${hl}  sygnx-install.sh' | sha256sum -c - && sudo ${allow}SYGNX_URL=${shellQuote(c.server)} SYGNX_TOKEN=${shellQuote(c.token)} bash sygnx-install.sh install` : null;
  const windowsVerified = hw ? [
    `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; $s = irm ${c.server}/agent/install.ps1`,
    `$h = -join ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s)) | ForEach-Object { $_.ToString('x2') })`,
    `if ($h -ne '${hw}') { throw "Empreinte SHA-256 inattendue ($h) : script refusé." }`,
    `$env:SYGNX_URL='${c.server}'; $env:SYGNX_TOKEN='${c.token}';${http ? " $env:SYGNX_ALLOW_HTTP='1';" : ''} iex $s`,
  ].join('\n') : null;
  return { linux, windows, ssh, ansible, http, linuxVerified, windowsVerified, hl, hw };
}

/** Empreinte du script servi, avec la variante de commande qui la vérifie avant exécution. */
function Verified({ hash, text, os }: { hash: string | null | undefined; text: string | null; os: string }) {
  if (!hash || !text) return null;
  return (
    <details className="verified">
      <summary><ShieldCheck size={14} style={{ verticalAlign: -2 }} /> Vérifier le script avant de l'exécuter (SHA-256)</summary>
      <div className="faint" style={{ fontSize: 12.5, margin: '8px 0' }}>Empreinte du script {os} servi par cette console : <span className="mono" style={{ wordBreak: 'break-all' }}>{hash}</span>. Cette commande télécharge le script, compare son empreinte et ne l'exécute que si elle correspond.</div>
      <CommandBlock label={`Commande d'installation ${os} vérifiée`} text={text} />
    </details>
  );
}

/** Récupère le script servi par la console et y inscrit l'adresse et le jeton (fichier prêt à lancer). */
async function downloadInstaller(c: Created, os: 'linux' | 'windows', label: string) {
  if (DEMO) throw new Error('demo'); // la démo ne télécharge rien depuis le serveur
  const r = await fetch(os === 'linux' ? '/agent/sygnx-agent.sh' : '/agent/sygnx-agent.ps1', { credentials: 'same-origin', cache: 'no-store' });
  if (!r.ok) throw new Error(String(r.status));
  let text = await r.text();
  if (!text.includes('SYGNX_AGENT_SCRIPT')) throw new Error('script invalide');
  const http = c.server.startsWith('http://') ? '1' : '0';
  text = text.replaceAll('__SYGNX_URL__', c.server).replaceAll('__SYGNX_TOKEN__', c.token).replaceAll('__SYGNX_ALLOW_HTTP__', http);
  const name = `sygnx-agent-${slug(label)}.${os === 'linux' ? 'sh' : 'ps1'}`;
  // PowerShell 5.1 lit les scripts sans BOM comme de l'ANSI : on ajoute le BOM UTF-8 et des fins de ligne Windows.
  const blob = os === 'windows' ? new Blob(['﻿' + text.replace(/\r?\n/g, '\r\n')], { type: 'text/plain;charset=utf-8' }) : new Blob([text.replace(/\r\n/g, '\n')], { type: 'text/x-shellscript;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name; a.rel = 'noopener';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  return name;
}

export default function DeployAgents({ onClose }: { onClose: () => void }) {
  const remote = useRemote();
  const isAdmin = DEMO || remote.me?.role === 'admin';
  const [label, setLabel] = useState(() => `Déploiement du ${new Date().toLocaleDateString('fr-FR')}`);
  const [site, setSite] = useState('');
  const [hours, setHours] = useState(24);
  const [maxUses, setMaxUses] = useState(50);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [created, setCreated] = useState<Created | null>(null);
  const [tab, setTab] = useState<Tab>('linux');
  const [tokens, setTokens] = useState<TokenRow[] | null>(null);
  const [known, setKnown] = useState(() => new Set(machines.map(m => m.id)));
  const [now] = useState(() => Date.now());
  const fresh = created ? machines.filter(m => !known.has(m.id)) : [];

  const loadTokens = () => { if (!DEMO && isAdmin) api<TokenRow[]>('/api/enroll-tokens').then(setTokens).catch(() => setTokens([])); };
  useEffect(loadTokens, [isAdmin]); // eslint-disable-line react-hooks/exhaustive-deps

  const create = async () => {
    setBusy(true); setErr('');
    if (DEMO) {
      const rnd = crypto.getRandomValues(new Uint8Array(24));
      setCreated({ id: 'tk_demo', token: 'sgx_DEMO' + btoa(String.fromCharCode(...rnd)).replace(/[+/=]/g, ''), expiresAt: Date.now() + hours * 3_600_000, server: 'https://sygnx.example.fr', publicUrlSet: true });
      record({ category: 'inventory', action: `Jeton d'enrôlement créé (démo) : ${label}`, result: 'info', command: `sygnx token create --label "${label}" --max-uses ${maxUses} --ttl ${hours}h` });
      setBusy(false); return;
    }
    try {
      const c = await api<Created>('/api/enroll-tokens', { body: { label: label.trim(), site: site.trim(), hours, maxUses } });
      setKnown(new Set(machines.map(m => m.id)));
      setCreated(c); loadTokens();
    } catch (e) { setErr(errorText(e)); }
    setBusy(false);
  };
  const revoke = async (t: TokenRow) => {
    try { await api(`/api/enroll-tokens/${t.id}/revoke`, { method: 'POST', body: {} }); toast('Jeton révoqué', 'info'); loadTokens(); }
    catch (e) { toast(errorText(e), 'crit'); }
  };
  const dl = async (os: 'linux' | 'windows') => {
    if (!created) return;
    if (DEMO) { toast('Démo : aucun installeur réel n\'est généré.', 'info'); return; }
    try { const n = await downloadInstaller(created, os, label); toast(`Installeur téléchargé : ${n}`); record({ category: 'inventory', action: `Installeur préconfiguré téléchargé (${os === 'linux' ? 'Linux' : 'Windows'})`, target: created.id }); }
    catch { toast('Téléchargement impossible : le serveur Sygnx sert-il /agent/ ?', 'crit'); }
  };

  const cmd = created ? commands(created) : null;
  return (
    <Modal wide title="Déployer des agents" icon={<Rocket size={18} />} onClose={onClose}
      footer={created ? <button className="btn primary" onClick={onClose}>Terminé</button> : undefined}>
      {!isAdmin ? (
        <EmptyState compact icon={<ShieldCheck size={18} />} title="Réservé aux administrateurs" text="Demandez à un administrateur de générer un jeton d'enrôlement." />
      ) : !created ? (
        <div className="col" style={{ gap: 14 }}>
          <p className="muted" style={{ margin: 0 }}>Un jeton d'enrôlement autorise des machines à rejoindre votre console. Il est limité en nombre d'utilisations et en durée, et révocable à tout moment. Il ne donne <b>aucun</b> accès à la console.</p>
          <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <div className="field" style={{ margin: 0 }}><label htmlFor="dp-label">Nom du déploiement</label><input id="dp-label" className="input" value={label} maxLength={80} onChange={e => setLabel(e.target.value)} /></div>
            <div className="field" style={{ margin: 0 }}><label htmlFor="dp-site">Site <span className="faint">(facultatif)</span></label><input id="dp-site" className="input" value={site} maxLength={80} placeholder="ex. Paris DC1" onChange={e => setSite(e.target.value)} /></div>
            <div className="field" style={{ margin: 0 }}><label htmlFor="dp-max">Nombre de machines</label><input id="dp-max" className="input" type="number" min={1} max={10000} value={maxUses} onChange={e => setMaxUses(Math.max(1, Math.min(10000, Number(e.target.value) || 1)))} /></div>
            <div className="field" style={{ margin: 0 }}><label htmlFor="dp-ttl">Validité</label>
              <select id="dp-ttl" className="input" value={hours} onChange={e => setHours(Number(e.target.value))}>{VALIDITY.map(v => <option key={v.h} value={v.h}>{v.l}</option>)}</select>
            </div>
          </div>
          {err && <p role="alert" style={{ color: 'var(--crit-ink)', fontSize: 13, margin: 0 }}>{err}</p>}
          <div><button className="btn primary" disabled={busy || label.trim().length < 2} onClick={() => void create()}>{busy ? <Loader2 size={15} className="spin" /> : <KeyRound size={15} />}Générer le jeton et les commandes</button></div>
          {tokens && tokens.length > 0 && (
            <div>
              <div className="faint" style={{ fontSize: 12, fontWeight: 650, textTransform: 'uppercase', letterSpacing: '.04em', margin: '6px 0 4px' }}>Jetons existants</div>
              {tokens.slice(0, 8).map(t => {
                const expired = t.expiresAt < now, full = t.uses >= t.maxUses;
                return (
                  <div key={t.id} className="token-row">
                    <KeyRound size={14} className="faint" />
                    <div className="grow"><b>{t.label}</b>{t.site && <span className="faint"> · {t.site}</span>}<div className="faint" style={{ fontSize: 12 }}>par {t.createdBy} · expire le {fmt.format(t.expiresAt)}</div></div>
                    <span className="tag">{t.uses}/{t.maxUses}</span>
                    {t.revoked ? <span className="badge">révoqué</span> : expired ? <span className="badge">expiré</span> : full ? <span className="badge">épuisé</span>
                      : <button className="btn sm" onClick={() => void revoke(t)}><Ban size={13} />Révoquer</button>}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : cmd && (
        <div className="col" style={{ gap: 14 }}>
          <div className="verdict good"><ShieldCheck size={18} /><div><b>Jeton prêt</b> — valable jusqu'au {fmt.format(created.expiresAt)} pour {maxUses} machine(s). <span className="muted">Il ne sera plus affiché : copiez les commandes maintenant.</span></div></div>
          {cmd.http && !created.httpAgents && !DEMO && <div className="verdict crit" role="alert"><AlertTriangle size={18} /><div><b>Ces commandes seront refusées (erreur 403 « https_obligatoire »).</b> <span className="muted">La console est en HTTP et le serveur n'accepte pas d'agent en HTTP, sauf depuis la machine du serveur hors Docker. Solution durable : passez la console en HTTPS (Paramètres › Domaine & HTTPS ou profil « https » de Docker Compose), puis régénérez la commande. Pour un test isolé uniquement : <span className="mono">SYGNX_ALLOW_HTTP_AGENTS=1</span> dans le <span className="mono">.env</span> du serveur, <span className="mono">docker compose up -d</span>, puis régénérez la commande.</span></div></div>}
          {cmd.http && (created.httpAgents || DEMO) && <div className="verdict crit"><AlertTriangle size={18} /><div><b>Agents en HTTP autorisés (test).</b> <span className="muted">Le jeton et les journaux circulent en clair : réservez-le à un réseau de test isolé, puis passez la console en HTTPS.</span></div></div>}
          {!created.publicUrlSet && !cmd.http && <div className="faint" style={{ fontSize: 12.5 }}>Adresse utilisée : <span className="mono">{created.server}</span> (adresse de votre navigateur ; définissez SYGNX_PUBLIC_URL sur le serveur pour la fixer).</div>}

          <div className="deploy-os" role="tablist">
            <button role="tab" aria-selected={tab === 'linux'} className={tab === 'linux' ? 'on' : ''} onClick={() => setTab('linux')}><BrandIcon name="linux" size={26} />Linux</button>
            <button role="tab" aria-selected={tab === 'windows'} className={tab === 'windows' ? 'on' : ''} onClick={() => setTab('windows')}><BrandIcon name="windows" size={26} />Windows</button>
            <button role="tab" aria-selected={tab === 'mass'} className={tab === 'mass' ? 'on' : ''} onClick={() => setTab('mass')}><Layers size={22} />Déploiement de masse</button>
          </div>

          {tab === 'linux' && <>
            <ol className="steps-mini">
              <li>Sur chaque machine (Debian, Ubuntu, RHEL, Rocky, Alma, Fedora, Proxmox…), collez cette commande. Elle installe l'agent, l'enrôle et démarre le service.</li>
            </ol>
            <CommandBlock label="Commande d'installation Linux" text={cmd.linux} />
            <Verified hash={cmd.hl} text={cmd.linuxVerified} os="Linux" />
            <div className="row wrap" style={{ gap: 8 }}>
              <button className="btn" onClick={() => void dl('linux')}><Download size={14} />Installeur préconfiguré (.sh)</button>
              <span className="faint" style={{ fontSize: 12.5 }}>puis <span className="mono">sudo bash sygnx-agent-{slug(label)}.sh install</span></span>
            </div>
            <div className="faint" style={{ fontSize: 12.5 }}>L'agent tourne sous un compte système dédié <span className="mono">sygnx</span>, sans droits root, avec un service systemd durci. Désinstallation : <span className="mono">sudo sygnx-agent uninstall</span>.</div>
          </>}

          {tab === 'windows' && <>
            <ol className="steps-mini"><li>Dans PowerShell <b>ouvert en administrateur</b> (Windows 10/11, Windows Server 2016 et plus récents) :</li></ol>
            <CommandBlock label="Commande d'installation Windows" text={cmd.windows} />
            <Verified hash={cmd.hw} text={cmd.windowsVerified} os="Windows" />
            <div className="row wrap" style={{ gap: 8 }}>
              <button className="btn" onClick={() => void dl('windows')}><Download size={14} />Installeur préconfiguré (.ps1)</button>
              <span className="faint" style={{ fontSize: 12.5 }}>puis <span className="mono">powershell -ExecutionPolicy Bypass -File .\sygnx-agent-{slug(label)}.ps1 install</span></span>
            </div>
            <div className="faint" style={{ fontSize: 12.5 }}>Tâche planifiée « Sygnx Agent » (compte SYSTEM), secret chiffré par DPAPI dans un dossier réservé aux administrateurs. Désinstallation : <span className="mono">& "$env:ProgramFiles\Sygnx\sygnx-agent.ps1" uninstall</span>.</div>
          </>}

          {tab === 'mass' && <>
            <div className="row" style={{ gap: 8 }}><Terminal size={15} /><b>SSH (liste de machines Linux)</b></div>
            <CommandBlock label="Boucle SSH" text={cmd.ssh} />
            <div className="row" style={{ gap: 8 }}><BrandIcon name="ansible" size={18} /><b>Ansible</b></div>
            <CommandBlock label="Playbook Ansible" text={cmd.ansible} />
            <div className="row" style={{ gap: 8 }}><BrandIcon name="windows" size={18} /><b>GPO ou Intune (parc Windows)</b></div>
            <ol className="steps-mini">
              <li><span>Téléchargez l'<button className="link" onClick={() => void dl('windows')}>installeur préconfiguré (.ps1)</button>. L'installation est idempotente : une machine déjà enrôlée n'est pas réinstallée.</span></li>
              <li>GPO : Configuration ordinateur › Stratégies › Paramètres Windows › Scripts › Démarrage › onglet PowerShell, paramètre <span className="mono">install</span>.</li>
              <li>Intune : Appareils › Scripts › Ajouter (Windows 10 et ultérieur), exécution en contexte système, PowerShell 64 bits.</li>
              <li>Prévoyez un nombre d'utilisations suffisant pour le parc et une validité couvrant la période de déploiement.</li>
            </ol>
          </>}

          <div className="card" style={{ padding: 14 }}>
            {fresh.length === 0
              ? <div className="row" style={{ gap: 10 }}><Loader2 size={15} className="spin" /><span className="muted">{DEMO ? 'Démo : aucune machine réelle ne rejoindra cette console.' : 'En attente des machines… elles apparaissent ici automatiquement.'}</span>{!DEMO && <span className="faint" style={{ marginLeft: 'auto', fontSize: 12 }}>actualisé {remote.updatedAt ? new Date(remote.updatedAt).toLocaleTimeString('fr-FR') : '—'}</span>}</div>
              : <div className="col" style={{ gap: 6 }}><b className="row" style={{ gap: 8 }}><Check size={15} color="var(--good)" />{fresh.length} machine(s) enrôlée(s)</b>{fresh.slice(0, 8).map(m => <div key={m.id} className="row" style={{ gap: 8, fontSize: 13 }}><BrandIcon name={m.os} size={18} />{m.name}<span className="faint">{m.osLabel} · {m.ip}</span></div>)}</div>}
          </div>
        </div>
      )}
    </Modal>
  );
}
