// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Analyse locale de fichiers d'infrastructure (Dockerfile, docker-compose, manifests Kubernetes, Terraform).
// Tout se passe dans le navigateur : le fichier n'est envoyé nulle part. Règles inspirées de Hadolint, Trivy et du CIS Docker Benchmark.
import type { Sev } from '../data/mock';

export interface IacIssue { sev: Sev; rule: string; title: string; line: string; fix: string }
export interface IacResult { file: string; repo: string; score: number; issues: IacIssue[]; at: number }

type Kind = 'dockerfile' | 'compose' | 'k8s' | 'terraform' | 'unknown';
export function kindOf(name: string, text: string): Kind {
  const n = name.toLowerCase();
  if (/dockerfile|\.dockerfile$|containerfile/.test(n) || /^\s*FROM\s+\S+/im.test(text)) return 'dockerfile';
  if (/compose.*\.ya?ml$/.test(n) || /^services:\s*$/m.test(text)) return 'compose';
  if (/\.tf$/.test(n) || /^\s*resource\s+"/m.test(text)) return 'terraform';
  if (/^\s*apiVersion:/m.test(text) && /^\s*kind:/m.test(text)) return 'k8s';
  return 'unknown';
}

const SECRET = /(pass(word)?|secret|token|api[_-]?key|private[_-]?key)\s*[=:]\s*["']?[^\s"'$]{4,}/i;

export function analyze(name: string, text: string): IacResult {
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const issues: IacIssue[] = [];
  const add = (i: IacIssue) => { if (!issues.some(x => x.rule === i.rule && x.line === i.line)) issues.push(i); };
  const find = (re: RegExp) => lines.find(l => re.test(l))?.trim();
  const kind = kindOf(name, text);

  lines.forEach(l => { const t = l.trim(); if (!t.startsWith('#') && SECRET.test(t)) add({ sev: 'high', rule: 'SECRET', title: 'Secret écrit en clair dans le fichier', line: t.slice(0, 120), fix: 'Utiliser un gestionnaire de secrets (Vault, secrets Docker/Kubernetes) ou une variable injectée au déploiement' }); });

  if (kind === 'dockerfile') {
    const from = lines.filter(l => /^\s*FROM\s/i.test(l));
    from.forEach(l => { const img = l.trim().split(/\s+/)[1] ?? ''; if (!img.includes('@sha256:') && (!img.includes(':') || img.endsWith(':latest')) && img.toLowerCase() !== 'scratch') add({ sev: 'high', rule: 'DS001', title: 'Image de base non épinglée', line: l.trim(), fix: `FROM ${img.split(':')[0]}:<version>@sha256:<empreinte>` }); });
    const users = lines.filter(l => /^\s*USER\s/i.test(l));
    const lastUser = users.at(-1)?.trim().split(/\s+/)[1];
    if (!users.length) add({ sev: 'high', rule: 'DS002', title: 'Aucun utilisateur non privilégié (le conteneur tourne en root)', line: '—', fix: 'USER 10001:10001' });
    else if (lastUser === 'root' || lastUser === '0') add({ sev: 'high', rule: 'DS002', title: 'Conteneur exécuté en root', line: users.at(-1)!.trim(), fix: 'USER 10001:10001' });
    if (!find(/^\s*HEALTHCHECK\s/i)) add({ sev: 'medium', rule: 'DS026', title: 'Aucun HEALTHCHECK défini', line: '—', fix: 'HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1' });
    const addL = find(/^\s*ADD\s+(?!.*\.tar)/i); if (addL) add({ sev: 'low', rule: 'DS005', title: 'ADD utilisé à la place de COPY', line: addL, fix: addL.replace(/^ADD/i, 'COPY') });
    const pipe = find(/(curl|wget)[^|]*\|\s*(ba)?sh/i); if (pipe) add({ sev: 'medium', rule: 'DS-PIPE', title: 'Script distant exécuté sans vérification', line: pipe, fix: 'Télécharger, vérifier l’empreinte (sha256sum -c), puis exécuter' });
    const apt = find(/apt-get install(?!.*--no-install-recommends)/); if (apt) add({ sev: 'low', rule: 'DS029', title: 'apt-get install sans --no-install-recommends', line: apt, fix: 'apt-get install -y --no-install-recommends … && rm -rf /var/lib/apt/lists/*' });
    const sudo = find(/\bsudo\b/); if (sudo) add({ sev: 'medium', rule: 'DS010', title: 'sudo utilisé dans l’image', line: sudo, fix: 'Exécuter les étapes privilégiées avant USER, sans sudo' });
    const ssh = find(/EXPOSE\s+.*\b22\b/); if (ssh) add({ sev: 'medium', rule: 'DS004', title: 'Port SSH exposé', line: ssh, fix: 'Supprimer EXPOSE 22 : utiliser docker exec / kubectl exec' });
  }
  if (kind === 'compose' || kind === 'k8s') {
    const priv = find(/privileged:\s*true/); if (priv) add({ sev: 'high', rule: 'PRIV', title: 'Conteneur privilégié', line: priv, fix: 'Retirer privileged et n’ajouter que les capacités nécessaires (cap_add)' });
    const net = find(/network_mode:\s*["']?host|hostNetwork:\s*true/); if (net) add({ sev: 'high', rule: 'HOSTNET', title: 'Réseau de l’hôte partagé', line: net, fix: 'Utiliser un réseau dédié' });
    const sock = find(/docker\.sock/); if (sock) add({ sev: 'high', rule: 'DOCKERSOCK', title: 'Socket Docker monté dans le conteneur', line: sock, fix: 'Ne jamais monter /var/run/docker.sock (équivaut à root sur l’hôte)' });
    const latest = find(/image:\s*\S+:latest|image:\s*[^:\s]+\s*$/); if (latest) add({ sev: 'medium', rule: 'TAG', title: 'Image non épinglée', line: latest, fix: 'image: nom:<version>@sha256:<empreinte>' });
  }
  if (kind === 'compose') {
    if (!find(/read_only:\s*true/)) add({ sev: 'medium', rule: 'DC-RO', title: 'Système de fichiers en écriture', line: '—', fix: 'read_only: true + tmpfs: /tmp' });
    if (!find(/no-new-privileges/)) add({ sev: 'medium', rule: 'DC-NNP', title: 'Élévation de privilèges possible', line: '—', fix: 'security_opt: ["no-new-privileges:true"]' });
  }
  if (kind === 'k8s') {
    if (!find(/runAsNonRoot:\s*true/)) add({ sev: 'high', rule: 'KSV-012', title: 'runAsNonRoot non imposé', line: '—', fix: 'securityContext.runAsNonRoot: true' });
    if (!find(/allowPrivilegeEscalation:\s*false/)) add({ sev: 'medium', rule: 'KSV-001', title: 'allowPrivilegeEscalation non désactivé', line: '—', fix: 'securityContext.allowPrivilegeEscalation: false' });
    if (!find(/limits:/)) add({ sev: 'medium', rule: 'KSV-011', title: 'Limites CPU / mémoire non définies', line: 'resources: {}', fix: 'resources.limits: { cpu: "500m", memory: "256Mi" }' });
    if (!find(/readOnlyRootFilesystem:\s*true/)) add({ sev: 'low', rule: 'KSV-014', title: 'Système de fichiers racine en écriture', line: '—', fix: 'securityContext.readOnlyRootFilesystem: true' });
  }
  if (kind === 'terraform') {
    const open = find(/cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"/); if (open) add({ sev: 'high', rule: 'AVD-AWS-0107', title: 'Règle ouverte à tout Internet', line: open, fix: 'Restreindre cidr_blocks aux réseaux nécessaires' });
    if (find(/resource\s+"aws_s3_bucket"/) && !find(/server_side_encryption/)) add({ sev: 'high', rule: 'AVD-AWS-0088', title: 'Bucket S3 sans chiffrement par défaut', line: find(/resource\s+"aws_s3_bucket"/)!, fix: 'aws_s3_bucket_server_side_encryption_configuration' });
    const pub = find(/acl\s*=\s*"public-read/); if (pub) add({ sev: 'high', rule: 'AVD-AWS-0092', title: 'Ressource publique en lecture', line: pub, fix: 'acl = "private" + aws_s3_bucket_public_access_block' });
    const ip = find(/associate_public_ip_address\s*=\s*true/); if (ip) add({ sev: 'medium', rule: 'AVD-AWS-0164', title: 'Adresse IP publique attribuée', line: ip, fix: 'associate_public_ip_address = false (passer par un bastion ou un équilibreur)' });
  }
  if (kind === 'unknown') add({ sev: 'info', rule: 'TYPE', title: 'Type de fichier non reconnu', line: name, fix: 'Formats pris en charge : Dockerfile, docker-compose.yml, manifests Kubernetes, Terraform (.tf)' });

  const weight = { critical: 25, high: 15, medium: 7, low: 3, info: 0 } as const;
  const score = Math.max(0, 100 - issues.reduce((a, i) => a + weight[i.sev], 0));
  return { file: name, repo: 'Fichier analysé localement', score, issues, at: Date.now() };
}
