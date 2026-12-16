// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Diagnostic d'exposition externe à partir d'un nom de domaine.
//
// Cadre légal : analyser un système sans autorisation est puni par l'article 323-1 du Code pénal.
// Le diagnostic n'est donc lancé que sur un domaine dont la propriété a été prouvée (enregistrement DNS TXT
// ou fichier .well-known) et après attestation d'autorisation par l'utilisateur.
//
// Phase 1 : résultats simulés, déterministes pour un domaine donné (même domaine → même rapport).
// Les adresses utilisent la plage de documentation 203.0.113.0/24 (RFC 5737). Phase 2 : collecte réelle
// côté serveur (certificats publics, DNS, scan de ports limité aux ports courants, bases de fuites).
import { persisted, useStore } from '../lib/persisted';
import { isPlainObject, isDemo } from '../security/storage';

export const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
export const normalizeDomain = (s: string) => s.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^www\./, '').replace(/\.$/, '');
export const DEMO_DOMAIN = 'groupe-horizon.example';

/* ------------------------------------------------------------------ Domaines vérifiés */
export interface DomainProof { domain: string; token: string; method: 'dns' | 'file'; verifiedAt: string | null; attestedBy: string | null }
const isProof = (v: unknown): v is DomainProof => isPlainObject(v) && typeof v.domain === 'string' && DOMAIN_RE.test(v.domain) && typeof v.token === 'string' && /^[0-9a-f]{32}$/.test(v.token)
  && (v.method === 'dns' || v.method === 'file') && (v.verifiedAt === null || typeof v.verifiedAt === 'string') && (v.attestedBy === null || typeof v.attestedBy === 'string');
const isProofs = (v: unknown): v is DomainProof[] => Array.isArray(v) && v.length <= 50 && v.every(isProof);
export const domains = persisted<DomainProof[]>('vigilo-domains', isProofs, () => !isDemo() ? [] : [
  { domain: DEMO_DOMAIN, token: '5f0c3a9e8b7d4c21a6e9f0b13c7d2e48', method: 'dns', verifiedAt: '2026-12-01T09:12:00.000Z', attestedBy: 't.lefevre' },
]);
export const useDomains = () => useStore(domains);
export const newToken = () => [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join('');

/* ------------------------------------------------------------------ Rapport */
export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'info';
export interface Issue { id: string; sev: Sev; section: Section; title: string; detail: string; fix: string; penalty: number }
export type Section = 'Services exposés' | 'Certificats TLS' | 'Messagerie' | 'Fuites' | 'Vulnérabilités';
export interface Host { name: string; ip: string; ports: number[]; tls?: { days: number; issuer: string; old: boolean }; server?: string }
export interface Mail { spf: 'strict' | 'souple' | 'absent'; dmarc: 'reject' | 'quarantine' | 'none' | 'absent'; dkim: boolean; mtaSts: boolean }
export interface Report { domain: string; at: string; score: number; grade: Grade; hosts: Host[]; mail: Mail; leaks: number | null; issues: Issue[]; notes?: string[]; live?: boolean }
/** Faits bruts collectés (par le serveur dans l'espace réel, simulés dans la démo). */
export interface Facts { domain: string; at: string; hosts: Host[]; mail: Mail; leaks: number | null; notes?: string[]; source?: 'live' }
export type Grade = 'A' | 'B' | 'C' | 'D' | 'E' | 'F';

export const gradeOf = (s: number): Grade => (s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 60 ? 'D' : s >= 45 ? 'E' : 'F');
export const GRADE_COLOR: Record<Grade, string> = { A: 'var(--good)', B: '#7cc242', C: 'var(--warn)', D: 'var(--serious)', E: 'var(--crit)', F: 'var(--crit)' };
export const PORT_NAME: Record<number, string> = { 21: 'FTP', 22: 'SSH', 25: 'SMTP', 80: 'HTTP', 443: 'HTTPS', 3389: 'RDP', 8080: 'HTTP-alt', 8443: 'HTTPS-alt', 3306: 'MySQL', 993: 'IMAPS' };

function rng(seed: string) {
  let h = 2166136261;
  for (const c of seed) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); }
  return () => { h ^= h << 13; h ^= h >>> 17; h ^= h << 5; return ((h >>> 0) % 10000) / 10000; };
}

/** Rapport déterministe pour un domaine (simulation phase 1). */
export function analyze(domain: string): Report {
  const r = rng(domain);
  const pick = <T,>(a: T[]) => a[Math.floor(r() * a.length)];
  const demo = domain === DEMO_DOMAIN;
  const pool = ['vpn', 'mail', 'api', 'intranet', 'staging', 'extranet', 'webmail', 'autodiscover', 'ftp', 'git', 'grafana', 'old', 'portail', 'rh'];
  const names = ['www', ...pool.filter(() => r() < 0.42)].slice(0, 9);
  if (demo) names.splice(1, names.length, 'vpn', 'mail', 'api', 'staging', 'ftp', 'portail');
  let ip = 10 + Math.floor(r() * 80);
  const hosts: Host[] = names.map(n => {
    const ports = [443];
    if (r() < 0.6 || n === 'www') ports.unshift(80);
    if (n === 'mail' || n === 'webmail') ports.push(25, 993);
    if (n === 'ftp') ports.push(21);
    if (n === 'git' || (r() < 0.18 && n !== 'www')) ports.push(22);
    if ((n === 'portail' || n === 'rh' || n === 'intranet') && (demo || r() < 0.5)) ports.push(3389);
    if (n === 'grafana' || n === 'staging') ports.push(8080);
    const days = demo && n === 'staging' ? 9 : Math.floor(r() * 300) - 20;
    return { name: `${n}.${domain}`, ip: `203.0.113.${ip++}`, ports, tls: { days, issuer: pick(["Let's Encrypt R11", 'Sectigo RSA DV', 'GlobalSign GCC R6', 'Certigna Services CA']), old: demo ? n === 'old' || n === 'ftp' : r() < 0.15 } };
  });
  const mail: Mail = demo ? { spf: 'souple', dmarc: 'none', dkim: true, mtaSts: false }
    : { spf: pick(['strict', 'souple', 'souple', 'absent']), dmarc: pick(['reject', 'quarantine', 'none', 'absent']), dkim: r() < 0.7, mtaSts: r() < 0.25 };
  const leaks = demo ? 14 : Math.floor(r() * r() * 40);
  return build({ domain, at: new Date().toISOString(), hosts, mail, leaks }, r, demo);
}

/** Construit le rapport (problèmes, score, note) à partir des faits. Mêmes règles pour la démo et l'espace réel. */
export function build(f: Facts, r?: () => number, demo = false): Report {
  const { domain, hosts, mail, leaks } = f;
  const issues: Issue[] = [];
  const add = (i: Omit<Issue, 'id'>) => issues.push({ ...i, id: `x${issues.length + 1}` });
  for (const h of hosts) {
    if (h.ports.includes(3389)) add({ sev: 'critical', section: 'Services exposés', title: `Bureau à distance (RDP) exposé sur ${h.name}`, detail: `Le port 3389 répond depuis Internet (${h.ip}). C'est la première porte d'entrée des rançongiciels.`, fix: 'Fermer le port et passer par le VPN ou une passerelle RD avec MFA', penalty: 18 });
    if (h.ports.includes(21)) add({ sev: 'high', section: 'Services exposés', title: `FTP en clair sur ${h.name}`, detail: 'Identifiants et fichiers circulent sans chiffrement.', fix: 'Remplacer par SFTP ou HTTPS, ou restreindre par adresse IP', penalty: 8 });
    if (h.ports.includes(22) && !h.name.startsWith('git.')) add({ sev: 'medium', section: 'Services exposés', title: `SSH ouvert à tout Internet sur ${h.name}`, detail: 'Cible permanente des tentatives de mot de passe.', fix: 'Restreindre aux adresses d\'administration ou au VPN, clés uniquement', penalty: 4 });
    if (h.ports.includes(8080)) add({ sev: 'medium', section: 'Services exposés', title: `Interface d'administration ou de test visible : ${h.name}:8080`, detail: 'Les environnements de recette sont rarement maintenus à jour.', fix: 'Placer derrière une authentification SSO ou un filtrage IP', penalty: 5 });
    if (h.tls && h.tls.days < 0) add({ sev: 'high', section: 'Certificats TLS', title: `Certificat expiré sur ${h.name}`, detail: `Expiré depuis ${-h.tls.days} jour(s). Les navigateurs affichent une alerte.`, fix: 'Renouveler et automatiser (ACME)', penalty: 6 });
    else if (h.tls && h.tls.days < 21) add({ sev: 'medium', section: 'Certificats TLS', title: `Certificat bientôt expiré sur ${h.name}`, detail: `Expire dans ${h.tls.days} jour(s).`, fix: 'Renouveler et automatiser (ACME)', penalty: 3 });
    if (h.tls?.old) add({ sev: 'medium', section: 'Certificats TLS', title: `TLS 1.0 / 1.1 encore accepté sur ${h.name}`, detail: 'Protocoles obsolètes, interdits par les recommandations ANSSI.', fix: 'N\'accepter que TLS 1.2 et 1.3', penalty: 3 });
  }
  if (mail.spf === 'absent') add({ sev: 'high', section: 'Messagerie', title: 'Aucun enregistrement SPF', detail: `N'importe qui peut envoyer des e-mails en se faisant passer pour @${domain}.`, fix: 'Publier un SPF listant vos serveurs d\'envoi, terminé par -all', penalty: 8 });
  if (mail.spf === 'souple') add({ sev: 'low', section: 'Messagerie', title: 'SPF en mode souple (~all)', detail: 'Les messages usurpés sont seulement marqués, pas rejetés.', fix: 'Passer à -all une fois les sources d\'envoi vérifiées', penalty: 2 });
  if (mail.dmarc === 'absent') add({ sev: 'high', section: 'Messagerie', title: 'Aucune politique DMARC', detail: 'Usurpation du domaine possible pour l\'hameçonnage et la fraude au président.', fix: 'Publier _dmarc avec p=none + rapports, puis monter à quarantine puis reject', penalty: 8 });
  if (mail.dmarc === 'none') add({ sev: 'medium', section: 'Messagerie', title: 'DMARC en observation seulement (p=none)', detail: 'Les e-mails usurpés sont encore délivrés.', fix: 'Passer à p=quarantine puis p=reject', penalty: 4 });
  if (!mail.dkim) add({ sev: 'medium', section: 'Messagerie', title: 'Signature DKIM introuvable', detail: 'Sélecteurs courants testés sans résultat.', fix: 'Activer la signature DKIM chez votre fournisseur de messagerie', penalty: 3 });
  if (leaks !== null && leaks > 0) add({ sev: leaks > 10 ? 'high' : 'medium', section: 'Fuites', title: `${leaks} adresse(s) @${domain} dans des fuites de données publiques`, detail: 'Couples e-mail / mot de passe issus de fuites de services tiers. Ils servent aux attaques par réutilisation de mots de passe.', fix: 'Forcer le changement de mot de passe des comptes concernés et généraliser la MFA', penalty: leaks > 10 ? 8 : 4 });
  const vpn = hosts.find(h => h.name.startsWith('vpn.'));
  if (vpn && r && (demo || r() < 0.5)) add({ sev: 'critical', section: 'Vulnérabilités', title: `Passerelle VPN SSL en version vulnérable sur ${vpn.name}`, detail: 'Version identifiée par sa bannière : faille d\'exécution de code activement exploitée (catalogue KEV).', fix: 'Appliquer le correctif de l\'éditeur en urgence et réinitialiser les sessions', penalty: 15 });
  const www = hosts[0];
  if (www && r && (r() < 0.6 || demo)) add({ sev: 'low', section: 'Vulnérabilités', title: `Version du serveur web affichée sur ${www.name}`, detail: 'L\'en-tête Server révèle la version exacte (nginx/1.26.1).', fix: 'Masquer la version (server_tokens off)', penalty: 1 });
  for (const h of f.source === 'live' ? hosts : []) if (h.server && /\d/.test(h.server))
    add({ sev: 'low', section: 'Vulnérabilités', title: `Version logicielle affichée sur ${h.name}`, detail: `Les en-têtes HTTP révèlent : ${h.server}. Cela aide un attaquant à cibler une faille connue.`, fix: 'Masquer la version (server_tokens off, ServerTokens Prod, expose_php Off…).', penalty: 2 });
  if (f.source === 'live') for (const h of hosts) for (const [p, what] of [[445, 'Partage de fichiers Windows (SMB)'], [3306, 'Base MySQL'], [5432, 'Base PostgreSQL'], [1433, 'Base SQL Server'], [6379, 'Redis'], [9200, 'Elasticsearch'], [27017, 'MongoDB']] as const)
    if (h.ports.includes(p)) add({ sev: 'critical', section: 'Services exposés', title: `${what} accessible depuis Internet sur ${h.name}`, detail: `Le port ${p} répond depuis Internet (${h.ip}). Ce service ne doit jamais être exposé publiquement.`, fix: 'Fermer le port sur le pare-feu et n\'autoriser que les réseaux internes ou un VPN.', penalty: 15 });

  const score = Math.max(5, 100 - issues.reduce((a, i) => a + i.penalty, 0));
  const order: Sev[] = ['critical', 'high', 'medium', 'low', 'info'];
  issues.sort((a, b) => order.indexOf(a.sev) - order.indexOf(b.sev));
  return { domain, at: f.at, score, grade: gradeOf(score), hosts, mail, leaks, issues, notes: f.notes, live: f.source === 'live' };
}

/* ------------------------------------------------------------------ Historique des diagnostics */
const isReport = (v: unknown): v is Report => isPlainObject(v) && typeof v.domain === 'string' && DOMAIN_RE.test(v.domain) && typeof v.at === 'string'
  && typeof v.score === 'number' && typeof v.grade === 'string' && /^[A-F]$/.test(v.grade) && (typeof v.leaks === 'number' || v.leaks === null)
  && Array.isArray(v.hosts) && v.hosts.every(h => isPlainObject(h) && typeof h.name === 'string' && typeof h.ip === 'string' && Array.isArray(h.ports) && h.ports.every(p => typeof p === 'number'))
  && isPlainObject(v.mail) && typeof v.mail.spf === 'string' && typeof v.mail.dmarc === 'string'
  && Array.isArray(v.issues) && v.issues.every(i => isPlainObject(i) && ['id', 'sev', 'section', 'title', 'detail', 'fix'].every(k => typeof i[k] === 'string') && typeof i.penalty === 'number');
const isReports = (v: unknown): v is Report[] => Array.isArray(v) && v.length <= 30 && v.every(isReport);
/** Rapports conservés. On ne garde que la structure validée : le contenu affiché est toujours rendu comme texte par React. */
export const reports = persisted<Report[]>('vigilo-exposure', isReports, () => []);
export const useReports = () => useStore(reports);
export const latestReport = (list: Report[], domain?: string) => [...list].reverse().find(r => !domain || r.domain === domain) ?? null;
