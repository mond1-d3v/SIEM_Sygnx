// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Test applicatif web aligné sur l'OWASP Top 10 (édition 2025) et la méthodologie OWASP WSTG.
//
// Cadre légal (art. 323-1 du Code pénal) : seule une adresse appartenant à un domaine dont la propriété a été PROUVÉE
// (Exposition externe › DNS TXT ou fichier .well-known) peut être testée, après attestation d'autorisation, tracée.
// Le test reste non destructif : environ 60 requêtes au plus, espacées, en lecture (GET/HEAD/OPTIONS), sans charge
// utile d'exploitation. Les sondes d'injection n'envoient qu'un marqueur inoffensif et cherchent son reflet ou un
// message d'erreur de base de données. Aucune donnée n'est modifiée, aucun compte n'est attaqué.
import { promises as dns } from 'node:dns';
import { isIP } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { randomBytes } from 'node:crypto';
import { db } from './db.ts';
import { HttpError, readJson, route, str } from './http.ts';
import { excluded, pentestCfg, pentestWindowProblem } from './settings.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { allow } from './security.ts';

db.exec(`CREATE TABLE IF NOT EXISTS web_scans (
  id TEXT PRIMARY KEY, url TEXT NOT NULL, by TEXT NOT NULL, at INTEGER NOT NULL, finished_at INTEGER, status TEXT NOT NULL, result TEXT, error TEXT
)`);
db.prepare("UPDATE web_scans SET status = 'failed', error = 'Serveur redémarré pendant le test' WHERE status = 'running'").run();

export const OWASP_2025: Record<string, string> = {
  A01: 'Contrôle d\'accès défaillant', A02: 'Mauvaise configuration de sécurité', A03: 'Défaillances de la chaîne d\'approvisionnement logicielle',
  A04: 'Défaillances cryptographiques', A05: 'Injection', A06: 'Conception non sécurisée', A07: 'Défaillances d\'authentification',
  A08: 'Défaillances d\'intégrité des logiciels et des données', A09: 'Défaillances de journalisation et d\'alerte', A10: 'Mauvaise gestion des conditions exceptionnelles',
};
export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'info';
export interface WebFinding { owasp: keyof typeof OWASP_2025 | string; sev: Sev; title: string; detail: string; fix: string; evidence?: string }
export interface WebResult { url: string; finalUrl: string; at: string; requests: number; status: number | null; server: string; findings: WebFinding[]; checks: { owasp: string; label: string; ok: boolean | null }[]; score: number }

/** Adresses non routables : jamais testées (ce serait sonder le réseau interne du serveur). */
function isPublicIp(ip: string) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return !(a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224);
  }
  const l = ip.toLowerCase();
  return !(l === '::1' || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80') || l === '::' || l.startsWith('::ffff:'));
}

/** La cible doit être (un sous-domaine d')un domaine vérifié ; elle doit aussi résoudre vers des adresses publiques. */
export async function authorizedTarget(raw: string): Promise<URL> {
  let u: URL;
  try { u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`); } catch { throw new HttpError(400, 'url_invalide'); }
  if (!/^https?:$/.test(u.protocol) || u.username || u.password) throw new HttpError(400, 'url_invalide');
  const host = u.hostname.toLowerCase();
  const verified = (db.prepare('SELECT domain FROM expo_domains WHERE verified_at IS NOT NULL').all() as { domain: string }[]).map(r => r.domain);
  if (!verified.some(d => host === d || host.endsWith('.' + d))) throw new HttpError(403, 'cible_non_verifiee');
  if (excluded(host)) throw new HttpError(403, 'cible_exclue', 'Cible exclue des scans (Paramètres › Scans).');
  const ips = [...(await dns.resolve4(host).catch(() => [] as string[])), ...(await dns.resolve6(host).catch(() => [] as string[]))];
  if (!ips.length) throw new HttpError(400, 'url_invalide', 'Nom introuvable dans le DNS');
  if (!ips.every(isPublicIp)) throw new HttpError(400, 'url_invalide', 'Adresse non publique');
  u.hash = '';
  return u;
}

type Resp = { status: number; headers: Headers; body: string; url: string; setCookies: string[] };

class Client {
  n = 0; private readonly origin: string; private readonly allowedHost: string;
  // Limites réglées dans Paramètres › Pentest (nombre de requêtes, pause, délai d'attente, chemins exclus).
  private readonly cfg = pentestCfg();
  private readonly max = this.cfg.maxRequests;
  constructor(base: URL) { this.origin = base.origin; this.allowedHost = base.hostname; }
  get probes() { return this.cfg.activeProbes; }
  private skip(url: string) { try { const p = new URL(url).pathname; return this.cfg.excludedPaths.some(x => p === x || p.startsWith(x.endsWith('/') ? x : x + '/')); } catch { return true; } }
  async req(path: string, init: { method?: string; headers?: Record<string, string>; follow?: boolean } = {}): Promise<Resp | null> {
    if (this.n >= this.max) return null;
    let url = new URL(path, this.origin).toString();
    if (this.skip(url)) return null;
    this.n++;
    await new Promise(r => setTimeout(r, this.cfg.delayMs)); // test doux : pas de rafale
    for (let hop = 0; hop < 5; hop++) {
      try {
        const r = await fetch(url, { method: init.method ?? 'GET', redirect: 'manual', signal: AbortSignal.timeout(this.cfg.timeoutS * 1000), headers: { 'user-agent': 'Sygnx-WebAudit/1.0 (OWASP Top 10, non intrusif)', ...init.headers } });
        const loc = r.headers.get('location');
        if (init.follow !== false && r.status >= 300 && r.status < 400 && loc) {
          const next = new URL(loc, url);
          // On ne suit que les redirections qui restent sur le même nom d'hôte (jamais vers un tiers).
          if (next.hostname !== this.allowedHost) return { status: r.status, headers: r.headers, body: '', url, setCookies: r.headers.getSetCookie() };
          url = next.toString(); continue;
        }
        const reader = r.body?.getReader(); let body = '';
        if (reader) { const dec = new TextDecoder(); let size = 0; for (;;) { const { done, value } = await reader.read(); if (done) break; size += value.length; body += dec.decode(value, { stream: true }); if (size > 512 * 1024) { void reader.cancel(); break; } } }
        return { status: r.status, headers: r.headers, body, url, setCookies: r.headers.getSetCookie() };
      } catch { return null; }
    }
    return null;
  }
}

/** TRACE est interdit par fetch : requête bas niveau, corps limité à 4 Ko. */
function traceProbe(u: URL) {
  return new Promise<boolean>(res => {
    const req = (u.protocol === 'https:' ? httpsRequest : httpRequest)({ host: u.hostname, port: u.port || undefined, path: '/', method: 'TRACE', timeout: 8000, rejectUnauthorized: false, headers: { 'user-agent': 'Sygnx-WebAudit/1.0', 'x-sygnx-trace': 'probe' } }, r => {
      let b = ''; r.on('data', (d: Buffer) => { if (b.length < 4096) b += d.toString('utf8'); });
      r.on('end', () => res(r.statusCode === 200 && /x-sygnx-trace/i.test(b)));
    });
    req.on('error', () => res(false)); req.on('timeout', () => { req.destroy(); res(false); }); req.end();
  });
}

function tlsVersions(host: string, port: number) {
  const probe = (min: 'TLSv1' | 'TLSv1.2', max: 'TLSv1.1' | 'TLSv1.3') => new Promise<boolean>(res => {
    const s = tlsConnect({ host, port, servername: host, rejectUnauthorized: false, minVersion: min, maxVersion: max, timeout: 6000, ...(max === 'TLSv1.1' ? { ciphers: 'DEFAULT@SECLEVEL=0' } : {}) });
    const done = (v: boolean) => { s.destroy(); res(v); };
    s.once('secureConnect', () => done(true)); s.once('error', () => done(false)); s.once('timeout', () => done(false));
  });
  return Promise.all([probe('TLSv1', 'TLSv1.1'), probe('TLSv1.2', 'TLSv1.3')]).then(([legacy, modern]) => ({ legacy, modern }));
}
function certInfo(host: string, port: number) {
  return new Promise<{ valid: boolean; days: number | null; error: string }>(res => {
    const s = tlsConnect({ host, port, servername: host, rejectUnauthorized: true, timeout: 6000 });
    s.once('secureConnect', () => { const c = s.getPeerCertificate(); s.destroy(); res({ valid: true, days: c?.valid_to ? Math.floor((Date.parse(c.valid_to) - Date.now()) / 86_400_000) : null, error: '' }); });
    s.once('error', (e: NodeJS.ErrnoException) => { s.destroy(); res({ valid: false, days: null, error: e.code ?? e.message }); });
    s.once('timeout', () => { s.destroy(); res({ valid: false, days: null, error: 'délai dépassé' }); });
  });
}

const SQL_ERR = /(SQL syntax.*MySQL|Warning.*mysql_|valid MySQL result|PostgreSQL.*ERROR|pg_query\(\)|unterminated quoted string|ORA-\d{5}|Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|SQLite3?::|SQLSTATE\[|syntax error at or near)/i;
const STACK = /(Traceback \(most recent call last\)|at [\w$.]+\([\w/.-]+\.java:\d+\)|Exception in thread|System\.[A-Za-z.]+Exception|Stack trace:|Fatal error: .* in \/|Warning: .* on line \d+|django\.core\.exceptions|Whitelabel Error Page|<b>Notice<\/b>:)/;
const OLD_LIBS: [RegExp, string, (v: string) => boolean][] = [
  [/jquery[.-]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, 'jQuery', v => cmp(v, '3.5.0') < 0],
  [/angular(?:js)?[/.-]?(1\.\d+\.\d+)/i, 'AngularJS (fin de vie)', () => true],
  [/bootstrap[/.-]?(\d+\.\d+\.\d+)/i, 'Bootstrap', v => cmp(v, '3.4.1') < 0 || (v.startsWith('4.') && cmp(v, '4.3.1') < 0)],
  [/lodash[/.-]?(\d+\.\d+\.\d+)/i, 'Lodash', v => cmp(v, '4.17.21') < 0],
  [/moment[/.-]?(\d+\.\d+\.\d+)/i, 'Moment.js', v => cmp(v, '2.29.4') < 0],
];
function cmp(a: string, b: string) { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0); } return 0; }
const PENALTY: Record<Sev, number> = { critical: 25, high: 12, medium: 6, low: 2, info: 0 };

export async function webAudit(target: URL): Promise<WebResult> {
  const f: WebFinding[] = [];
  const add = (x: WebFinding) => { if (!f.some(y => y.title === x.title)) f.push(x); };
  const checks: WebResult['checks'] = [];
  const check = (owasp: string, label: string, ok: boolean | null) => checks.push({ owasp, label, ok });
  const c = new Client(target);
  const host = target.hostname;

  // ---- Page d'accueil (suivie des redirections sur le même hôte)
  const home = await c.req(target.pathname + target.search);
  if (!home) throw new HttpError(502, 'erreur', 'Site injoignable depuis le serveur Sygnx');
  const finalUrl = new URL(home.url);
  const h = home.headers;
  const server = [h.get('server'), h.get('x-powered-by')].filter(Boolean).join(' · ');
  const https = finalUrl.protocol === 'https:';

  // ---- A04 Défaillances cryptographiques : HTTPS, redirection, HSTS, versions TLS, certificat
  if (target.protocol === 'http:' || !https) {
    const httpHome = await c.req(`http://${host}/`, { follow: false });
    const redirects = !!httpHome && httpHome.status >= 300 && httpHome.status < 400 && /^https:/i.test(httpHome.headers.get('location') ?? '');
    check('A04', 'HTTP redirigé vers HTTPS', redirects || https);
    if (!https) add({ owasp: 'A04', sev: 'high', title: 'Site servi en HTTP clair', detail: 'Les échanges (identifiants, cookies de session) circulent en clair et peuvent être interceptés.', fix: 'Servir le site uniquement en HTTPS et rediriger HTTP (301) vers HTTPS.' });
  } else {
    const httpHome = await c.req(`http://${host}/`, { follow: false });
    const redirects = !httpHome || (httpHome.status >= 300 && httpHome.status < 400 && /^https:/i.test(httpHome.headers.get('location') ?? ''));
    check('A04', 'HTTP redirigé vers HTTPS', redirects);
    if (!redirects) add({ owasp: 'A04', sev: 'medium', title: 'La version HTTP ne redirige pas vers HTTPS', detail: `http://${host}/ répond (${httpHome?.status}) sans rediriger vers HTTPS.`, fix: 'Ajouter une redirection permanente (301) de HTTP vers HTTPS.' });
  }
  if (https) {
    const port = Number(finalUrl.port) || 443;
    const [v, cert] = await Promise.all([tlsVersions(host, port), certInfo(host, port)]);
    check('A04', 'TLS 1.0/1.1 désactivés', !v.legacy);
    if (v.legacy) add({ owasp: 'A04', sev: 'medium', title: 'Protocoles TLS 1.0 / 1.1 acceptés', detail: 'Ces versions obsolètes (RFC 8996) sont vulnérables et interdites par le guide TLS de l\'ANSSI.', fix: 'N\'accepter que TLS 1.2 et TLS 1.3 (ssl_protocols TLSv1.2 TLSv1.3;).' });
    check('A04', 'Certificat valide', cert.valid);
    if (!cert.valid) add({ owasp: 'A04', sev: 'high', title: 'Certificat TLS invalide', detail: `Le certificat n'est pas reconnu par les navigateurs (${cert.error}).`, fix: 'Installer un certificat valide (Let\'s Encrypt, ACME) couvrant ce nom et sa chaîne complète.' });
    else if (cert.days !== null && cert.days < 21) add({ owasp: 'A04', sev: cert.days < 0 ? 'high' : 'medium', title: cert.days < 0 ? 'Certificat expiré' : `Certificat expirant dans ${cert.days} jour(s)`, detail: 'Un certificat expiré bloque les visiteurs et habitue les utilisateurs à ignorer les alertes.', fix: 'Automatiser le renouvellement (ACME / certbot) et surveiller l\'échéance.' });
    const hsts = h.get('strict-transport-security');
    const maxAge = Number(/max-age=(\d+)/i.exec(hsts ?? '')?.[1] ?? 0);
    check('A04', 'HSTS activé', !!hsts && maxAge >= 15_552_000);
    if (!hsts) add({ owasp: 'A04', sev: 'medium', title: 'En-tête HSTS absent', detail: 'Sans Strict-Transport-Security, une attaque de rétrogradation (SSL stripping) reste possible.', fix: 'Strict-Transport-Security: max-age=31536000; includeSubDomains' });
    else if (maxAge < 15_552_000) add({ owasp: 'A04', sev: 'low', title: 'HSTS de durée trop courte', detail: `max-age=${maxAge} (moins de 6 mois).`, fix: 'Porter max-age à 31536000 (1 an).' });
  }

  // ---- A02 Mauvaise configuration : en-têtes de sécurité, divulgation de version, méthodes, listage de répertoires
  const csp = h.get('content-security-policy');
  check('A02', 'Content-Security-Policy', !!csp);
  if (!csp) add({ owasp: 'A02', sev: 'medium', title: 'Content-Security-Policy absente', detail: 'Aucune politique ne limite les scripts exécutables : une faille XSS devient directement exploitable.', fix: "Définir une CSP stricte, par exemple : default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'" });
  else if (/unsafe-inline|unsafe-eval|\*/.test(/script-src[^;]*/i.exec(csp)?.[0] ?? csp)) add({ owasp: 'A02', sev: 'low', title: 'CSP permissive', detail: `La politique autorise 'unsafe-inline', 'unsafe-eval' ou un joker pour les scripts.`, fix: "Retirer 'unsafe-inline' / 'unsafe-eval' (nonces ou empreintes) et les jokers de script-src." });
  const xfo = h.get('x-frame-options'), fa = /frame-ancestors/i.test(csp ?? '');
  check('A02', 'Protection contre le clickjacking', !!xfo || fa);
  if (!xfo && !fa) add({ owasp: 'A02', sev: 'low', title: 'Protection anti-clickjacking absente', detail: 'Le site peut être affiché dans un cadre d\'un site tiers (clickjacking).', fix: "X-Frame-Options: DENY ou CSP frame-ancestors 'none'" });
  check('A02', 'X-Content-Type-Options: nosniff', (h.get('x-content-type-options') ?? '').toLowerCase() === 'nosniff');
  if ((h.get('x-content-type-options') ?? '').toLowerCase() !== 'nosniff') add({ owasp: 'A02', sev: 'low', title: 'X-Content-Type-Options absent', detail: 'Le navigateur peut « deviner » le type d\'un fichier et exécuter un contenu déposé.', fix: 'X-Content-Type-Options: nosniff' });
  check('A02', 'Referrer-Policy', !!h.get('referrer-policy'));
  if (!h.get('referrer-policy')) add({ owasp: 'A02', sev: 'info', title: 'Referrer-Policy absente', detail: 'Les adresses complètes (avec paramètres) peuvent fuiter vers les sites tiers.', fix: 'Referrer-Policy: strict-origin-when-cross-origin' });
  const versioned = /\d+\.\d+/.test(server);
  check('A02', 'Version du serveur masquée', !versioned);
  if (versioned) add({ owasp: 'A02', sev: 'low', title: 'Version du logiciel serveur divulguée', detail: `En-têtes : ${server}. Un attaquant cible directement les failles de cette version.`, fix: 'Masquer la version (server_tokens off; expose_php = Off; Header unset X-Powered-By).', evidence: server });
  const opts = await c.req('/', { method: 'OPTIONS', follow: false });
  const allowM = `${opts?.headers.get('allow') ?? ''},${opts?.headers.get('access-control-allow-methods') ?? ''}`.toUpperCase();
  c.n++;
  const traceOn = await traceProbe(finalUrl);
  check('A02', 'Méthodes HTTP dangereuses désactivées', !traceOn && !/\b(PUT|DELETE)\b/.test(allowM));
  if (traceOn) add({ owasp: 'A02', sev: 'medium', title: 'Méthode TRACE activée', detail: 'TRACE renvoie la requête reçue (Cross-Site Tracing).', fix: 'Désactiver TRACE (TraceEnable off / limit_except).' });
  if (/\b(PUT|DELETE)\b/.test(allowM)) add({ owasp: 'A02', sev: 'low', title: 'Méthodes PUT / DELETE annoncées sur la racine', detail: `Méthodes autorisées : ${allowM.replace(/^,|,$/g, '')}.`, fix: 'N\'autoriser que les méthodes nécessaires (GET, POST, HEAD).' });

  // ---- A01 Contrôle d'accès : fichiers sensibles exposés, listage de répertoires, CORS
  const SENSITIVE: [string, RegExp, Sev, string][] = [
    ['/.git/HEAD', /^ref: refs\//m, 'critical', 'Dépôt Git exposé : tout le code source (et souvent des secrets) est téléchargeable.'],
    ['/.env', /^[A-Z][A-Z0-9_]{2,}=/m, 'critical', 'Fichier .env exposé : identifiants de base de données, clés d\'API.'],
    ['/.svn/entries', /^\d+\s*$|dir/m, 'high', 'Métadonnées Subversion exposées.'],
    ['/.DS_Store', new RegExp(String.fromCharCode(0, 0, 0, 1) + 'Bud1'), 'low', 'Fichier .DS_Store exposé : liste des fichiers du dossier.'],
    ['/backup.zip', new RegExp('^PK' + String.fromCharCode(3, 4)), 'critical', 'Archive de sauvegarde téléchargeable.'],
    ['/backup.sql', /(CREATE TABLE|INSERT INTO)/i, 'critical', 'Export de base de données téléchargeable.'],
    ['/dump.sql', /(CREATE TABLE|INSERT INTO)/i, 'critical', 'Export de base de données téléchargeable.'],
    ['/wp-config.php.bak', /DB_PASSWORD/, 'critical', 'Copie de configuration WordPress lisible.'],
    ['/config.php.bak', /<\?php/, 'high', 'Copie de fichier de configuration PHP lisible.'],
    ['/phpinfo.php', /<title>phpinfo\(\)<\/title>|PHP Version/i, 'medium', 'Page phpinfo() exposée : configuration complète du serveur.'],
    ['/server-status', /Apache Server Status/i, 'medium', 'Page d\'état Apache publique : requêtes et adresses des visiteurs.'],
    ['/actuator/env', /"activeProfiles"|"propertySources"/, 'high', 'Actuator Spring Boot exposé : variables d\'environnement et secrets.'],
    ['/actuator/heapdump', /JAVA PROFILE/, 'critical', 'Dump mémoire Java téléchargeable (secrets, sessions).'],
    ['/.htpasswd', /^[^:\s]+:\$?[\w./$]+$/m, 'high', 'Fichier .htpasswd lisible.'],
    ['/elmah.axd', /Error Log for/i, 'medium', 'Journal d\'erreurs ELMAH public.'],
    ['/debug/default/view', /Yii Debugger/i, 'high', 'Barre de débogage exposée.'],
  ];
  let exposed = 0;
  // Référence : réponse à une page inexistante (pour écarter les sites qui répondent 200 à tout).
  const nf = await c.req(`/sygnx-${randomBytes(6).toString('hex')}`);
  for (const [path, sig, sev, why] of SENSITIVE) {
    const r = await c.req(path, { follow: false });
    if (r && r.status === 200 && sig.test(r.body) && !(nf && nf.status === 200 && nf.body === r.body)) {
      exposed++; add({ owasp: 'A01', sev, title: `Fichier sensible accessible : ${path}`, detail: why, fix: 'Supprimer le fichier du répertoire public et bloquer les chemins sensibles (location ~ /\\. { deny all; }).', evidence: `${path} → ${r.status}` });
    }
  }
  check('A01', 'Aucun fichier sensible exposé', exposed === 0);
  const listing = /<title>Index of \/|Directory listing for \//i;
  let listed = listing.test(home.body);
  for (const d of ['/images/', '/uploads/', '/static/', '/assets/']) { if (listed) break; const r = await c.req(d, { follow: false }); if (r?.status === 200 && listing.test(r.body)) listed = true; }
  check('A01', 'Listage des répertoires désactivé', !listed);
  if (listed) add({ owasp: 'A01', sev: 'medium', title: 'Listage de répertoire activé', detail: 'Le contenu d\'un dossier est affiché : fichiers oubliés, sauvegardes, documents internes.', fix: 'Désactiver l\'auto-index (autoindex off; / Options -Indexes).' });
  const evil = 'https://sygnx-cors-check.example';
  const cors = await c.req('/', { headers: { Origin: evil } });
  const acao = cors?.headers.get('access-control-allow-origin') ?? '';
  const acac = (cors?.headers.get('access-control-allow-credentials') ?? '').toLowerCase() === 'true';
  const corsBad = acao === evil || (acao === 'null');
  check('A01', 'CORS restrictif', !corsBad);
  if (corsBad) add({ owasp: 'A01', sev: acac ? 'high' : 'medium', title: 'CORS : origine arbitraire acceptée', detail: `Le serveur renvoie Access-Control-Allow-Origin: ${acao}${acac ? ' avec Allow-Credentials: true : un site malveillant peut lire les données des utilisateurs connectés' : ''}.`, fix: 'N\'autoriser qu\'une liste fixe d\'origines de confiance ; jamais de reflet de l\'en-tête Origin.' });

  // ---- A07 Authentification : cookies de session, formulaire de connexion
  const cookies = [...home.setCookies, ...(cors?.setCookies ?? [])];
  const weak = cookies.filter(ck => { const l = ck.toLowerCase(); return /(sess|sid|auth|token|jwt)/.test(l.split('=')[0]) && (!l.includes('httponly') || (https && !l.includes('secure')) || !l.includes('samesite')); });
  check('A07', 'Cookies de session protégés', weak.length === 0);
  if (weak.length) add({ owasp: 'A07', sev: 'medium', title: 'Cookie de session sans attributs de sécurité', detail: `${weak.map(x => x.split('=')[0]).join(', ')} : il manque HttpOnly, Secure ou SameSite.`, fix: 'Set-Cookie: …; HttpOnly; Secure; SameSite=Lax (ou Strict)' });
  const pwdForm = /<input[^>]+type=["']?password/i.test(home.body);
  if (pwdForm && !https) add({ owasp: 'A07', sev: 'high', title: 'Formulaire de mot de passe sur une page non chiffrée', detail: 'Le mot de passe saisi circule en clair.', fix: 'Servir la page et l\'action du formulaire en HTTPS.' });
  const pwdAction = /<form[^>]+action=["']http:\/\//i.test(home.body) && pwdForm;
  if (pwdAction) add({ owasp: 'A07', sev: 'high', title: 'Formulaire envoyé en HTTP', detail: 'L\'action du formulaire de connexion pointe vers une adresse http://.', fix: 'Utiliser une action https:// (ou relative).' });
  check('A07', 'Identifiants transmis chiffrés', !(pwdForm && !https) && !pwdAction);

  // ---- A05 Injection : reflet non échappé d'un marqueur, erreurs SQL sur une apostrophe
  const mark = `sgx${randomBytes(4).toString('hex')}`;
  const probe = `${mark}"'<b>${mark}</b>`;
  const params = [...new Set([...finalUrl.searchParams.keys(), 'q', 'search', 'id'])].slice(0, 4);
  let reflected = '', sqlErr = '';
  const active = c.probes;
  for (const p of active ? params : []) {
    const u = new URL(finalUrl); u.searchParams.set(p, probe);
    const r = await c.req(u.pathname + u.search);
    if (r && r.body.includes(`<b>${mark}</b>`)) { reflected = p; break; }
  }
  for (const p of active ? params.slice(0, 3) : []) {
    const u = new URL(finalUrl); u.searchParams.set(p, `1'${mark}`);
    const r = await c.req(u.pathname + u.search);
    const m = r ? SQL_ERR.exec(r.body) : null;
    if (m) { sqlErr = `${p} → « ${m[0].slice(0, 80)} »`; break; }
  }
  check('A05', 'Entrées échappées (XSS réfléchi)', active ? !reflected : null);
  if (reflected) add({ owasp: 'A05', sev: 'high', title: 'XSS réfléchi probable', detail: `Le paramètre « ${reflected} » est renvoyé dans la page sans échappement HTML.`, fix: 'Échapper toute donnée utilisateur à l\'affichage (encodage contextuel) et activer une CSP stricte.', evidence: `?${reflected}=${probe}` });
  check('A05', 'Aucune erreur SQL exposée', active ? !sqlErr : null);
  if (sqlErr) add({ owasp: 'A05', sev: 'critical', title: 'Injection SQL probable', detail: `Une apostrophe dans un paramètre provoque une erreur de base de données (${sqlErr}).`, fix: 'Utiliser exclusivement des requêtes préparées (paramètres liés) ; ne jamais concaténer d\'entrée dans le SQL.', evidence: sqlErr });

  // ---- A03 Chaîne d'approvisionnement : bibliothèques JavaScript obsolètes ; A08 Intégrité : scripts tiers sans SRI
  const scripts = [...home.body.matchAll(/<script[^>]+src=["']([^"']+)["'][^>]*>/gi)].map(m => ({ src: m[1], tag: m[0] }));
  const old: string[] = [];
  for (const s of scripts) for (const [re, name, bad] of OLD_LIBS) { const m = re.exec(s.src); if (m && bad(m[1])) old.push(`${name} ${m[1]}`); }
  check('A03', 'Bibliothèques front-end à jour', old.length === 0);
  if (old.length) add({ owasp: 'A03', sev: 'medium', title: 'Bibliothèque JavaScript obsolète et vulnérable', detail: `${[...new Set(old)].join(', ')} : versions avec failles publiques connues.`, fix: 'Mettre à jour les dépendances front-end et suivre leurs avis de sécurité (npm audit, Dependabot, Trivy).' });
  const third = scripts.filter(s => { try { return new URL(s.src, finalUrl).hostname !== finalUrl.hostname; } catch { return false; } });
  const noSri = third.filter(s => !/\bintegrity=/i.test(s.tag));
  check('A08', 'Scripts tiers avec SRI', noSri.length === 0);
  if (noSri.length) add({ owasp: 'A08', sev: 'low', title: 'Scripts tiers chargés sans contrôle d\'intégrité (SRI)', detail: `${noSri.length} script(s) externe(s), ex. ${noSri[0].src.slice(0, 120)}. Si le CDN est compromis, le code malveillant s'exécute chez vos visiteurs.`, fix: 'Ajouter integrity="sha384-…" crossorigin="anonymous", ou héberger les scripts vous-même.' });
  const mixed = https && /<(script|iframe|link)[^>]+(src|href)=["']http:\/\//i.test(home.body);
  if (mixed) add({ owasp: 'A08', sev: 'medium', title: 'Contenu mixte (ressources en HTTP sur une page HTTPS)', detail: 'Une ressource active chargée en clair peut être remplacée en transit.', fix: 'Charger toutes les ressources en HTTPS (upgrade-insecure-requests).' });

  // ---- A10 Conditions exceptionnelles : traces d'erreur visibles ; A09 Journalisation : contact de sécurité
  const bad = await c.req(`/%ff%fe${mark}?${mark}[]=1&id[]=%00`);
  const leak = [nf, bad].map(r => (r ? STACK.exec(r.body)?.[0] : null)).find(Boolean);
  check('A10', 'Erreurs gérées sans trace technique', !leak);
  if (leak) add({ owasp: 'A10', sev: 'medium', title: 'Message d\'erreur technique affiché', detail: `Une requête inattendue renvoie une trace interne (« ${leak.slice(0, 80)} »).`, fix: 'Désactiver le mode débogage en production et afficher une page d\'erreur générique ; journaliser le détail côté serveur.' });
  const sec = await c.req('/.well-known/security.txt');
  const hasSec = !!sec && sec.status === 200 && /^contact:/im.test(sec.body);
  check('A09', 'security.txt publié (signalement des failles)', hasSec);
  if (!hasSec) add({ owasp: 'A09', sev: 'info', title: 'Pas de fichier security.txt', detail: 'Les chercheurs qui trouvent une faille ne savent pas à qui la signaler (RFC 9116).', fix: 'Publier /.well-known/security.txt avec Contact: et Expires:.' });

  const score = Math.max(0, 100 - f.reduce((a, x) => a + PENALTY[x.sev], 0));
  const order: Sev[] = ['critical', 'high', 'medium', 'low', 'info'];
  f.sort((a, b) => order.indexOf(a.sev) - order.indexOf(b.sev));
  return { url: target.toString(), finalUrl: finalUrl.toString(), at: new Date().toISOString(), requests: c.n, status: home.status, server, findings: f, checks, score };
}

export function registerWebScanRoutes() {
  route('GET', '/api/pentest/web', c => {
    requireUser(c);
    const rows = db.prepare('SELECT * FROM web_scans ORDER BY at DESC LIMIT 30').all() as { id: string; url: string; by: string; at: number; finished_at: number | null; status: string; result: string | null; error: string | null }[];
    return rows.map(r => ({ id: r.id, url: r.url, by: r.by, at: r.at, finishedAt: r.finished_at, status: r.status, error: r.error, result: r.result ? JSON.parse(r.result) as WebResult : null }));
  });

  const running = new Set<string>();
  route('POST', '/api/pentest/web', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 4096);
    if (b.attest !== true) throw new HttpError(400, 'attestation_requise');
    const win = pentestWindowProblem(); if (win) throw new HttpError(403, 'hors_creneau', win);
    const target = await authorizedTarget(str(b.url, 'url', 4, 500));
    if (running.has(target.hostname)) throw new HttpError(409, 'scan_en_cours');
    if (!allow('webscan:' + target.hostname, 10, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    const id = randomBytes(8).toString('hex');
    db.prepare("INSERT INTO web_scans (id, url, by, at, status) VALUES (?, ?, ?, ?, 'running')").run(id, target.toString(), s.user.login, Date.now());
    audit({ login: s.user.login, ip: c.ip, category: 'pentest', action: 'Test applicatif OWASP Top 10 lancé (non intrusif)', target: target.toString(), changes: [`Attestation d'autorisation : ${s.user.login}`, 'Domaine vérifié (preuve de propriété)'], result: 'info' });
    running.add(target.hostname);
    void webAudit(target).then(r => {
      db.prepare("UPDATE web_scans SET status = 'done', finished_at = ?, result = ? WHERE id = ?").run(Date.now(), JSON.stringify(r), id);
      audit({ login: s.user.login, category: 'pentest', action: `Test OWASP Top 10 terminé : ${r.findings.length} constat(s), score ${r.score}/100`, target: target.toString(), result: 'success' });
    }, (e: unknown) => {
      db.prepare("UPDATE web_scans SET status = 'failed', finished_at = ?, error = ? WHERE id = ?").run(Date.now(), e instanceof HttpError ? e.message : 'erreur', id);
    }).finally(() => running.delete(target.hostname));
    return { id };
  });
}
