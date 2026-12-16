// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Diagnostic d'exposition externe : collecte réelle, côté serveur, de ce qu'un attaquant voit depuis Internet.
//
// Cadre légal (art. 323-1 du Code pénal) : un domaine n'est analysé qu'après preuve de propriété
// (enregistrement DNS TXT ou fichier .well-known) ET attestation d'autorisation, tracées dans le journal.
// L'analyse reste non intrusive : résolution DNS, certificats publics (journaux Certificate Transparency),
// connexion TCP sur une courte liste de ports courants, lecture des en-têtes HTTP. Aucune tentative d'exploitation.
import { promises as dns } from 'node:dns';
import { connect as tcpConnect, isIP } from 'node:net';
import { connect as tlsConnect, type PeerCertificate } from 'node:tls';
import { randomBytes } from 'node:crypto';
import { db } from './db.ts';
import { HttpError, readJson, route, str } from './http.ts';
import { allow } from './security.ts';
import { audit } from './audit.ts';
import { requireUser } from './auth.ts';
import { excluded } from './settings.ts';

db.exec(`
CREATE TABLE IF NOT EXISTS expo_domains (
  domain TEXT PRIMARY KEY, token TEXT NOT NULL, method TEXT NOT NULL DEFAULT 'dns',
  verified_at INTEGER, attested_by TEXT, created_at INTEGER NOT NULL, created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS expo_scans (
  id INTEGER PRIMARY KEY, domain TEXT NOT NULL, at INTEGER NOT NULL, by TEXT NOT NULL, facts TEXT NOT NULL
);
`);

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const PORTS = [21, 22, 25, 80, 443, 445, 993, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017];
const COMMON = ['www', 'mail', 'webmail', 'vpn', 'api', 'intranet', 'extranet', 'portail', 'remote', 'rdp', 'ftp', 'git', 'gitlab', 'staging', 'preprod', 'dev', 'test', 'grafana', 'owa', 'autodiscover', 'citrix', 'sso', 'admin'];
const DKIM = ['default', 'selector1', 'selector2', 'google', 'k1', 'k2', 'mail', 'dkim', 's1', 's2', 'mxvault', 'smtp'];
const MAX_HOSTS = 25;

export interface Facts {
  domain: string; at: string; source: 'live';
  hosts: { name: string; ip: string; ports: number[]; tls?: { days: number; issuer: string; old: boolean }; server?: string }[];
  mail: { spf: 'strict' | 'souple' | 'absent'; dmarc: 'reject' | 'quarantine' | 'none' | 'absent'; dkim: boolean; mtaSts: boolean };
  leaks: number | null; // null : non vérifié (aucune base de fuites configurée)
  notes: string[];
}

const withTimeout = <T,>(p: Promise<T>, ms: number, fallback: T) => Promise.race([p, new Promise<T>(r => setTimeout(() => r(fallback), ms))]).catch(() => fallback);
const txt = (name: string) => withTimeout(dns.resolveTxt(name).then(r => r.map(x => x.join(''))), 5000, [] as string[]);

/** Adresses non routables sur Internet : jamais analysées (ce serait sonder le réseau interne du serveur). */
function isPublic(ip: string) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return !(a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224);
  }
  const l = ip.toLowerCase();
  return !(l === '::1' || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80') || l === '::');
}

function portOpen(ip: string, port: number) {
  return new Promise<boolean>(resolve => {
    const s = tcpConnect({ host: ip, port, timeout: 2500 });
    const done = (v: boolean) => { s.destroy(); resolve(v); };
    s.once('connect', () => done(true)); s.once('timeout', () => done(false)); s.once('error', () => done(false));
  });
}

function tlsProbe(host: string, ip: string, port: number, legacy = false) {
  return new Promise<{ ok: boolean; days?: number; issuer?: string }>(resolve => {
    const s = tlsConnect({ host: ip, port, servername: host, rejectUnauthorized: false, timeout: 5000,
      ...(legacy ? { minVersion: 'TLSv1' as const, maxVersion: 'TLSv1.1' as const, ciphers: 'DEFAULT@SECLEVEL=0' } : {}) });
    const done = (v: { ok: boolean; days?: number; issuer?: string }) => { s.destroy(); resolve(v); };
    s.once('secureConnect', () => {
      const c = s.getPeerCertificate() as PeerCertificate | undefined;
      const issuer = [c?.issuer?.O ?? c?.issuer?.CN].flat()[0];
      done({ ok: true, days: c?.valid_to ? Math.floor((Date.parse(c.valid_to) - Date.now()) / 86_400_000) : undefined, issuer: [issuer, [c?.issuer?.CN].flat()[0]].filter(Boolean).join(' ') });
    });
    s.once('timeout', () => done({ ok: false })); s.once('error', () => done({ ok: false }));
  });
}

async function serverHeader(host: string, https: boolean) {
  try {
    const r = await fetch(`${https ? 'https' : 'http'}://${host}/`, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(6000), headers: { 'user-agent': 'Sygnx-Exposure/1.0' } });
    return [r.headers.get('server'), r.headers.get('x-powered-by')].filter(Boolean).join(' · ') || undefined;
  } catch { return undefined; }
}

/** Sous-domaines connus des journaux publics de certificats (crt.sh), complétés par des noms courants. */
async function subdomains(domain: string, notes: string[]) {
  const names = new Set<string>([domain, ...COMMON.map(n => `${n}.${domain}`)]);
  try {
    const r = await fetch(`https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json&exclude=expired`, { signal: AbortSignal.timeout(20_000), headers: { 'user-agent': 'Sygnx-Exposure/1.0' } });
    if (r.ok) {
      const rows = (await r.json()) as { name_value?: string }[];
      for (const row of rows.slice(0, 5000)) for (const n of String(row.name_value ?? '').split('\n')) {
        const v = n.trim().toLowerCase().replace(/^\*\./, '');
        if (v.endsWith('.' + domain) && DOMAIN_RE.test(v)) names.add(v);
      }
    } else notes.push('Journaux de certificats (crt.sh) indisponibles : seuls les noms courants ont été testés.');
  } catch { notes.push('Journaux de certificats (crt.sh) injoignables : seuls les noms courants ont été testés.'); }
  return [...names];
}

async function pool<T, R>(items: T[], n: number, fn: (t: T) => Promise<R>) {
  const out: R[] = []; let i = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]); } }));
  return out;
}

export async function collect(domain: string): Promise<Facts> {
  const notes: string[] = [];
  const names = await subdomains(domain, notes);
  const resolved = (await pool(names, 8, async n => ({ name: n, ip: (await withTimeout(dns.resolve4(n), 4000, [] as string[]))[0] }))).filter(h => h.ip && isPublic(h.ip));
  const skipped = names.length - resolved.length;
  // Un même serveur derrière plusieurs noms n'est analysé qu'une fois pour les ports, mais chaque nom garde son certificat.
  const hosts = resolved.slice(0, MAX_HOSTS);
  if (resolved.length > MAX_HOSTS) notes.push(`${resolved.length} noms publics trouvés : les ${MAX_HOSTS} premiers ont été analysés.`);
  const portsByIp = new Map<string, number[]>();
  await pool([...new Set(hosts.map(h => h.ip))], 4, async ip => { const open = await pool(PORTS, 8, async p => ((await portOpen(ip, p)) ? p : 0)); portsByIp.set(ip, open.filter(Boolean)); });
  const out: Facts['hosts'] = await pool(hosts, 6, async h => {
    const ports = portsByIp.get(h.ip) ?? [];
    let tls: Facts['hosts'][number]['tls'];
    if (ports.includes(443)) {
      const t = await tlsProbe(h.name, h.ip, 443);
      if (t.ok && t.days !== undefined) tls = { days: t.days, issuer: t.issuer ?? '?', old: (await tlsProbe(h.name, h.ip, 443, true)).ok };
    }
    const server = ports.includes(443) ? await serverHeader(h.name, true) : ports.includes(80) ? await serverHeader(h.name, false) : undefined;
    return { name: h.name, ip: h.ip, ports, tls, server };
  });

  const spf = (await txt(domain)).find(t => t.toLowerCase().startsWith('v=spf1'));
  const dmarc = (await txt('_dmarc.' + domain)).find(t => t.toLowerCase().startsWith('v=dmarc1'));
  const p = /\bp=(\w+)/i.exec(dmarc ?? '')?.[1]?.toLowerCase();
  const dkim = (await Promise.all(DKIM.map(s => txt(`${s}._domainkey.${domain}`)))).some(r => r.some(t => /\bp=[A-Za-z0-9+/]/.test(t)));
  const mtaSts = (await txt('_mta-sts.' + domain)).some(t => t.toLowerCase().startsWith('v=stsv1'));
  if (skipped > 0) notes.push(`${skipped} nom(s) sans adresse publique ignoré(s).`);
  notes.push("Fuites d'identifiants non vérifiées : aucune base de fuites n'est configurée sur ce serveur.");
  return {
    domain, at: new Date().toISOString(), source: 'live', hosts: out.filter(h => h.ports.length || h.tls), leaks: null, notes,
    mail: {
      spf: !spf ? 'absent' : /-all\b/.test(spf) ? 'strict' : 'souple',
      dmarc: !dmarc ? 'absent' : p === 'reject' ? 'reject' : p === 'quarantine' ? 'quarantine' : 'none',
      dkim, mtaSts,
    },
  };
}

async function verifyProof(domain: string, token: string, method: 'dns' | 'file') {
  const want = `sygnx-verification=${token}`;
  if (method === 'dns') return (await txt(`_sygnx-challenge.${domain}`)).some(t => t.trim() === want);
  try {
    const r = await fetch(`https://${domain}/.well-known/sygnx-verification.txt`, { redirect: 'error', signal: AbortSignal.timeout(8000) });
    return r.ok && (await r.text()).slice(0, 2048).split(/\r?\n/).some(l => l.trim() === want);
  } catch { return false; }
}

type Row = { domain: string; token: string; method: string; verified_at: number | null; attested_by: string | null };
const proofOut = (r: Row) => ({ domain: r.domain, token: r.token, method: r.method as 'dns' | 'file', verifiedAt: r.verified_at ? new Date(r.verified_at).toISOString() : null, attestedBy: r.attested_by });
const domainParam = (v: string) => { const d = v.toLowerCase(); if (!DOMAIN_RE.test(d)) throw new HttpError(400, 'domaine_invalide'); return d; };

export function registerExposureRoutes() {
  route('GET', '/api/exposure', c => {
    requireUser(c);
    return {
      domains: (db.prepare('SELECT * FROM expo_domains ORDER BY created_at').all() as Row[]).map(proofOut),
      scans: (db.prepare('SELECT facts FROM expo_scans ORDER BY id DESC LIMIT 30').all() as { facts: string }[]).map(r => JSON.parse(r.facts) as Facts).reverse(),
    };
  });

  route('POST', '/api/exposure/domains', async c => {
    const s = requireUser(c, 'admin');
    const domain = domainParam(str((await readJson(c, 1024)).domain, 'domain', 4, 253));
    const exists = db.prepare('SELECT * FROM expo_domains WHERE domain = ?').get(domain) as Row | undefined;
    if (exists) return proofOut(exists);
    if ((db.prepare('SELECT COUNT(*) AS n FROM expo_domains').get() as { n: number }).n >= 50) throw new HttpError(400, 'trop_de_domaines');
    db.prepare('INSERT INTO expo_domains (domain, token, created_at, created_by) VALUES (?, ?, ?, ?)').run(domain, randomBytes(16).toString('hex'), Date.now(), s.user.login);
    audit({ login: s.user.login, ip: c.ip, category: 'exposure', action: 'Domaine ajouté (en attente de preuve de propriété)', target: domain, result: 'info' });
    return proofOut(db.prepare('SELECT * FROM expo_domains WHERE domain = ?').get(domain) as Row);
  });

  route('POST', '/api/exposure/domains/:domain/verify', async c => {
    const s = requireUser(c, 'admin');
    const domain = domainParam(c.params.domain);
    const b = await readJson(c, 1024);
    if (b.attest !== true) throw new HttpError(400, 'attestation_requise');
    const method = b.method === 'file' ? 'file' : 'dns';
    if (!allow('expo-verify:' + s.user.login, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const row = db.prepare('SELECT * FROM expo_domains WHERE domain = ?').get(domain) as Row | undefined;
    if (!row) throw new HttpError(404, 'introuvable');
    if (!(await verifyProof(domain, row.token, method))) {
      audit({ login: s.user.login, ip: c.ip, category: 'exposure', action: 'Échec de la preuve de propriété du domaine', target: domain, changes: [`Méthode : ${method === 'dns' ? 'DNS TXT' : 'fichier .well-known'}`], result: 'failed' });
      throw new HttpError(400, 'preuve_introuvable');
    }
    db.prepare('UPDATE expo_domains SET method = ?, verified_at = ?, attested_by = ? WHERE domain = ?').run(method, Date.now(), s.user.login, domain);
    audit({ login: s.user.login, ip: c.ip, category: 'exposure', action: 'Propriété du domaine vérifiée', target: domain, changes: [`Méthode : ${method === 'dns' ? 'enregistrement DNS TXT' : 'fichier .well-known'}`, `Attestation d'autorisation : ${s.user.login}`], result: 'success' });
    return proofOut(db.prepare('SELECT * FROM expo_domains WHERE domain = ?').get(domain) as Row);
  });

  route('POST', '/api/exposure/domains/:domain/delete', c => {
    const s = requireUser(c, 'admin');
    const domain = domainParam(c.params.domain);
    db.prepare('DELETE FROM expo_domains WHERE domain = ?').run(domain);
    audit({ login: s.user.login, ip: c.ip, category: 'exposure', action: 'Domaine retiré', target: domain, result: 'success' });
    return { ok: true };
  });

  const scanning = new Set<string>();
  route('POST', '/api/exposure/scan', async c => {
    const s = requireUser(c, 'admin');
    const domain = domainParam(str((await readJson(c, 1024)).domain, 'domain', 4, 253));
    const row = db.prepare('SELECT verified_at FROM expo_domains WHERE domain = ?').get(domain) as { verified_at: number | null } | undefined;
    if (!row?.verified_at) throw new HttpError(403, 'domaine_non_verifie'); // jamais d'analyse sans preuve de propriété
    if (excluded(domain)) throw new HttpError(403, 'cible_exclue', 'Domaine exclu des scans (Paramètres › Scans).');
    if (scanning.has(domain)) throw new HttpError(409, 'analyse_en_cours');
    if (!allow('expo-scan:' + domain, 6, 3_600_000)) throw new HttpError(429, 'trop_de_tentatives');
    scanning.add(domain);
    try {
      audit({ login: s.user.login, ip: c.ip, category: 'exposure', action: "Lancement d'un diagnostic d'exposition", target: domain, result: 'info' });
      const facts = await collect(domain);
      db.prepare('INSERT INTO expo_scans (domain, at, by, facts) VALUES (?, ?, ?, ?)').run(domain, Date.now(), s.user.login, JSON.stringify(facts));
      db.prepare('DELETE FROM expo_scans WHERE id NOT IN (SELECT id FROM expo_scans ORDER BY id DESC LIMIT 100)').run();
      return facts;
    } finally { scanning.delete(domain); }
  });
}
