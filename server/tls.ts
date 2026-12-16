// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Mise en production : nom de domaine public et certificat HTTPS.
// Trois possibilités, expliquées dans la console (Paramètres › Domaine & HTTPS) :
//  1. proxy HTTPS devant Sygnx (Caddy, nginx + certbot, Traefik…) : recommandé, renouvellement automatique Let's Encrypt ;
//  2. certificat importé dans la console (PEM : autorité publique ou PKI interne) : Sygnx parle HTTPS lui-même ;
//  3. certificat fourni par fichiers (SYGNX_TLS_CERT / SYGNX_TLS_KEY) : prioritaire, non modifiable depuis la console.
// La clé privée importée est chiffrée en base (seal) ; elle n'est jamais renvoyée à la console.
import { X509Certificate, createPrivateKey, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { EventEmitter } from 'node:events';
import { config } from './config.ts';
import { db, getSetting, setSetting } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { requireUser } from './auth.ts';
import { audit } from './audit.ts';
import { seal, unseal } from './security.ts';

export interface TlsMaterial { cert: Buffer; key: Buffer; source: 'env' | 'console' }
export const tlsEvents = new EventEmitter();

function load(): TlsMaterial | null {
  if (config.tlsCert && config.tlsKey) return { cert: readFileSync(config.tlsCert), key: readFileSync(config.tlsKey), source: 'env' };
  const c = getSetting('tls.cert'), k = getSetting('tls.key');
  if (c && k) { try { return { cert: Buffer.from(c), key: Buffer.from(unseal(k)), source: 'console' }; } catch { return null; } }
  return null;
}
let material = load();
export const tlsMaterial = () => material;
/** Mode d'écoute choisi au démarrage (le passage HTTP ↔ HTTPS demande un redémarrage). */
export const bootHttps = !!material;

// URL publique : variable d'environnement prioritaire, sinon réglée depuis la console.
const envUrl = config.publicUrl;
if (!envUrl) config.publicUrl = getSetting('public.url') ?? '';
const publicUrlSource = () => (envUrl ? 'env' : config.publicUrl ? 'console' : null);

export interface CertInfo { subject: string; issuer: string; san: string[]; validFrom: string; validTo: string; daysLeft: number; selfSigned: boolean; fingerprint: string; chain: number }
export function certInfo(pem: Buffer | string): CertInfo {
  const x = new X509Certificate(pem);
  const chain = (String(pem).match(/-----BEGIN CERTIFICATE-----/g) ?? []).length;
  const san = (x.subjectAltName ?? '').split(/,\s*/).map(s => s.replace(/^(DNS|IP Address):/, '')).filter(Boolean);
  const cn = /CN=([^\n,]+)/.exec(x.subject)?.[1] ?? '';
  return {
    subject: cn || x.subject.replace(/\n/g, ', '), issuer: (/CN=([^\n,]+)/.exec(x.issuer)?.[1] ?? x.issuer.replace(/\n/g, ', ')),
    san: san.length ? san : cn ? [cn] : [], validFrom: new Date(x.validFrom).toISOString(), validTo: new Date(x.validTo).toISOString(),
    daysLeft: Math.floor((Date.parse(x.validTo) - Date.now()) / 86_400_000), selfSigned: x.subject === x.issuer, fingerprint: x.fingerprint256, chain,
  };
}
/** Le nom couvert par le certificat (joker « *.domaine.fr » compris). */
export function covers(san: string[], host: string) {
  const h = host.toLowerCase();
  return san.some(n => { const s = n.toLowerCase(); return s === h || (s.startsWith('*.') && h.endsWith(s.slice(1)) && h.split('.').length === s.split('.').length); });
}

const BEGIN_CERT = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
function parseUpload(certPem: string, keyPem: string): { info: CertInfo; cert: string; key: KeyObject } {
  const certs = certPem.match(BEGIN_CERT);
  if (!certs?.length) throw new HttpError(400, 'certificat_invalide', 'Aucun bloc « BEGIN CERTIFICATE » trouvé.');
  if (/ENCRYPTED/.test(keyPem)) throw new HttpError(400, 'cle_chiffree');
  let key: KeyObject;
  try { key = createPrivateKey(keyPem); } catch { throw new HttpError(400, 'cle_invalide'); }
  let x: X509Certificate;
  try { x = new X509Certificate(certs[0]); } catch { throw new HttpError(400, 'certificat_invalide'); }
  if (!x.checkPrivateKey(key)) throw new HttpError(400, 'cle_ne_correspond_pas');
  const cert = certs.join('\n') + '\n';
  const info = certInfo(cert);
  if (info.daysLeft < 0) throw new HttpError(400, 'certificat_expire');
  return { info, cert, key };
}

export function registerTlsRoutes() {
  route('GET', '/api/platform/https', c => {
    requireUser(c, 'admin');
    let cert: CertInfo | null = null;
    try { cert = material ? certInfo(material.cert) : null; } catch { cert = null; }
    const host = (() => { try { return config.publicUrl ? new URL(config.publicUrl).hostname : ''; } catch { return ''; } })();
    return {
      running: bootHttps ? 'https' : 'http', requestHttps: c.https, trustProxy: config.trustProxy,
      listen: { host: config.host, port: config.port },
      publicUrl: config.publicUrl, publicUrlSource: publicUrlSource(), domain: host,
      cert, certSource: material?.source ?? null, coversDomain: cert && host ? covers(cert.san, host) : null,
      restartNeeded: bootHttps !== !!material,
    };
  });

  route('POST', '/api/platform/url', async c => {
    const s = requireUser(c, 'admin');
    if (envUrl) throw new HttpError(409, 'reglage_env');
    const b = await readJson(c, 2048);
    const raw = typeof b.url === 'string' ? b.url.trim().replace(/\/+$/, '') : '';
    let u: URL | null = null;
    if (raw) {
      try { u = new URL(raw); } catch { throw new HttpError(400, 'url_invalide'); }
      const local = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(u.hostname);
      if ((u.protocol !== 'https:' && !(local && u.protocol === 'http:')) || u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) throw new HttpError(400, 'url_invalide', 'Adresse attendue : https://nom.domaine.fr (sans chemin)');
    }
    const before = config.publicUrl;
    config.publicUrl = u ? u.origin : '';
    setSetting('public.url', config.publicUrl);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Adresse publique de la console modifiée', changes: [`URL publique : ${before || '—'} → ${config.publicUrl || '—'}`], result: 'success' });
    return { publicUrl: config.publicUrl };
  });

  route('POST', '/api/platform/https/cert', async c => {
    const s = requireUser(c, 'admin');
    if (material?.source === 'env') throw new HttpError(409, 'reglage_env');
    const b = await readJson(c, 96 * 1024);
    const certPem = typeof b.cert === 'string' ? b.cert : '', keyPem = typeof b.key === 'string' ? b.key : '';
    let parsed: ReturnType<typeof parseUpload>;
    try { parsed = parseUpload(certPem, keyPem); } catch (e) {
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Certificat HTTPS refusé (${e instanceof HttpError ? e.code : 'erreur'})`, result: 'failed' });
      throw e;
    }
    const keyOut = parsed.key.export({ type: 'pkcs8', format: 'pem' }) as string;
    db.exec('BEGIN IMMEDIATE');
    try { setSetting('tls.cert', parsed.cert); setSetting('tls.key', seal(keyOut)); db.exec('COMMIT'); } catch (e) { db.exec('ROLLBACK'); throw e; }
    material = { cert: Buffer.from(parsed.cert), key: Buffer.from(keyOut), source: 'console' };
    tlsEvents.emit('change', material);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Certificat HTTPS importé : ${parsed.info.subject}`, target: parsed.info.san.join(', ').slice(0, 200),
      changes: [`Émetteur : ${parsed.info.issuer}`, `Valide jusqu'au ${parsed.info.validTo.slice(0, 10)}`, `Empreinte SHA-256 : ${parsed.info.fingerprint}`], result: 'success' });
    return { cert: parsed.info, restartNeeded: !bootHttps };
  });

  route('POST', '/api/platform/https/delete', c => {
    const s = requireUser(c, 'admin');
    if (material?.source === 'env') throw new HttpError(409, 'reglage_env');
    db.prepare("DELETE FROM settings WHERE k IN ('tls.cert', 'tls.key')").run();
    material = null;
    tlsEvents.emit('change', null);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Certificat HTTPS retiré de la console', result: 'success' });
    return { restartNeeded: bootHttps };
  });
}
