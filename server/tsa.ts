// Horodatage RFC 3161 des dossiers de preuves : demande à une autorité d'horodatage (TSA) et vérification complète
// du jeton reçu, sans dépendance :
//   - empreinte horodatée = SHA-256 de la signature Ed25519 du dossier (le jeton prouve que la signature, donc le
//     contenu signé, existait à l'instant indiqué) ; nonce aléatoire vérifié ;
//   - jeton CMS SignedData : empreinte des attributs signés, signature (RSA PKCS#1 v1.5 ou ECDSA) par le certificat de
//     la TSA, usage étendu « timeStamping » obligatoire, chaîne jusqu'à une racine de confiance (magasin Mozilla
//     embarqué dans Node.js, ou racines ajoutées par l'organisation, par exemple celle d'une TSA qualifiée eIDAS).
import { createHash, randomBytes, verify as cverify, X509Certificate } from 'node:crypto';
import { rootCertificates } from 'node:tls';
import { VERSION } from './config.ts';

export class TsaError extends Error {}

// ---------------------------------------------------------------- DER minimal
interface Tlv { tag: number; start: number; hdr: number; len: number; end: number }
function tlv(b: Buffer, pos: number): Tlv {
  if (pos + 2 > b.length) throw new TsaError('DER tronqué');
  const tag = b[pos]; let len = b[pos + 1], hdr = 2;
  if ((tag & 0x1f) === 0x1f) throw new TsaError('étiquette DER longue non prise en charge');
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || pos + 2 + n > b.length) throw new TsaError('longueur DER invalide');
    len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[pos + 2 + i];
    hdr = 2 + n;
  }
  if (pos + hdr + len > b.length) throw new TsaError('DER tronqué');
  return { tag, start: pos, hdr, len, end: pos + hdr + len };
}
const body = (b: Buffer, t: Tlv) => b.subarray(t.start + t.hdr, t.end);
const whole = (b: Buffer, t: Tlv) => b.subarray(t.start, t.end);
function children(b: Buffer, t: Tlv): Tlv[] {
  const out: Tlv[] = []; let p = t.start + t.hdr;
  while (p < t.end) { const c = tlv(b, p); out.push(c); p = c.end; }
  if (p !== t.end) throw new TsaError('DER incohérent');
  return out;
}
function oid(b: Buffer, t: Tlv): string {
  if (t.tag !== 0x06) throw new TsaError('OID attendu');
  const v = body(b, t); const parts: number[] = [];
  let n = 0;
  for (const x of v) { n = n * 128 + (x & 0x7f); if (!(x & 0x80)) { parts.push(n); n = 0; } }
  const first = parts.shift() ?? 0;
  return [Math.min(2, Math.floor(first / 40)), first - Math.min(2, Math.floor(first / 40)) * 40, ...parts].join('.');
}
const enc = (tag: number, content: Buffer) => {
  const l = content.length;
  const len = l < 128 ? Buffer.from([l]) : l < 256 ? Buffer.from([0x81, l]) : Buffer.from([0x82, l >> 8, l & 255]);
  return Buffer.concat([Buffer.from([tag]), len, content]);
};
const SHA256_OID = Buffer.from('0609608648016503040201', 'hex');
const DIGEST: Record<string, string> = { '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '1.3.14.3.2.26': 'sha1' };
const SIG: Record<string, { kind: 'rsa' | 'ec'; hash?: string }> = {
  '1.2.840.113549.1.1.1': { kind: 'rsa' }, '1.2.840.113549.1.1.11': { kind: 'rsa', hash: 'sha256' }, '1.2.840.113549.1.1.12': { kind: 'rsa', hash: 'sha384' },
  '1.2.840.113549.1.1.13': { kind: 'rsa', hash: 'sha512' }, '1.2.840.10045.4.3.2': { kind: 'ec', hash: 'sha256' }, '1.2.840.10045.4.3.3': { kind: 'ec', hash: 'sha384' },
  '1.2.840.10045.4.3.4': { kind: 'ec', hash: 'sha512' },
};

/** Requête TimeStampReq (version 1, SHA-256, nonce, certificat demandé). */
export function buildRequest(digest: Buffer, nonce: Buffer): Buffer {
  if (digest.length !== 32) throw new TsaError('empreinte SHA-256 attendue');
  const algo = enc(0x30, Buffer.concat([SHA256_OID, Buffer.from([0x05, 0x00])]));
  const imprint = enc(0x30, Buffer.concat([algo, enc(0x04, digest)]));
  const n = nonce[0] & 0x80 ? Buffer.concat([Buffer.from([0]), nonce]) : nonce;
  return enc(0x30, Buffer.concat([Buffer.from([0x02, 0x01, 0x01]), imprint, enc(0x02, n), Buffer.from([0x01, 0x01, 0xff])]));
}

/** Réponse TimeStampResp → jeton (ContentInfo DER). Statut 0 ou 1 (accordé, éventuellement avec modifications). */
export function tokenFromResponse(resp: Buffer): Buffer {
  const top = tlv(resp, 0);
  if (top.tag !== 0x30) throw new TsaError('réponse d\'horodatage invalide');
  const [status, token] = children(resp, top);
  if (!status || status.tag !== 0x30) throw new TsaError('réponse d\'horodatage invalide');
  const st = children(resp, status)[0];
  const code = st && st.tag === 0x02 ? body(resp, st).readUIntBE(0, Math.min(st.len, 4)) : -1;
  if (code !== 0 && code !== 1) throw new TsaError(`horodatage refusé par l'autorité (statut ${code})`);
  if (!token) throw new TsaError('réponse sans jeton d\'horodatage');
  return Buffer.from(whole(resp, token));
}

export interface TokenInfo {
  genTime: string; serial: string; policy: string; hashAlgorithm: string; tsa: string; signerSubject: string; signerIssuer: string;
  /** Chaîne remontant à une racine de confiance (Mozilla ou racine ajoutée). */
  trusted: boolean; chain: string[];
}

const RDN: Record<string, string> = { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.97': 'organizationIdentifier' };
/** GeneralName → texte (nom distinctif [4] ou URI/DNS), pour l'affichage uniquement. */
function generalName(b: Buffer, g: Tlv | undefined): string {
  if (!g) return '';
  if (g.tag === 0x86 || g.tag === 0x82) return body(b, g).toString('utf8').slice(0, 200);
  if (g.tag !== 0xa4) return '';
  const name = children(b, g)[0]; const out: string[] = [];
  for (const set of children(b, name)) for (const atv of children(b, set)) {
    const [o, v] = children(b, atv); const k = RDN[oid(b, o)];
    if (k) out.push(`${k}=${body(b, v).toString(v.tag === 0x1e ? 'utf16le' : 'utf8')}`);
  }
  return out.join(', ').slice(0, 200);
}
const DN = (s: string) => s.split('\n').filter(l => /^(CN|O|C)=/.test(l)).reverse().join(', ');
/** Vérifie entièrement un jeton pour une empreinte donnée. Lève TsaError à la moindre incohérence. */
export function verifyToken(token: Buffer, digest: Buffer, opts: { nonce?: Buffer; extraRoots?: string[] } = {}): TokenInfo {
  try { return verifyTokenStrict(token, digest, opts); }
  catch (e) { if (e instanceof TsaError) throw e; throw new TsaError('jeton illisible ou altéré'); }
}
function verifyTokenStrict(token: Buffer, digest: Buffer, opts: { nonce?: Buffer; extraRoots?: string[] }): TokenInfo {
  const ci = tlv(token, 0);
  if (ci.tag !== 0x30 || ci.end !== token.length) throw new TsaError('jeton illisible');
  const [ctype, ctx] = children(token, ci);
  if (oid(token, ctype) !== '1.2.840.113549.1.7.2' || !ctx || ctx.tag !== 0xa0) throw new TsaError('jeton : SignedData attendu');
  const sd = children(token, ctx)[0];
  const parts = children(token, sd);
  const encap = parts[2];
  if (!encap || encap.tag !== 0x30) throw new TsaError('jeton : contenu encapsulé absent');
  const [etype, econt] = children(token, encap);
  if (oid(token, etype) !== '1.2.840.113549.1.9.16.1.4' || !econt || econt.tag !== 0xa0) throw new TsaError('jeton : TSTInfo attendu');
  const octets = children(token, econt)[0];
  if (octets.tag !== 0x04) throw new TsaError('jeton : TSTInfo attendu');
  const tst = Buffer.from(body(token, octets));
  let i = 3;
  const certs: X509Certificate[] = [];
  if (parts[i]?.tag === 0xa0) { for (const c of children(token, parts[i])) if (c.tag === 0x30) certs.push(new X509Certificate(whole(token, c))); i++; }
  if (parts[i]?.tag === 0xa1) i++;
  const infos = parts[i];
  if (!infos || infos.tag !== 0x31) throw new TsaError('jeton : signataire absent');
  const signers = children(token, infos);
  if (signers.length !== 1) throw new TsaError('jeton : un seul signataire attendu');

  // TSTInfo : empreinte, nonce, date.
  const tt = tlv(tst, 0); const f = children(tst, tt);
  const policy = oid(tst, f[1]);
  const [ha, hv] = children(tst, f[2]);
  const hashAlgorithm = DIGEST[oid(tst, children(tst, ha)[0])];
  if (hashAlgorithm !== 'sha256') throw new TsaError('jeton : empreinte SHA-256 attendue');
  if (!body(tst, hv).equals(digest)) throw new TsaError('le jeton horodate une autre empreinte que celle du dossier');
  const serial = body(tst, f[3]).toString('hex');
  const gt = f[4]; if (gt.tag !== 0x18) throw new TsaError('jeton : date absente');
  const gs = body(tst, gt).toString('ascii');
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$/.exec(gs);
  if (!m) throw new TsaError('jeton : date illisible');
  const genTime = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], m[7] ? Math.round(Number(`0.${m[7]}`) * 1000) : 0));
  let k = 5, nonceSeen: Buffer | null = null, tsaName = '';
  while (k < f.length) {
    const x = f[k++];
    if (x.tag === 0x02) nonceSeen = Buffer.from(body(tst, x));
    else if (x.tag === 0xa0) tsaName = generalName(tst, children(tst, x)[0]);
  }
  if (opts.nonce) {
    const strip = (b: Buffer) => { let s = 0; while (s < b.length - 1 && b[s] === 0) s++; return b.subarray(s); };
    if (!nonceSeen || !strip(nonceSeen).equals(strip(opts.nonce))) throw new TsaError('nonce différent : réponse rejouée ou détournée');
  }

  // SignerInfo : attributs signés et signature.
  const sf = children(token, signers[0]);
  const dAlg = DIGEST[oid(token, children(token, sf[2])[0])];
  if (!dAlg || dAlg === 'sha1') throw new TsaError('jeton : algorithme d\'empreinte refusé');
  const attrsT = sf[3]; if (attrsT.tag !== 0xa0) throw new TsaError('jeton : attributs signés absents');
  let md: Buffer | null = null, ctOk = false, ess: { alg: string; hash: Buffer } | null = null;
  for (const a of children(token, attrsT)) {
    const [ao, av] = children(token, a);
    const name = oid(token, ao); const v = children(token, av)[0];
    if (name === '1.2.840.113549.1.9.4') md = Buffer.from(body(token, v));
    if (name === '1.2.840.113549.1.9.3') ctOk = oid(token, v) === '1.2.840.113549.1.9.16.1.4';
    // Empreinte du certificat signataire liée à la signature (ESS signingCertificate v1 / v2, RFC 2634 / 5035).
    if (name === '1.2.840.113549.1.9.16.2.47' || name === '1.2.840.113549.1.9.16.2.12') {
      const id = children(token, children(token, children(token, v)[0])[0]);
      if (name.endsWith('.47') && id[0].tag === 0x30) ess = { alg: DIGEST[oid(token, children(token, id[0])[0])] ?? '', hash: Buffer.from(body(token, id[1])) };
      else ess = { alg: name.endsWith('.47') ? 'sha256' : 'sha1', hash: Buffer.from(body(token, id[0])) };
    }
  }
  if (!ctOk) throw new TsaError('jeton : type de contenu signé incohérent');
  if (!md || !md.equals(createHash(dAlg).update(tst).digest())) throw new TsaError('jeton altéré : l\'empreinte du TSTInfo ne correspond pas');
  const signed = Buffer.from(whole(token, attrsT)); signed[0] = 0x31; // [0] IMPLICIT → SET pour la vérification
  const sAlg = SIG[oid(token, children(token, sf[4])[0])];
  if (!sAlg) throw new TsaError('jeton : algorithme de signature non pris en charge');
  const sig = Buffer.from(body(token, sf[5]));
  const signer = certs.find(c => { try { return cverify(sAlg.hash ?? dAlg, signed, sAlg.kind === 'ec' ? { key: c.publicKey, dsaEncoding: 'der' } : c.publicKey, sig); } catch { return false; } });
  if (!signer) throw new TsaError('signature du jeton invalide (ou certificat de la TSA absent du jeton)');
  if (ess && (!ess.alg || !createHash(ess.alg).update(signer.raw).digest().equals(ess.hash))) throw new TsaError('certificat de la TSA altéré ou substitué (empreinte ESS différente)');
  // Identifiant du signataire (émetteur + numéro de série) : doit désigner ce certificat.
  if (sf[1].tag === 0x30) {
    const [sidIssuer, sidSerial] = children(token, sf[1]);
    const raw = signer.raw, tbs = children(raw, children(raw, tlv(raw, 0))[0]);
    const k0 = tbs[0].tag === 0xa0 ? 1 : 0;
    if (!body(raw, tbs[k0]).equals(body(token, sidSerial)) || !whole(raw, tbs[k0 + 2]).equals(whole(token, sidIssuer))) throw new TsaError('identifiant du signataire incohérent avec le certificat de la TSA');
  }
  const at = genTime.getTime();
  const within = (c: X509Certificate) => Date.parse(c.validFrom) <= at + 60_000 && at <= Date.parse(c.validTo);
  if (!within(signer)) throw new TsaError('certificat de la TSA hors de sa période de validité à la date du jeton');
  if (!(signer.keyUsage ?? []).includes('1.3.6.1.5.5.7.3.8')) throw new TsaError('le certificat signataire n\'est pas autorisé à horodater (usage « timeStamping » absent)');

  // Chaîne de confiance.
  const roots = [...rootCertificates, ...(opts.extraRoots ?? [])].map(p => { try { return new X509Certificate(p); } catch { return null; } }).filter((x): x is X509Certificate => !!x);
  const chain = [DN(signer.subject)]; let cur = signer, trusted = false;
  for (let depth = 0; depth < 8; depth++) {
    const root = roots.find(r => cur.checkIssued(r) && cur.verify(r.publicKey));
    if (root) { trusted = within(root); if (DN(root.subject) !== chain[chain.length - 1]) chain.push(DN(root.subject)); break; }
    const up = certs.find(c => c !== cur && cur.checkIssued(c) && cur.verify(c.publicKey));
    if (!up || !within(up)) break;
    if (DN(up.subject) !== chain[chain.length - 1]) chain.push(DN(up.subject));
    cur = up;
  }
  return { genTime: genTime.toISOString(), serial, policy, hashAlgorithm, tsa: tsaName, signerSubject: DN(signer.subject), signerIssuer: DN(signer.issuer), trusted, chain };
}

/** Demande un jeton à la TSA pour cette empreinte, puis le vérifie avant de le rendre. */
export async function timestamp(url: string, digest: Buffer, extraRoots?: string[]): Promise<{ token: Buffer; info: TokenInfo }> {
  const u = new URL(url);
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new TsaError('adresse de TSA invalide');
  const nonce = randomBytes(12);
  const r = await fetch(u, { method: 'POST', headers: { 'content-type': 'application/timestamp-query', accept: 'application/timestamp-reply', 'user-agent': `Sygnx/${VERSION} (+rfc3161)` }, body: new Uint8Array(buildRequest(digest, nonce)), signal: AbortSignal.timeout(15_000), redirect: 'error' });
  if (!r.ok) throw new TsaError(`autorité d'horodatage : HTTP ${r.status}`);
  const buf = Buffer.from(await r.arrayBuffer());
  if (buf.length > 64 * 1024) throw new TsaError('réponse d\'horodatage trop volumineuse');
  const token = tokenFromResponse(buf);
  return { token, info: verifyToken(token, digest, { nonce, extraRoots }) };
}
