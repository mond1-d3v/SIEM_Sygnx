// Vérification d'un jeton d'horodatage RFC 3161 dans le navigateur (WebCrypto), sans rien envoyer :
// empreinte horodatée = SHA-256(signature du dossier), empreinte du TSTInfo, signature CMS (RSA PKCS#1 v1.5 ou ECDSA)
// par le certificat de l'autorité, usage « timeStamping », et signatures de la chaîne contenue dans le jeton.
// La reconnaissance de la racine (magasin de confiance) est faite par le serveur et par scripts/verify-evidence.mjs.
type B = Uint8Array<ArrayBuffer>;
interface Tlv { tag: number; start: number; hdr: number; end: number }
class Bad extends Error {}

function tlv(b: B, pos: number): Tlv {
  if (pos + 2 > b.length) throw new Bad('DER tronqué');
  const tag = b[pos]; let len = b[pos + 1], hdr = 2;
  if (len & 0x80) { const n = len & 0x7f; if (!n || n > 4) throw new Bad('longueur DER'); len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[pos + 2 + i]; hdr += n; }
  if (pos + hdr + len > b.length) throw new Bad('DER tronqué');
  return { tag, start: pos, hdr, end: pos + hdr + len };
}
const body = (b: B, t: Tlv) => b.slice(t.start + t.hdr, t.end);
const whole = (b: B, t: Tlv) => b.slice(t.start, t.end);
function kids(b: B, t: Tlv): Tlv[] { const out: Tlv[] = []; let p = t.start + t.hdr; while (p < t.end) { const c = tlv(b, p); out.push(c); p = c.end; } return out; }
function oid(b: B, t: Tlv): string {
  const v = body(b, t); const parts: number[] = []; let n = 0;
  for (const x of v) { n = n * 128 + (x & 0x7f); if (!(x & 0x80)) { parts.push(n); n = 0; } }
  const f = parts.shift() ?? 0, a = Math.min(2, Math.floor(f / 40));
  return [a, f - a * 40, ...parts].join('.');
}
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const HASH: Record<string, string> = { '2.16.840.1.101.3.4.2.1': 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384', '2.16.840.1.101.3.4.2.3': 'SHA-512' };
const SIG: Record<string, { kind: 'rsa' | 'ec'; hash?: string }> = {
  '1.2.840.113549.1.1.1': { kind: 'rsa' }, '1.2.840.113549.1.1.11': { kind: 'rsa', hash: 'SHA-256' }, '1.2.840.113549.1.1.12': { kind: 'rsa', hash: 'SHA-384' },
  '1.2.840.113549.1.1.13': { kind: 'rsa', hash: 'SHA-512' }, '1.2.840.10045.4.3.2': { kind: 'ec', hash: 'SHA-256' }, '1.2.840.10045.4.3.3': { kind: 'ec', hash: 'SHA-384' }, '1.2.840.10045.4.3.4': { kind: 'ec', hash: 'SHA-512' },
};
const CURVE: Record<string, string> = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521' };

interface Cert { der: B; tbs: B; sigAlg: string; sig: B; spki: B; keyAlg: string; curve?: string; subject: string; issuer: string; subjectRaw: B; issuerRaw: B; notBefore: number; notAfter: number; eku: string[] }
const NAMES: Record<string, string> = { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.6': 'C' };
function name(b: B, t: Tlv): string {
  const out: string[] = [];
  for (const set of kids(b, t)) for (const atv of kids(b, set)) { const [o, v] = kids(b, atv); const k = NAMES[oid(b, o)]; if (k) out.push(`${k}=${new TextDecoder(v.tag === 0x1e ? 'utf-16be' : 'utf-8').decode(body(b, v))}`); }
  return out.join(', ');
}
function time(b: B, t: Tlv): number {
  const s = new TextDecoder().decode(body(b, t));
  const m = t.tag === 0x17 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(s);
  if (!m) throw new Bad('date de certificat');
  const y = t.tag === 0x17 ? (Number(m[1]) < 50 ? 2000 : 1900) + Number(m[1]) : Number(m[1]);
  return Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
}
function cert(der: B): Cert {
  const c = tlv(der, 0); const [tbsT, algT, sigT] = kids(der, c);
  const f = kids(der, tbsT); let i = f[0].tag === 0xa0 ? 1 : 0;
  i++; // numéro de série
  i++; // algorithme
  const issuerT = f[i++], validity = f[i++], subjectT = f[i++], spkiT = f[i++];
  const [nb, na] = kids(der, validity);
  const ka = kids(der, kids(der, spkiT)[0]);
  const eku: string[] = [];
  const ext = f.find(x => x.tag === 0xa3);
  if (ext) for (const e of kids(der, kids(der, ext)[0])) {
    const ef = kids(der, e);
    if (oid(der, ef[0]) !== '2.5.29.37') continue;
    const oct = body(der, ef[ef.length - 1]); const seq = tlv(oct, 0);
    for (const o of kids(oct, seq)) eku.push(oid(oct, o));
  }
  const sigBits = body(der, sigT);
  return { der, tbs: whole(der, tbsT), sigAlg: oid(der, kids(der, algT)[0]), sig: sigBits.slice(1), spki: whole(der, spkiT), keyAlg: oid(der, ka[0]), curve: ka[1]?.tag === 0x06 ? CURVE[oid(der, ka[1])] : undefined,
    subject: name(der, subjectT), issuer: name(der, issuerT), subjectRaw: whole(der, subjectT), issuerRaw: whole(der, issuerT), notBefore: time(der, nb), notAfter: time(der, na), eku };
}
/** Signature ECDSA DER → format brut r||s attendu par WebCrypto. */
function ecRaw(sig: B, size: number): B {
  const s = tlv(sig, 0); const [r, ss] = kids(sig, s);
  const fix = (x: B) => { let v = x; while (v.length > size && v[0] === 0) v = v.slice(1); const o = new Uint8Array(size); o.set(v, size - v.length); return o; };
  const out = new Uint8Array(size * 2); out.set(fix(body(sig, r)), 0); out.set(fix(body(sig, ss)), size); return out;
}
async function checkSig(k: Cert, alg: { kind: 'rsa' | 'ec'; hash?: string }, hash: string, data: B, sig: B): Promise<boolean> {
  try {
    const h = alg.hash ?? hash;
    if (alg.kind === 'rsa') { const key = await crypto.subtle.importKey('spki', k.spki, { name: 'RSASSA-PKCS1-v1_5', hash: h }, false, ['verify']); return await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, data); }
    if (!k.curve) return false;
    const key = await crypto.subtle.importKey('spki', k.spki, { name: 'ECDSA', namedCurve: k.curve }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: h }, key, ecRaw(sig, k.curve === 'P-256' ? 32 : k.curve === 'P-384' ? 48 : 66), data);
  } catch { return false; }
}

export interface StampVerdict { ok: boolean; reason?: string; genTime?: string; authority?: string; chain?: string[]; topIssuer?: string }
const b64 = (s: string): B => Uint8Array.from(atob(s), c => c.charCodeAt(0));

/** Vérifie le jeton d'horodatage d'un dossier (champ « timestamp ») contre sa signature Ed25519. */
export async function verifyStampInBrowser(signatureB64: string, t: { token?: unknown; genTime?: unknown }): Promise<StampVerdict> {
  try {
    if (typeof t.token !== 'string') return { ok: false, reason: 'jeton absent' };
    const tok = b64(t.token);
    const imprint = new Uint8Array(await crypto.subtle.digest('SHA-256', b64(signatureB64)));
    const ci = tlv(tok, 0); const [ct, ctx] = kids(tok, ci);
    if (oid(tok, ct) !== '1.2.840.113549.1.7.2') throw new Bad('jeton : SignedData attendu');
    const parts = kids(tok, kids(tok, ctx)[0]);
    const [, econt] = kids(tok, parts[2]);
    const tst = body(tok, kids(tok, econt)[0]);
    let i = 3; const certs: Cert[] = [];
    if (parts[i]?.tag === 0xa0) { for (const c of kids(tok, parts[i])) certs.push(cert(whole(tok, c))); i++; }
    if (parts[i]?.tag === 0xa1) i++;
    const si = kids(tok, kids(tok, parts[i])[0]);
    // TSTInfo
    const tf = kids(tst, tlv(tst, 0));
    const [ha, hv] = kids(tst, tf[2]);
    if (HASH[oid(tst, kids(tst, ha)[0])] !== 'SHA-256' || !eq(body(tst, hv), imprint)) return { ok: false, reason: 'le jeton horodate une autre empreinte que la signature du dossier' };
    const gs = new TextDecoder().decode(body(tst, tf[4]));
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$/.exec(gs);
    if (!m) throw new Bad('date illisible');
    const gen = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], m[7] ? Math.round(Number(`0.${m[7]}`) * 1000) : 0);
    if (typeof t.genTime === 'string' && Date.parse(t.genTime) !== gen) return { ok: false, reason: 'la date affichée diffère de la date signée' };
    // Attributs signés
    const dHash = HASH[oid(tok, kids(tok, si[2])[0])];
    if (!dHash) throw new Bad('algorithme d\'empreinte');
    let md: B | null = null, ess: { alg: string; hash: B } | null = null;
    for (const a of kids(tok, si[3])) {
      const [o, v] = kids(tok, a); const n = oid(tok, o), first = kids(tok, v)[0];
      if (n === '1.2.840.113549.1.9.4') md = body(tok, first);
      if (n === '1.2.840.113549.1.9.16.2.47' || n === '1.2.840.113549.1.9.16.2.12') {
        const id = kids(tok, kids(tok, kids(tok, first)[0])[0]);
        ess = n.endsWith('.47') && id[0].tag === 0x30 ? { alg: HASH[oid(tok, kids(tok, id[0])[0])] ?? '', hash: body(tok, id[1]) } : { alg: n.endsWith('.47') ? 'SHA-256' : 'SHA-1', hash: body(tok, id[0]) };
      }
    }
    if (!md || !eq(md, new Uint8Array(await crypto.subtle.digest(dHash, tst)))) return { ok: false, reason: 'jeton altéré (empreinte du TSTInfo)' };
    const signed = whole(tok, si[3]); signed[0] = 0x31;
    const sAlg = SIG[oid(tok, kids(tok, si[4])[0])];
    if (!sAlg) throw new Bad('algorithme de signature');
    const sig = body(tok, si[5]);
    let signer: Cert | null = null;
    for (const c of certs) if (await checkSig(c, sAlg, dHash, signed, sig)) { signer = c; break; }
    if (!signer) return { ok: false, reason: 'signature du jeton invalide' };
    if (ess && (!ess.alg || !eq(new Uint8Array(await crypto.subtle.digest(ess.alg, signer.der)), ess.hash))) return { ok: false, reason: 'certificat de l\'autorité altéré ou substitué' };
    if (!signer.eku.includes('1.3.6.1.5.5.7.3.8')) return { ok: false, reason: 'certificat non autorisé à horodater' };
    if (gen < signer.notBefore - 60_000 || gen > signer.notAfter) return { ok: false, reason: 'certificat de l\'autorité hors validité à la date du jeton' };
    // Chaîne présente dans le jeton : chaque certificat est signé par le suivant.
    const chain = [signer.subject]; let cur = signer;
    for (let d = 0; d < 6; d++) {
      const up = certs.find(c => c !== cur && eq(c.subjectRaw, cur.issuerRaw));
      if (!up) break;
      const a = SIG[cur.sigAlg];
      if (!a || !(await checkSig(up, a, 'SHA-256', cur.tbs, cur.sig))) return { ok: false, reason: `chaîne rompue : ${cur.subject} n'est pas signé par ${up.subject}` };
      chain.push(up.subject); cur = up;
      if (eq(up.subjectRaw, up.issuerRaw)) break;
    }
    return { ok: true, genTime: new Date(gen).toISOString(), authority: signer.subject, chain, topIssuer: cur.issuer };
  } catch (e) { return { ok: false, reason: e instanceof Bad ? `jeton illisible (${e.message})` : 'jeton illisible' }; }
}
