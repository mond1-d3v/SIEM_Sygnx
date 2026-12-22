#!/usr/bin/env node
// Vérificateur autonome d'un dossier de preuves Sygnx (format sygnx-evidence/1).
// Aucune dépendance, aucun accès réseau : Node.js ≥ 18 suffit. À donner tel quel à un auditeur.
//
//   node verify-evidence.mjs preuves-incident-12.sygnx.json [EMPREINTE-ATTENDUE] [--racine=autorite.pem]
//
// Contrôles : format, empreinte SHA-256 du contenu, signature Ed25519, et (si fournie) empreinte de la clé publique
// attendue, telle que publiée par l'organisation (Sygnx › Paramètres › Preuves signées).
// Horodatage RFC 3161 (si présent) : le jeton porte sur SHA-256(signature) ; contrôle de l'empreinte, de la signature
// CMS de l'autorité, de l'usage « timeStamping » et de la chaîne jusqu'à une racine du magasin de Node.js (Mozilla)
// ou à une racine fournie par --racine (par exemple celle d'une autorité qualifiée eIDAS).
// Code de sortie : 0 = authentique, 1 = altéré ou invalide, 2 = usage.
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey, verify, verify as cverify, X509Certificate } from 'node:crypto';
import { rootCertificates } from 'node:tls';

// ---------------------------------------------------------------- Horodatage RFC 3161 (copie de server/tsa.ts)
class TsaError extends Error {}
function tlv(b, pos) {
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
const body = (b, t) => b.subarray(t.start + t.hdr, t.end);
const whole = (b, t) => b.subarray(t.start, t.end);
function children(b, t) {
  const out= []; let p = t.start + t.hdr;
  while (p < t.end) { const c = tlv(b, p); out.push(c); p = c.end; }
  if (p !== t.end) throw new TsaError('DER incohérent');
  return out;
}
function oid(b, t) {
  if (t.tag !== 0x06) throw new TsaError('OID attendu');
  const v = body(b, t); const parts= [];
  let n = 0;
  for (const x of v) { n = n * 128 + (x & 0x7f); if (!(x & 0x80)) { parts.push(n); n = 0; } }
  const first = parts.shift() ?? 0;
  return [Math.min(2, Math.floor(first / 40)), first - Math.min(2, Math.floor(first / 40)) * 40, ...parts].join('.');
}
const DIGEST= { '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '1.3.14.3.2.26': 'sha1' };
const SIG= {
  '1.2.840.113549.1.1.1': { kind: 'rsa' }, '1.2.840.113549.1.1.11': { kind: 'rsa', hash: 'sha256' }, '1.2.840.113549.1.1.12': { kind: 'rsa', hash: 'sha384' },
  '1.2.840.113549.1.1.13': { kind: 'rsa', hash: 'sha512' }, '1.2.840.10045.4.3.2': { kind: 'ec', hash: 'sha256' }, '1.2.840.10045.4.3.3': { kind: 'ec', hash: 'sha384' },
  '1.2.840.10045.4.3.4': { kind: 'ec', hash: 'sha512' },
};

const RDN= { '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.97': 'organizationIdentifier' };
/** GeneralName → texte (nom distinctif [4] ou URI/DNS), pour l'affichage uniquement. */
function generalName(b, g) {
  if (!g) return '';
  if (g.tag === 0x86 || g.tag === 0x82) return body(b, g).toString('utf8').slice(0, 200);
  if (g.tag !== 0xa4) return '';
  const name = children(b, g)[0]; const out= [];
  for (const set of children(b, name)) for (const atv of children(b, set)) {
    const [o, v] = children(b, atv); const k = RDN[oid(b, o)];
    if (k) out.push(`${k}=${body(b, v).toString(v.tag === 0x1e ? 'utf16le' : 'utf8')}`);
  }
  return out.join(', ').slice(0, 200);
}
const DN = (s) => s.split('\n').filter(l => /^(CN|O|C)=/.test(l)).reverse().join(', ');
/** Vérifie entièrement un jeton pour une empreinte donnée. Lève TsaError à la moindre incohérence. */
function verifyToken(token, digest, opts= {}) {
  try { return verifyTokenStrict(token, digest, opts); }
  catch (e) { if (e instanceof TsaError) throw e; throw new TsaError('jeton illisible ou altéré'); }
}
function verifyTokenStrict(token, digest, opts) {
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
  const certs= [];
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
  let k = 5, nonceSeen= null, tsaName = '';
  while (k < f.length) {
    const x = f[k++];
    if (x.tag === 0x02) nonceSeen = Buffer.from(body(tst, x));
    else if (x.tag === 0xa0) tsaName = generalName(tst, children(tst, x)[0]);
  }
  if (opts.nonce) {
    const strip = (b) => { let s = 0; while (s < b.length - 1 && b[s] === 0) s++; return b.subarray(s); };
    if (!nonceSeen || !strip(nonceSeen).equals(strip(opts.nonce))) throw new TsaError('nonce différent : réponse rejouée ou détournée');
  }

  // SignerInfo : attributs signés et signature.
  const sf = children(token, signers[0]);
  const dAlg = DIGEST[oid(token, children(token, sf[2])[0])];
  if (!dAlg || dAlg === 'sha1') throw new TsaError('jeton : algorithme d\'empreinte refusé');
  const attrsT = sf[3]; if (attrsT.tag !== 0xa0) throw new TsaError('jeton : attributs signés absents');
  let md= null, ctOk = false, ess= null;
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
  const within = (c) => Date.parse(c.validFrom) <= at + 60_000 && at <= Date.parse(c.validTo);
  if (!within(signer)) throw new TsaError('certificat de la TSA hors de sa période de validité à la date du jeton');
  if (!(signer.keyUsage ?? []).includes('1.3.6.1.5.5.7.3.8')) throw new TsaError('le certificat signataire n\'est pas autorisé à horodater (usage « timeStamping » absent)');

  // Chaîne de confiance.
  const roots = [...rootCertificates, ...(opts.extraRoots ?? [])].map(p => { try { return new X509Certificate(p); } catch { return null; } }).filter((x)=> !!x);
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
// ---------------------------------------------------------------- Vérification du dossier

const args = process.argv.slice(2);
const extraRoots = args.filter(a => a.startsWith('--racine=')).map(a => { try { return readFileSync(a.slice(9), 'utf8'); } catch { console.error(`Racine illisible : ${a.slice(9)}`); process.exit(2); } });
const [file, expected] = args.filter(a => !a.startsWith('--'));
if (!file) { console.error('Usage : node verify-evidence.mjs <dossier.sygnx.json> [empreinte-attendue] [--racine=autorite.pem]'); process.exit(2); }

const fail = (why) => { console.error(`✗ NON VALIDE : ${why}`); process.exit(1); };
let doc;
try { doc = JSON.parse(readFileSync(file, 'utf8')); } catch { fail('fichier illisible ou JSON invalide'); }
const p = doc && typeof doc === 'object' && doc.pack ? doc.pack : doc;
if (!p || p.format !== 'sygnx-evidence/1' || p.algorithm !== 'Ed25519' || typeof p.payload !== 'string' || typeof p.signature !== 'string' || typeof p.publicKey !== 'string') fail('format inconnu (sygnx-evidence/1 attendu)');

const sha = (b) => createHash('sha256').update(b).digest('hex');
if (sha(p.payload) !== p.payloadSha256) fail('le contenu ne correspond plus à son empreinte : il a été modifié');
let spki, key;
try { spki = Buffer.from(p.publicKey, 'base64'); key = createPublicKey({ key: spki, format: 'der', type: 'spki' }); } catch { fail('clé publique invalide'); }
if (!verify(null, Buffer.from(p.payload, 'utf8'), key, Buffer.from(p.signature, 'base64'))) fail('signature Ed25519 incorrecte : le dossier a été modifié ou signé par une autre clé');
const fp = sha(spki).slice(0, 32).toUpperCase().match(/.{4}/g).join('-');
if (expected && expected.replace(/[^0-9A-F]/gi, '').toUpperCase() !== fp.replace(/-/g, '')) fail(`signé par une clé inattendue (${fp})`);

let stamp = null;
if (p.timestamp) {
  try {
    if (p.timestamp.standard !== 'RFC 3161' || typeof p.timestamp.token !== 'string') throw new TsaError('format inconnu');
    stamp = verifyToken(Buffer.from(p.timestamp.token, 'base64'), createHash('sha256').update(Buffer.from(p.signature, 'base64')).digest(), { extraRoots });
    if (stamp.genTime !== p.timestamp.genTime) throw new TsaError('date affichée différente de la date signée');
  } catch (e) { fail(`horodatage RFC 3161 invalide : ${e.message}`); }
}

const d = JSON.parse(p.payload);
console.log('✓ AUTHENTIQUE : contenu intact et signature Ed25519 valide');
if (stamp) console.log(`  Horodatage    ${stamp.genTime} (RFC 3161) par ${stamp.signerSubject} · chaîne ${stamp.trusted ? 'de confiance : ' : 'NON RECONNUE (ajoutez la racine avec --racine=) : '}${stamp.chain.join(' ← ')}`);
else console.log('  Horodatage    aucun (la date de génération est celle déclarée par le serveur)');
console.log(`  Clé           ${fp}${expected ? ' (conforme à l\'empreinte attendue)' : ' (comparez-la à celle publiée par l\'organisation)'}`);
console.log(`  Émis par      ${d.generator} ${d.version} · ${d.organisation} · ${d.generatedBy} · ${d.generatedAt}`);
if (d.incident) console.log(`  Incident      #${d.incident.id} — ${d.incident.title} (${d.incident.events?.length ?? 0} alerte(s), ${d.incident.notes?.length ?? 0} étape(s))`);
if (d.nis2) console.log(`  NIS2          prise de connaissance ${new Date(d.nis2.awareAt).toISOString()} · ${d.nis2.stages.map(s => `${s.label} : ${s.sent ? 'envoyée ' + new Date(s.sent.sentAt).toISOString() : 'non envoyée'}`).join(' · ')}`);
if (d.audit) console.log(`  Journal       ${d.audit.entries.length} entrée(s) liée(s) · chaîne ${d.audit.chain.intact ? 'intacte' : 'ROMPUE à l\'entrée ' + d.audit.chain.brokenAt} (${d.audit.chain.entries} entrées, tête ${String(d.audit.chain.headHash).slice(0, 16)}…)`);

