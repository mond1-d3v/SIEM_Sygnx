#!/usr/bin/env node
// Vérificateur autonome d'un dossier de preuves Sygnx (format sygnx-evidence/1).
// Aucune dépendance, aucun accès réseau : Node.js ≥ 18 suffit. À donner tel quel à un auditeur.
//
//   node verify-evidence.mjs preuves-incident-12.sygnx.json [EMPREINTE-ATTENDUE]
//
// Contrôles : format, empreinte SHA-256 du contenu, signature Ed25519, et (si fournie) empreinte de la clé publique
// attendue, telle que publiée par l'organisation (Sygnx › Paramètres › Preuves signées).
// Code de sortie : 0 = authentique, 1 = altéré ou invalide, 2 = usage.
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey, verify } from 'node:crypto';

const [file, expected] = process.argv.slice(2);
if (!file) { console.error('Usage : node verify-evidence.mjs <dossier.sygnx.json> [empreinte-attendue]'); process.exit(2); }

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

const d = JSON.parse(p.payload);
console.log('✓ AUTHENTIQUE : contenu intact et signature Ed25519 valide');
console.log(`  Clé           ${fp}${expected ? ' (conforme à l\'empreinte attendue)' : ' (comparez-la à celle publiée par l\'organisation)'}`);
console.log(`  Émis par      ${d.generator} ${d.version} · ${d.organisation} · ${d.generatedBy} · ${d.generatedAt}`);
if (d.incident) console.log(`  Incident      #${d.incident.id} — ${d.incident.title} (${d.incident.events?.length ?? 0} alerte(s), ${d.incident.notes?.length ?? 0} étape(s))`);
if (d.nis2) console.log(`  NIS2          prise de connaissance ${new Date(d.nis2.awareAt).toISOString()} · ${d.nis2.stages.map(s => `${s.label} : ${s.sent ? 'envoyée ' + new Date(s.sent.sentAt).toISOString() : 'non envoyée'}`).join(' · ')}`);
if (d.audit) console.log(`  Journal       ${d.audit.entries.length} entrée(s) liée(s) · chaîne ${d.audit.chain.intact ? 'intacte' : 'ROMPUE à l\'entrée ' + d.audit.chain.brokenAt} (${d.audit.chain.entries} entrées, tête ${String(d.audit.chain.headHash).slice(0, 16)}…)`);
