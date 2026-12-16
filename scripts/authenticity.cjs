// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Génère AUTHENTICITY.md : empreinte SHA-256 de chaque fichier source suivi + empreinte globale de l'œuvre.
// Usage : node scripts/authenticity.cjs           (régénère le certificat)
//         node scripts/authenticity.cjs --verify  (vérifie que les fichiers correspondent au certificat)
const { createHash } = require('node:crypto');
const { readFileSync, writeFileSync, existsSync } = require('node:fs');
const { execSync } = require('node:child_process');

const OUT = 'AUTHENTICITY.md';
const files = execSync('git -c core.quotepath=off ls-files -z -co --exclude-standard', { encoding: 'utf8' })
  .split('\0').map(f => f.trim()).filter(f => f && f !== OUT && existsSync(f)).sort();
// Fins de ligne normalisées : l'empreinte est identique sous Windows et Linux.
const sha = buf => createHash('sha256').update(buf).digest('hex');
const norm = (f) => { const b = readFileSync(f); return /\.(png|jpe?g|gif|webp|ico|woff2?)$/i.test(f) ? b : Buffer.from(b.toString('utf8').replace(/\r\n/g, '\n')); };
const rows = files.map(f => [sha(norm(f)), f]);
const manifest = rows.map(([h, f]) => `${h}  ${f}`).join('\n') + '\n';
const root = sha(Buffer.from(manifest));

if (process.argv.includes('--verify')) {
  const txt = readFileSync(OUT, 'utf8');
  const listed = new Map([...txt.matchAll(/^([0-9a-f]{64})  (.+)$/gm)].map(m => [m[2], m[1]]));
  const changed = rows.filter(([h, f]) => listed.get(f) !== h).map(([, f]) => f);
  const missing = [...listed.keys()].filter(f => !files.includes(f));
  if (!changed.length && !missing.length) { console.log(`OK — ${files.length} fichiers conformes au certificat. Empreinte : ${root}`); process.exit(0); }
  console.log(`Différences : ${changed.length} modifié(s)/ajouté(s), ${missing.length} absent(s).`);
  for (const f of [...changed, ...missing]) console.log('  ' + f);
  process.exit(1);
}

const date = new Date().toISOString();
writeFileSync(OUT, `# Certificat d'authenticité — Sygnx

| | |
|---|---|
| **Œuvre** | Sygnx — plateforme SecOps / SIEM (console web, serveur, agents Linux et Windows) |
| **Auteur et titulaire des droits** | **Mondi XHARDA** (GitHub : [mond1-d3v](https://github.com/mond1-d3v)) |
| **Dépôt d'origine** | https://github.com/mond1-d3v/SIEM_Sygnx |
| **Licence** | Propriétaire — tous droits réservés (voir [LICENSE](LICENSE)) |
| **Date d'établissement** | ${date} |
| **Fichiers couverts** | ${files.length} |
| **Empreinte globale (SHA-256 du manifeste)** | \`${root}\` |

Je soussigné, **Mondi XHARDA (mond1-d3v)**, certifie être l'auteur et l'unique titulaire des droits sur l'œuvre
« Sygnx » décrite ci-dessus, dans l'état exact défini par le manifeste d'empreintes ci-dessous.

## Comment ce certificat prouve l'antériorité

1. **Empreintes.** Chaque fichier est identifié par son empreinte SHA-256 (fins de ligne normalisées en LF).
   Modifier un seul octet change l'empreinte ; l'empreinte globale scelle l'ensemble.
2. **Horodatage par Git et GitHub.** Ce certificat est versionné dans le dépôt d'origine : la date du commit et
   l'historique public de GitHub établissent que l'auteur détenait cette version à cette date.
3. **Vérification par un tiers.** Sur une copie du code : \`node scripts/authenticity.cjs --verify\`.
   Une copie conforme reproduit la même empreinte globale ; elle provient donc de cette œuvre.

> Pour une valeur juridique renforcée, l'empreinte globale peut être déposée auprès d'un tiers de confiance :
> enveloppe e-Soleau de l'INPI, horodatage OpenTimestamps (\`ots stamp AUTHENTICITY.md\`), constat de
> commissaire de justice, ou dépôt auprès de l'APP (Agence pour la protection des programmes).

## Manifeste (SHA-256)

\`\`\`
${manifest}\`\`\`
`);
console.log(`${OUT} : ${files.length} fichiers, empreinte globale ${root}`);
