// Génération des documents officiels (HTML autonome ou PDF A4) : en-tête de l'organisation, référence unique,
// classification, sommaire des informations, bloc de visa et de signature, pied de page paginé.
// Toute donnée insérée passe par esc() : un nom de domaine ou un commentaire ne peut pas injecter de balise.
// Le document HTML embarque sa propre CSP (aucun script, aucune ressource externe).
import { download } from '../activity/journal';
import { profileNow, type OrgProfile } from '../data/org';
import { currentUser } from '../data/remote';
import { VERSION } from './version';

export const esc = (v: unknown) => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

/** Métadonnées d'un document : calculées une fois, partagées par les rendus HTML et PDF. */
export interface DocMeta { ref: string; date: Date; title: string; profile: OrgProfile; author: string; authorTitle: string; version: string }
export { initials } from './initials.ts';
import { initials } from './initials.ts';
export function docMeta(title: string, kind: string): DocMeta {
  const date = new Date();
  const profile = profileNow();
  const me = currentUser();
  const rand = Array.from(crypto.getRandomValues(new Uint8Array(3)), b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const ref = `${initials(profile.legalName)}-${kind.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6) || 'DOC'}-${date.toISOString().slice(0, 10).replace(/-/g, '')}-${rand}`;
  const isMe = !!profile.contactName && me.name === profile.contactName;
  return { ref, date, title, profile, author: me.name || me.login, authorTitle: isMe ? profile.contactTitle : '', version: VERSION };
}
export const longDate = (d: Date) => d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });

const CSS = `@page{size:A4;margin:14mm 14mm 16mm}
*{box-sizing:border-box}body{font:13.5px/1.55 'Segoe UI',system-ui,-apple-system,Arial,sans-serif;color:#0f172a;max-width:880px;margin:0 auto 32px;padding:0 0 0;background:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact}
main{padding:0 34px}
.lh{display:flex;justify-content:space-between;gap:24px;padding:26px 34px 24px;background:#0f2a5c;color:#fff;border-bottom:4px solid #2563eb}
.lh-org{display:flex;gap:16px;align-items:flex-start}.mono{width:52px;height:52px;border-radius:11px;background:#fff;color:#0f2a5c;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:18px;letter-spacing:.04em;flex:none}
.lh-org b{font-size:18px;display:block;margin-bottom:2px}.lh-org>div>div{color:#bfd5fe;font-size:12px;line-height:1.5}
.lh-meta{text-align:right;font-size:12px;color:#bfd5fe;line-height:1.65;white-space:nowrap}.lh-meta b{color:#fff}.lh-meta .kind{font-size:10.5px;font-weight:800;letter-spacing:.12em;text-transform:uppercase}
.cls{display:inline-block;margin-top:6px;background:#b91c1c;color:#fff;font-weight:800;font-size:10px;letter-spacing:.12em;text-transform:uppercase;padding:3px 10px;border-radius:99px}
h1{font-size:27px;margin:30px 0 6px;letter-spacing:-.015em;color:#0f2a5c;line-height:1.2}h1::after{content:'';display:block;width:44px;height:4px;border-radius:2px;background:#2563eb;margin-top:12px}
h2{counter-increment:sec;display:flex;align-items:center;gap:10px;font-size:17px;margin:34px 0 12px;padding-bottom:9px;border-bottom:1px solid #e2e8f0;color:#0f2a5c}
body{counter-reset:sec}h2::before{content:counter(sec,decimal-leading-zero);font-size:11px;font-weight:800;color:#fff;background:#0f2a5c;border-radius:5px;padding:3px 7px}
h3{font-size:14px;color:#0f2a5c;margin:18px 0 6px}
.sub{color:#64748b;margin:0 0 16px}table{width:100%;border-collapse:separate;border-spacing:0;font-size:12.5px;margin:8px 0 14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{background:#0f2a5c;color:#fff;font-weight:700;font-size:10.5px;text-transform:uppercase;letter-spacing:.06em}th:first-child{border-radius:6px 0 0 6px}th:last-child{border-radius:0 6px 6px 0}
tr:nth-child(even) td{background:#fbfcfd}
.b{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700;white-space:nowrap}em{font-style:normal;background:#fef3c7;color:#92400e;border-radius:99px;padding:1px 8px;font-weight:700;font-size:11.5px}
.ok{background:#dcfce7;color:#166534}.ko{background:#fee2e2;color:#991b1b}.mid{background:#fef3c7;color:#92400e}.na{background:#f1f5f9;color:#475569}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:10px 0 8px}.kpi{border:1px solid #e2e8f0;border-top:3px solid #2563eb;border-radius:8px;padding:12px 15px;font-size:10.5px;color:#64748b;text-transform:uppercase;letter-spacing:.06em;font-weight:700}.kpi b{display:block;font-size:25px;color:#0f2a5c;text-transform:none;letter-spacing:-.01em;margin-top:4px}
table.info{display:block;margin:4px 0 20px;padding:14px 18px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px}table.info tbody{display:grid;grid-template-columns:repeat(3,1fr);gap:12px 18px}table.info tr{display:flex;flex-direction:column}table.info td{border:none;padding:0;background:none!important}table.info td:first-child{color:#64748b;font-size:9.5px;font-weight:800;letter-spacing:.08em;text-transform:uppercase}
.seal{margin-top:28px;font:10.5px/1.5 ui-monospace,Consolas,monospace;color:#64748b;background:#f8fafc;border:1px solid #e2e8f0;border-left:3px solid #2563eb;border-radius:6px;padding:10px 14px;word-break:break-all}
.sign{margin-top:34px;page-break-inside:avoid}.sign table{border-spacing:14px 0;margin:0 -14px}.sign table td{border:1px solid #e2e8f0;border-radius:8px;width:50%;height:130px;padding:12px 14px;font-size:12px;color:#475569;background:#fff!important}.sign b{color:#0f2a5c}
.foot{margin:30px 34px 0;padding-top:10px;border-top:1px solid #e2e8f0;font-size:10.5px;color:#64748b;display:flex;justify-content:space-between;gap:16px}`;

function letterhead(m: DocMeta, kind: string) {
  const p = m.profile;
  const contact = [p.contactName && `${p.contactName}${p.contactTitle ? `, ${p.contactTitle}` : ''}`, p.contactEmail, p.contactPhone].filter(Boolean).join(' · ');
  return `<header class="lh"><div class="lh-org"><div class="mono">${esc(initials(p.legalName))}</div><div><b>${esc(p.legalName || 'Organisation')}</b>${p.address ? `<div>${esc(p.address)}</div>` : ''}${p.siret ? `<div>SIRET ${esc(p.siret)}</div>` : ''}${contact ? `<div>${esc(contact)}</div>` : ''}</div></div>
<div class="lh-meta"><div class="kind">${esc(kind)}</div><div>Réf. <b>${esc(m.ref)}</b></div><div>${esc(longDate(m.date))} · version 1.0</div><div class="cls">${esc(p.classification)}</div></div></header>`;
}
/** Tableau « informations du document », inséré sous le titre (HTML et PDF). */
export function infoTable(m: DocMeta) {
  const p = m.profile;
  const rows: [string, string][] = [['Organisation', p.legalName || '—'], ...(p.sector ? [['Secteur d\'activité', p.sector] as [string, string]] : []), ['Établi par', `${m.author}${m.authorTitle ? `, ${m.authorTitle}` : ''}`],
    ['Date d\'établissement', `${longDate(m.date)} à ${m.date.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })}`], ['Source des données', `Plateforme de supervision Sygnx v${m.version} (collecte automatique)`], ['Classification', p.classification]];
  return `<table class="info">${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td><b>${esc(v)}</b></td></tr>`).join('')}</table>`;
}
/** Bloc « Visa et approbation » (HTML et PDF). */
export function signature(m: DocMeta) {
  const p = m.profile;
  return `<section class="sign"><h2>Visa et approbation</h2><table><tr>
<td><b>Établi par</b><br>${esc(m.author)}${m.authorTitle ? `<br>${esc(m.authorTitle)}` : ''}<br>Le ${esc(m.date.toLocaleDateString('fr-FR'))}<br><br>Signature :</td>
<td><b>Validé par</b><br>${esc(p.contactName || 'Nom :')}<br>${p.contactTitle ? esc(p.contactTitle) : 'Fonction :'}<br>Date :<br><br>Signature :</td></tr></table></section>`;
}
const footer = (m: DocMeta) => `<div class="foot"><span>${esc(m.profile.legalName || 'Organisation')} · ${esc(m.profile.classification)} · Réf. ${esc(m.ref)}</span><span>Document établi avec Sygnx v${esc(m.version)}</span></div>`;
/** Insère le tableau d'informations juste après le premier paragraphe (sous-titre) du corps fourni ; un document
 *  qui ouvre déjà sur sa propre fiche (titre puis tableau, comme une déclaration NIS2) la garde seule. */
const withInfo = (m: DocMeta, body: string) => (/^\s*<h1>[^<]*<\/h1>\s*<table>/.test(body) ? body
  : /<\/p>/.test(body) ? body.replace(/<\/p>/, `</p>${infoTable(m)}`) : infoTable(m) + body);

export function htmlReport(title: string, body: string) {
  return `<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>${esc(title)}</title><style>${CSS}</style></head><body>${body}</body></html>`;
}

export const badge = (text: string, tone: 'ok' | 'ko' | 'mid' | 'na') => `<span class="b ${tone}">${esc(text)}</span>`;

/** Nom de fichier sûr : lettres, chiffres, tirets. */
export const fileName = (base: string, ext: string) => `${base.replace(/[^a-z0-9.-]+/gi, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'rapport'}-${new Date().toISOString().slice(0, 10)}.${ext}`;

export type ReportFormat = 'html' | 'pdf';

/** Nature du document affichée au-dessus du titre, déduite du nom de fichier si elle n'est pas fournie. */
const KIND: [RegExp, string][] = [[/preuves/, 'Dossier de preuves de conformité'], [/assurance/, 'Dossier de souscription — assurance cyber'], [/exposition/, 'Rapport d\'audit d\'exposition externe'],
  [/active-directory/, 'Rapport d\'audit Active Directory'], [/resilience/, 'Rapport de résilience face aux rançongiciels'], [/score/, 'Rapport de posture de sécurité'], [/pentest/, 'Rapport de test d\'intrusion']];

/** Télécharge un document officiel au format choisi : HTML autonome ou PDF A4 paginé (même contenu). */
export async function downloadReport(fmt: ReportFormat, base: string, title: string, body: string, kind?: string) {
  const k = kind ?? KIND.find(([re]) => re.test(base))?.[1] ?? 'Rapport de sécurité';
  const m = docMeta(title, base.split('-')[0]);
  if (fmt === 'html') {
    download(fileName(base, 'html'), htmlReport(`${title} — ${m.profile.legalName || 'Sygnx'}`, `${letterhead(m, k)}<main>${withInfo(m, body)}${signature(m)}</main>${footer(m)}`), 'text/html;charset=utf-8');
    return;
  }
  const { htmlToPdf } = await import('./pdf'); // chargé seulement au premier export PDF
  const bytes = htmlToPdf(title, withInfo(m, body) + signature(m), m, k);
  const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type: 'application/pdf' }));
  const a = document.createElement('a'); a.href = url; a.download = fileName(base, 'pdf'); a.rel = 'noopener';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
