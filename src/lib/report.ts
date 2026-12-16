// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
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
export const initials = (s: string) => (s.split(/\s+/).filter(w => /^[A-Za-zÀ-ÿ]/.test(w) && !/^(de|du|des|la|le|les|et|sas|sa|sarl|eurl)$/i.test(w)).map(w => w[0]).join('').slice(0, 3) || 'SX').toUpperCase();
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

const CSS = `@page{size:A4;margin:16mm 16mm 18mm}
*{box-sizing:border-box}body{font:13.5px/1.55 'Segoe UI',system-ui,-apple-system,Arial,sans-serif;color:#0f172a;max-width:860px;margin:28px auto;padding:0 28px;background:#fff}
.lh{display:flex;justify-content:space-between;gap:24px;padding-bottom:16px;border-bottom:3px solid #0f2a5c}
.lh-org{display:flex;gap:14px;align-items:flex-start}.mono{width:46px;height:46px;border-radius:8px;background:#0f2a5c;color:#fff;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:16px;letter-spacing:.04em;flex:none}
.lh-org b{font-size:16px;display:block}.lh-org div{color:#475569;font-size:12px;line-height:1.5}
.lh-meta{text-align:right;font-size:12px;color:#475569;line-height:1.6;white-space:nowrap}.lh-meta b{color:#0f172a}
.cls{display:inline-block;margin-top:4px;border:1.5px solid #9f1239;color:#9f1239;font-weight:800;font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;padding:2px 8px;border-radius:3px}
.dtitle{margin:26px 0 0}.dtitle .kind{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#64748b;font-weight:700}
h1{font-size:23px;margin:4px 0 4px;letter-spacing:-.01em;color:#0f2a5c}h2{font-size:15px;margin:28px 0 10px;padding-bottom:6px;border-bottom:1px solid #cbd5e1;color:#0f2a5c}
.sub{color:#64748b;margin:0 0 14px}table{width:100%;border-collapse:collapse;font-size:12.5px;margin:6px 0}th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{background:#f1f5f9;color:#334155;font-weight:700;font-size:11.5px;text-transform:uppercase;letter-spacing:.03em}
.b{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11.5px;font-weight:700;white-space:nowrap}
.ok{background:#dcfce7;color:#166534}.ko{background:#fee2e2;color:#991b1b}.mid{background:#fef3c7;color:#92400e}.na{background:#f1f5f9;color:#475569}
.kpis{display:flex;gap:12px;flex-wrap:wrap;margin:8px 0 4px}.kpi{border:1px solid #cbd5e1;border-radius:8px;padding:11px 15px;min-width:150px;font-size:12px;color:#475569}.kpi b{display:block;font-size:21px;color:#0f172a}
table.info{margin:0 0 18px;font-size:12.5px}table.info td{border:none;padding:3px 0}table.info td:first-child{color:#64748b;width:200px}
.seal{margin-top:28px;font:10.5px/1.5 ui-monospace,Consolas,monospace;color:#64748b;border-top:1px solid #e2e8f0;padding-top:10px;word-break:break-all}
.sign{margin-top:34px;page-break-inside:avoid}.sign table td{border:1px solid #cbd5e1;width:50%;height:120px;padding:10px 12px;font-size:12px;color:#475569}.sign b{color:#0f172a}
.foot{margin-top:30px;padding-top:10px;border-top:1px solid #cbd5e1;font-size:10.5px;color:#64748b;display:flex;justify-content:space-between;gap:16px}`;

function letterhead(m: DocMeta, kind: string) {
  const p = m.profile;
  const contact = [p.contactName && `${p.contactName}${p.contactTitle ? `, ${p.contactTitle}` : ''}`, p.contactEmail, p.contactPhone].filter(Boolean).join(' · ');
  return `<header class="lh"><div class="lh-org"><div class="mono">${esc(initials(p.legalName))}</div><div><b>${esc(p.legalName || 'Organisation')}</b>${p.address ? `<div>${esc(p.address)}</div>` : ''}${p.siret ? `<div>SIRET ${esc(p.siret)}</div>` : ''}${contact ? `<div>${esc(contact)}</div>` : ''}</div></div>
<div class="lh-meta"><div>Référence : <b>${esc(m.ref)}</b></div><div>Date : <b>${esc(longDate(m.date))}</b></div><div>Version du document : 1.0</div><div class="cls">${esc(p.classification)}</div></div></header>
<div class="dtitle"><div class="kind">${esc(kind)}</div></div>`;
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
/** Insère le tableau d'informations juste après le premier paragraphe (sous-titre) du corps fourni. */
const withInfo = (m: DocMeta, body: string) => (/<\/p>/.test(body) ? body.replace(/<\/p>/, `</p>${infoTable(m)}`) : infoTable(m) + body);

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
    download(fileName(base, 'html'), htmlReport(`${title} — ${m.profile.legalName || 'Sygnx'}`, `${letterhead(m, k)}${withInfo(m, body)}${signature(m)}${footer(m)}`), 'text/html;charset=utf-8');
    return;
  }
  const { htmlToPdf } = await import('./pdf'); // chargé seulement au premier export PDF
  const bytes = htmlToPdf(title, withInfo(m, body) + signature(m), m, k);
  const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type: 'application/pdf' }));
  const a = document.createElement('a'); a.href = url; a.download = fileName(base, 'pdf'); a.rel = 'noopener';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
