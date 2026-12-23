// Mode crise NIS2 (directive (UE) 2022/2555, article 23) et dossiers de preuves signés.
//
// Un incident peut être déclaré « incident important ». Sygnx fixe alors le moment de la prise de connaissance et
// calcule les trois échéances légales : alerte précoce (24 h), notification d'incident (72 h) et rapport final
// (un mois après la notification). Chaque rapport est pré-rempli à partir des données de l'incident ; l'équipe
// est relancée sur ses canaux de notification avant chaque échéance. Tout est tracé dans le journal d'audit.
//
// Dossier de preuves : export JSON signé en Ed25519 (clé propre à l'installation, chiffrée au repos) contenant
// l'incident, ses alertes, sa chronologie, la déclaration NIS2 et les entrées du journal d'audit qui le concernent,
// avec l'état de la chaîne d'audit. Vérifiable hors ligne (scripts/verify-evidence.mjs ou la console), sans Sygnx.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, X509Certificate, type KeyObject } from 'node:crypto';
import { db, getSetting, setSetting, tx } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { requireUser } from './auth.ts';
import { audit, verifyAudit } from './audit.ts';
import { seal, sha256, unseal } from './security.ts';
import { VERSION } from './config.ts';
import { incidentDetail } from './incidents.ts';
import { notifyNotice } from './notify.ts';
import { allow } from './security.ts';
import { timestamp, verifyToken, TsaError, type TokenInfo } from './tsa.ts';

db.exec(`
CREATE TABLE IF NOT EXISTS nis2_declarations (
  incident_id INTEGER PRIMARY KEY, aware_at INTEGER NOT NULL, declared_at INTEGER NOT NULL, declared_by TEXT NOT NULL,
  authority TEXT NOT NULL, criteria TEXT NOT NULL DEFAULT '{}', info TEXT NOT NULL DEFAULT '{}',
  stages TEXT NOT NULL DEFAULT '{}', reminded TEXT NOT NULL DEFAULT '{}', closed_at INTEGER
);
`);

// ---------------------------------------------------------------- Échéances
export const STAGES = ['early', 'notification', 'final'] as const;
export type Stage = typeof STAGES[number];
export const STAGE_LABEL: Record<Stage, string> = { early: 'Alerte précoce', notification: "Notification d'incident", final: 'Rapport final' };
const H = 3_600_000;
const addMonth = (ms: number) => { const d = new Date(ms); const day = d.getUTCDate(); d.setUTCMonth(d.getUTCMonth() + 1); if (d.getUTCDate() < day) d.setUTCDate(0); return d.getTime(); };
interface StageState { sentAt: number; ref: string; by: string }
/** Échéances légales : 24 h et 72 h après la prise de connaissance, rapport final un mois après la notification (envoyée ou due). */
export function deadlines(awareAt: number, stages: Partial<Record<Stage, StageState>>): Record<Stage, number> {
  const notif = awareAt + 72 * H;
  return { early: awareAt + 24 * H, notification: notif, final: addMonth(stages.notification?.sentAt ?? notif) };
}

const CRITERIA = { disruption: 'Perturbation opérationnelle grave des services ou pertes financières importantes', harm: "Dommages matériels, corporels ou moraux considérables causés à d'autres personnes" } as const;
const INFO_FIELDS = {
  summary: 'Description de l\'incident', malicious: 'Acte illicite ou malveillant suspecté', crossBorder: 'Impact transfrontière possible',
  services: 'Services et activités affectés', impact: 'Gravité et impact', users: 'Utilisateurs ou clients touchés', iocs: 'Indicateurs de compromission',
  measures: "Mesures d'atténuation prises", rootCause: 'Cause première (type de menace)', contact: 'Contact pour l\'autorité',
} as const;
type InfoKey = keyof typeof INFO_FIELDS;
const TRI = ['oui', 'non', 'inconnu'];

interface DeclRow { incident_id: number; aware_at: number; declared_at: number; declared_by: string; authority: string; criteria: string; info: string; stages: string; reminded: string; closed_at: number | null }
const getDecl = (id: number) => db.prepare('SELECT * FROM nis2_declarations WHERE incident_id = ?').get(id) as unknown as DeclRow | undefined;

function stateOut(r: DeclRow) {
  const stages = JSON.parse(r.stages) as Partial<Record<Stage, StageState>>;
  const due = deadlines(r.aware_at, stages);
  const now = Date.now();
  return {
    incidentId: r.incident_id, awareAt: r.aware_at, declaredAt: r.declared_at, declaredBy: r.declared_by, authority: r.authority,
    criteria: JSON.parse(r.criteria) as Record<string, boolean>, info: JSON.parse(r.info) as Partial<Record<InfoKey, string>>, closedAt: r.closed_at,
    stages: STAGES.map(s => ({ id: s, label: STAGE_LABEL[s], dueAt: due[s], sent: stages[s] ?? null, overdue: !stages[s] && now > due[s] })),
  };
}
export type Nis2State = ReturnType<typeof stateOut>;
export function nis2State(id: number): Nis2State | null { const r = getDecl(id); return r ? stateOut(r) : null; }

function cleanInfo(v: unknown): Partial<Record<InfoKey, string>> {
  if (v === undefined || v === null) return {};
  if (typeof v !== 'object' || Array.isArray(v)) throw new HttpError(400, 'champ_invalide', 'info');
  const out: Partial<Record<InfoKey, string>> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    if (!(k in INFO_FIELDS)) throw new HttpError(400, 'champ_invalide', k);
    if (typeof val !== 'string') throw new HttpError(400, 'champ_invalide', k);
    const s = val.trim().slice(0, 4000);
    if ((k === 'malicious' || k === 'crossBorder') && s && !TRI.includes(s)) throw new HttpError(400, 'champ_invalide', k);
    if (s) out[k as InfoKey] = s;
  }
  return out;
}
function cleanCriteria(v: unknown): Record<string, boolean> {
  if (v === undefined || v === null) return {};
  if (typeof v !== 'object' || Array.isArray(v)) throw new HttpError(400, 'champ_invalide', 'criteria');
  const out: Record<string, boolean> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    if (!(k in CRITERIA) || typeof val !== 'boolean') throw new HttpError(400, 'champ_invalide', k);
    out[k] = val;
  }
  return out;
}

// ---------------------------------------------------------------- Rapports pré-remplis
const fr = (ms: number) => new Date(ms).toLocaleString('fr-FR', { timeZone: 'Europe/Paris', dateStyle: 'long', timeStyle: 'short' });
const org = () => {
  try {
    const r = db.prepare("SELECT v FROM kv WHERE k = 'org.profile'").get() as { v: string } | undefined;
    const p = r ? JSON.parse(r.v) as { legalName?: unknown } | null : null;
    if (p && typeof p.legalName === 'string' && p.legalName.trim()) return p.legalName.trim().slice(0, 200);
  } catch { /* profil absent ou illisible */ }
  return getSetting('org.name') || 'Mon organisation';
};

export function draft(id: number, stage: Stage): { filename: string; markdown: string } {
  const d = incidentDetail(id);
  const st = nis2State(id);
  if (!st) throw new HttpError(409, 'non_declare');
  const i = st.info, due = st.stages.find(s => s.id === stage)!;
  const v = (k: InfoKey, def = '_À compléter_') => i[k] || def;
  const iocs = i.iocs || [...d.ips.map(x => `IP ${x}`), ...d.users.map(x => `compte ${x}`), d.technique ? `ATT&CK ${d.technique}${d.techniqueName ? ` (${d.techniqueName})` : ''}` : ''].filter(Boolean).join(' ; ') || '_À compléter_';
  const head = [
    `# ${STAGE_LABEL[stage]} — incident important (NIS2, article 23)`, '',
    `| | |`, `|---|---|`,
    `| Entité | ${org()} |`, `| Destinataire | ${st.authority} |`, `| Référence interne | Sygnx incident #${d.id} |`,
    `| Prise de connaissance | ${fr(st.awareAt)} |`, `| Échéance de ce rapport | ${fr(due.dueAt)} |`,
    `| Rédigé le | ${fr(Date.now())} |`, '',
  ];
  const timeline = d.notes.map(n => `- ${fr(n.ts)} · ${n.login} · ${n.text}`);
  const body: Record<Stage, string[]> = {
    early: [
      '## 1. Description sommaire', '', v('summary', `${d.title}. ${d.count} alerte(s) entre le ${fr(d.firstAt)} et le ${fr(d.lastAt)} sur ${d.host}.`), '',
      '## 2. Acte illicite ou malveillant suspecté', '', v('malicious', 'inconnu'), '',
      '## 3. Impact transfrontière possible', '', v('crossBorder', 'inconnu'), '',
      '## 4. Premières mesures', '', v('measures'), '',
      '## 5. Contact', '', v('contact'),
    ],
    notification: [
      '## 1. Description', '', v('summary', d.title), '',
      '## 2. Évaluation initiale : gravité et impact', '', v('impact'), '',
      `- Services affectés : ${v('services')}`, `- Utilisateurs ou clients touchés : ${v('users')}`,
      `- Acte malveillant suspecté : ${v('malicious', 'inconnu')} · impact transfrontière : ${v('crossBorder', 'inconnu')}`, '',
      '## 3. Indicateurs de compromission', '', iocs, '',
      '## 4. Systèmes concernés', '', `- ${d.host}`, '',
      '## 5. Mesures prises', '', v('measures'), '',
      '## 6. Chronologie (extraite de Sygnx)', '', ...timeline, '',
      '## 7. Contact', '', v('contact'),
    ],
    final: [
      '## 1. Description détaillée', '', v('summary', d.title), '',
      '## 2. Gravité et impact', '', v('impact'), '', `- Services affectés : ${v('services')}`, `- Utilisateurs ou clients touchés : ${v('users')}`, '',
      '## 3. Type de menace ou cause première', '', v('rootCause'), '',
      '## 4. Mesures d\'atténuation appliquées et en cours', '', v('measures'), '',
      '## 5. Impact transfrontière', '', v('crossBorder', 'inconnu'), '',
      '## 6. Indicateurs de compromission', '', iocs, '',
      '## 7. Chronologie complète', '', ...timeline, '',
      '## 8. Envois précédents', '', ...st.stages.filter(s => s.sent).map(s => `- ${s.label} : envoyée le ${fr(s.sent!.sentAt)}${s.sent!.ref ? ` (réf. ${s.sent!.ref})` : ''}`), '',
      '## 9. Contact', '', v('contact'),
    ],
  };
  const foot = ['', '---', `Document pré-rempli par Sygnx ${VERSION}. Relisez-le avant envoi : les champs « À compléter » doivent être renseignés. Le dossier de preuves signé de l'incident peut être joint.`];
  return { filename: `nis2-${stage}-incident-${d.id}.md`, markdown: [...head, ...body[stage], ...foot].join('\n') + '\n' };
}

// ---------------------------------------------------------------- Signature Ed25519
let keyCache: { priv: KeyObject; pub: KeyObject; spki: Buffer; fingerprint: string } | null = null;
export function evidenceKey() {
  if (keyCache) return keyCache;
  let pem = getSetting('evidence.key');
  if (!pem) {
    const { privateKey } = generateKeyPairSync('ed25519');
    setSetting('evidence.key', seal(privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()));
    pem = getSetting('evidence.key')!;
  }
  const priv = createPrivateKey(unseal(pem));
  const pub = createPublicKey(priv);
  const spki = pub.export({ type: 'spki', format: 'der' });
  keyCache = { priv, pub, spki, fingerprint: fingerprintOf(spki) };
  return keyCache;
}
export const fingerprintOf = (spki: Buffer) => sha256(spki).slice(0, 32).toUpperCase().match(/.{4}/g)!.join('-');

/** Horodatage RFC 3161 de la signature : jeton CMS (base64) émis par une autorité d'horodatage pour SHA-256(signature). */
export interface PackTimestamp { standard: 'RFC 3161'; imprint: 'SHA-256(signature)'; tsa: string; genTime: string; token: string }
export interface EvidencePack { format: 'sygnx-evidence/1'; algorithm: 'Ed25519'; publicKey: string; fingerprint: string; payloadSha256: string; signature: string; payload: string; timestamp?: PackTimestamp }
export function signPayload(obj: unknown): EvidencePack {
  const k = evidenceKey();
  const payload = JSON.stringify(obj);
  const sig = sign(null, Buffer.from(payload, 'utf8'), k.priv);
  return { format: 'sygnx-evidence/1', algorithm: 'Ed25519', publicKey: k.spki.toString('base64'), fingerprint: k.fingerprint, payloadSha256: sha256(payload), signature: sig.toString('base64'), payload };
}
// ---------------------------------------------------------------- Horodatage RFC 3161
const DEFAULT_TSA = process.env.SYGNX_TSA === '0' ? '' : process.env.SYGNX_TSA || 'http://timestamp.digicert.com';
export function tsaConfig(): { url: string; roots: string[] } {
  const raw = getSetting('evidence.tsa');
  const c = raw ? JSON.parse(raw) as { url: string; roots?: string[] } : { url: DEFAULT_TSA };
  return { url: c.url, roots: c.roots ?? [] };
}
const sigImprint = (signatureB64: string) => createHash('sha256').update(Buffer.from(signatureB64, 'base64')).digest();
/** Ajoute un horodatage au dossier ; en cas d'échec le dossier reste valable (signé) et la raison est rendue. */
export async function stampPack(pack: EvidencePack): Promise<{ pack: EvidencePack; timestampError?: string }> {
  const cfg = tsaConfig();
  if (!cfg.url) return { pack, timestampError: 'horodatage désactivé' };
  try {
    const { token, info } = await timestamp(cfg.url, sigImprint(pack.signature), cfg.roots);
    return { pack: { ...pack, timestamp: { standard: 'RFC 3161', imprint: 'SHA-256(signature)', tsa: cfg.url, genTime: info.genTime, token: token.toString('base64') } } };
  } catch (e) { return { pack, timestampError: e instanceof TsaError || e instanceof Error ? e.message.slice(0, 200) : 'échec' }; }
}
export function verifyStamp(p: EvidencePack): ({ ok: true } & TokenInfo) | { ok: false; reason: string } {
  const t = p.timestamp!;
  if (t.standard !== 'RFC 3161' || typeof t.token !== 'string') return { ok: false, reason: 'horodatage : format inconnu' };
  try {
    const info = verifyToken(Buffer.from(t.token, 'base64'), sigImprint(p.signature), { extraRoots: tsaConfig().roots });
    if (info.genTime !== t.genTime) return { ok: false, reason: 'horodatage : date affichée différente de la date signée' };
    return { ok: true, ...info };
  } catch (e) { return { ok: false, reason: `horodatage : ${(e as Error).message}` }; }
}

/** Vérification (même algorithme que scripts/verify-evidence.mjs et la console). */
export function verifyPack(p: unknown): { ok: boolean; reason?: string; fingerprint?: string } {
  if (!p || typeof p !== 'object') return { ok: false, reason: 'format' };
  const x = p as Partial<EvidencePack>;
  if (x.format !== 'sygnx-evidence/1' || x.algorithm !== 'Ed25519' || typeof x.payload !== 'string' || typeof x.signature !== 'string' || typeof x.publicKey !== 'string') return { ok: false, reason: 'format' };
  try {
    const spki = Buffer.from(x.publicKey, 'base64');
    const pub = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    if (sha256(x.payload) !== x.payloadSha256) return { ok: false, reason: 'empreinte' };
    const ok = verify(null, Buffer.from(x.payload, 'utf8'), pub, Buffer.from(x.signature, 'base64'));
    return ok ? { ok, fingerprint: fingerprintOf(spki) } : { ok, reason: 'signature' };
  } catch { return { ok: false, reason: 'format' }; }
}

function auditFor(id: number) {
  const re = new RegExp(`#${id}(?!\\d)`);
  return (db.prepare("SELECT seq, ts, login, ip, category, action, target, changes, result, prev, hash FROM audit WHERE category IN ('incident', 'nis2', 'export') AND action LIKE ? ORDER BY seq").all(`%#${id}%`) as { action: string; changes: string | null }[])
    .filter(r => re.test(r.action)).map(r => ({ ...r, changes: r.changes ? JSON.parse(r.changes) as string[] : [] }));
}

export function evidence(id: number, login: string): EvidencePack {
  const d = incidentDetail(id);
  const chain = verifyAudit();
  const head = db.prepare('SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1').get() as { seq: number; hash: string } | undefined;
  return signPayload({
    generator: 'Sygnx', version: VERSION, generatedAt: new Date().toISOString(), generatedBy: login, organisation: org(),
    incident: { ...d, events: d.events.map(e => ({ ...e, sha256: sha256(JSON.stringify(e)) })) },
    nis2: nis2State(id),
    audit: { entries: auditFor(id), chain: { intact: chain.ok, entries: chain.count, brokenAt: chain.brokenAt, headSeq: head?.seq ?? 0, headHash: head?.hash ?? null } },
  });
}

// ---------------------------------------------------------------- Relances avant échéance
const REMIND = [{ k: '6h', before: 6 * H }, { k: '1h', before: H }, { k: 'late', before: 0 }];
export async function remindTick(now = Date.now()) {
  const rows = db.prepare('SELECT * FROM nis2_declarations WHERE closed_at IS NULL').all() as unknown as DeclRow[];
  for (const r of rows) {
    const st = stateOut(r);
    const reminded = JSON.parse(r.reminded) as Record<string, number>;
    let changed = false;
    for (const s of st.stages) {
      if (s.sent) continue;
      const left = s.dueAt - now;
      for (const m of REMIND) {
        const key = `${s.id}:${m.k}`;
        if (reminded[key] || left > m.before) continue;
        reminded[key] = now; changed = true;
        const msg = left > 0 ? `${s.label} à transmettre à ${r.authority} avant le ${fr(s.dueAt)} (dans ${Math.max(1, Math.round(left / 60_000))} min)` : `${s.label} EN RETARD : échéance dépassée depuis le ${fr(s.dueAt)}`;
        await notifyNotice(`NIS2 · incident #${r.incident_id} — ${s.label}`, msg).catch(() => undefined);
        break; // une seule relance par étape et par passage (la plus urgente)
      }
    }
    if (changed) db.prepare('UPDATE nis2_declarations SET reminded = ? WHERE incident_id = ?').run(JSON.stringify(reminded), r.incident_id);
  }
}
export function startNis2() { setInterval(() => void remindTick().catch(() => undefined), 60_000).unref(); }

// ---------------------------------------------------------------- Routes
const incId = (v: string) => { const n = Number(v); if (!Number.isSafeInteger(n) || n < 1) throw new HttpError(404, 'introuvable'); return n; };
const exists = (id: number) => { if (!db.prepare('SELECT 1 FROM incidents WHERE id = ?').get(id)) throw new HttpError(404, 'introuvable'); };

export function registerNis2Routes() {
  route('GET', '/api/nis2/declarations', c => {
    requireUser(c);
    const rows = db.prepare('SELECT d.*, i.title FROM nis2_declarations d JOIN incidents i ON i.id = d.incident_id ORDER BY d.closed_at IS NOT NULL, d.aware_at DESC LIMIT 200').all() as unknown as (DeclRow & { title: string })[];
    return { items: rows.map(r => ({ ...stateOut(r), title: r.title })), criteria: CRITERIA, fields: INFO_FIELDS };
  });

  route('GET', '/api/incidents/:id/nis2', c => { requireUser(c); const id = incId(c.params.id); exists(id); return { state: nis2State(id), criteria: CRITERIA, fields: INFO_FIELDS }; });

  // Déclaration (ou mise à jour des informations). La date de prise de connaissance ne peut plus changer une fois fixée :
  // les échéances légales en dépendent.
  route('POST', '/api/incidents/:id/nis2', async c => {
    const s = requireUser(c, 'incidents.write');
    const id = incId(c.params.id); exists(id);
    const b = await readJson(c, 48 * 1024);
    const info = cleanInfo(b.info), criteria = cleanCriteria(b.criteria);
    const authority = b.authority === undefined ? undefined : typeof b.authority === 'string' && b.authority.trim() ? b.authority.trim().slice(0, 120) : (() => { throw new HttpError(400, 'champ_invalide', 'authority'); })();
    const now = Date.now();
    const cur = getDecl(id);
    tx(() => {
      if (!cur) {
        const aware = b.awareAt === undefined ? now : Number(b.awareAt);
        if (!Number.isSafeInteger(aware) || aware > now + 60_000 || aware < now - 365 * 24 * H) throw new HttpError(400, 'champ_invalide', 'awareAt');
        db.prepare('INSERT INTO nis2_declarations (incident_id, aware_at, declared_at, declared_by, authority, criteria, info) VALUES (?, ?, ?, ?, ?, ?, ?)')
          .run(id, aware, now, s.user.login, authority ?? 'ANSSI (CERT-FR)', JSON.stringify(criteria), JSON.stringify(info));
        db.prepare("INSERT INTO incident_notes (incident_id, ts, login, kind, text) VALUES (?, ?, ?, 'status', ?)").run(id, now, s.user.login, `Déclaré incident important NIS2 · prise de connaissance le ${fr(aware)}`);
        audit({ login: s.user.login, ip: c.ip, category: 'nis2', action: `Incident #${id} déclaré important (NIS2)`, changes: [`Prise de connaissance : ${new Date(aware).toISOString()}`, `Autorité : ${authority ?? 'ANSSI (CERT-FR)'}`, ...Object.entries(criteria).map(([k, v]) => `${CRITERIA[k as keyof typeof CRITERIA]} : ${v ? 'oui' : 'non'}`)], result: 'success' });
      } else {
        if (cur.closed_at) throw new HttpError(409, 'cloture');
        const prevInfo = JSON.parse(cur.info) as Record<string, string>;
        const merged: Record<string, string> = { ...prevInfo, ...info };
        for (const k of Object.keys(b.info && typeof b.info === 'object' ? b.info as object : {})) if (!(k in info)) delete merged[k];
        const changes = Object.keys(INFO_FIELDS).filter(k => (prevInfo[k] ?? '') !== (merged[k] ?? '')).map(k => `${INFO_FIELDS[k as InfoKey]} : modifié (empreinte ${sha256(merged[k] ?? '').slice(0, 10)})`);
        db.prepare('UPDATE nis2_declarations SET info = ?, criteria = ?, authority = ? WHERE incident_id = ?')
          .run(JSON.stringify(merged), JSON.stringify(b.criteria === undefined ? JSON.parse(cur.criteria) : criteria), authority ?? cur.authority, id);
        if (changes.length || authority) audit({ login: s.user.login, ip: c.ip, category: 'nis2', action: `Déclaration NIS2 de l'incident #${id} complétée`, changes, result: 'success' });
      }
    });
    return { state: nis2State(id) };
  });

  route('POST', '/api/incidents/:id/nis2/stage', async c => {
    const s = requireUser(c, 'incidents.write');
    const id = incId(c.params.id);
    const cur = getDecl(id);
    if (!cur) throw new HttpError(409, 'non_declare');
    if (cur.closed_at) throw new HttpError(409, 'cloture');
    const b = await readJson(c, 4096);
    const stage = String(b.stage) as Stage;
    if (!STAGES.includes(stage)) throw new HttpError(400, 'champ_invalide', 'stage');
    const stages = JSON.parse(cur.stages) as Partial<Record<Stage, StageState>>;
    const now = Date.now();
    if (b.undo === true) {
      if (!stages[stage]) return { state: nis2State(id) };
      delete stages[stage];
      db.prepare('UPDATE nis2_declarations SET stages = ? WHERE incident_id = ?').run(JSON.stringify(stages), id);
      audit({ login: s.user.login, ip: c.ip, category: 'nis2', action: `Incident #${id} : envoi « ${STAGE_LABEL[stage]} » annulé`, result: 'info' });
      return { state: nis2State(id) };
    }
    const order = STAGES.indexOf(stage);
    if (STAGES.slice(0, order).some(p => !stages[p])) throw new HttpError(409, 'etape_precedente');
    const sentAt = b.sentAt === undefined ? now : Number(b.sentAt);
    if (!Number.isSafeInteger(sentAt) || sentAt > now + 60_000 || sentAt < cur.aware_at - 60_000) throw new HttpError(400, 'champ_invalide', 'sentAt');
    const ref = typeof b.ref === 'string' ? b.ref.trim().slice(0, 120) : '';
    stages[stage] = { sentAt, ref, by: s.user.login };
    tx(() => {
      db.prepare('UPDATE nis2_declarations SET stages = ?, closed_at = ? WHERE incident_id = ?').run(JSON.stringify(stages), stage === 'final' ? now : null, id);
      db.prepare("INSERT INTO incident_notes (incident_id, ts, login, kind, text) VALUES (?, ?, ?, 'status', ?)").run(id, now, s.user.login, `NIS2 · ${STAGE_LABEL[stage]} transmise à ${cur.authority}${ref ? ` (réf. ${ref})` : ''}`);
      audit({ login: s.user.login, ip: c.ip, category: 'nis2', action: `Incident #${id} : ${STAGE_LABEL[stage]} transmise`, changes: [`Envoyée le ${new Date(sentAt).toISOString()}`, ...(ref ? [`Référence : ${ref}`] : [])], result: 'success' });
    });
    return { state: nis2State(id) };
  });

  route('GET', '/api/incidents/:id/nis2/draft', c => {
    const s = requireUser(c);
    const id = incId(c.params.id);
    const stage = String(c.query.get('stage')) as Stage;
    if (!STAGES.includes(stage)) throw new HttpError(400, 'champ_invalide', 'stage');
    const r = draft(id, stage);
    audit({ login: s.user.login, ip: c.ip, category: 'export', action: `Rapport NIS2 « ${STAGE_LABEL[stage]} » généré pour l'incident #${id}`, result: 'success' });
    return r;
  });

  route('GET', '/api/incidents/:id/evidence', async c => {
    const s = requireUser(c);
    const id = incId(c.params.id); exists(id);
    if (!allow(`evidence:${s.user.login}`, 20, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const r = await stampPack(evidence(id, s.user.login));
    audit({ login: s.user.login, ip: c.ip, category: 'export', action: `Dossier de preuves signé exporté pour l'incident #${id}`, changes: [r.pack.timestamp ? `Horodatage RFC 3161 : ${r.pack.timestamp.genTime} (${r.pack.timestamp.tsa})` : `Sans horodatage : ${r.timestampError}`], result: 'success' });
    return { filename: `preuves-incident-${id}.sygnx.json`, pack: r.pack, timestampError: r.timestampError };
  });

  route('GET', '/api/evidence/tsa', c => {
    requireUser(c);
    const t = tsaConfig();
    return { url: t.url, default: DEFAULT_TSA, roots: t.roots.map(pem => { try { const x = new X509Certificate(pem); return { subject: x.subject.split('\n').reverse().join(', '), fingerprint: x.fingerprint256, validTo: x.validTo }; } catch { return { subject: '(illisible)', fingerprint: '', validTo: '' }; } }) };
  });
  route('POST', '/api/evidence/tsa', async c => {
    const s = requireUser(c, 'admin');
    if (!allow(`tsa:${s.user.login}`, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const b = await readJson(c, 64 * 1024);
    const url = typeof b.url === 'string' ? b.url.trim() : '';
    if (url) { let u: URL; try { u = new URL(url); } catch { throw new HttpError(400, 'champ_invalide', 'adresse'); } if (!/^https?:$/.test(u.protocol) || url.length > 300 || u.username || u.password) throw new HttpError(400, 'champ_invalide', 'adresse'); }
    const roots: string[] = [];
    if (typeof b.rootsPem === 'string' && b.rootsPem.trim()) {
      for (const m of b.rootsPem.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)) {
        try { const x = new X509Certificate(m[0]); if (!x.ca) throw new Error(); roots.push(x.toString()); } catch { throw new HttpError(400, 'certificat_invalide', 'Certificat racine illisible ou qui n\'est pas une autorité'); }
      }
      if (!roots.length || roots.length > 10) throw new HttpError(400, 'certificat_invalide', 'De 1 à 10 certificats PEM');
    } else if (b.keepRoots === true) roots.push(...tsaConfig().roots);
    // Essai réel avant d'enregistrer : l'autorité doit répondre un jeton vérifiable.
    let test: TokenInfo | null = null;
    if (url) {
      try { test = (await timestamp(url, createHash('sha256').update(`sygnx-test-${Date.now()}`).digest(), roots)).info; }
      catch (e) { throw new HttpError(422, 'tsa_injoignable', (e as Error).message.slice(0, 200)); }
    }
    const before = tsaConfig();
    setSetting('evidence.tsa', JSON.stringify({ url, roots }));
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: url ? 'Autorité d\'horodatage des preuves modifiée' : 'Horodatage des preuves désactivé', changes: [`${before.url || 'désactivé'} → ${url || 'désactivé'}`, ...(test ? [`Essai : ${test.signerSubject}, chaîne ${test.trusted ? 'de confiance' : 'NON reconnue'}`] : []), `${roots.length} racine(s) ajoutée(s)`], result: 'success' });
    return { url, test };
  });

  route('GET', '/api/evidence/key', c => { requireUser(c); const k = evidenceKey(); return { algorithm: 'Ed25519', fingerprint: k.fingerprint, publicKeyPem: k.pub.export({ type: 'spki', format: 'pem' }).toString() }; });

  route('POST', '/api/evidence/verify', async c => {
    requireUser(c);
    const b = await readJson(c, 4 * 1024 * 1024);
    const r = verifyPack(b.pack);
    const ts = r.ok && (b.pack as EvidencePack).timestamp ? verifyStamp(b.pack as EvidencePack) : null;
    return { ...r, ours: r.ok ? r.fingerprint === evidenceKey().fingerprint : false, timestamp: ts };
  });
}
