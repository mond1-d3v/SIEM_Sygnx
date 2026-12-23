// Gestion des accès (ISO 27001 A.5.15 à A.5.18, A.8.2, A.8.5, A.8.15) : cycle de vie des comptes, sessions actives,
// réinitialisation des identifiants, revue périodique des accès, recherche et export du journal d'audit.
// Chaque action est tracée dans le journal en ajout seul chaîné par SHA-256 (audit.ts).
import { db, setSetting, getSetting } from './db.ts';
import { HttpError, readJson, route, send, str, optStr } from './http.ts';
import { requireUser, roleOf } from './auth.ts';
import { ROLES, hasPerm, parseRole, roleId, toColumns } from './roles.ts';
import { audit, verifyAudit } from './audit.ts';
import { sha256, token } from './security.ts';

const EMAIL_RE = /^[^\s@<>"]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/;
const REVIEW_DAYS = 90;

interface U { id: number; login: string; name: string; role: 'admin' | 'user'; profile: string | null; avatar: string | null; email: string | null; title: string | null; created_at: number; created_by: string | null; last_login: number | null; disabled: number; disabled_at: number | null; disabled_by: string | null }
const getUser = (login: string) => db.prepare('SELECT * FROM users WHERE login = ?').get(login) as unknown as U | undefined;
const activeAdmins = () => (db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0").get() as { n: number }).n;
const newCode = () => token(9).replace(/[-_]/g, 'x').slice(0, 12).toUpperCase();
const fmtCode = (c: string) => `${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8)}`;

function userList() {
  const users = db.prepare('SELECT * FROM users ORDER BY disabled, login COLLATE NOCASE').all() as unknown as U[];
  const sess = db.prepare('SELECT user_id, COUNT(*) AS n, MAX(last_seen) AS seen FROM sessions GROUP BY user_id').all() as { user_id: number; n: number; seen: number }[];
  const lastIp = db.prepare("SELECT ip FROM audit WHERE login = ? AND category = 'auth' AND result = 'success' AND action LIKE 'Connexion%' ORDER BY seq DESC LIMIT 1");
  const fails = db.prepare("SELECT COUNT(*) AS n FROM audit WHERE login = ? AND category = 'auth' AND result = 'failed' AND ts > ?");
  const since = new Date(Date.now() - 30 * 86_400_000).toISOString();
  return users.map(u => {
    const s = sess.find(x => x.user_id === u.id);
    return {
      login: u.login, name: u.name, role: u.role, roleId: roleId(u.role, u.profile), roleLabel: ROLES[roleId(u.role, u.profile)].label, avatar: u.avatar, email: u.email, title: u.title,
      createdAt: u.created_at, createdBy: u.created_by, lastLogin: u.last_login, lastIp: (lastIp.get(u.login) as { ip: string | null } | undefined)?.ip ?? null,
      disabled: !!u.disabled, disabledAt: u.disabled_at, disabledBy: u.disabled_by, mfa: true, sessions: s?.n ?? 0, lastSeen: s?.seen ?? null,
      failed30d: (fails.get(u.login, since) as { n: number }).n,
      inactiveDays: u.last_login ? Math.floor((Date.now() - u.last_login) / 86_400_000) : null,
    };
  });
}
const lastReview = () => { try { return JSON.parse(getSetting('access.review') ?? 'null') as { at: number; by: string; count: number; note: string } | null; } catch { return null; } };

// ---------------------------------------------------------------- Journal d'audit : filtres communs à la recherche et à l'export
interface Raw { seq: number; ts: string; login: string; ip: string | null; category: string; action: string; target: string | null; changes: string | null; command: string | null; result: string; route: string | null; client: string | null; prev: string; hash: string }
function auditQuery(q: URLSearchParams, self: string | null, max: number) {
  const where: string[] = []; const args: (string | number)[] = [];
  const login = self ?? q.get('login'); if (login) { where.push('login = ?'); args.push(login); }
  const cat = q.get('category'); if (cat && /^[a-z]{2,20}$/.test(cat)) { where.push('category = ?'); args.push(cat); }
  const res = q.get('result'); if (res && ['success', 'failed', 'info'].includes(res)) { where.push('result = ?'); args.push(res); }
  const from = q.get('from'); if (from && /^\d{4}-\d{2}-\d{2}/.test(from)) { where.push('ts >= ?'); args.push(new Date(from).toISOString()); }
  const to = q.get('to'); if (to && /^\d{4}-\d{2}-\d{2}/.test(to)) { where.push('ts < ?'); args.push(new Date(new Date(to).getTime() + 86_400_000).toISOString()); }
  const text = (q.get('q') ?? '').trim().slice(0, 100);
  if (text) { where.push("(action LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR changes LIKE ? ESCAPE '\\' OR command LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')"); const l = `%${text.replace(/[\\%_]/g, m => '\\' + m)}%`; args.push(l, l, l, l, l); }
  if (q.get('hideNav') === '1') where.push("category <> 'navigation'");
  const before = Number(q.get('before')); if (before > 0) { where.push('seq < ?'); args.push(before); }
  const limit = Math.min(Math.max(Number(q.get('limit')) || 200, 1), max);
  const sql = `SELECT * FROM audit ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY seq DESC LIMIT ?`;
  const total = (db.prepare(`SELECT COUNT(*) AS n FROM audit ${where.filter(w => !w.startsWith('seq <')).length ? 'WHERE ' + where.filter(w => !w.startsWith('seq <')).join(' AND ') : ''}`).get(...args.slice(0, before > 0 ? -1 : undefined)) as { n: number }).n;
  const rows = (db.prepare(sql).all(...args, limit) as unknown as Raw[]).map(r => ({ ...r, changes: r.changes ? JSON.parse(r.changes) as string[] : undefined }));
  return { rows, total };
}
const csvCell = (v: unknown) => { let s = v == null ? '' : String(v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[";\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };

export function registerAccessRoutes() {
  route('GET', '/api/access/users', c => {
    // Auditeurs et analystes (droit audit.all) consultent la revue des accès ; seuls les administrateurs la modifient.
    requireUser(c, 'audit.all');
    const invites = (db.prepare('SELECT hash, login, name, role, profile, expires, created_by, created_at, reset FROM invites WHERE login IS NOT NULL AND expires > ? ORDER BY created_at DESC').all(Date.now()) as { hash: string; login: string; name: string; role: string; profile: string | null; expires: number; created_by: string | null; created_at: number | null; reset: number }[])
      .map(i => ({ id: i.hash.slice(0, 16), login: i.login, name: i.name, role: i.role, roleLabel: ROLES[roleId(i.role, i.profile)].label, expires: i.expires, createdBy: i.created_by, createdAt: i.created_at, reset: !!i.reset }));
    const sessions = (db.prepare('SELECT s.id, s.created_at, s.last_seen, s.ip, s.ua, u.login FROM sessions s JOIN users u ON u.id = s.user_id ORDER BY s.last_seen DESC').all() as { id: string; created_at: number; last_seen: number; ip: string | null; ua: string | null; login: string }[])
      .map(s => ({ id: s.id.slice(0, 16), login: s.login, createdAt: s.created_at, lastSeen: s.last_seen, ip: s.ip, client: s.ua }));
    const r = lastReview();
    return { users: userList(), invites, sessions, review: r ? { ...r, dueAt: r.at + REVIEW_DAYS * 86_400_000 } : null, reviewDays: REVIEW_DAYS };
  });

  route('POST', '/api/users/:login/profile', async c => {
    const s = requireUser(c, 'admin');
    const u = getUser(c.params.login); if (!u) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, 2048);
    const name = str(b.name, 'name', 2, 80);
    const email = optStr(b.email, 'email', 254) ?? null;
    if (email && !EMAIL_RE.test(email)) throw new HttpError(400, 'champ_invalide', 'email');
    const title = optStr(b.title, 'title', 80) ?? null;
    const changes = [['Nom', u.name, name], ['E-mail', u.email, email], ['Fonction', u.title, title]].filter(([, a, b2]) => (a ?? '') !== (b2 ?? '')).map(([k, a, b2]) => `${k} : ${a || '—'} → ${b2 || '—'}`);
    if (!changes.length) return { ok: true };
    db.prepare('UPDATE users SET name = ?, email = ?, title = ? WHERE id = ?').run(name, email, title, u.id);
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Fiche du compte modifiée : ${u.login}`, target: u.login, changes, result: 'success' });
    return { ok: true };
  });

  route('POST', '/api/users/:login/role', async c => {
    const s = requireUser(c, 'admin');
    const u = getUser(c.params.login); if (!u) throw new HttpError(404, 'introuvable');
    if (u.id === s.user.id) throw new HttpError(400, 'impossible_sur_soi');
    const b = await readJson(c, 1024);
    // Compatibilité : « user » seul désigne l'opérateur (ancien rôle unique des non-administrateurs).
    const next = b.role === 'user' ? 'operator' : parseRole(b.role);
    if (!next) throw new HttpError(400, 'champ_invalide', 'role');
    const prev = roleId(u.role, u.profile);
    if (next === prev) return { ok: true };
    if (u.role === 'admin' && next !== 'admin' && !u.disabled && activeAdmins() <= 1) throw new HttpError(400, 'dernier_admin');
    const col = toColumns(next);
    db.prepare('UPDATE users SET role = ?, profile = ? WHERE id = ?').run(col.role, col.profile, u.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(u.id); // nouveaux droits appliqués à la prochaine connexion
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Rôle modifié : ${u.login}`, target: u.login, changes: [`Rôle : ${ROLES[prev].label} → ${ROLES[next].label}`, 'Sessions ouvertes fermées'], result: 'success' });
    return { ok: true };
  });

  route('POST', '/api/users/:login/disable', c => {
    const s = requireUser(c, 'admin');
    const u = getUser(c.params.login); if (!u) throw new HttpError(404, 'introuvable');
    if (u.id === s.user.id) throw new HttpError(400, 'impossible_sur_soi');
    if (u.disabled) return { ok: true };
    if (u.role === 'admin' && activeAdmins() <= 1) throw new HttpError(400, 'dernier_admin');
    db.prepare('UPDATE users SET disabled = 1, disabled_at = ?, disabled_by = ? WHERE id = ?').run(Date.now(), s.user.login, u.id);
    const n = db.prepare('DELETE FROM sessions WHERE user_id = ?').run(u.id).changes;
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Compte désactivé : ${u.login}`, target: u.login, changes: [`${n} session(s) fermée(s)`], result: 'success' });
    return { ok: true };
  });

  route('POST', '/api/users/:login/enable', c => {
    const s = requireUser(c, 'admin');
    const u = getUser(c.params.login); if (!u) throw new HttpError(404, 'introuvable');
    if (!u.disabled) return { ok: true };
    db.prepare('UPDATE users SET disabled = 0, disabled_at = NULL, disabled_by = NULL WHERE id = ?').run(u.id);
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Compte réactivé : ${u.login}`, target: u.login, result: 'success' });
    return { ok: true };
  });

  // Mot de passe ou application TOTP perdus : code à usage unique (72 h) pour redéfinir les deux. Les sessions sont fermées.
  route('POST', '/api/users/:login/reset', c => {
    const s = requireUser(c, 'admin');
    const u = getUser(c.params.login); if (!u) throw new HttpError(404, 'introuvable');
    if (u.id === s.user.id) throw new HttpError(400, 'impossible_sur_soi');
    db.prepare('DELETE FROM invites WHERE login = ?').run(u.login);
    const code = newCode();
    db.prepare('INSERT INTO invites (hash, login, name, role, expires, secret, created_by, created_at, reset) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, 1)')
      .run(sha256(code), u.login, u.name, u.role, Date.now() + 72 * 3_600_000, s.user.login, Date.now());
    const n = db.prepare('DELETE FROM sessions WHERE user_id = ?').run(u.id).changes;
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Réinitialisation des identifiants demandée : ${u.login}`, target: u.login, changes: ['Code d\'activation à usage unique valable 72 h', `${n} session(s) fermée(s)`], result: 'success' });
    return { code: fmtCode(code), expiresInHours: 72 };
  });

  route('POST', '/api/users/:login/sessions/revoke', c => {
    const s = requireUser(c, 'admin');
    const u = getUser(c.params.login); if (!u) throw new HttpError(404, 'introuvable');
    const n = db.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').run(u.id, s.sid).changes;
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Sessions fermées : ${u.login}`, target: u.login, changes: [`${n} session(s) fermée(s)`], result: 'success' });
    return { closed: n };
  });

  route('POST', '/api/sessions/:id/revoke', c => {
    const s = requireUser(c, 'admin');
    const row = db.prepare('SELECT s.id, s.ip, u.login FROM sessions s JOIN users u ON u.id = s.user_id WHERE substr(s.id, 1, 16) = ?').get(c.params.id) as { id: string; ip: string | null; login: string } | undefined;
    if (!row) throw new HttpError(404, 'introuvable');
    if (row.id === s.sid) throw new HttpError(400, 'impossible_sur_soi');
    db.prepare('DELETE FROM sessions WHERE id = ?').run(row.id);
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Session fermée : ${row.login}`, target: row.login, changes: [`Adresse de la session : ${row.ip ?? '—'}`], result: 'success' });
    return { ok: true };
  });

  route('POST', '/api/invites/:id/revoke', c => {
    const s = requireUser(c, 'admin');
    const row = db.prepare('SELECT hash, login FROM invites WHERE substr(hash, 1, 16) = ?').get(c.params.id) as { hash: string; login: string | null } | undefined;
    if (!row) throw new HttpError(404, 'introuvable');
    db.prepare('DELETE FROM invites WHERE hash = ?').run(row.hash);
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Invitation annulée : ${row.login ?? '—'}`, target: row.login ?? undefined, result: 'success' });
    return { ok: true };
  });

  // Revue des accès : l'administrateur atteste que chaque compte et son rôle sont justifiés (photo de l'état dans le journal).
  route('POST', '/api/access/review', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 4096);
    const note = optStr(b.note, 'note', 1000) ?? '';
    const list = userList();
    const changes = list.map(u => `${u.login} · ${u.roleLabel} · ${u.disabled ? 'désactivé' : 'actif'} · dernière connexion ${u.lastLogin ? new Date(u.lastLogin).toISOString().slice(0, 10) : 'jamais'}`);
    if (note) changes.push(`Commentaire : ${note}`);
    const row = audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Revue des accès validée (${list.length} compte(s))`, changes, result: 'success' });
    const r = { at: Date.now(), by: s.user.login, count: list.length, note, seq: row.seq, hash: row.hash };
    setSetting('access.review', JSON.stringify(r));
    return { review: { ...r, dueAt: r.at + REVIEW_DAYS * 86_400_000 } };
  });

  route('GET', '/api/audit/search', c => {
    const s = requireUser(c);
    const { rows, total } = auditQuery(c.query, hasPerm(roleOf(s.user), 'audit.all') ? null : s.user.login, 1000);
    const cats = (db.prepare('SELECT category, COUNT(*) AS n FROM audit GROUP BY category').all() as { category: string; n: number }[]);
    return { rows, total, categories: cats, logins: hasPerm(roleOf(s.user), 'audit.all') ? (db.prepare('SELECT DISTINCT login FROM audit ORDER BY login').all() as { login: string }[]).map(r => r.login) : [s.user.login] };
  });

  route('GET', '/api/audit/export', c => {
    const s = requireUser(c);
    const { rows } = auditQuery(new URLSearchParams([...c.query.entries(), ['limit', '100000']]), hasPerm(roleOf(s.user), 'audit.all') ? null : s.user.login, 100_000);
    const chain = hasPerm(roleOf(s.user), 'audit.all') ? verifyAudit() : null;
    const head = ['N°', 'Horodatage (UTC)', 'Compte', 'Adresse IP', 'Catégorie', 'Action', 'Cible', 'Détails', 'Commande', 'Résultat', 'Empreinte SHA-256', 'Empreinte précédente'];
    const lines = [head.join(';'), ...rows.map(r => [r.seq, r.ts, r.login, r.ip, r.category, r.action, r.target, (r.changes ?? []).join(' | '), r.command, r.result, r.hash, r.prev].map(csvCell).join(';'))];
    audit({ login: s.user.login, ip: c.ip, category: 'export', action: `Export du journal d'audit (${rows.length} entrée(s))`, changes: [...[...c.query.entries()].filter(([k]) => k !== 'limit').map(([k, v]) => `Filtre ${k} : ${v}`), ...(chain ? [`Intégrité de la chaîne : ${chain.ok ? 'intacte' : `rompue à l'entrée ${chain.brokenAt}`} (${chain.count} entrées)`] : [])], result: 'success' });
    const name = `sygnx-journal-audit-${new Date().toISOString().slice(0, 10)}.csv`;
    send(c.res, 200, '﻿' + lines.join('\r\n') + '\r\n', { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="${name}"` });
  });
}
