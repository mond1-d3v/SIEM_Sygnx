// Authentification de la console : mot de passe (scrypt) + TOTP obligatoire, session par cookie HttpOnly,
// jeton anti-CSRF, verrouillage des comptes, limitation de débit, codes d'activation à usage unique.
import { db, getSetting, setSetting, tx } from './db.ts';
import { config } from './config.ts';
import { HttpError, parseCookies, readJson, route, str, type Ctx } from './http.ts';
import { allow, under, seal, unseal, DUMMY_HASH, hashPassword, newTotpSecret, otpauthUri, passwordProblem, safeEqual, sha256, token, verifyPassword, verifyTotp } from './security.ts';
import { audit } from './audit.ts';
import { apiKeySession } from './apikeys.ts';
import { randomInt } from 'node:crypto';
import { ROLES, isAvatarId, hasPerm, parseRole, roleId, toColumns, type Perm, type RoleId } from './roles.ts';

export interface User { id: number; login: string; name: string; role: 'admin' | 'user'; /** Rôle délégué d'un compte « user » (voir roles.ts). */ profile?: string | null }
export interface Session { user: User; csrf: string; sid: string; /** Session ouverte par une clé API (pas de cookie, donc pas de CSRF). */ api?: boolean }

const LOGIN_RE = /^[A-Za-z0-9._@-]{2,64}$/;
const cookieName = (https: boolean) => (https ? '__Host-sygnx' : 'sygnx_sid');

// ---------------------------------------------------------------- Sessions
export function sessionOf(c: Ctx): Session | null {
  const raw = parseCookies(c.req)[cookieName(c.https)];
  if (!raw || raw.length > 100) return null;
  const sid = sha256(raw);
  const row = db.prepare(`SELECT s.csrf, s.created_at, s.last_seen, u.id, u.login, u.name, u.role, u.profile, u.disabled
    FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`).get(sid) as
    { csrf: string; created_at: number; last_seen: number; id: number; login: string; name: string; role: 'admin' | 'user'; profile: string | null; disabled: number } | undefined;
  if (!row) return null;
  const now = Date.now();
  if (row.disabled || now - row.last_seen > config.idleMinutes * 60_000 || now - row.created_at > config.maxSessionHours * 3_600_000) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(sid);
    return null;
  }
  if (now - row.last_seen > 15_000) db.prepare('UPDATE sessions SET last_seen = ? WHERE id = ?').run(now, sid);
  return { sid, csrf: row.csrf, user: { id: row.id, login: row.login, name: row.name, role: row.role, profile: row.profile } };
}

export function openSession(c: Ctx, user: User): Session {
  const raw = token(32), sid = sha256(raw), csrf = token(24), now = Date.now();
  // Nouvelle session à chaque connexion (contre la fixation) ; au plus 10 sessions actives par compte.
  db.prepare('INSERT INTO sessions (id, user_id, csrf, created_at, last_seen, ip, ua) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(sid, user.id, csrf, now, now, c.ip, String(c.req.headers['user-agent'] ?? '').slice(0, 200));
  db.prepare(`DELETE FROM sessions WHERE user_id = ? AND id NOT IN (SELECT id FROM sessions WHERE user_id = ? ORDER BY last_seen DESC LIMIT 10)`).run(user.id, user.id);
  db.prepare('UPDATE users SET last_login = ? WHERE id = ?').run(now, user.id);
  const attrs = ['HttpOnly', 'SameSite=Strict', 'Path=/', `Max-Age=${config.maxSessionHours * 3600}`];
  if (c.https) attrs.push('Secure');
  c.res.setHeader('Set-Cookie', `${cookieName(c.https)}=${raw}; ${attrs.join('; ')}`);
  return { sid, csrf, user };
}

/** Rôle effectif du compte d'une session (voir roles.ts). */
export const roleOf = (u: User): RoleId => roleId(u.role, u.profile);

/**
 * Exige une session valide ; pour les requêtes qui modifient, exige aussi le jeton anti-CSRF.
 * `need` : 'admin' (administrateurs seulement) ou un droit délégable que le rôle du compte doit détenir.
 */
export function requireUser(c: Ctx, need?: 'admin' | Perm): Session {
  // Sans cookie de session, une clé API (en-tête Authorization) peut ouvrir une session restreinte : sa portée
  // (lecture, incidents) est contrôlée par apikeys.ts ; elle n'obtient aucun autre droit.
  const s = sessionOf(c) ?? apiKeySession(c);
  if (!s) throw new HttpError(401, 'non_authentifie');
  if (s.api) {
    if (need && need !== 'incidents.write') throw new HttpError(403, 'droits_insuffisants');
    return s;
  }
  if (c.method !== 'GET' && c.method !== 'HEAD') {
    const h = c.req.headers['x-csrf-token'];
    if (typeof h !== 'string' || !safeEqual(h, s.csrf)) throw new HttpError(403, 'csrf');
  }
  if (need === 'admin' ? s.user.role !== 'admin' : need && !hasPerm(roleOf(s.user), need)) throw new HttpError(403, 'droits_insuffisants');
  return s;
}

/**
 * Confirmation d'une action sensible par un code TOTP frais (en plus de la session) : protège contre une session
 * volée ou un poste laissé ouvert. Le code est consommé (pas de rejeu) et les essais sont limités.
 */
export function confirmOtp(c: Ctx, s: Session, otp: unknown, action: string) {
  // Seuls les codes faux sont comptés (5 par 5 min) : un code juste ne sert qu'une fois (pas de rejeu).
  const key = `otp-confirm:${s.user.login}`;
  if (!under(key, 5, 5 * 60_000)) throw new HttpError(429, 'trop_de_tentatives');
  const u = db.prepare('SELECT totp, totp_last FROM users WHERE id = ?').get(s.user.id) as { totp: string | null; totp_last: number } | undefined;
  if (!u?.totp) throw new HttpError(403, 'mfa_requise');
  const step = verifyTotp(unseal(u.totp), String(otp ?? ''), u.totp_last);
  if (step === null) {
    allow(key, 5, 5 * 60_000);
    audit({ login: s.user.login, ip: c.ip, category: 'auth', action: `Code TOTP refusé pour : ${action}`, result: 'failed' });
    throw new HttpError(401, 'code_invalide');
  }
  db.prepare('UPDATE users SET totp_last = ? WHERE id = ?').run(step, s.user.id);
}

// ---------------------------------------------------------------- Codes d'activation (premier administrateur, invitations)
// Les codes sont conservés en base sous forme d'empreinte SHA-256 : une copie de la base ne permet pas de les utiliser.
interface Invite { login: string | null; name: string | null; role: 'admin' | 'user'; profile?: string | null; expires: number; secret: string | null; reset?: number; by?: string | null }
const invites = {
  set(hash: string, i: Omit<Invite, 'secret'> & { secret?: string | null; by?: string }) {
    db.prepare('INSERT OR REPLACE INTO invites (hash, login, name, role, profile, expires, secret, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(hash, i.login, i.name, i.role, i.profile ?? null, i.expires, i.secret ?? null, i.by ?? null, Date.now());
  },
  get: (hash: string) => db.prepare('SELECT login, name, role, profile, expires, secret, reset, created_by AS by FROM invites WHERE hash = ?').get(hash) as Invite | undefined,
  setSecret: (hash: string, secret: string) => { db.prepare('UPDATE invites SET secret = ? WHERE hash = ?').run(secret, hash); },
  delete: (hash: string) => { db.prepare('DELETE FROM invites WHERE hash = ?').run(hash); },
  purge: (now: number) => { db.prepare('DELETE FROM invites WHERE expires < ?').run(now); },
};

/**
 * Premier démarrage : aucun compte → code d'activation affiché dans le terminal du serveur (jamais dans la console web).
 * Avec SYGNX_ADMIN_LOGIN / SYGNX_ADMIN_PASSWORD (.env, Docker) : ces identifiants ouvrent l'activation du premier compte ;
 * l'administrateur doit alors choisir un autre mot de passe et enrôler la double authentification. Ensuite, ils ne servent plus.
 */
let bootstrapCode: string | null = null;
/** Mot de passe initial effectif : celui du .env s'il est robuste, sinon un mot de passe aléatoire généré par Sygnx. */
export const bootstrap: { password: string; generated: boolean; rejected: string | null } = { password: '', generated: false, rejected: null };
const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const randomPassword = () => Array.from({ length: 4 }, () => Array.from({ length: 5 }, () => ALPHA[randomInt(ALPHA.length)]).join('')).join('-');
export const usersCount = () => (db.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n;
export function ensureSetupCode(): { code: string | null; envAdmin: boolean } {
  if (usersCount() > 0) return { code: null, envAdmin: false };
  db.prepare('DELETE FROM invites WHERE login IS NULL OR hash = ?').run(getSetting('bootstrap.invite') ?? ''); // un seul code d'installation valide à la fois
  const code = token(9).replace(/[-_]/g, 'x').slice(0, 12).toUpperCase();
  const a = config.admin && LOGIN_RE.test(config.admin.login) ? config.admin : null;
  if (a) {
    const problem = a.password ? passwordProblem(a.password, a.login) : null;
    if (a.password && !problem) Object.assign(bootstrap, { password: a.password, generated: false, rejected: null });
    else {
      // Pas de mot de passe dans le .env (ou trop faible) : aléatoire, conservé chiffré jusqu'à la première connexion.
      let pwd = ''; try { pwd = unseal(getSetting('bootstrap.password') ?? ''); } catch { pwd = ''; }
      if (!pwd) { pwd = randomPassword(); setSetting('bootstrap.password', seal(pwd)); }
      Object.assign(bootstrap, { password: pwd, generated: true, rejected: a.password ? problem : null });
    }
    bootstrapCode = code;
    invites.set(sha256(code), { login: a.login, name: a.name, role: 'admin', expires: Date.now() + 3650 * 86_400_000 });
    setSetting('bootstrap.invite', sha256(code));
    return { code: null, envAdmin: true };
  }
  invites.set(sha256(code), { login: null, name: null, role: 'admin', expires: Date.now() + 24 * 3_600_000 });
  return { code: `${code.slice(0, 4)}-${code.slice(4, 8)}-${code.slice(8)}`, envAdmin: false };
}

function invite(code: unknown): [string, Invite] {
  const k = sha256(String(code ?? '').replace(/[\s-]/g, '').toUpperCase());
  const inv = invites.get(k);
  if (!inv || inv.expires < Date.now()) throw new HttpError(400, 'code_invalide');
  return [k, inv];
}

// ---------------------------------------------------------------- Connexion en deux temps (mot de passe, puis TOTP)
const tickets = new Map<string, { userId: number; expires: number; tries: number }>();
const LOCK_AFTER = 5, LOCK_MS = 15 * 60_000;
const fails = new Map<string, { n: number; until: number }>();

const enrolments = new Map<number, { secret: string; expires: number }>();
/** Bouton d'authentification unique de la page de connexion (réglage lu directement : pas d'import circulaire avec oidc.ts). */
const ssoLabel = (): { label: string } | null => {
  try { const c = JSON.parse(getSetting('sso.oidc') ?? 'null') as { issuer?: string; clientId?: string; label?: string } | null; return c?.issuer && c.clientId ? { label: String(c.label ?? 'SSO') } : null; } catch { return null; }
};
const avatarOf = (id: number) => (db.prepare('SELECT avatar FROM users WHERE id = ?').get(id) as { avatar: string | null } | undefined)?.avatar ?? null;
/** Compte tel que la console le voit : rôle effectif, libellé, droits et photo de profil. */
export const publicUser = (u: User) => { const r = roleOf(u); return { login: u.login, name: u.name, role: u.role, roleId: r, roleLabel: ROLES[r].label, perms: ROLES[r].perms, avatar: avatarOf(u.id) }; };

export function registerAuthRoutes() {
  route('GET', '/api/auth/state', c => {
    const s = sessionOf(c);
    const setup = (db.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n === 0;
    const totp = s ? Boolean((db.prepare('SELECT totp FROM users WHERE id = ?').get(s.user.id) as { totp: string | null } | undefined)?.totp) : undefined;
    return { setupRequired: setup, bootstrap: setup && !!bootstrapCode, user: s ? { ...publicUser(s.user), totp } : null, csrf: s?.csrf ?? null, org: getSetting('org.name') ?? '', idleMinutes: config.idleMinutes, sso: ssoLabel() };
  });

  // Compte ouvert par l'authentification unique, sans code TOTP Sygnx : enrôlement (exigé pour les actions sensibles).
  route('POST', '/api/auth/totp/begin', c => {
    const s = requireUser(c);
    if (s.api) throw new HttpError(403, 'droits_insuffisants');
    const u = db.prepare('SELECT totp FROM users WHERE id = ?').get(s.user.id) as { totp: string | null };
    if (u.totp) throw new HttpError(409, 'totp_deja_actif');
    const secret = newTotpSecret();
    enrolments.set(s.user.id, { secret, expires: Date.now() + 10 * 60_000 });
    return { secret, uri: otpauthUri(secret, s.user.login) };
  });
  route('POST', '/api/auth/totp/finish', async c => {
    const s = requireUser(c);
    if (s.api) throw new HttpError(403, 'droits_insuffisants');
    const b = await readJson(c, 1024);
    if (!under(`totp-enrol:${s.user.id}`, 5, 5 * 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const e = enrolments.get(s.user.id);
    if (!e || e.expires < Date.now()) throw new HttpError(400, 'ticket_expire');
    const step = verifyTotp(e.secret, String(b.otp ?? ''), 0);
    if (step === null) { allow(`totp-enrol:${s.user.id}`, 5, 5 * 60_000); throw new HttpError(400, 'code_totp_invalide'); }
    const r = db.prepare('UPDATE users SET totp = ?, totp_last = ? WHERE id = ? AND totp IS NULL').run(seal(e.secret), step, s.user.id);
    enrolments.delete(s.user.id);
    if (!r.changes) throw new HttpError(409, 'totp_deja_actif');
    audit({ login: s.user.login, ip: c.ip, category: 'auth', action: 'Double authentification Sygnx (TOTP) activée', result: 'success' });
    return { ok: true };
  });

  route('POST', '/api/auth/login', async c => {
    const b = await readJson(c, 4096);
    if (!allow(`login:${c.ip}`, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const login = typeof b.login === 'string' ? b.login.trim() : '';
    const pwd = typeof b.password === 'string' ? b.password : '';
    const fail = () => { audit({ login: login.slice(0, 64) || '(vide)', ip: c.ip, category: 'auth', action: 'Échec de connexion (mot de passe)', result: 'failed' }); return new HttpError(401, 'identifiants_invalides'); };
    // Premier démarrage avec les identifiants du fichier .env : ouverture de l'activation (nouveau mot de passe + TOTP obligatoires).
    if (bootstrapCode && config.admin && bootstrap.password && usersCount() === 0) {
      if (login === config.admin.login && safeEqual(sha256(pwd), sha256(bootstrap.password))) {
        audit({ login, ip: c.ip, category: 'auth', action: 'Première connexion avec les identifiants initiaux (.env) : activation du compte', result: 'info' });
        return { activate: true, code: bootstrapCode, login };
      }
      throw fail();
    }
    const f = fails.get(login.toLowerCase());
    if (f && f.until > Date.now()) { verifyPassword(pwd, DUMMY_HASH); throw fail(); } // compte verrouillé : même réponse, même durée
    const u = LOGIN_RE.test(login) ? db.prepare('SELECT id, pass, disabled FROM users WHERE login = ?').get(login) as { id: number; pass: string; disabled: number } | undefined : undefined;
    const ok = verifyPassword(pwd.slice(0, 256), u?.pass ?? DUMMY_HASH) && u && !u.disabled;
    if (!ok) {
      const n = (f?.n ?? 0) + 1;
      fails.set(login.toLowerCase(), { n: n >= LOCK_AFTER ? 0 : n, until: n >= LOCK_AFTER ? Date.now() + LOCK_MS : 0 });
      if (n >= LOCK_AFTER) audit({ login: login.slice(0, 64), ip: c.ip, category: 'auth', action: `Compte verrouillé 15 min après ${LOCK_AFTER} échecs`, result: 'failed' });
      throw fail();
    }
    const t = token(24);
    tickets.set(t, { userId: u.id, expires: Date.now() + 5 * 60_000, tries: 0 });
    return { mfa: true, ticket: t };
  });

  route('POST', '/api/auth/mfa', async c => {
    const b = await readJson(c, 2048);
    if (!allow(`mfa:${c.ip}`, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const t = tickets.get(String(b.ticket ?? ''));
    if (!t || t.expires < Date.now()) throw new HttpError(401, 'ticket_expire');
    const u = db.prepare('SELECT id, login, name, role, totp, totp_last FROM users WHERE id = ?').get(t.userId) as (User & { totp: string; totp_last: number }) | undefined;
    if (!u) throw new HttpError(401, 'ticket_expire');
    const step = verifyTotp(unseal(u.totp), String(b.otp ?? ''), u.totp_last);
    if (step === null) {
      if (++t.tries >= 5) tickets.delete(String(b.ticket));
      audit({ login: u.login, ip: c.ip, category: 'auth', action: 'Échec de connexion (code TOTP)', result: 'failed' });
      throw new HttpError(401, 'code_invalide');
    }
    tickets.delete(String(b.ticket));
    fails.delete(u.login.toLowerCase());
    db.prepare('UPDATE users SET totp_last = ? WHERE id = ?').run(step, u.id);
    const s = openSession(c, u);
    audit({ login: u.login, ip: c.ip, category: 'auth', action: 'Connexion (mot de passe + TOTP)', result: 'success', client: String(c.req.headers['user-agent'] ?? '').slice(0, 100) });
    return { user: publicUser(u), csrf: s.csrf };
  });

  route('POST', '/api/auth/logout', c => {
    const s = sessionOf(c);
    if (s) { db.prepare('DELETE FROM sessions WHERE id = ?').run(s.sid); audit({ login: s.user.login, ip: c.ip, category: 'auth', action: 'Déconnexion', result: 'info' }); }
    c.res.setHeader('Set-Cookie', `${cookieName(c.https)}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${c.https ? '; Secure' : ''}`);
    return { ok: true };
  });

  // Activation : code → secret TOTP à enregistrer → mot de passe + premier code → compte créé et connecté.
  route('POST', '/api/auth/activate/begin', async c => {
    const b = await readJson(c, 2048);
    if (!allow(`act:${c.ip}`, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const [k, inv] = invite(b.code);
    if (!inv.secret) { inv.secret = newTotpSecret(); invites.setSecret(k, seal(inv.secret)); }
    else inv.secret = unseal(inv.secret);
    const label = inv.login ?? 'admin';
    return { login: inv.login, name: inv.name, role: inv.role, secret: inv.secret, uri: otpauthUri(inv.secret, label) };
  });

  route('POST', '/api/auth/activate/finish', async c => {
    const b = await readJson(c, 4096);
    if (!allow(`act:${c.ip}`, 10, 60_000)) throw new HttpError(429, 'trop_de_tentatives');
    const [k, inv] = invite(b.code);
    if (!inv.secret) throw new HttpError(400, 'code_invalide');
    inv.secret = unseal(inv.secret);
    const login = inv.login ?? str(b.login, 'login', 2, 64);
    if (!LOGIN_RE.test(login)) throw new HttpError(400, 'champ_invalide', 'login');
    const name = inv.name ?? str(b.name, 'name', 2, 80);
    const pwd = typeof b.password === 'string' ? b.password : '';
    const problem = passwordProblem(pwd, login);
    if (problem) throw new HttpError(400, 'mot_de_passe_faible', problem);
    if (config.admin && login === config.admin.login && (pwd === config.admin.password || pwd === bootstrap.password)) throw new HttpError(400, 'mot_de_passe_initial', 'Choisissez un mot de passe différent du mot de passe initial : il a été affiché dans le terminal du serveur.');
    const step = verifyTotp(inv.secret, String(b.otp ?? ''), 0);
    if (step === null) throw new HttpError(400, 'code_totp_invalide');
    if (inv.reset) {
      // Réinitialisation demandée par un administrateur : nouveau mot de passe et nouveau secret TOTP pour un compte existant.
      const ex = db.prepare('SELECT id, name, role, profile FROM users WHERE login = ?').get(login) as { id: number; name: string; role: 'admin' | 'user'; profile: string | null } | undefined;
      if (!ex) throw new HttpError(400, 'code_invalide');
      db.prepare('UPDATE users SET pass = ?, totp = ?, totp_last = ?, disabled = 0, disabled_at = NULL, disabled_by = NULL WHERE id = ?').run(hashPassword(pwd), seal(inv.secret), step, ex.id);
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(ex.id);
      invites.delete(k);
      fails.delete(login.toLowerCase());
      audit({ login, ip: c.ip, category: 'auth', action: 'Identifiants réinitialisés (mot de passe + TOTP)', result: 'success' });
      const ru: User = { id: ex.id, login, name: ex.name, role: ex.role, profile: ex.profile };
      const rs = openSession(c, ru);
      return { user: publicUser(ru), csrf: rs.csrf };
    }
    const id = tx(() => {
      if (db.prepare('SELECT 1 FROM users WHERE login = ?').get(login)) throw new HttpError(409, 'identifiant_pris');
      const r = db.prepare('INSERT INTO users (login, name, role, profile, pass, totp, totp_last, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(login, name, inv.role, inv.role === 'admin' ? null : inv.profile ?? null, hashPassword(pwd), seal(inv.secret!), step, Date.now(), inv.by ?? null);
      return Number(r.lastInsertRowid);
    });
    invites.delete(k);
    if (bootstrapCode && k === sha256(bootstrapCode)) { bootstrapCode = null; bootstrap.password = ''; db.prepare("DELETE FROM settings WHERE k IN ('bootstrap.password', 'bootstrap.invite')").run(); }
    if (inv.role === 'admin' && !getSetting('org.name') && typeof b.org === 'string' && b.org.trim()) setSetting('org.name', b.org.trim().slice(0, 80));
    audit({ login, ip: c.ip, category: 'auth', action: inv.login ? 'Activation du compte (invitation)' : 'Création du premier compte administrateur', result: 'success' });
    const u: User = { id, login, name, role: inv.role, profile: inv.role === 'admin' ? null : inv.profile ?? null };
    const s = openSession(c, u);
    return { user: publicUser(u), csrf: s.csrf };
  });

  // ------------------------------------------------------------ Photo de profil (chacun la sienne, parmi les photos fournies)
  route('POST', '/api/me/avatar', async c => {
    const s = requireUser(c);
    if (s.api) throw new HttpError(403, 'droits_insuffisants');
    const b = await readJson(c, 512);
    const avatar = b.avatar === null ? null : isAvatarId(b.avatar) ? b.avatar : undefined;
    if (avatar === undefined) throw new HttpError(400, 'champ_invalide', 'avatar');
    db.prepare('UPDATE users SET avatar = ? WHERE id = ?').run(avatar, s.user.id);
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: avatar ? `Photo de profil choisie : ${avatar}` : 'Photo de profil retirée', target: s.user.login, result: 'success' });
    return { avatar };
  });

  // ------------------------------------------------------------ Comptes (administrateurs)
  route('GET', '/api/users', c => {
    requireUser(c);
    return (db.prepare('SELECT login, name, role, profile, avatar, last_login AS lastLogin, disabled FROM users ORDER BY login').all() as { role: string; profile: string | null }[])
      .map(({ profile, ...u }) => { const r = roleId(u.role, profile); return { ...u, roleId: r, roleLabel: ROLES[r].label }; });
  });

  route('POST', '/api/users', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 4096);
    const login = str(b.login, 'login', 2, 64);
    if (!LOGIN_RE.test(login)) throw new HttpError(400, 'champ_invalide', 'login');
    if (db.prepare('SELECT 1 FROM users WHERE login = ?').get(login)) throw new HttpError(409, 'identifiant_pris');
    const name = str(b.name, 'name', 2, 80);
    const rid = parseRole(b.role) ?? 'operator';
    const { role, profile } = toColumns(rid);
    const code = token(9).replace(/[-_]/g, 'x').slice(0, 12).toUpperCase();
    if (db.prepare('SELECT 1 FROM invites WHERE login = ? AND expires > ?').get(login, Date.now())) throw new HttpError(409, 'invitation_en_cours');
    invites.set(sha256(code), { login, name, role, profile, expires: Date.now() + 72 * 3_600_000, by: s.user.login });
    audit({ login: s.user.login, ip: c.ip, category: 'access', action: `Invitation créée pour ${login} (${ROLES[rid].label})`, target: login, result: 'success' });
    return { code: `${code.slice(0, 4)}-${code.slice(4, 8)}-${code.slice(8)}`, expiresInHours: 72 };
  });

  route('POST', '/api/settings/org', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 2048);
    const name = str(b.name, 'name', 2, 80);
    const before = getSetting('org.name') ?? '';
    setSetting('org.name', name);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Nom de l\'organisation modifié', changes: [`Organisation : ${before || '—'} → ${name}`], result: 'success' });
    return { ok: true };
  });
}

setInterval(() => {
  const now = Date.now();
  for (const [k, t] of tickets) if (t.expires < now) tickets.delete(k);
  for (const [k, e] of enrolments) if (e.expires < now) enrolments.delete(k);
  invites.purge(now);
  db.prepare('DELETE FROM sessions WHERE last_seen < ?').run(now - config.idleMinutes * 60_000);
}, 60_000).unref();
