// Authentification unique (SSO) OpenID Connect : Microsoft Entra ID, Google Workspace, Okta, Keycloak…
// Flux « authorization code » avec PKCE (S256), state lié au navigateur par un cookie, nonce, et vérification
// complète du jeton d'identité (signature RS/PS/ES via les clés JWKS, émetteur, audience, azp, dates, nonce).
// Les comptes sont liés par le couple (émetteur, sub) ; le rôle administrateur peut suivre un groupe de l'annuaire.
import { createHash, createPublicKey, verify as cverify, constants, type KeyObject, type JsonWebKeyInput } from 'node:crypto';
import { db, getSetting, setSetting, tx } from './db.ts';
import { config } from './config.ts';
import { HttpError, parseCookies, readJson, route, type Ctx } from './http.ts';
import { allow, safeEqual, seal, sha256, token, unseal } from './security.ts';
import { audit } from './audit.ts';
import { openSession, requireUser, confirmOtp, type User } from './auth.ts';

db.exec(`CREATE TABLE IF NOT EXISTS sso_links (
  issuer TEXT NOT NULL, sub TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  linked_at INTEGER NOT NULL, last_login INTEGER, PRIMARY KEY (issuer, sub))`);

export class OidcError extends Error {}

// ---------------------------------------------------------------- Configuration
export interface OidcConfig {
  issuer: string; clientId: string; secret: string; label: string;
  /** Domaines autorisés pour l'identifiant (vide = tous ceux de l'émetteur). */
  domains: string[];
  /** Création automatique des comptes à la première connexion (sinon : seuls les comptes déjà présents, liés par identifiant). */
  autoCreate: boolean;
  /** Groupes (identifiants ou noms, revendication « groups » ou « roles ») donnant le rôle administrateur, revu à chaque connexion. */
  adminGroups: string[];
  /** Groupes autorisés à se connecter (vide = tous). */
  allowedGroups: string[];
  /** Exige que l'annuaire atteste une authentification multifacteur (revendication amr « mfa » ou acr). */
  requireMfa: boolean;
}
const SETTING = 'sso.oidc';
const LOGIN_RE = /^[a-z0-9._-]{1,64}@[a-z0-9.-]{1,190}$/;
const allowHttp = () => process.env.SYGNX_OIDC_ALLOW_HTTP === '1';

export function oidcConfig(): OidcConfig | null {
  const raw = getSetting(SETTING);
  if (!raw) return null;
  try { const c = JSON.parse(raw) as OidcConfig; return c.issuer && c.clientId ? c : null; } catch { return null; }
}

/** Adresse de retour à déclarer dans l'annuaire. */
export const redirectUri = (c: Ctx) => `${config.publicUrl || c.origin}/api/auth/oidc/callback`;

function checkUrl(u: unknown, what: string): URL {
  let url: URL;
  try { url = new URL(String(u)); } catch { throw new OidcError(`${what} : adresse invalide`); }
  const local = url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local && allowHttp())) throw new OidcError(`${what} : HTTPS obligatoire`);
  if (url.username || url.password || url.hash) throw new OidcError(`${what} : adresse invalide`);
  return url;
}

async function getJson(url: string, init: RequestInit = {}, max = 256 * 1024): Promise<Record<string, unknown>> {
  const r = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(10_000), headers: { accept: 'application/json', ...(init.headers as Record<string, string> ?? {}) } });
  const len = Number(r.headers.get('content-length') ?? 0);
  if (len > max) throw new OidcError('réponse trop volumineuse');
  const buf = Buffer.from(await r.arrayBuffer());
  if (buf.length > max) throw new OidcError('réponse trop volumineuse');
  let j: unknown;
  try { j = JSON.parse(buf.toString('utf8')); } catch { throw new OidcError(`réponse illisible (HTTP ${r.status})`); }
  if (!j || typeof j !== 'object' || Array.isArray(j)) throw new OidcError('réponse illisible');
  if (!r.ok) {
    const e = j as { error?: unknown; error_description?: unknown };
    throw new OidcError(`refus de l'annuaire (HTTP ${r.status}${typeof e.error === 'string' ? ` : ${e.error.slice(0, 80)}` : ''})`);
  }
  return j as Record<string, unknown>;
}

// ---------------------------------------------------------------- Découverte et clés (mises en cache)
interface Discovery { issuer: string; authorization_endpoint: string; token_endpoint: string; jwks_uri: string; auth: 'basic' | 'post' | 'none' }
const discoveries = new Map<string, { d: Discovery; at: number }>();
const jwksRefresh = new Map<string, number>();
const jwksCache = new Map<string, { keys: Map<string, { key: KeyObject; kty: string; alg?: string }>; at: number }>();

export async function discover(issuer: string, fresh = false): Promise<Discovery> {
  const hit = discoveries.get(issuer);
  if (hit && !fresh && Date.now() - hit.at < 3_600_000) return hit.d;
  const iss = checkUrl(issuer, 'Émetteur').href.replace(/\/$/, '');
  const j = await getJson(`${iss}/.well-known/openid-configuration`);
  const declared = typeof j.issuer === 'string' ? j.issuer.replace(/\/$/, '') : '';
  // Entra « common » / « organizations » : émetteur à gabarit ({tenantid}) → n'importe quel locataire Microsoft pourrait se connecter.
  if (declared.includes('{')) throw new OidcError('émetteur multi-locataire refusé : utilisez l\'adresse de votre locataire (…/<id-du-locataire>/v2.0)');
  if (declared !== iss) throw new OidcError(`émetteur déclaré différent (${declared.slice(0, 120)})`);
  const methods = Array.isArray(j.token_endpoint_auth_methods_supported) ? j.token_endpoint_auth_methods_supported : ['client_secret_basic'];
  const pkce = Array.isArray(j.code_challenge_methods_supported) ? j.code_challenge_methods_supported : null;
  if (pkce && !pkce.includes('S256')) throw new OidcError('l\'annuaire ne prend pas en charge PKCE S256');
  const d: Discovery = {
    issuer: typeof j.issuer === 'string' ? j.issuer : iss,
    authorization_endpoint: checkUrl(j.authorization_endpoint, 'authorization_endpoint').href,
    token_endpoint: checkUrl(j.token_endpoint, 'token_endpoint').href,
    jwks_uri: checkUrl(j.jwks_uri, 'jwks_uri').href,
    auth: methods.includes('client_secret_basic') ? 'basic' : methods.includes('client_secret_post') ? 'post' : 'none',
  };
  discoveries.set(issuer, { d, at: Date.now() });
  return d;
}

const ALGS: Record<string, { hash: string; kty: string; pss?: true; ec?: true }> = {
  RS256: { hash: 'sha256', kty: 'RSA' }, RS384: { hash: 'sha384', kty: 'RSA' }, RS512: { hash: 'sha512', kty: 'RSA' },
  PS256: { hash: 'sha256', kty: 'RSA', pss: true }, PS384: { hash: 'sha384', kty: 'RSA', pss: true }, PS512: { hash: 'sha512', kty: 'RSA', pss: true },
  ES256: { hash: 'sha256', kty: 'EC', ec: true }, ES384: { hash: 'sha384', kty: 'EC', ec: true }, ES512: { hash: 'sha512', kty: 'EC', ec: true },
};

async function jwks(uri: string, fresh = false) {
  const hit = jwksCache.get(uri);
  if (hit && !fresh && Date.now() - hit.at < 3_600_000) return hit.keys;
  const j = await getJson(uri);
  const keys = new Map<string, { key: KeyObject; kty: string; alg?: string }>();
  for (const k of Array.isArray(j.keys) ? j.keys.slice(0, 50) : []) {
    const jwk = k as { kty?: string; kid?: string; use?: string; alg?: string } & Record<string, unknown>;
    if (!jwk || (jwk.use && jwk.use !== 'sig') || (jwk.kty !== 'RSA' && jwk.kty !== 'EC')) continue;
    try { keys.set(String(jwk.kid ?? ''), { key: createPublicKey({ key: jwk as JsonWebKeyInput['key'], format: 'jwk' }), kty: jwk.kty, alg: jwk.alg }); } catch { /* clé ignorée */ }
  }
  if (!keys.size) throw new OidcError('aucune clé de signature utilisable (JWKS)');
  jwksCache.set(uri, { keys, at: Date.now() });
  return keys;
}

const b64json = (s: string): Record<string, unknown> => {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new OidcError('jeton d\'identité mal formé');
  try { const v: unknown = JSON.parse(Buffer.from(s, 'base64url').toString('utf8')); if (v && typeof v === 'object' && !Array.isArray(v)) return v as Record<string, unknown>; } catch { /* plus bas */ }
  throw new OidcError('jeton d\'identité mal formé');
};

/** Vérifie un jeton d'identité (JWS compact). Lève OidcError à la moindre incohérence. */
export async function verifyIdToken(idToken: string, o: { issuer: string; clientId: string; nonce: string; jwksUri: string; now?: number }): Promise<Record<string, unknown>> {
  if (typeof idToken !== 'string' || idToken.length > 16_384) throw new OidcError('jeton d\'identité absent ou trop long');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new OidcError('jeton d\'identité mal formé');
  const head = b64json(parts[0]), claims = b64json(parts[1]);
  const alg = typeof head.alg === 'string' ? ALGS[head.alg] : undefined;
  if (!alg) throw new OidcError(`algorithme de signature refusé (${String(head.alg).slice(0, 10)})`); // « none », HS*, etc.
  if (head.crit !== undefined) throw new OidcError('en-tête « crit » non pris en charge');
  const kid = typeof head.kid === 'string' ? head.kid : '';
  let keys = await jwks(o.jwksUri);
  // Rotation des clés : un identifiant inconnu force une relecture (au plus une par minute).
  if (!keys.has(kid) && Date.now() - (jwksRefresh.get(o.jwksUri) ?? 0) > 60_000) { jwksRefresh.set(o.jwksUri, Date.now()); keys = await jwks(o.jwksUri, true); }
  const k = keys.get(kid) ?? (keys.size === 1 && !kid ? [...keys.values()][0] : undefined);
  if (!k) throw new OidcError('clé de signature inconnue');
  if (k.kty !== alg.kty || (k.alg && k.alg !== head.alg)) throw new OidcError('algorithme incompatible avec la clé');
  const sig = Buffer.from(parts[2], 'base64url');
  const ok = cverify(alg.hash, Buffer.from(`${parts[0]}.${parts[1]}`), alg.pss
    ? { key: k.key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST }
    : alg.ec ? { key: k.key, dsaEncoding: 'ieee-p1363' } : k.key, sig);
  if (!ok) throw new OidcError('signature du jeton d\'identité invalide');
  const now = Math.floor((o.now ?? Date.now()) / 1000), skew = 120;
  if (claims.iss !== o.issuer) throw new OidcError('émetteur du jeton inattendu');
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(o.clientId)) throw new OidcError('jeton destiné à une autre application');
  if (aud.length > 1 && claims.azp !== o.clientId) throw new OidcError('jeton destiné à une autre application (azp)');
  if (claims.azp !== undefined && claims.azp !== o.clientId) throw new OidcError('jeton destiné à une autre application (azp)');
  if (typeof claims.exp !== 'number' || claims.exp + skew < now) throw new OidcError('jeton d\'identité expiré');
  if (typeof claims.iat !== 'number' || claims.iat - skew > now) throw new OidcError('jeton d\'identité émis dans le futur');
  if (typeof claims.nbf === 'number' && claims.nbf - skew > now) throw new OidcError('jeton d\'identité pas encore valide');
  if (typeof claims.nonce !== 'string' || !safeEqual(claims.nonce, o.nonce)) throw new OidcError('nonce invalide (rejeu ?)');
  if (typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 255) throw new OidcError('identifiant « sub » absent');
  return claims;
}

// ---------------------------------------------------------------- Correspondance avec les comptes Sygnx
const list = (v: unknown): string[] => Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, 500) : typeof v === 'string' ? [v] : [];

/** Détermine le compte à ouvrir (et le crée ou le met à jour). Lève OidcError avec un motif lisible. */
export function mapUser(cfg: OidcConfig, issuer: string, claims: Record<string, unknown>): { user: User; created: boolean; linked: boolean; roleChange?: string } {
  const sub = String(claims.sub);
  const raw = [claims.preferred_username, claims.email, claims.upn].find(v => typeof v === 'string' && v.includes('@')) as string | undefined;
  const login = (raw ?? '').trim().toLowerCase();
  if (!LOGIN_RE.test(login)) throw new OidcError('identifiant de l\'annuaire inutilisable (adresse de type prenom.nom@domaine attendue)');
  if (claims.email === login && claims.email_verified === false) throw new OidcError('adresse e-mail non vérifiée par l\'annuaire');
  const domain = login.split('@')[1];
  if (cfg.domains.length && !cfg.domains.includes(domain)) throw new OidcError(`domaine ${domain} non autorisé`);
  const groups = [...list(claims.groups), ...list(claims.roles)];
  if (cfg.allowedGroups.length && !groups.some(g => cfg.allowedGroups.includes(g))) throw new OidcError('compte hors des groupes autorisés');
  if (cfg.requireMfa) {
    const amr = list(claims.amr);
    if (!amr.includes('mfa') && !amr.includes('otp') && !amr.includes('hwk') && !amr.includes('swk') && !/mfa|multi/i.test(String(claims.acr ?? ''))) throw new OidcError('l\'annuaire n\'atteste pas d\'authentification multifacteur');
  }
  const name = (typeof claims.name === 'string' && claims.name.trim() ? claims.name.trim() : login).slice(0, 80);
  const wantAdmin = cfg.adminGroups.length ? groups.some(g => cfg.adminGroups.includes(g)) : null;
  return tx(() => {
    const now = Date.now();
    const link = db.prepare('SELECT user_id FROM sso_links WHERE issuer = ? AND sub = ?').get(issuer, sub) as { user_id: number } | undefined;
    let row = link ? db.prepare('SELECT id, login, name, role, disabled FROM users WHERE id = ?').get(link.user_id) as (User & { disabled: number }) | undefined : undefined;
    let created = false, linked = false;
    if (!row) {
      // Première connexion SSO : compte existant de même identifiant (pas encore lié à une autre identité), ou création.
      const ex = db.prepare('SELECT id, login, name, role, disabled FROM users WHERE login = ?').get(login) as (User & { disabled: number }) | undefined;
      if (ex) {
        if (db.prepare('SELECT 1 FROM sso_links WHERE user_id = ?').get(ex.id)) throw new OidcError('ce compte est déjà lié à une autre identité de l\'annuaire');
        row = ex; linked = true;
      } else {
        if (!cfg.autoCreate) throw new OidcError('aucun compte Sygnx pour cet identifiant : demandez une invitation à un administrateur');
        const r = db.prepare('INSERT INTO users (login, name, role, pass, totp, totp_last, created_at, created_by) VALUES (?, ?, ?, ?, NULL, 0, ?, ?)')
          .run(login, name, wantAdmin ? 'admin' : 'user', '!sso', now, 'sso');
        row = { id: Number(r.lastInsertRowid), login, name, role: wantAdmin ? 'admin' : 'user', disabled: 0 };
        created = true;
      }
      db.prepare('INSERT INTO sso_links (issuer, sub, user_id, linked_at) VALUES (?, ?, ?, ?)').run(issuer, sub, row.id, now);
    }
    if (row.disabled) throw new OidcError('compte désactivé dans Sygnx');
    let roleChange: string | undefined;
    if (wantAdmin !== null && (wantAdmin ? 'admin' : 'user') !== row.role) {
      const next = wantAdmin ? 'admin' : 'user';
      // Jamais de rétrogradation du dernier administrateur actif.
      const admins = (db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0").get() as { n: number }).n;
      if (next === 'user' && admins <= 1) throw new OidcError('dernier administrateur : rétrogradation refusée (ajoutez-le au groupe administrateur de l\'annuaire)');
      db.prepare('UPDATE users SET role = ? WHERE id = ?').run(next, row.id);
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(row.id);
      roleChange = `${row.role} → ${next}`; row = { ...row, role: next };
    }
    db.prepare('UPDATE sso_links SET last_login = ? WHERE issuer = ? AND sub = ?').run(now, issuer, sub);
    return { user: { id: row.id, login: row.login, name: row.name, role: row.role }, created, linked, roleChange };
  });
}

// ---------------------------------------------------------------- Flux de connexion
interface Pending { binding: string; verifier: string; nonce: string; issuer: string; expires: number }
const pending = new Map<string, Pending>();
const COOKIE = 'sygnx_oidc';
const s256 = (v: string) => createHash('sha256').update(v).digest('base64url');

function back(c: Ctx, hash: string) {
  c.res.writeHead(303, { Location: `/#${hash}`, 'Cache-Control': 'no-store', 'Set-Cookie': `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/api/auth/oidc; Max-Age=0${c.https ? '; Secure' : ''}` });
  c.res.end();
  return undefined;
}

export function registerOidcRoutes() {
  route('GET', '/api/auth/oidc/start', async c => {
    const cfg = oidcConfig();
    if (!cfg) return back(c, 'sso-err=sso_inactif');
    if (!allow(`oidc:${c.ip}`, 20, 60_000)) return back(c, 'sso-err=trop_de_tentatives');
    let d: Discovery;
    try { d = await discover(cfg.issuer); } catch { return back(c, 'sso-err=annuaire_injoignable'); }
    for (const [k, p] of pending) if (p.expires < Date.now()) pending.delete(k);
    if (pending.size > 2000) return back(c, 'sso-err=trop_de_tentatives');
    const state = token(24), nonce = token(24), verifier = token(48), binding = token(24);
    pending.set(state, { binding: sha256(binding), verifier, nonce, issuer: d.issuer, expires: Date.now() + 10 * 60_000 });
    const u = new URL(d.authorization_endpoint);
    for (const [k, v] of Object.entries({ response_type: 'code', client_id: cfg.clientId, redirect_uri: redirectUri(c), scope: 'openid profile email', state, nonce, code_challenge: s256(verifier), code_challenge_method: 'S256', response_mode: 'query' })) u.searchParams.set(k, v);
    // Lie la demande à ce navigateur : un lien de retour volé ou forgé ne fonctionne pas ailleurs (SameSite=Lax : envoyé au retour de l'annuaire).
    c.res.writeHead(302, { Location: u.href, 'Cache-Control': 'no-store', 'Set-Cookie': `${COOKIE}=${binding}; HttpOnly; SameSite=Lax; Path=/api/auth/oidc; Max-Age=600${c.https ? '; Secure' : ''}` });
    c.res.end();
    return undefined;
  });

  route('GET', '/api/auth/oidc/callback', async c => {
    const cfg = oidcConfig();
    const state = c.query.get('state') ?? '';
    const p = pending.get(state);
    if (p) pending.delete(state); // usage unique, réussite ou non
    const fail = (code: string, why: string, login = '(SSO)') => {
      audit({ login, ip: c.ip, category: 'auth', action: `Échec de connexion SSO : ${why}`.slice(0, 300), result: 'failed' });
      return back(c, `sso-err=${code}`);
    };
    if (!cfg) return back(c, 'sso-err=sso_inactif');
    if (!allow(`oidc-cb:${c.ip}`, 20, 60_000)) return back(c, 'sso-err=trop_de_tentatives');
    const binding = parseCookies(c.req)[COOKIE] ?? '';
    if (!p || p.expires < Date.now() || !binding || !safeEqual(sha256(binding), p.binding)) return fail('sso_expire', 'demande inconnue, expirée ou ouverte dans un autre navigateur');
    const err = c.query.get('error');
    if (err) return fail('sso_refuse', `refus de l'annuaire (${err.slice(0, 60)})`);
    const code = c.query.get('code') ?? '';
    if (!code || code.length > 4096) return fail('sso_refuse', 'code d\'autorisation absent');
    let claims: Record<string, unknown>;
    try {
      const d = await discover(cfg.issuer);
      if (d.issuer !== p.issuer) throw new OidcError('émetteur modifié pendant la connexion');
      const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri(c), code_verifier: p.verifier });
      const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
      const secret = cfg.secret ? unseal(cfg.secret) : '';
      if (secret && d.auth === 'basic') headers.authorization = `Basic ${Buffer.from(`${encodeURIComponent(cfg.clientId)}:${encodeURIComponent(secret)}`).toString('base64')}`;
      else { body.set('client_id', cfg.clientId); if (secret) body.set('client_secret', secret); }
      const t = await getJson(d.token_endpoint, { method: 'POST', headers, body: body.toString() }, 64 * 1024);
      claims = await verifyIdToken(String(t.id_token ?? ''), { issuer: d.issuer, clientId: cfg.clientId, nonce: p.nonce, jwksUri: d.jwks_uri });
    } catch (e) { return fail('sso_invalide', e instanceof OidcError ? e.message : 'annuaire injoignable'); }
    let r: ReturnType<typeof mapUser>;
    try { r = mapUser(cfg, p.issuer, claims); }
    catch (e) {
      const who = [claims.preferred_username, claims.email].find(v => typeof v === 'string') as string | undefined;
      return fail('sso_compte', e instanceof OidcError ? e.message : 'compte inutilisable', (who ?? '(SSO)').slice(0, 64));
    }
    openSession(c, r.user);
    const extra = [r.created ? 'compte créé' : '', r.linked ? 'compte existant lié à l\'annuaire' : '', r.roleChange ? `rôle ${r.roleChange} (groupe de l'annuaire)` : ''].filter(Boolean);
    audit({ login: r.user.login, ip: c.ip, category: 'auth', action: `Connexion SSO (${cfg.label})${extra.length ? ` : ${extra.join(', ')}` : ''}`, result: 'success', client: String(c.req.headers['user-agent'] ?? '').slice(0, 100) });
    // L'en-tête Set-Cookie de la session est déjà posé : on ajoute l'effacement du cookie de liaison.
    const prev = c.res.getHeader('Set-Cookie');
    c.res.writeHead(303, { Location: '/#sso-ok', 'Cache-Control': 'no-store', 'Set-Cookie': [...(Array.isArray(prev) ? prev : prev ? [String(prev)] : []), `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/api/auth/oidc; Max-Age=0${c.https ? '; Secure' : ''}`] });
    c.res.end();
    return undefined;
  });

  // ------------------------------------------------------------ Réglages (administrateurs)
  route('GET', '/api/sso', c => {
    requireUser(c, 'admin');
    const cfg = oidcConfig();
    const links = (db.prepare('SELECT COUNT(*) AS n FROM sso_links').get() as { n: number }).n;
    return { redirectUri: redirectUri(c), publicUrlSet: Boolean(config.publicUrl), links, config: cfg ? { ...cfg, secret: undefined, hasSecret: Boolean(cfg.secret) } : null };
  });

  route('POST', '/api/sso', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c, 16 * 1024);
    const before = oidcConfig();
    if (b.disable === true) {
      confirmOtp(c, s, b.otp, 'désactivation de l\'authentification unique');
      db.prepare('DELETE FROM settings WHERE k = ?').run(SETTING);
      audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Authentification unique (SSO) désactivée', changes: before ? [`Émetteur : ${before.issuer}`] : [], result: 'success' });
      return { ok: true };
    }
    const str = (v: unknown, max: number) => typeof v === 'string' ? v.trim().slice(0, max) : '';
    const arr = (v: unknown, re: RegExp) => (Array.isArray(v) ? v : typeof v === 'string' ? v.split(/[\s,;]+/) : []).map(x => String(x).trim()).filter(x => x && re.test(x)).slice(0, 50);
    const issuer = str(b.issuer, 300).replace(/\/$/, '');
    const clientId = str(b.clientId, 200);
    if (!issuer || !clientId || !/^[\x21-\x7e]+$/.test(clientId)) throw new HttpError(400, 'champ_invalide', 'Émetteur et identifiant d\'application requis.');
    const secretIn = typeof b.secret === 'string' ? b.secret.trim() : '';
    if (secretIn.length > 500) throw new HttpError(400, 'champ_invalide', 'secret');
    const cfg: OidcConfig = {
      issuer, clientId,
      secret: secretIn ? seal(secretIn) : (b.keepSecret === true && before?.issuer === issuer && before.clientId === clientId ? before.secret : ''),
      label: str(b.label, 40) || 'Microsoft Entra ID',
      domains: arr(b.domains, /^[a-z0-9.-]{3,190}$/i).map(x => x.toLowerCase()),
      autoCreate: b.autoCreate === true,
      adminGroups: arr(b.adminGroups, /^[\w .@:/-]{1,120}$/u),
      allowedGroups: arr(b.allowedGroups, /^[\w .@:/-]{1,120}$/u),
      requireMfa: b.requireMfa === true,
    };
    if (cfg.autoCreate && !cfg.domains.length && !cfg.allowedGroups.length) throw new HttpError(400, 'champ_invalide', 'Création automatique : précisez les domaines ou les groupes autorisés.');
    // Champs validés avant le code TOTP (un formulaire incomplet ne consomme pas d'essai).
    confirmOtp(c, s, b.otp, 'réglage de l\'authentification unique');
    let d: Discovery;
    try { d = await discover(issuer, true); await jwks(d.jwks_uri, true); }
    catch (e) { throw new HttpError(422, 'annuaire_injoignable', e instanceof OidcError ? e.message : 'Annuaire injoignable.'); }
    setSetting(SETTING, JSON.stringify(cfg));
    const changes = [`Émetteur : ${before?.issuer ?? '—'} → ${cfg.issuer}`, `Application : ${cfg.clientId}`, `Secret : ${secretIn ? 'modifié' : cfg.secret ? 'conservé' : 'aucun (client public)'}`,
      `Domaines : ${cfg.domains.join(', ') || 'tous'}`, `Création automatique : ${cfg.autoCreate ? 'oui' : 'non'}`, `Groupes administrateurs : ${cfg.adminGroups.join(', ') || '—'}`,
      `Groupes autorisés : ${cfg.allowedGroups.join(', ') || 'tous'}`, `MFA de l'annuaire exigée : ${cfg.requireMfa ? 'oui' : 'non'}`];
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: 'Authentification unique (SSO) configurée', changes, result: 'success' });
    return { ok: true, issuer: d.issuer, auth: d.auth };
  });
}

/** Libellé du bouton de connexion (page de connexion), ou null. */
export const ssoButton = () => { const c = oidcConfig(); return c ? { label: c.label } : null; };
/** Tests : remet les caches à zéro. */
export const resetOidcCache = () => { discoveries.clear(); jwksCache.clear(); jwksRefresh.clear(); pending.clear(); };
