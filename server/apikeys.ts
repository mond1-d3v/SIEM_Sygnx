// Clés API : accès programmatique (SOAR, ticketing, tableaux de bord) à une liste fermée de routes.
// Une clé n'est jamais un administrateur : lecture seule, ou lecture + mise à jour des incidents. Elle est montrée
// une seule fois ; la base n'en garde que l'empreinte SHA-256. Expiration obligatoire (365 jours au plus).
import { db } from './db.ts';
import { HttpError, readJson, route, type Ctx } from './http.ts';
import { allow, sha256, token } from './security.ts';
import { audit } from './audit.ts';
import { confirmOtp, requireUser, type Session } from './auth.ts';
import { VERSION } from './config.ts';

db.exec(`CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, prefix TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL CHECK (scope IN ('read', 'write')), created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, last_used INTEGER, last_ip TEXT, revoked_at INTEGER, revoked_by TEXT
)`);

export type Scope = 'read' | 'write';
const NAME_RE = /^[\p{L}\p{N} ._'()-]{2,60}$/u;
const KEY_RE = /^sgx_[A-Za-z0-9_-]{40,64}$/;
const MAX_KEYS = 50;

/** Routes ouvertes aux clés (méthode, motif, portée minimale). Tout le reste est refusé, quelle que soit la clé. */
export const API_ROUTES: { method: 'GET' | 'POST'; path: string; scope: Scope; summary: string; tag: string; query?: string[] }[] = [
  { method: 'GET', path: '/api/version', scope: 'read', summary: 'Version du serveur', tag: 'Plateforme' },
  { method: 'GET', path: '/api/summary', scope: 'read', summary: 'Résumé de l\'organisation (score, incidents, couverture, NIS2) : vue prestataire', tag: 'Plateforme' },
  { method: 'GET', path: '/api/console/snapshot', scope: 'read', summary: 'Vue d\'ensemble : agents, score, alertes récentes', tag: 'Plateforme' },
  { method: 'GET', path: '/api/events', scope: 'read', summary: 'Recherche d\'événements (langage de recherche Sygnx)', tag: 'Événements', query: ['q', 'from', 'to', 'limit', 'before'] },
  { method: 'GET', path: '/api/events/export', scope: 'read', summary: 'Export NDJSON au format ECS (Elastic Common Schema), 10 000 événements par défaut, 50 000 au plus', tag: 'Événements', query: ['q', 'from', 'to', 'limit'] },
  { method: 'GET', path: '/api/events/top', scope: 'read', summary: 'Valeurs les plus fréquentes d\'un champ', tag: 'Événements', query: ['field', 'q', 'from', 'to'] },
  { method: 'GET', path: '/api/incidents', scope: 'read', summary: 'Liste des incidents', tag: 'Incidents', query: ['status'] },
  { method: 'GET', path: '/api/incidents/:id', scope: 'read', summary: 'Détail d\'un incident (alertes, chronologie, commentaires)', tag: 'Incidents' },
  { method: 'GET', path: '/api/incidents/:id/export', scope: 'read', summary: 'Export JSON d\'un incident', tag: 'Incidents' },
  { method: 'POST', path: '/api/incidents/:id', scope: 'write', summary: 'Changer le statut, la gravité ou l\'assignation d\'un incident', tag: 'Incidents' },
  { method: 'POST', path: '/api/incidents/:id/comments', scope: 'write', summary: 'Ajouter un commentaire à un incident', tag: 'Incidents' },
  { method: 'GET', path: '/api/vulns/kev', scope: 'read', summary: 'Vulnérabilités exploitées (CISA KEV) présentes sur le parc', tag: 'Vulnérabilités' },
  { method: 'GET', path: '/api/vulns/cve/:id', scope: 'read', summary: 'Fiche d\'une CVE (CVSS, EPSS, KEV)', tag: 'Vulnérabilités' },
  { method: 'GET', path: '/api/agents/:id/metrics', scope: 'read', summary: 'Métriques d\'un agent', tag: 'Agents' },
  { method: 'GET', path: '/api/openapi.json', scope: 'read', summary: 'Cette description OpenAPI', tag: 'Plateforme' },
];
const compiled = API_ROUTES.map(r => ({ ...r, re: new RegExp('^' + r.path.replace(/:[a-z]+/g, '[A-Za-z0-9._-]{1,128}') + '$') }));

/** Session « clé API » si l'en-tête Authorization porte une clé valide pour cette route ; null sans en-tête. */
export function apiKeySession(c: Ctx): Session | null {
  const h = c.req.headers.authorization;
  if (typeof h !== 'string' || !h.startsWith('Bearer ')) return null;
  const raw = h.slice(7).trim();
  if (!KEY_RE.test(raw)) throw new HttpError(401, 'cle_api_invalide');
  if (!allow(`apikey-ip:${c.ip}`, 600, 60_000)) throw new HttpError(429, 'trop_de_requetes');
  const k = db.prepare('SELECT id, name, scope, expires_at, revoked_at, last_used FROM api_keys WHERE hash = ?').get(sha256(raw)) as
    { id: number; name: string; scope: Scope; expires_at: number; revoked_at: number | null; last_used: number | null } | undefined;
  const now = Date.now();
  if (!k || k.revoked_at || k.expires_at < now) {
    if (allow(`apikey-fail-audit:${c.ip}`, 5, 60_000)) audit({ login: k ? `api:${k.name}` : 'api:?', ip: c.ip, category: 'auth', action: `Clé API refusée (${!k ? 'inconnue' : k.revoked_at ? 'révoquée' : 'expirée'})`, result: 'failed' });
    throw new HttpError(401, 'cle_api_invalide');
  }
  if (!allow(`apikey:${k.id}`, 300, 60_000)) throw new HttpError(429, 'trop_de_requetes');
  const r = compiled.find(x => x.method === c.method && x.re.test(c.path));
  if (!r) throw new HttpError(403, 'route_non_ouverte_aux_cles');
  if (r.scope === 'write' && k.scope !== 'write') throw new HttpError(403, 'cle_en_lecture_seule');
  if (!k.last_used || now - k.last_used > 60_000) db.prepare('UPDATE api_keys SET last_used = ?, last_ip = ? WHERE id = ?').run(now, c.ip, k.id);
  // Identifiant négatif : jamais confondu avec un compte ; rôle « user » : aucune route d'administration.
  return { sid: `api:${k.id}`, csrf: '', api: true, user: { id: -k.id, login: `api:${k.name}`, name: `Clé API « ${k.name} »`, role: 'user' } };
}

const view = (r: Record<string, unknown>) => ({
  id: r.id, name: r.name, prefix: r.prefix, scope: r.scope, createdBy: r.created_by, createdAt: r.created_at, expiresAt: r.expires_at,
  lastUsed: r.last_used, lastIp: r.last_ip, revokedAt: r.revoked_at, revokedBy: r.revoked_by,
  state: r.revoked_at ? 'revoked' : (r.expires_at as number) < Date.now() ? 'expired' : 'active',
});

export function openApi(origin: string) {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const r of API_ROUTES) {
    const p = r.path.replace(/:([a-z]+)/g, '{$1}');
    const params = [...r.path.matchAll(/:([a-z]+)/g)].map(m => ({ name: m[1], in: 'path', required: true, schema: { type: 'string', pattern: '^[A-Za-z0-9._-]{1,128}$' } }))
      .concat((r.query ?? []).map(q => ({ name: q, in: 'query', required: false, schema: { type: 'string', pattern: '.*' } })));
    (paths[p] ??= {})[r.method.toLowerCase()] = {
      summary: r.summary, tags: [r.tag], ...(params.length ? { parameters: params } : {}),
      ...(r.method === 'POST' ? { requestBody: { required: true, content: { 'application/json': { schema: { type: 'object' } } } } } : {}),
      'x-sygnx-scope': r.scope,
      responses: {
        200: { description: 'Succès (JSON)', content: { 'application/json': { schema: { type: 'object' } } } },
        401: { description: 'Clé absente, inconnue, révoquée ou expirée' }, 403: { description: 'Route non ouverte aux clés, ou clé en lecture seule' }, 429: { description: 'Trop de requêtes (300/min par clé)' },
      },
    };
  }
  return {
    openapi: '3.1.0',
    info: { title: 'API Sygnx', version: VERSION, description: 'Accès programmatique à Sygnx. Authentification : en-tête « Authorization: Bearer sgx_… » (Paramètres › Clés API). Les clés n\'ont jamais de droits d\'administration.' },
    servers: [{ url: origin }],
    components: { securitySchemes: { cle: { type: 'http', scheme: 'bearer', bearerFormat: 'sgx_…' } } },
    security: [{ cle: [] }],
    paths,
  };
}

export function registerApiKeyRoutes() {
  route('GET', '/api/apikeys', c => {
    requireUser(c, 'admin');
    return { keys: (db.prepare('SELECT * FROM api_keys ORDER BY revoked_at IS NOT NULL, created_at DESC').all() as Record<string, unknown>[]).map(view), routes: API_ROUTES };
  });

  route('POST', '/api/apikeys', async c => {
    const s = requireUser(c, 'admin');
    const b = await readJson(c) as Record<string, unknown>;
    const name = typeof b.name === 'string' ? b.name.trim() : '';
    if (!NAME_RE.test(name)) throw new HttpError(400, 'nom_invalide');
    const scope = b.scope === 'write' ? 'write' : b.scope === 'read' ? 'read' : null;
    if (!scope) throw new HttpError(400, 'portee_invalide');
    const days = Number(b.days);
    if (!Number.isInteger(days) || days < 1 || days > 365) throw new HttpError(400, 'duree_invalide');
    // Vérifications d'abord : un refus prévisible ne consomme pas le code de l'administrateur.
    const active = (db.prepare('SELECT COUNT(*) n FROM api_keys WHERE revoked_at IS NULL AND expires_at > ?').get(Date.now()) as { n: number }).n;
    if (active >= MAX_KEYS) throw new HttpError(409, 'trop_de_cles');
    if (db.prepare('SELECT 1 FROM api_keys WHERE name = ? AND revoked_at IS NULL AND expires_at > ?').get(name, Date.now())) throw new HttpError(409, 'nom_utilise');
    confirmOtp(c, s, b.otp, `création de la clé API « ${name} »`);
    const raw = `sgx_${token(36)}`;
    const now = Date.now();
    const r = db.prepare('INSERT INTO api_keys (name, prefix, hash, scope, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(name, raw.slice(0, 12), sha256(raw), scope, s.user.login, now, now + days * 86_400_000);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Clé API créée : « ${name} » (${scope === 'write' ? 'lecture et incidents' : 'lecture seule'}, ${days} j)`, result: 'success' });
    return { key: raw, ...view(db.prepare('SELECT * FROM api_keys WHERE id = ?').get(r.lastInsertRowid) as Record<string, unknown>) };
  });

  route('POST', '/api/apikeys/:id/revoke', c => {
    const s = requireUser(c, 'admin');
    const id = Number(c.params.id);
    const k = Number.isInteger(id) ? db.prepare('SELECT name, revoked_at FROM api_keys WHERE id = ?').get(id) as { name: string; revoked_at: number | null } | undefined : undefined;
    if (!k) throw new HttpError(404, 'cle_inconnue');
    if (k.revoked_at) return { ok: true };
    db.prepare('UPDATE api_keys SET revoked_at = ?, revoked_by = ? WHERE id = ?').run(Date.now(), s.user.login, id);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Clé API révoquée : « ${k.name} »`, result: 'success' });
    return { ok: true };
  });

  route('GET', '/api/openapi.json', c => { requireUser(c); return openApi(c.origin); });
}
