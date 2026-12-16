// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Petit routeur HTTP sans dépendance : lecture bornée du corps JSON, réponses, cookies, fichiers statiques.
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createReadStream, statSync } from 'node:fs';
import { extname, join, normalize, sep } from 'node:path';
import { config } from './config.ts';

export class HttpError extends Error {
  status: number; code: string;
  constructor(status: number, code: string, message?: string) { super(message ?? code); this.status = status; this.code = code; }
}

export interface Ctx {
  req: IncomingMessage; res: ServerResponse;
  method: string; path: string; query: URLSearchParams; params: Record<string, string>;
  ip: string; https: boolean; origin: string;
}
type Handler = (c: Ctx) => Promise<unknown> | unknown;
interface Route { method: string; re: RegExp; keys: string[]; h: Handler }
const routes: Route[] = [];

/** Déclare une route : `/api/agents/:id` → params.id. La valeur retournée est envoyée en JSON. */
export function route(method: string, pattern: string, h: Handler) {
  const keys: string[] = [];
  const re = new RegExp('^' + pattern.replace(/:([a-z]+)/gi, (_, k: string) => { keys.push(k); return '([A-Za-z0-9._-]{1,128})'; }) + '$');
  routes.push({ method, re, keys, h });
}

export function match(method: string, path: string): { h: Handler; params: Record<string, string> } | null {
  for (const r of routes) {
    if (r.method !== method) continue;
    const m = r.re.exec(path); if (!m) continue;
    return { h: r.h, params: Object.fromEntries(r.keys.map((k, i) => [k, m[i + 1]])) };
  }
  return null;
}

export function clientIp(req: IncomingMessage): string {
  if (config.trustProxy) { const f = req.headers['x-forwarded-for']; if (typeof f === 'string' && f) return f.split(',')[0].trim().slice(0, 64); }
  return (req.socket.remoteAddress ?? '').replace(/^::ffff:/, '');
}
export function isHttps(req: IncomingMessage): boolean {
  if ((req.socket as { encrypted?: boolean }).encrypted) return true;
  return config.trustProxy && req.headers['x-forwarded-proto'] === 'https';
}

/** Lit le corps JSON, avec une taille maximale (pas de déni de service par un corps géant). */
export async function readJson(c: Ctx, max = 64 * 1024): Promise<Record<string, unknown>> {
  const type = c.req.headers['content-type'] ?? '';
  if (!/^application\/json\b/i.test(type)) throw new HttpError(415, 'json_requis');
  const len = Number(c.req.headers['content-length'] ?? 0);
  if (len > max) throw new HttpError(413, 'trop_volumineux');
  const chunks: Buffer[] = []; let size = 0;
  for await (const chunk of c.req) {
    size += (chunk as Buffer).length;
    if (size > max) throw new HttpError(413, 'trop_volumineux');
    chunks.push(chunk as Buffer);
  }
  try {
    const v: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new Error();
    return v as Record<string, unknown>;
  } catch { throw new HttpError(400, 'json_invalide'); }
}

export function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': typeof body === 'string' ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8',
    'Cache-Control': 'no-store', ...headers,
  });
  res.end(text);
}

export function parseCookies(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('='); if (i < 1) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

// ---------------------------------------------------------------- Validation des entrées
export const str = (v: unknown, name: string, min = 1, max = 200): string => {
  if (typeof v !== 'string') throw new HttpError(400, 'champ_invalide', name);
  const s = v.trim(); if (s.length < min || s.length > max) throw new HttpError(400, 'champ_invalide', name);
  return s;
};
export const optStr = (v: unknown, name: string, max = 200): string | undefined => (v === undefined || v === null || v === '' ? undefined : str(v, name, 0, max));
export const num = (v: unknown, name: string, min: number, max: number): number => {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max) throw new HttpError(400, 'champ_invalide', name);
  return v;
};

// ---------------------------------------------------------------- Fichiers statiques (console compilée)
const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.json': 'application/json', '.txt': 'text/plain; charset=utf-8',
  '.webmanifest': 'application/manifest+json', '.sh': 'text/x-shellscript; charset=utf-8', '.ps1': 'text/plain; charset=utf-8',
};

/** Sert un fichier de `root` sans jamais sortir du dossier (protection contre ../). Retourne false si absent. */
export function serveFile(c: Ctx, root: string, rel: string, headers: Record<string, string>): boolean {
  let p: string;
  try { p = normalize(join(root, decodeURIComponent(rel))); } catch { return false; }
  if (p !== root && !p.startsWith(root + sep)) return false;
  let st; try { st = statSync(p); } catch { return false; }
  if (!st.isFile()) return false;
  const ext = extname(p).toLowerCase();
  const immutable = rel.startsWith('/assets/');
  c.res.writeHead(200, {
    ...headers, 'Content-Type': MIME[ext] ?? 'application/octet-stream', 'Content-Length': String(st.size),
    'Cache-Control': ext === '.html' ? 'no-store' : immutable ? 'public, max-age=31536000, immutable' : 'public, max-age=3600',
  });
  if (c.method === 'HEAD') { c.res.end(); return true; }
  createReadStream(p).pipe(c.res);
  return true;
}
