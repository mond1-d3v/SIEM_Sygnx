// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Configuration du serveur Sygnx, lue dans les variables d'environnement (voir README › Déploiement).
import { resolve } from 'node:path';
import { readFileSync } from 'node:fs';

const env = process.env;
const int = (v: string | undefined, def: number, min: number, max: number) => {
  const n = Number(v); return Number.isInteger(n) && n >= min && n <= max ? n : def;
};

export const config = {
  /** Adresse d'écoute. Par défaut : uniquement la machine locale (placer un proxy HTTPS devant). */
  host: env.SYGNX_HOST ?? '127.0.0.1',
  port: int(env.SYGNX_PORT, 8787, 1, 65535),
  /** URL publique de la console, utilisée dans les commandes d'installation des agents (ex : https://sygnx.mondomaine.fr). */
  publicUrl: (env.SYGNX_PUBLIC_URL ?? '').replace(/\/+$/, ''),
  /** Dossier des données (base SQLite). À sauvegarder. */
  dataDir: resolve(env.SYGNX_DATA ?? 'server-data'),
  /** Fichiers de la console (résultat de `npm run build`). */
  distDir: resolve(env.SYGNX_DIST ?? 'dist'),
  /** Scripts des agents servis aux machines. */
  agentDir: resolve(env.SYGNX_AGENT_DIR ?? 'agent'),
  /** Certificat TLS (optionnel) : si fournis, le serveur parle HTTPS directement. */
  tlsCert: env.SYGNX_TLS_CERT, tlsKey: env.SYGNX_TLS_KEY,
  /** Faire confiance à X-Forwarded-For / X-Forwarded-Proto (uniquement derrière votre propre proxy). */
  trustProxy: env.SYGNX_TRUST_PROXY === '1',
  /** Intervalle de remontée des agents, en secondes. */
  agentInterval: int(env.SYGNX_AGENT_INTERVAL, 30, 10, 3600),
  /** Rétention : métriques (jours), événements (jours). */
  metricsDays: int(env.SYGNX_METRICS_DAYS, 7, 1, 90),
  eventsDays: int(env.SYGNX_EVENTS_DAYS, 90, 7, 3650),
  /** Durée de session : inactivité (min) et durée maximale (h). */
  idleMinutes: int(env.SYGNX_IDLE_MIN, 30, 5, 240),
  maxSessionHours: int(env.SYGNX_MAX_SESSION_H, 12, 1, 24),
  /** Autoriser les agents en HTTP clair (tests locaux uniquement). */
  allowHttpAgents: env.SYGNX_ALLOW_HTTP_AGENTS === '1',
  /** Premier administrateur fourni par le fichier .env (Docker) : valable uniquement tant qu'aucun compte n'existe. */
  // Mot de passe vide (recommandé) : Sygnx en génère un aléatoire au premier démarrage et l'affiche une seule fois dans le terminal.
  admin: env.SYGNX_ADMIN_LOGIN?.trim()
    ? { login: env.SYGNX_ADMIN_LOGIN.trim(), password: env.SYGNX_ADMIN_PASSWORD ?? '', name: (env.SYGNX_ADMIN_NAME ?? '').trim() || 'Administrateur' } : null,
};

/**
 * Version du produit (source unique : package.json). Numérotation Sygnx :
 *  - vX.Y.Z → Z = mise à jour mineure (corrections, petites améliorations),
 *  - Y = mise à jour majeure (nouvelles fonctionnalités), X = refonte complète.
 */
export const VERSION: string = (JSON.parse(readFileSync(resolve(import.meta.dirname, '..', 'package.json'), 'utf8')) as { version: string }).version;
