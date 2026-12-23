// Base de données SQLite intégrée à Node (aucune dépendance). Un seul fichier : server-data/sygnx.db.
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { config } from './config.ts';

mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
const file = join(config.dataDir, 'sygnx.db');
export const db = new DatabaseSync(file);
try { chmodSync(file, 0o600); } catch { /* Windows : droits NTFS hérités du dossier */ }

db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  login TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
  pass TEXT NOT NULL,
  totp TEXT,
  totp_last INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_login INTEGER,
  disabled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,            -- SHA-256 du jeton du cookie (le jeton lui-même n'est jamais stocké)
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  ip TEXT, ua TEXT
);

CREATE TABLE IF NOT EXISTS invites (
  hash TEXT PRIMARY KEY, login TEXT, name TEXT, role TEXT NOT NULL, expires INTEGER NOT NULL, secret TEXT
);

CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY,
  ts TEXT NOT NULL, login TEXT NOT NULL, ip TEXT, category TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT, changes TEXT, command TEXT, result TEXT NOT NULL, route TEXT, client TEXT,
  prev TEXT NOT NULL, hash TEXT NOT NULL
);
-- Journal en ajout seul : toute modification ou suppression est refusée par la base elle-même.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'journal en ajout seul'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'journal en ajout seul'); END;

CREATE TABLE IF NOT EXISTS enroll_tokens (
  id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, label TEXT NOT NULL, created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, max_uses INTEGER NOT NULL, uses INTEGER NOT NULL DEFAULT 0,
  site TEXT NOT NULL DEFAULT '', revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, token_id TEXT,
  hostname TEXT NOT NULL, display_name TEXT, platform TEXT NOT NULL, os_id TEXT, os_name TEXT, os_version TEXT, kernel TEXT, arch TEXT,
  kind TEXT NOT NULL DEFAULT 'server', ip TEXT, cores INTEGER, ram_mb INTEGER, gpu TEXT,
  site TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]',
  agent_version TEXT, enrolled_at INTEGER NOT NULL, last_seen INTEGER, uptime_sec INTEGER,
  cpu REAL, ram REAL, disk REAL, net_in REAL, net_out REAL, temp REAL,
  ports TEXT NOT NULL DEFAULT '[]', updates TEXT NOT NULL DEFAULT '{}', packages INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS metrics (
  agent_id TEXT NOT NULL, ts INTEGER NOT NULL, cpu REAL, ram REAL, disk REAL, net_in REAL, net_out REAL, temp REAL,
  PRIMARY KEY (agent_id, ts)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, agent_id TEXT, host TEXT NOT NULL, ts INTEGER NOT NULL, source TEXT NOT NULL,
  level TEXT NOT NULL, msg TEXT NOT NULL, fields TEXT NOT NULL DEFAULT '{}',
  rule TEXT NOT NULL DEFAULT '', rlevel INTEGER NOT NULL DEFAULT 0, mitre TEXT
);
CREATE INDEX IF NOT EXISTS events_rlevel ON events (rlevel, ts);

CREATE TABLE IF NOT EXISTS score_days (day TEXT PRIMARY KEY, score INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);

CREATE TABLE IF NOT EXISTS checks (
  agent_id TEXT NOT NULL, check_id TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL,
  PRIMARY KEY (agent_id, check_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, action TEXT NOT NULL, dry_run INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  started_at INTEGER, finished_at INTEGER, exit_code INTEGER, output TEXT
);
CREATE INDEX IF NOT EXISTS jobs_agent ON jobs (agent_id, status);
`);

export const getSetting = (k: string): string | undefined => (db.prepare('SELECT v FROM settings WHERE k = ?').get(k) as { v: string } | undefined)?.v;
export const setSetting = (k: string, v: string) => { db.prepare('INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(k, v); };

/** Exécute une fonction dans une transaction (tout ou rien). */
export function tx<T>(fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}

// Évolutions de schéma sur une base existante (SQLite n'a pas « ADD COLUMN IF NOT EXISTS »).
for (const sql of ['ALTER TABLE agents ADD COLUMN ad TEXT', 'ALTER TABLE agents ADD COLUMN ad_at INTEGER',
  'ALTER TABLE users ADD COLUMN email TEXT', 'ALTER TABLE users ADD COLUMN title TEXT', 'ALTER TABLE users ADD COLUMN created_by TEXT',
  'ALTER TABLE users ADD COLUMN disabled_at INTEGER', 'ALTER TABLE users ADD COLUMN disabled_by TEXT',
  'ALTER TABLE invites ADD COLUMN created_by TEXT', 'ALTER TABLE invites ADD COLUMN profile TEXT',
  'ALTER TABLE users ADD COLUMN profile TEXT', 'ALTER TABLE users ADD COLUMN avatar TEXT', 'ALTER TABLE invites ADD COLUMN created_at INTEGER', 'ALTER TABLE invites ADD COLUMN reset INTEGER NOT NULL DEFAULT 0']) {
  try { db.exec(sql); } catch { /* colonne déjà présente */ }
}
