// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Journal d'activité côté serveur : en ajout seul (déclencheurs SQLite) et chaîné par SHA-256.
// Le compte, l'adresse IP et l'horodatage sont posés par le serveur : le navigateur ne peut pas les falsifier.
import { db } from './db.ts';
import { sha256 } from './security.ts';

export interface AuditInput {
  login: string; ip?: string; category: string; action: string; target?: string;
  changes?: string[]; command?: string; result: 'success' | 'failed' | 'info';
  route?: string; client?: string;
}
export interface AuditRow extends AuditInput { seq: number; ts: string; prev: string; hash: string }

const GENESIS = '0'.repeat(64);
const canonical = (e: Omit<AuditRow, 'hash'>) => JSON.stringify([e.seq, e.ts, e.login, e.ip ?? '', e.category, e.action, e.target ?? '', e.changes ?? [], e.command ?? '', e.result, e.route ?? '', e.client ?? '', e.prev]);

const insert = db.prepare(`INSERT INTO audit (seq, ts, login, ip, category, action, target, changes, command, result, route, client, prev, hash)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
const last = db.prepare('SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1');

const CTRL = new RegExp(`[${String.fromCharCode(0)}-${String.fromCharCode(31)}${String.fromCharCode(127)}]`, 'g');
const cut = (s: string | undefined, n: number) => (s === undefined ? undefined : s.replace(CTRL, ' ').slice(0, n));

export function audit(input: AuditInput): AuditRow {
  const l = last.get() as { seq: number; hash: string } | undefined;
  const base: Omit<AuditRow, 'hash'> = {
    seq: (l?.seq ?? 0) + 1, ts: new Date().toISOString(), prev: l?.hash ?? GENESIS,
    login: cut(input.login, 64)!, ip: cut(input.ip, 64), category: cut(input.category, 32)!, action: cut(input.action, 300)!,
    target: cut(input.target, 200), command: cut(input.command, 2000), result: input.result,
    route: cut(input.route, 100), client: cut(input.client, 100),
    changes: input.changes?.slice(0, 50).map(c => cut(c, 600)!),
  };
  const row: AuditRow = { ...base, hash: sha256(canonical(base)) };
  insert.run(row.seq, row.ts, row.login, row.ip ?? null, row.category, row.action, row.target ?? null,
    row.changes ? JSON.stringify(row.changes) : null, row.command ?? null, row.result, row.route ?? null, row.client ?? null, row.prev, row.hash);
  return row;
}

type Raw = Omit<AuditRow, 'changes' | 'ip' | 'target' | 'command' | 'route' | 'client'> & { changes: string | null; ip: string | null; target: string | null; command: string | null; route: string | null; client: string | null };
const fromRaw = (r: Raw): AuditRow => ({
  ...r, ip: r.ip ?? undefined, target: r.target ?? undefined, command: r.command ?? undefined, route: r.route ?? undefined, client: r.client ?? undefined,
  changes: r.changes ? JSON.parse(r.changes) as AuditRow['changes'] : undefined,
});

export function listAudit(opts: { login?: string; limit?: number; before?: number }): AuditRow[] {
  const limit = Math.min(Math.max(opts.limit ?? 500, 1), 2000);
  const rows = opts.login
    ? db.prepare('SELECT * FROM audit WHERE login = ? AND seq < ? ORDER BY seq DESC LIMIT ?').all(opts.login, opts.before ?? Number.MAX_SAFE_INTEGER, limit)
    : db.prepare('SELECT * FROM audit WHERE seq < ? ORDER BY seq DESC LIMIT ?').all(opts.before ?? Number.MAX_SAFE_INTEGER, limit);
  return (rows as unknown as Raw[]).map(fromRaw);
}

/** Recalcule toute la chaîne. Retourne le numéro de la première entrée incohérente, ou null si tout est intact. */
export function verifyAudit(): { ok: boolean; count: number; brokenAt: number | null } {
  let prev = GENESIS, count = 0;
  for (const r of db.prepare('SELECT * FROM audit ORDER BY seq').iterate() as Iterable<Raw>) {
    const e = fromRaw(r); count++;
    const { hash, ...rest } = e;
    if (e.prev !== prev || sha256(canonical(rest)) !== hash || e.seq !== count) return { ok: false, count, brokenAt: e.seq };
    prev = hash;
  }
  return { ok: true, count, brokenAt: null };
}
