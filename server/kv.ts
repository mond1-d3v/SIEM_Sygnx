// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Petits documents d'organisation partagés par toute l'équipe (registre des sauvegardes, attestations de conformité…).
// Clés en liste blanche, taille bornée, écriture réservée aux administrateurs et tracée dans le journal.
import { db } from './db.ts';
import { HttpError, readJson, route } from './http.ts';
import { audit } from './audit.ts';
import { requireUser } from './auth.ts';

db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL)');

const KEYS: Record<string, string> = {
  'backup.jobs': 'Registre des sauvegardes',
  'backup.services': 'Services critiques (objectifs de redémarrage)',
  'backup.tests': 'Tests de restauration',
  'compliance.attestations': 'Attestations de conformité',
  'pentest.campaigns': 'Registre des tests d\'intrusion',
  'compliance.frameworks': 'Référentiels de conformité suivis',
  'org.profile': 'Identité de l\'organisation (en-tête des documents)',
};
const MAX = 256 * 1024;

export function registerKvRoutes() {
  route('GET', '/api/kv/:key', c => {
    requireUser(c);
    if (!(c.params.key in KEYS)) throw new HttpError(404, 'introuvable');
    const r = db.prepare('SELECT v, updated_at, updated_by FROM kv WHERE k = ?').get(c.params.key) as { v: string; updated_at: number; updated_by: string } | undefined;
    return r ? { value: JSON.parse(r.v) as unknown, updatedAt: r.updated_at, updatedBy: r.updated_by } : { value: null };
  });

  route('POST', '/api/kv/:key', async c => {
    const s = requireUser(c, 'admin');
    const k = c.params.key;
    if (!(k in KEYS)) throw new HttpError(404, 'introuvable');
    const b = await readJson(c, MAX + 1024);
    const v = JSON.stringify(b.value ?? null);
    if (v.length > MAX) throw new HttpError(413, 'trop_volumineux');
    db.prepare('INSERT INTO kv (k, v, updated_at, updated_by) VALUES (?, ?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at, updated_by = excluded.updated_by')
      .run(k, v, Date.now(), s.user.login);
    audit({ login: s.user.login, ip: c.ip, category: 'config', action: `Mise à jour : ${KEYS[k]}`, target: k, result: 'success' });
    return { ok: true };
  });
}
