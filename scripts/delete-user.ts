// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Supprime définitivement un compte (et ses sessions). Le journal d'activité, en ajout seul, garde la trace de ses actions.
//   npm run user:delete -- <identifiant>
import { db } from '../server/db.ts';
import { audit } from '../server/audit.ts';

const [login] = process.argv.slice(2);
if (!login) { console.error('Usage : npm run user:delete -- <identifiant>'); process.exit(1); }
const n = (db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0 AND login <> ?").get(login) as { n: number }).n;
const u = db.prepare('SELECT id, role FROM users WHERE login = ?').get(login) as { id: number; role: string } | undefined;
if (!u) { db.prepare('DELETE FROM invites WHERE login = ?').run(login); console.log(`Aucun compte « ${login} » (invitations éventuelles supprimées).`); process.exit(0); }
if (u.role === 'admin' && n === 0) { console.error('Refusé : c\'est le dernier administrateur actif.'); process.exit(1); }
db.prepare('DELETE FROM sessions WHERE user_id = ?').run(u.id);
db.prepare('DELETE FROM users WHERE id = ?').run(u.id);
db.prepare('DELETE FROM invites WHERE login = ?').run(login);
audit({ login: 'serveur (ligne de commande)', category: 'access', action: `Compte supprimé : ${login}`, target: login, result: 'success' });
console.log(`Compte « ${login} » supprimé.`);
