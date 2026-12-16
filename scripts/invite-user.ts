// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Crée une invitation (code d'activation à usage unique, valable 72 h) directement dans la base du serveur.
// Utile pour créer un compte sans passer par la console (premier accès, compte de secours, compte de test).
//   npm run user:invite -- <identifiant> "<Nom affiché>" [admin|user]
// La personne ouvre la console, choisit « Activer mon compte », saisit le code, enregistre le secret TOTP
// dans son application d'authentification puis choisit son mot de passe. Le code n'est jamais stocké en clair.
import { db } from '../server/db.ts';
import { sha256, token } from '../server/security.ts';
import { audit } from '../server/audit.ts';

const [login, name, role = 'admin'] = process.argv.slice(2);
if (!login || !/^[A-Za-z0-9._@-]{2,64}$/.test(login) || !name || name.length < 2 || !['admin', 'user'].includes(role)) {
  console.error('Usage : npm run user:invite -- <identifiant> "<Nom affiché>" [admin|user]');
  process.exit(1);
}
if (db.prepare('SELECT 1 FROM users WHERE login = ?').get(login)) { console.error(`Le compte « ${login} » existe déjà.`); process.exit(1); }
const code = token(9).replace(/[-_]/g, 'x').slice(0, 12).toUpperCase();
db.prepare('INSERT OR REPLACE INTO invites (hash, login, name, role, expires, secret) VALUES (?, ?, ?, ?, ?, NULL)').run(sha256(code), login, name, role, Date.now() + 72 * 3_600_000);
audit({ login: 'serveur (ligne de commande)', category: 'access', action: `Invitation créée pour ${login} (${role})`, target: login, result: 'success' });
console.log(`\nInvitation créée pour ${login} (${name}, ${role === 'admin' ? 'administrateur' : 'utilisateur'}), valable 72 h.`);
console.log(`Code d'activation : ${code.slice(0, 4)}-${code.slice(4, 8)}-${code.slice(8)}`);
console.log('Ouvrez la console › « Activer mon compte » et saisissez ce code.\n');
