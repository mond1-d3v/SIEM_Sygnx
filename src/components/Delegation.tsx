// Paramètres › Utilisateurs & rôles › Rôles et droits : les 6 rôles de Sygnx, appliqués par le serveur sur chaque
// appel d'API. Un administrateur peut prévisualiser la console avec les droits d'un rôle (« voir en tant que »).
import { Check, Eye, ShieldCheck } from 'lucide-react';
import { Card, Help } from './ui';
import { record } from '../activity/journal';
import { CAPS, ROLES, ROLE_IDS, ownRole, setPreview, type RoleId } from '../data/access';
import { ROLE_AVATAR } from '../../server/roles.ts';

export function Delegation() {
  const admin = ownRole() === 'admin';
  const preview = (id: RoleId) => {
    setPreview(id);
    record({ category: 'access', action: `Aperçu de la console en tant que « ${ROLES[id].label} »`, result: 'info' });
    location.hash = 'overview';
  };
  return (
    <Card className="set-group">
      <div className="gh"><b>Rôles et droits<Help label="Rôles et droits" text="Chaque compte a un rôle, choisi à l'invitation et modifiable dans Traçabilité › Comptes. Les droits sont vérifiés par le serveur sur chaque appel : masquer un bouton ne suffit pas à contourner un rôle." /></b>
        <div>6 rôles appliqués par le serveur · un changement de rôle ferme les sessions du compte</div></div>
      <div className="roles-grid">{ROLE_IDS.map(id => (
        <div key={id} className="role-tile">
          <img src={`/avatars/${ROLE_AVATAR[id]}.webp`} alt="" width="44" height="44" loading="lazy" />
          <div><b>{ROLES[id].label}</b><p>{ROLES[id].desc}</p>
            {admin && id !== 'admin' && <button className="link" onClick={() => preview(id)}><Eye size={13} />Voir en tant que</button>}
            {id === 'admin' && <span className="faint" style={{ fontSize: 12, display: 'inline-flex', gap: 4, alignItems: 'center' }}><ShieldCheck size={13} />Au moins un administrateur actif</span>}
          </div>
        </div>))}
      </div>
      <div className="table-wrap"><table className="matrix">
        <thead><tr><th>Ce que le rôle permet</th>{ROLE_IDS.map(id => <th key={id}>{ROLES[id].label}</th>)}</tr></thead>
        <tbody>{CAPS.map(c => (
          <tr key={c.id}><td><b>{c.label}</b><div className="faint" style={{ fontSize: 12 }}>{c.desc}</div></td>
            {ROLE_IDS.map(id => <td key={id}>{c.roles.includes(id) ? <Check size={16} color="var(--good)" strokeWidth={2.6} aria-label="oui" /> : <span className="faint" aria-label="non">—</span>}</td>)}</tr>))}
        </tbody>
      </table></div>
    </Card>
  );
}
