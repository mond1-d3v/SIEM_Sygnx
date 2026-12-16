// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Paramètres › Utilisateurs & rôles › Rôles délégués (option super administrateur).
import { currentUser } from '../data/remote';
import { Fragment, useState } from 'react';
import { Crown, Eye, Plus, Trash2, ShieldCheck, Lock } from 'lucide-react';
import { Card, Toggle, Modal, IconTile, Help } from './ui';
import { UserAvatar } from './Avatar';
import { toast } from './toast';
import { record, diff } from '../activity/journal';
import { users } from '../data/mock';
import { accessStore, useAccess, PERMS, setPreview, currentLogin, type Role } from '../data/access';

const COLORS = ['var(--accent)', 'var(--s3)', 'var(--s5)', 'var(--s7)', 'var(--warn)', 'var(--good)'];
const permLabel = (id: string) => PERMS.find(p => p.id === id)?.label ?? id;

export function Delegation() {
  const s = useAccess();
  const [newRole, setNewRole] = useState(false);
  const [confirmOff, setConfirmOff] = useState(false);
  const roleName = (id: string) => s.roles.find(r => r.id === id)?.name ?? id;

  const toggle = (on: boolean) => {
    if (!on) { setConfirmOff(true); return; }
    // Celui qui active l'option en devient le super administrateur (sinon il perdrait l'accès à ces réglages).
    const me = currentLogin();
    accessStore.set(x => ({ ...x, enabled: true, assign: { ...x.assign, [me]: x.assign[me] ?? 'super' } }));
    record({ category: 'access', action: 'Activation des rôles délégués (mode super administrateur)', changes: ['Rôles délégués : désactivé → activé'], command: 'sygnx access enable --mode delegated' });
    toast('Rôles délégués activés : chaque administrateur ne voit plus que son périmètre', 'good');
  };
  const setPerm = (role: Role, perm: string, on: boolean) => {
    if (role.fixed) return;
    const perms = on ? [...role.perms, perm] : role.perms.filter(p => p !== perm);
    accessStore.set(x => ({ ...x, roles: x.roles.map(r => (r.id === role.id ? { ...r, perms } : r)) }));
    record({ category: 'access', action: `Modification des droits du rôle « ${role.name} »`, target: role.name, changes: [`${permLabel(perm)} : ${on ? 'refusé → accordé' : 'accordé → refusé'}`], command: `sygnx access role update ${role.id} --${on ? 'grant' : 'revoke'} ${perm}` });
  };
  const assign = (login: string, roleId: string) => {
    const before = s.assign[login] ?? 'user';
    if (before === 'super' && roleId !== 'super' && !Object.entries(s.assign).some(([l, r]) => l !== login && r === 'super')) {
      toast('Il doit rester au moins un super administrateur', 'crit'); return;
    }
    accessStore.set(x => ({ ...x, assign: { ...x.assign, [login]: roleId } }));
    record({ category: 'access', action: `Attribution du rôle « ${roleName(roleId)} »`, target: login, changes: diff({ role: roleName(before) }, { role: roleName(roleId) }, { role: 'Rôle' }), command: `sygnx access assign ${login} --role ${roleId}` });
    toast(`${login} : ${roleName(roleId)}`, 'info');
  };
  const removeRole = (r: Role) => {
    accessStore.set(x => ({ ...x, roles: x.roles.filter(y => y.id !== r.id), assign: Object.fromEntries(Object.entries(x.assign).map(([l, id]) => [l, id === r.id ? 'user' : id])) }));
    record({ category: 'access', action: `Suppression du rôle « ${r.name} »`, target: r.name, result: 'info', command: `sygnx access role delete ${r.id}` });
    toast(`Rôle « ${r.name} » supprimé ; ses membres passent en Utilisateur`, 'info');
  };

  return (
    <>
      <Card className="set-group">
        <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div>
            <div className="lb row" style={{ gap: 8 }}><Crown size={16} color="var(--warn)" />Rôles délégués (super administrateur)<Help label="Rôles délégués" text="Activez cette option pour confier l'administration par domaine : un admin RH gère les arrivées et départs, un admin sécurité les alertes et correctifs… Chacun ne voit que les pages de son périmètre. Le super administrateur garde tous les droits et gère les rôles." /></div>
            <div className="ds">Désactivé : tous les administrateurs ont les mêmes droits. Activé : des rôles d'administration par domaine, avec des permissions précises.</div>
          </div>
          <div className="ctl"><Toggle on={s.enabled} onChange={toggle} /></div>
        </div>
      </Card>

      {s.enabled && <>
        <Card className="set-group">
          <div className="gh row"><div><b>Rôles et permissions</b><div>Cochez ce que chaque rôle peut faire. Le super administrateur est verrouillé.</div></div>
            <button className="btn sm" style={{ marginLeft: 'auto' }} onClick={() => setNewRole(true)}><Plus size={14} />Nouveau rôle</button></div>
          <div className="table-wrap"><table className="matrix perm-matrix">
            <thead><tr><th>Permission</th>{s.roles.map(r => (
              <th key={r.id}><div className="role-head"><span className="role-dot" style={{ background: r.color }} />{r.name}
                <div className="row" style={{ gap: 2, justifyContent: 'center' }}>
                  <button className="icon-btn xs" title={`Voir la console comme « ${r.name} »`} aria-label={`Aperçu en tant que ${r.name}`} onClick={() => { setPreview(r.id); record({ category: 'access', action: `Aperçu de la console en tant que « ${r.name} »`, result: 'info' }); location.hash = 'overview'; }}><Eye size={13} /></button>
                  {!r.fixed && !['sec', 'hr', 'infra', 'auditor', 'user'].includes(r.id) && <button className="icon-btn xs" aria-label={`Supprimer ${r.name}`} onClick={() => removeRole(r)}><Trash2 size={13} /></button>}
                </div></div></th>))}</tr></thead>
            <tbody>{PERMS.map((p, i) => (<Fragment key={p.id}>
              {(i === 0 || PERMS[i - 1].group !== p.group) && <tr key={'g' + p.group} className="perm-group"><td colSpan={s.roles.length + 1}>{p.group}</td></tr>}
              <tr><td><div style={{ fontWeight: 550 }}>{p.label}</div><div className="faint" style={{ fontSize: 11.5 }}>{p.desc}</div></td>
                {s.roles.map(r => { const on = r.perms.includes(p.id) || p.id === 'audit.self'; const locked = r.fixed || p.id === 'audit.self' || p.id === 'access.manage';
                  return <td key={r.id}>{locked ? (on ? <Lock size={13} className="faint" aria-label="Accordé (verrouillé)" /> : <span className="faint">—</span>)
                    : <input type="checkbox" checked={on} aria-label={`${p.label} — ${r.name}`} onChange={e => setPerm(r, p.id, e.target.checked)} />}</td>; })}
              </tr></Fragment>))}</tbody>
          </table></div>
        </Card>

        <Card className="set-group">
          <div className="gh"><b>Attribution des rôles</b><div>Chaque changement est tracé dans le journal (catégorie « Droits & rôles »)</div></div>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Compte</th><th>Rôle délégué</th><th>Ce qu'il peut faire</th></tr></thead>
            <tbody>{users.map(u => { const rid = s.assign[u.login] ?? 'user'; const r = s.roles.find(x => x.id === rid); return (
              <tr key={u.login}>
                <td><div className="row"><UserAvatar login={u.login} name={u.name} size={28} me={u.login === currentUser().login} /><div><b>{u.name}</b><div className="faint mono" style={{ fontSize: 11 }}>{u.login}</div></div></div></td>
                <td><select className="select" style={{ width: 200, height: 32 }} value={rid} onChange={e => assign(u.login, e.target.value)}>{s.roles.map(x => <option key={x.id} value={x.id}>{x.name}</option>)}</select></td>
                <td className="muted" style={{ fontSize: 12.5 }}>{r ? (r.fixed ? 'Tout' : `${r.perms.filter(p => p !== 'audit.self').length} permission(s) · ${r.desc}`) : '—'}</td>
              </tr>); })}</tbody>
          </table></div>
        </Card>
      </>}

      {newRole && <NewRole onClose={() => setNewRole(false)} />}
      {confirmOff && (
        <Modal title="Désactiver les rôles délégués ?" icon={<IconTile color="var(--warn)"><ShieldCheck size={17} /></IconTile>} onClose={() => setConfirmOff(false)}
          footer={<><button className="btn" onClick={() => setConfirmOff(false)}>Annuler</button><button className="btn primary" onClick={() => {
            accessStore.set(x => ({ ...x, enabled: false })); setPreview(null); setConfirmOff(false);
            record({ category: 'access', action: 'Désactivation des rôles délégués', changes: ['Rôles délégués : activé → désactivé'], result: 'info', command: 'sygnx access disable' });
            toast('Rôles délégués désactivés', 'info');
          }}>Désactiver</button></>}>
          <p className="muted" style={{ margin: 0, fontSize: 13.5 }}>Tous les administrateurs retrouveront les mêmes droits. Vos rôles et attributions sont conservés et reviendront si vous réactivez l'option.</p>
        </Modal>
      )}
    </>
  );
}

function NewRole({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [perms, setPerms] = useState<string[]>(['audit.self']);
  const ok = name.trim().length >= 3;
  const create = () => {
    const id = 'r-' + name.trim().toLowerCase().normalize('NFD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 20);
    const s = accessStore.get();
    if (s.roles.some(r => r.id === id)) { toast('Un rôle porte déjà ce nom', 'crit'); return; }
    accessStore.set(x => ({ ...x, roles: [...x.roles, { id, name: name.trim().slice(0, 60), desc: desc.trim().slice(0, 200) || 'Rôle personnalisé', color: COLORS[x.roles.length % COLORS.length], perms }] }));
    record({ category: 'access', action: `Création du rôle « ${name.trim()} »`, changes: perms.filter(p => p !== 'audit.self').map(p => `${permLabel(p)} : accordé`), command: `sygnx access role create ${id} --grant ${perms.join(',')}` });
    toast(`Rôle « ${name.trim()} » créé`, 'good'); onClose();
  };
  return (
    <Modal title="Nouveau rôle d'administration" icon={<IconTile><Crown size={17} /></IconTile>} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!ok} onClick={create}>Créer le rôle</button></>}>
      <div className="field"><label>Nom du rôle</label><input className="input" value={name} maxLength={60} onChange={e => setName(e.target.value)} placeholder="ex : Admin paie, Prestataire infogérance…" autoFocus /></div>
      <div className="field"><label>Description</label><input className="input" value={desc} maxLength={200} onChange={e => setDesc(e.target.value)} placeholder="À qui est destiné ce rôle ?" /></div>
      <div className="field"><label>Permissions</label>
        <div className="col" style={{ gap: 4 }}>{PERMS.filter(p => p.id !== 'access.manage' && p.id !== 'audit.self').map(p => (
          <label key={p.id} className="perm-pick"><input type="checkbox" checked={perms.includes(p.id)} onChange={e => setPerms(x => (e.target.checked ? [...x, p.id] : x.filter(y => y !== p.id)))} />
            <div><b>{p.label}</b><span>{p.group} · {p.desc}</span></div></label>))}</div>
      </div>
    </Modal>
  );
}
