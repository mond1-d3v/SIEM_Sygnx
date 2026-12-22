// Authentification unique OpenID Connect (Microsoft Entra ID, Google Workspace, Okta, Keycloak…) : réglage par un
// administrateur, essai réel de l'annuaire avant enregistrement, confirmation par code TOTP, tracé.
import { useEffect, useState } from 'react';
import { Building2, Copy, Loader2, ShieldCheck, Power, Smartphone } from 'lucide-react';
import { Card, Modal, OtpInput, Toggle } from '../ui';
import { toast } from '../toast';
import { api, errorText } from '../../data/api';
import { DEMO } from '../../data/mock';
import QrCode from '../QrCode';

interface Cfg { issuer: string; clientId: string; hasSecret: boolean; label: string; domains: string[]; autoCreate: boolean; adminGroups: string[]; allowedGroups: string[]; requireMfa: boolean }
interface State { redirectUri: string; publicUrlSet: boolean; links: number; config: Cfg | null }

const PRESETS: { l: string; issuer: string; hint: string }[] = [
  { l: 'Microsoft Entra ID', issuer: 'https://login.microsoftonline.com/<id-du-locataire>/v2.0', hint: 'Entra › Inscriptions d\'applications › Nouvelle inscription (Web) : collez l\'URI de redirection ci-dessous, créez un secret, et ajoutez la revendication « groups » (Configuration du jeton) pour le rôle administrateur.' },
  { l: 'Google Workspace', issuer: 'https://accounts.google.com', hint: 'Console Google Cloud › Identifiants › ID client OAuth (application Web). Restreignez les domaines ci-dessous : Google accepte tout compte Gmail.' },
  { l: 'Okta', issuer: 'https://<votre-domaine>.okta.com', hint: 'Okta › Applications › Create App Integration › OIDC, Web Application.' },
  { l: 'Keycloak', issuer: 'https://<serveur>/realms/<royaume>', hint: 'Keycloak › Clients › Create client, « Client authentication » activé.' },
];
const lines = (a: string[]) => a.join('\n');
const parse = (s: string) => s.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);

export function SsoSettings() {
  const [st, setSt] = useState<State | null>(() => DEMO ? { redirectUri: `${location.origin}/api/auth/oidc/callback`, publicUrlSet: false, links: 0, config: null } : null);
  const [err, setErr] = useState('');
  const [edit, setEdit] = useState(false);
  const load = () => { if (!DEMO) api<State>('/api/sso').then(setSt, e => setErr(errorText(e))); };
  useEffect(load, []);
  if (err) return <Card className="set-group"><div className="empty">{err}</div></Card>;
  if (!st) return <Card className="set-group"><div className="empty"><Loader2 size={16} className="spin" /> Chargement…</div></Card>;
  const c = st.config;
  return (
    <Card className="set-group">
      <div className="gh"><b>Authentification unique (SSO)</b><div>OpenID Connect : vos collaborateurs se connectent avec leur compte d'entreprise (Microsoft Entra ID, Google Workspace, Okta, Keycloak…). Les comptes locaux restent disponibles comme accès de secours.</div></div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
        <div>
          <div className="lb">{c ? <><span className="badge good" style={{ marginRight: 6 }}>Actif</span>{c.label}</> : 'Désactivée'}</div>
          <div className="ds">{c ? <>Émetteur <span className="mono">{c.issuer}</span> · {c.autoCreate ? `comptes créés à la première connexion (${[...c.domains, ...c.allowedGroups].join(', ')})` : 'seuls les comptes invités peuvent se connecter'} · {c.adminGroups.length ? `rôle administrateur : groupe ${c.adminGroups.join(', ')}` : 'rôles gérés dans Sygnx'} · {st.links} identité(s) liée(s)</> : 'Connexion par identifiant, mot de passe et code TOTP uniquement.'}</div>
        </div>
        <div className="ctl row" style={{ gap: 6 }}>
          <button className="btn primary" onClick={() => setEdit(true)}><Building2 size={14} />{c ? 'Modifier' : 'Configurer'}</button>
        </div>
      </div>
      {edit && <SsoModal st={st} onClose={() => setEdit(false)} onSaved={() => { setEdit(false); load(); }} />}
    </Card>
  );
}

function SsoModal({ st, onClose, onSaved }: { st: State; onClose: () => void; onSaved: () => void }) {
  const c = st.config;
  const [issuer, setIssuer] = useState(c?.issuer ?? '');
  const [clientId, setClientId] = useState(c?.clientId ?? '');
  const [secret, setSecret] = useState('');
  const [label, setLabel] = useState(c?.label ?? 'Microsoft Entra ID');
  const [domains, setDomains] = useState(lines(c?.domains ?? []));
  const [adminGroups, setAdminGroups] = useState(lines(c?.adminGroups ?? []));
  const [allowedGroups, setAllowedGroups] = useState(lines(c?.allowedGroups ?? []));
  const [autoCreate, setAutoCreate] = useState(c?.autoCreate ?? false);
  const [requireMfa, setRequireMfa] = useState(c?.requireMfa ?? false);
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  const preset = PRESETS.find(p => p.l === label) ?? PRESETS[0];
  const placeholder = issuer.includes('<');
  const valid = /^https:\/\/\S+$/.test(issuer.trim()) && !placeholder && clientId.trim().length > 0 && (!autoCreate || parse(domains).length + parse(allowedGroups).length > 0) && (DEMO || otp.length === 6);

  const save = async (disable = false) => {
    setBusy(true);
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 700)); toast('Démonstration : réglage simulé, aucun annuaire contacté.', 'info'); onClose(); return; }
      await api('/api/sso', { body: disable ? { disable: true, otp } : { issuer: issuer.trim(), clientId: clientId.trim(), secret, keepSecret: !secret, label, domains: parse(domains), adminGroups: parse(adminGroups), allowedGroups: parse(allowedGroups), autoCreate, requireMfa, otp } });
      toast(disable ? 'Authentification unique désactivée · tracé' : 'Annuaire joint et réglage enregistré · tracé', 'good');
      onSaved();
    } catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };
  const copy = () => { void navigator.clipboard.writeText(st.redirectUri).then(() => toast('URI copiée')); };

  return (
    <Modal wide title="Authentification unique OpenID Connect" icon={<Building2 size={16} />} onClose={onClose}
      footer={<>{c && <button className="btn danger" style={{ marginRight: 'auto' }} disabled={busy || (!DEMO && otp.length !== 6)} onClick={() => void save(true)}><Power size={14} />Désactiver</button>}
        <button className="btn" onClick={onClose}>Annuler</button>
        <button className="btn primary" disabled={!valid || busy} onClick={() => void save()}>{busy ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}Tester l'annuaire et enregistrer</button></>}>
      <div className="field"><label>Annuaire</label>
        <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>{PRESETS.map(p => <button key={p.l} type="button" className={`btn sm ${label === p.l ? 'primary' : ''}`} onClick={() => { setLabel(p.l); if (!issuer || PRESETS.some(x => x.issuer === issuer)) setIssuer(p.issuer); }}>{p.l}</button>)}</div>
        <div className="faint" style={{ fontSize: 12, marginTop: 6 }}>{preset.hint}</div></div>
      <div className="field"><label>URI de redirection à déclarer dans l'annuaire</label>
        <div className="row" style={{ gap: 6 }}><input className="input mono" readOnly value={st.redirectUri} aria-label="URI de redirection" style={{ flex: 1 }} /><button type="button" className="btn sm" onClick={copy}><Copy size={13} />Copier</button></div>
        {!st.publicUrlSet && <div className="faint" style={{ fontSize: 12, marginTop: 4 }}>Adresse déduite du navigateur : définissez <span className="mono">SYGNX_PUBLIC_URL</span> pour la figer.</div>}</div>
      <div className="row" style={{ gap: 12, alignItems: 'flex-start', flexWrap: 'wrap' }}>
        <div className="field" style={{ flex: 2, minWidth: 260 }}><label htmlFor="sso-iss">Émetteur (issuer)</label><input id="sso-iss" className="input mono" value={issuer} onChange={e => setIssuer(e.target.value)} maxLength={300} placeholder="https://login.microsoftonline.com/…/v2.0" />
          {placeholder && <div className="faint" style={{ fontSize: 12, color: 'var(--warn-ink)' }}>Remplacez la partie entre &lt; &gt; (Entra : l'identifiant du locataire, jamais « common »).</div>}</div>
        <div className="field" style={{ flex: 1, minWidth: 160 }}><label htmlFor="sso-lbl">Texte du bouton</label><input id="sso-lbl" className="input" value={label} onChange={e => setLabel(e.target.value)} maxLength={40} /></div>
      </div>
      <div className="row" style={{ gap: 12, flexWrap: 'wrap' }}>
        <div className="field" style={{ flex: 1, minWidth: 220 }}><label htmlFor="sso-id">ID d'application (client)</label><input id="sso-id" className="input mono" value={clientId} onChange={e => setClientId(e.target.value)} maxLength={200} autoComplete="off" /></div>
        <div className="field" style={{ flex: 1, minWidth: 220 }}><label htmlFor="sso-sec">Secret client {c?.hasSecret && <span className="faint">(laisser vide pour conserver)</span>}</label><input id="sso-sec" className="input mono" type="password" value={secret} onChange={e => setSecret(e.target.value)} maxLength={500} autoComplete="new-password" placeholder={c?.hasSecret ? '••••••••' : ''} /></div>
      </div>
      <div className="row" style={{ gap: 12, flexWrap: 'wrap' }}>
        <div className="field" style={{ flex: 1, minWidth: 180 }}><label htmlFor="sso-dom">Domaines autorisés</label><textarea id="sso-dom" className="input mono" style={{ minHeight: 64 }} value={domains} onChange={e => setDomains(e.target.value)} placeholder="exemple.fr" /></div>
        <div className="field" style={{ flex: 1, minWidth: 180 }}><label htmlFor="sso-adm">Groupes administrateurs</label><textarea id="sso-adm" className="input mono" style={{ minHeight: 64 }} value={adminGroups} onChange={e => setAdminGroups(e.target.value)} placeholder="ID d'objet du groupe Entra" /></div>
        <div className="field" style={{ flex: 1, minWidth: 180 }}><label htmlFor="sso-grp">Groupes autorisés <span className="faint">(vide = tous)</span></label><textarea id="sso-grp" className="input mono" style={{ minHeight: 64 }} value={allowedGroups} onChange={e => setAllowedGroups(e.target.value)} /></div>
      </div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto', padding: '8px 0' }}><div><div className="lb">Créer les comptes à la première connexion</div><div className="ds">Sinon, invitez d'abord la personne (Accès &amp; traçabilité) avec son adresse d'annuaire comme identifiant.</div></div><Toggle on={autoCreate} onChange={setAutoCreate} /></div>
      <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto', padding: '8px 0' }}><div><div className="lb">Exiger la MFA de l'annuaire</div><div className="ds">Refuse la connexion si le jeton n'atteste pas d'authentification multifacteur (revendication amr). Entra : activez-la par l'accès conditionnel.</div></div><Toggle on={requireMfa} onChange={setRequireMfa} /></div>
      <p className="faint" style={{ fontSize: 12 }}>Flux « authorization code » avec PKCE, nonce et state liés au navigateur ; jeton d'identité vérifié (signature, émetteur, audience, dates). Le secret est chiffré au repos et n'est jamais réaffiché. Les actions sensibles exigent toujours un code TOTP Sygnx, que chaque compte SSO active une fois.</p>
      {!DEMO && <div className="field"><label>Votre code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
    </Modal>
  );
}

/** Compte ouvert par SSO sans code TOTP Sygnx : enrôlement (exigé pour confirmer les actions sensibles). */
export function TotpEnrol({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [s, setS] = useState<{ secret: string; uri: string } | null>(null);
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { api<{ secret: string; uri: string }>('/api/auth/totp/begin', { body: {} }).then(setS, e => { toast(errorText(e), 'crit'); onClose(); }); }, [onClose]);
  const finish = async () => {
    setBusy(true);
    try { await api('/api/auth/totp/finish', { body: { otp } }); toast('Double authentification Sygnx activée · tracé', 'good'); onDone(); }
    catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };
  return (
    <Modal title="Activer la double authentification Sygnx" icon={<Smartphone size={16} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Plus tard</button><button className="btn primary" disabled={otp.length !== 6 || busy || !s} onClick={() => void finish()}>{busy ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}Activer</button></>}>
      <p style={{ marginTop: 0 }}>Vous êtes connecté par l'annuaire de votre entreprise. Les actions sensibles (clés API, sauvegardes, réglages d'accès…) se confirment par un code TOTP propre à Sygnx.</p>
      {s ? <div className="row" style={{ gap: 14, alignItems: 'center' }}>
        <QrCode text={s.uri} size={150} label="QR code pour l'application d'authentification" />
        <div className="grow" style={{ minWidth: 0 }}><div className="faint" style={{ fontSize: 11.5 }}>Ou saisissez la clé :</div><div className="mono" style={{ fontSize: 12.5, wordBreak: 'break-all', margin: '4px 0 10px' }}>{s.secret.match(/.{1,4}/g)?.join(' ')}</div>
          <OtpInput value={otp} onChange={setOtp} /></div>
      </div> : <div className="empty"><Loader2 size={16} className="spin" /></div>}
    </Modal>
  );
}
