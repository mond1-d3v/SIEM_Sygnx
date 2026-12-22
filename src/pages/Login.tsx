import { useEffect, useState } from 'react';
import { CREDITS, copyright } from '../lib/credits';
import { ShieldCheck, Lock, ArrowRight, Smartphone, PlayCircle, Globe, BadgeCheck, KeyRound, ServerCrash, Copy, Building2 } from 'lucide-react';
import { SygnxLogo, BrandIcon } from '../components/ui';
import QrCode from '../components/QrCode';
import { api, errorText, setCsrf } from '../data/api';

// Identifiant : lettres, chiffres, point, tiret, souligné, @ (pas d'espaces ni de caractères de contrôle).
const USER_RE = /^[A-Za-z0-9._@-]{2,64}$/;
type Step = 'id' | 'mfa' | 'code' | 'activate';
interface AuthUser { login: string; name: string; role: 'admin' | 'user' }
interface Invite { login: string | null; name: string | null; role: string; secret: string; uri: string }

/**
 * Écran de connexion de l'espace réel : authentification par le serveur (mot de passe, puis code TOTP),
 * activation du premier compte administrateur ou d'une invitation. Les échecs sont journalisés par le serveur.
 * La démo, elle, s'ouvre sans compte et n'envoie rien.
 */
const SSO_ERR: Record<string, string> = {
  sso_expire: 'Connexion par l\'annuaire expirée ou ouverte dans un autre navigateur : recommencez depuis cette page.',
  sso_refuse: 'L\'annuaire a refusé la connexion.',
  sso_invalide: 'Réponse de l\'annuaire invalide : la connexion a été refusée par sécurité (détail dans la traçabilité).',
  sso_compte: 'Votre compte d\'annuaire n\'est pas autorisé dans Sygnx : contactez votre administrateur.',
  sso_inactif: 'L\'authentification unique n\'est pas activée.',
  annuaire_injoignable: 'Annuaire injoignable : réessayez dans un instant.',
  trop_de_tentatives: 'Trop de tentatives : patientez une minute.',
};

export default function Login({ onLogin, onDemo, serverDown }: { onLogin: (user: string, method: string) => void; onDemo: (target: 'overview' | 'exposure') => void; serverDown?: boolean }) {
  const [step, setStep] = useState<Step>('id');
  const [user, setUser] = useState('');
  const [otp, setOtp] = useState('');
  const [pwd, setPwd] = useState('');
  const [err, setErr] = useState(() => {
    const m = /^#sso-err=([a-z_]{2,40})$/.exec(location.hash);
    return m ? SSO_ERR[m[1]] ?? 'Connexion par l\'annuaire refusée.' : '';
  });
  const [busy, setBusy] = useState(false);
  const [ticket, setTicket] = useState('');
  const [setupRequired, setSetupRequired] = useState(false);
  const [code, setCode] = useState('');
  const [inv, setInv] = useState<Invite | null>(null);
  const [name, setName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [pwd2, setPwd2] = useState('');
  const [bootstrap, setBootstrap] = useState(false);
  const [sso, setSso] = useState<{ label: string } | null>(null);

  useEffect(() => {
    if (serverDown) return;
    api<{ setupRequired: boolean; bootstrap?: boolean; sso?: { label: string } | null }>('/api/auth/state').then(s => { setSetupRequired(s.setupRequired); setBootstrap(!!s.bootstrap); setSso(s.sso ?? null); if (s.setupRequired && !s.bootstrap) setStep('code'); }).catch(() => { /* signalé par serverDown */ });
  }, [serverDown]);
  // Retour de l'annuaire en échec : motif affiché, puis adresse nettoyée.
  useEffect(() => { if (location.hash.startsWith('#sso-err=')) history.replaceState(null, '', location.pathname + location.search); }, []);

  const done = (u: AuthUser, csrf: string, method: string) => { setCsrf(csrf); setPwd(''); setPwd2(''); setOtp(''); onLogin(u.login, method); };
  const fail = (e: unknown) => { setErr(errorText(e)); setBusy(false); };

  const submitId = async (e: React.FormEvent) => {
    e.preventDefault();
    // Message volontairement générique : on ne révèle jamais si c'est l'identifiant ou le mot de passe qui est faux.
    if (!USER_RE.test(user.trim()) || !pwd) { setErr('Identifiant ou mot de passe incorrect.'); return; }
    setBusy(true); setErr('');
    try {
      const r = await api<{ ticket?: string; activate?: boolean; code?: string }>('/api/auth/login', { body: { login: user.trim(), password: pwd } });
      setPwd('');  // le mot de passe n'est pas conservé en mémoire
      if (r.activate && r.code) {
        // Identifiants initiaux du fichier .env : activation obligatoire (nouveau mot de passe + double authentification).
        const i = await api<Invite>('/api/auth/activate/begin', { body: { code: r.code } });
        setCode(r.code); setInv(i); setUser(i.login ?? user.trim()); setName(i.name ?? ''); setStep('activate'); setBusy(false); return;
      }
      setTicket(r.ticket ?? ''); setStep('mfa'); setBusy(false);
    } catch (x) { setPwd(''); fail(x); }
  };
  const submitOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^\d{6}$/.test(otp)) return;
    setBusy(true); setErr('');
    try { const r = await api<{ user: AuthUser; csrf: string }>('/api/auth/mfa', { body: { ticket, otp } }); done(r.user, r.csrf, 'mot de passe + code TOTP'); }
    catch (x) { setOtp(''); fail(x); }
  };
  const submitCode = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr('');
    try {
      const r = await api<Invite>('/api/auth/activate/begin', { body: { code: code.trim() } });
      setInv(r); setUser(r.login ?? ''); setName(r.name ?? ''); setStep('activate'); setBusy(false);
    } catch (x) { fail(x); }
  };
  const submitActivate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pwd !== pwd2) { setErr('Les deux mots de passe ne correspondent pas.'); return; }
    setBusy(true); setErr('');
    try {
      const r = await api<{ user: AuthUser; csrf: string }>('/api/auth/activate/finish', { body: { code: code.trim(), login: user.trim(), name: name.trim(), org: orgName.trim(), password: pwd, otp } });
      done(r.user, r.csrf, setupRequired ? 'création du compte administrateur' : 'activation du compte');
    } catch (x) { setOtp(''); fail(x); }
  };

  const errBox = err && <p role="alert" style={{ color: 'var(--crit-ink)', fontSize: 13, margin: '0 0 10px' }}>{err}</p>;
  const secretGroups = inv?.secret.match(/.{1,4}/g)?.join(' ') ?? '';
  const wide = { width: '100%', justifyContent: 'center', height: 40 } as const;

  return (
    <div className="login">
      <div className="login-art">
        <SygnxLogo height={60} baseline />
        <div style={{ maxWidth: 520 }}>
          <div style={{ fontSize: 40, fontWeight: 750, letterSpacing: '-.035em', lineHeight: 1.1, color: '#fff' }}>Voyez tout.<br />Corrigez vite.<br /><span style={{ background: 'linear-gradient(90deg,#3b82f6,#93c5fd)', WebkitBackgroundClip: 'text', color: 'transparent' }}>Prouvez-le.</span></div>
          <p style={{ color: '#94a3b8', fontSize: 15, marginTop: 18 }}>Le SIEM des PME soumises à NIS2 : chaque alerte expliquée en clair, le chrono de déclaration 24 h · 72 h · 1 mois avec rapports pré-remplis, et des preuves signées que votre auditeur vérifie sans vous.</p>
          <div className="login-cta">
            <button type="button" className="btn primary" onClick={() => onDemo('overview')}><PlayCircle size={16} />Essayer la démo, sans inscription</button>
            <button type="button" className="btn" onClick={() => onDemo('exposure')}><Globe size={16} />Diagnostic gratuit de mon domaine</button>
          </div>
          <div className="row wrap" style={{ gap: 10, marginTop: 26 }}>
            {['proxmox', 'vmware', 'windows', 'ubuntu', 'aws', 'azure', 'kubernetes', 'fortinet', 'suricata', 'trivy'].map(n => <BrandIcon key={n} name={n} size={38} />)}
          </div>
        </div>
        <div className="row" style={{ gap: 18, fontSize: 12, color: '#7c8aa5' }}><span className="row" style={{ gap: 6 }}><ShieldCheck size={14} />Installé chez vous, vos journaux restent chez vous</span><span>MFA obligatoire</span><a href="#trust" className="row" style={{ gap: 6, color: 'inherit' }}><BadgeCheck size={14} />Programme pilote</a></div>
      </div>
      <div className="login-form">
        <div className="login-card">
          {serverDown && (
            <div className="verdict crit" style={{ marginBottom: 18 }}>
              <ServerCrash size={18} /><div><b>Serveur Sygnx injoignable.</b><div className="muted" style={{ fontSize: 12.5 }}>Démarrez-le avec <span className="mono">npm run server</span>, puis rechargez la page. La démo reste disponible.</div></div>
            </div>
          )}

          {step === 'id' && <>
            <h1 style={{ fontSize: 24, letterSpacing: '-.025em', margin: '0 0 4px' }}>Connexion</h1>
            <p className="muted" style={{ marginTop: 0 }}>Accédez à la console de votre organisation.</p>
            {bootstrap && <div className="verdict info" style={{ margin: '14px 0 0', fontSize: 12.5 }}><KeyRound size={16} /><div><b>Première connexion.</b> Utilisez l'identifiant et le mot de passe initial affichés dans l'écran de démarrage du serveur (<span className="mono">docker compose logs sygnx</span>). Vous choisirez ensuite votre propre mot de passe et activerez la double authentification.</div></div>}
            <form method="post" onSubmit={e => void submitId(e)} noValidate style={{ marginTop: 22 }}>
              <div className="field"><label htmlFor="login-user">Identifiant</label><input id="login-user" name="username" className="input" value={user} onChange={e => setUser(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} maxLength={64} required /></div>
              <div className="field"><label htmlFor="login-pwd">Mot de passe</label><input id="login-pwd" name="password" className="input" type="password" value={pwd} onChange={e => setPwd(e.target.value)} placeholder="••••••••••" autoComplete="current-password" maxLength={256} required /></div>
              {errBox}
              <button type="submit" className="btn primary" disabled={busy || serverDown} style={wide}><Lock size={15} />{busy ? 'Vérification…' : 'Se connecter'}</button>
            </form>
            {sso && <>
              <div className="row" style={{ gap: 10, margin: '14px 0 4px', color: 'var(--faint)', fontSize: 12 }}><span style={{ flex: 1, height: 1, background: 'var(--border)' }} />ou<span style={{ flex: 1, height: 1, background: 'var(--border)' }} /></div>
              <a className="btn" style={{ ...wide, marginTop: 6 }} href="/api/auth/oidc/start"><Building2 size={15} />Se connecter avec {sso.label}</a>
            </>}
            <button type="button" className="btn ghost" style={{ ...wide, marginTop: 10 }} disabled={serverDown} onClick={() => { setErr(''); setStep('code'); }}><KeyRound size={15} />J'ai un code d'activation</button>
            <p className="faint" style={{ fontSize: 12, textAlign: 'center', marginTop: 16 }}>Mot de passe et code à usage unique obligatoires. Toute connexion est tracée.</p>
          </>}

          {step === 'mfa' && <>
            <div className="icon-tile lg" style={{ marginBottom: 14 }}><Smartphone size={22} /></div>
            <h1 style={{ fontSize: 22, letterSpacing: '-.025em', margin: '0 0 4px' }}>Vérification en deux étapes</h1>
            <p className="muted" style={{ marginTop: 0 }}>Saisissez le code à 6 chiffres de votre application d'authentification pour <b>{user}</b>.</p>
            <form method="post" onSubmit={e => void submitOtp(e)}>
              <input className="input mono" autoFocus inputMode="numeric" name="otp" autoComplete="one-time-code" aria-label="Code à 6 chiffres" pattern="[0-9]{6}" maxLength={6} value={otp} onChange={e => setOtp(e.target.value.replace(/\D/g, ''))} placeholder="000000" style={{ height: 52, fontSize: 24, letterSpacing: '.5em', textAlign: 'center', margin: '14px 0' }} />
              {errBox}
              <button type="submit" className="btn primary" disabled={otp.length !== 6 || busy} style={wide}>Valider<ArrowRight size={15} /></button>
            </form>
            <button className="btn ghost" style={{ ...wide, marginTop: 10 }} onClick={() => { setOtp(''); setTicket(''); setErr(''); setStep('id'); }}>Retour</button>
          </>}

          {step === 'code' && <>
            <div className="icon-tile lg" style={{ marginBottom: 14 }}><KeyRound size={22} /></div>
            <h1 style={{ fontSize: 22, letterSpacing: '-.025em', margin: '0 0 4px' }}>{setupRequired ? 'Première installation' : 'Activer mon compte'}</h1>
            <p className="muted" style={{ marginTop: 0 }}>{setupRequired
              ? <>Saisissez le code d'activation affiché dans le terminal du serveur au premier démarrage (<span className="mono">npm run server</span>).</>
              : 'Saisissez le code d\'invitation transmis par votre administrateur.'}</p>
            <form method="post" onSubmit={e => void submitCode(e)}>
              <input className="input mono" autoFocus name="code" autoComplete="off" aria-label="Code d'activation" maxLength={20} value={code} onChange={e => setCode(e.target.value.toUpperCase().replace(/[^A-Z0-9-]/g, ''))} placeholder="XXXX-XXXX-XXXX" style={{ height: 48, fontSize: 18, letterSpacing: '.18em', textAlign: 'center', margin: '14px 0' }} />
              {errBox}
              <button type="submit" className="btn primary" disabled={code.replace(/-/g, '').length < 12 || busy || serverDown} style={wide}>Continuer<ArrowRight size={15} /></button>
            </form>
            {!setupRequired && <button className="btn ghost" style={{ ...wide, marginTop: 10 }} onClick={() => { setErr(''); setStep('id'); }}>Retour</button>}
          </>}

          {step === 'activate' && inv && <>
            <h1 style={{ fontSize: 22, letterSpacing: '-.025em', margin: '0 0 4px' }}>{setupRequired ? 'Créer le compte administrateur' : 'Activer mon compte'}</h1>
            <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>1. Scannez ce QR code avec votre application d'authentification (Microsoft Authenticator, Google Authenticator, FreeOTP…).</p>
            <div className="row" style={{ gap: 14, alignItems: 'center', margin: '10px 0 14px' }}>
              <QrCode text={inv.uri} size={150} label="QR code pour l'application d'authentification" />
              <div className="grow" style={{ minWidth: 0 }}>
                <div className="faint" style={{ fontSize: 11.5 }}>Ou saisissez la clé :</div>
                <div className="mono" style={{ fontSize: 12.5, wordBreak: 'break-all', margin: '4px 0 8px' }}>{secretGroups}</div>
                <button type="button" className="btn sm" onClick={() => void navigator.clipboard.writeText(inv.secret)}><Copy size={13} />Copier la clé</button>
              </div>
            </div>
            <form method="post" onSubmit={e => void submitActivate(e)}>
              <p className="muted" style={{ fontSize: 13, margin: '0 0 8px' }}>2. {bootstrap ? 'Choisissez votre mot de passe définitif (différent du mot de passe initial).' : 'Choisissez vos informations de connexion.'}</p>
              {!inv.login && <div className="field"><label htmlFor="act-login">Identifiant</label><input id="act-login" className="input" name="username" value={user} onChange={e => setUser(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} maxLength={64} placeholder="prenom.nom" required /></div>}
              {!inv.name && <div className="field"><label htmlFor="act-name">Nom affiché</label><input id="act-name" className="input" value={name} onChange={e => setName(e.target.value)} autoComplete="name" maxLength={80} required /></div>}
              {setupRequired && <div className="field"><label htmlFor="act-org">Organisation</label><input id="act-org" className="input" value={orgName} onChange={e => setOrgName(e.target.value)} autoComplete="organization" maxLength={80} placeholder="Nom de votre entreprise" /></div>}
              <div className="field"><label htmlFor="act-pwd">Mot de passe <span className="faint">(12 caractères minimum)</span></label><input id="act-pwd" className="input" type="password" name="new-password" value={pwd} onChange={e => setPwd(e.target.value)} autoComplete="new-password" minLength={12} maxLength={256} required /></div>
              <div className="field"><label htmlFor="act-pwd2">Confirmation</label><input id="act-pwd2" className="input" type="password" value={pwd2} onChange={e => setPwd2(e.target.value)} autoComplete="new-password" maxLength={256} required /></div>
              <div className="field"><label htmlFor="act-otp">3. Code affiché par l'application</label><input id="act-otp" className="input mono" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={otp} onChange={e => setOtp(e.target.value.replace(/\D/g, ''))} placeholder="000000" style={{ letterSpacing: '.35em' }} /></div>
              {errBox}
              <button type="submit" className="btn primary" disabled={busy || otp.length !== 6 || pwd.length < 12} style={wide}><ShieldCheck size={15} />{busy ? 'Création…' : 'Activer et se connecter'}</button>
            </form>
          </>}
          <p className="faint" style={{ marginTop: 26, fontSize: 11.5, textAlign: 'center' }}>{copyright} · {CREDITS.license}</p>
        </div>
      </div>
    </div>
  );
}
