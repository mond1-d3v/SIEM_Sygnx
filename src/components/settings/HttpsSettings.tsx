// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Paramètres › Domaine & HTTPS : adresse publique de la console et certificat, avec les trois façons de passer en production.
import { useCallback, useEffect, useState, type ChangeEvent } from 'react';
import { Lock, Globe, Upload, Trash2, Loader2, CheckCircle2, AlertTriangle, Copy, Save, ShieldCheck, RotateCcw } from 'lucide-react';
import { Card, Modal, Segmented } from '../ui';
import { DemoNotice } from '../DemoNotice';
import { toast } from '../toast';
import { api, errorText } from '../../data/api';
import { DEMO } from '../../data/mock';

interface Cert { subject: string; issuer: string; san: string[]; validFrom: string; validTo: string; daysLeft: number; selfSigned: boolean; fingerprint: string; chain: number }
interface State { running: 'http' | 'https'; requestHttps: boolean; trustProxy: boolean; listen: { host: string; port: number }; publicUrl: string; publicUrlSource: 'env' | 'console' | null; domain: string; cert: Cert | null; certSource: 'env' | 'console' | null; coversDomain: boolean | null; restartNeeded: boolean }
const DEMO_STATE: State = {
  running: 'https', requestHttps: true, trustProxy: false, listen: { host: '0.0.0.0', port: 443 }, publicUrl: 'https://sygnx.groupe-horizon.example', publicUrlSource: 'console', domain: 'sygnx.groupe-horizon.example',
  cert: { subject: 'sygnx.groupe-horizon.example', issuer: 'Autorité fictive de démonstration', san: ['sygnx.groupe-horizon.example'], validFrom: '2026-10-01T00:00:00Z', validTo: '2027-01-01T00:00:00Z', daysLeft: 16, selfSigned: false, fingerprint: '00:00:…:00 (démo)', chain: 2 },
  certSource: 'console', coversDomain: true, restartNeeded: false,
};
const copy = (t: string) => { void navigator.clipboard.writeText(t).then(() => toast('Copié', 'info'), () => undefined); };
function Code({ text }: { text: string }) {
  return <div style={{ position: 'relative' }}><pre className="cmd-block">{text}</pre><button className="icon-btn" style={{ position: 'absolute', top: 6, right: 6, color: '#e2e8f0' }} aria-label="Copier" onClick={() => copy(text)}><Copy size={13} /></button></div>;
}

export function HttpsSettings() {
  const [st, setSt] = useState<State | null>(DEMO ? DEMO_STATE : null);
  const [url, setUrl] = useState(DEMO ? DEMO_STATE.publicUrl : '');
  const [how, setHow] = useState<'proxy' | 'nginx' | 'import'>('proxy');
  const [cert, setCert] = useState(''); const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [del, setDel] = useState(false);
  const load = useCallback(() => { if (!DEMO) void api<State>('/api/platform/https').then(s => { setSt(s); setUrl(s.publicUrl); }, e => toast(errorText(e), 'crit')); }, []);
  useEffect(load, [load]);
  if (!st) return <Card><div className="empty"><Loader2 size={15} className="spin" /> Chargement…</div></Card>;
  const domain = (() => { try { return new URL(url || st.publicUrl).hostname; } catch { return 'sygnx.votre-entreprise.fr'; } })() || 'sygnx.votre-entreprise.fr';

  const saveUrl = () => {
    if (DEMO) { toast('Démo : rien n\'est enregistré.', 'info'); return; }
    void api<{ publicUrl: string }>('/api/platform/url', { body: { url } }).then(r => { toast(r.publicUrl ? `Adresse publique : ${r.publicUrl} · modification tracée` : 'Adresse publique retirée'); load(); }, e => toast(errorText(e), 'crit'));
  };
  const pick = (set: (v: string) => void) => (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0]; e.target.value = '';
    if (!f) return; if (f.size > 64 * 1024) { toast('Fichier trop volumineux pour un certificat PEM.', 'crit'); return; }
    void f.text().then(t => { if (!/-----BEGIN /.test(t)) { toast('Ce fichier n\'est pas au format PEM (texte -----BEGIN …).', 'crit'); return; } set(t); });
  };
  const importCert = () => {
    if (DEMO) { toast('Démo : aucun certificat n\'est importé.', 'info'); return; }
    setBusy(true);
    void api<{ cert: Cert; restartNeeded: boolean }>('/api/platform/https/cert', { body: { cert, key } })
      .then(r => { setCert(''); setKey(''); toast(r.restartNeeded ? 'Certificat vérifié et importé : redémarrez Sygnx pour passer en HTTPS.' : 'Certificat remplacé à chaud · action tracée'); load(); }, e => toast(errorText(e), 'crit'))
      .finally(() => setBusy(false));
  };
  const removeCert = () => {
    setDel(false);
    if (DEMO) { toast('Démo : rien n\'est supprimé.', 'info'); return; }
    void api('/api/platform/https/delete', { body: {} }).then(() => { toast('Certificat retiré · action tracée'); load(); }, e => toast(errorText(e), 'crit'));
  };
  const https = st.running === 'https' || st.requestHttps;
  const c = st.cert;
  return (
    <>
      {DEMO && <DemoNotice what="L'état HTTPS et le certificat affichés sont fictifs." />}
      <Card className="set-group">
        <div className="gh"><b>État actuel</b><div>Comment les navigateurs et les agents joignent cette console</div></div>
        <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">Connexion</div><div className="ds">{st.running === 'https' ? `Sygnx chiffre lui-même les connexions (écoute sur ${st.listen.host}:${st.listen.port}).` : st.trustProxy ? 'Sygnx est derrière un proxy HTTPS (SYGNX_TRUST_PROXY=1).' : `Sygnx écoute en HTTP sur ${st.listen.host}:${st.listen.port}.`}</div></div>
          <div className="ctl">{https ? <span className="badge good"><Lock size={12} />HTTPS</span> : <span className="badge warn"><AlertTriangle size={12} />HTTP non chiffré</span>}</div>
        </div>
        <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">Certificat</div><div className="ds">{c ? <>{c.subject} · émis par {c.issuer}{c.selfSigned ? ' (auto-signé)' : ''} · valable jusqu'au {new Date(c.validTo).toLocaleDateString('fr-FR')} · noms couverts : {c.san.join(', ')}</> : st.trustProxy ? 'Géré par le proxy HTTPS.' : 'Aucun certificat installé dans Sygnx.'}</div>
            {c && <div className="mono faint" style={{ fontSize: 11, marginTop: 4, wordBreak: 'break-all' }}>SHA-256 {c.fingerprint} · source : {st.certSource === 'env' ? 'fichiers du serveur (SYGNX_TLS_CERT)' : 'importé dans la console'}</div>}</div>
          <div className="ctl">{c ? c.daysLeft < 0 ? <span className="badge crit">expiré</span> : c.daysLeft < 30 ? <span className="badge warn">expire dans {c.daysLeft} j</span> : <span className="badge good"><CheckCircle2 size={12} />{c.daysLeft} j restants</span> : <span className="badge">—</span>}</div>
        </div>
        {c && st.coversDomain === false && <div className="row" style={{ gap: 8, padding: '10px 20px', color: 'var(--crit-ink)', fontSize: 13 }}><AlertTriangle size={15} />Le certificat ne couvre pas {st.domain} : les navigateurs afficheront une alerte.</div>}
        {st.restartNeeded && <div className="row" style={{ gap: 8, padding: '10px 20px', background: 'color-mix(in srgb, var(--warn) 12%, transparent)', fontSize: 13 }}><RotateCcw size={15} />Redémarrez le service Sygnx pour appliquer le changement de mode ({st.running === 'http' ? 'HTTP → HTTPS' : 'HTTPS → HTTP'}).</div>}
      </Card>

      <Card className="set-group">
        <div className="gh"><b>Adresse publique de la console</b><div>Nom de domaine utilisé dans les liens des e-mails et dans les commandes d'installation des agents</div></div>
        <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div><div className="lb">URL publique</div><div className="ds">{st.publicUrlSource === 'env' ? 'Imposée par SYGNX_PUBLIC_URL dans la configuration du serveur.' : 'Exemple : https://sygnx.votre-entreprise.fr (sans chemin). Le nom doit pointer vers ce serveur (enregistrement DNS A ou AAAA).'}</div></div>
          <div className="ctl row" style={{ gap: 8 }}><input className="input mono" style={{ width: 320 }} value={url} disabled={st.publicUrlSource === 'env'} maxLength={200} onChange={e => setUrl(e.target.value)} placeholder="https://sygnx.votre-entreprise.fr" aria-label="URL publique" />
            <button className="btn primary" disabled={st.publicUrlSource === 'env' || url === st.publicUrl} onClick={saveUrl}><Save size={14} />Enregistrer</button></div>
        </div>
      </Card>

      <Card className="set-group">
        <div className="gh"><b>Mettre la console en HTTPS (production)</b><div>Trois méthodes au choix. Prérequis communs : un nom de domaine (ex. {domain}) qui pointe vers ce serveur, et le port 443 ouvert pour les utilisateurs et les agents.</div></div>
        <div style={{ padding: '14px 20px' }}>
          <Segmented value={how} onChange={setHow} options={[{ v: 'proxy', l: 'Caddy (recommandé)' }, { v: 'nginx', l: 'nginx + Let\'s Encrypt' }, { v: 'import', l: 'Importer un certificat' }]} />
          {how === 'proxy' && <div style={{ marginTop: 14 }}>
            <p style={{ marginTop: 0, fontSize: 13.5 }}>Caddy obtient et renouvelle seul un certificat Let's Encrypt gratuit. C'est la méthode la plus simple et la plus sûre.</p>
            <ol className="steps-mini">
              <li>Chez votre hébergeur DNS, créez un enregistrement A : {domain} → adresse IP publique du serveur. Ouvrez les ports 80 (validation Let's Encrypt) et 443.</li>
              <li>Installez Caddy (caddyserver.com, paquet officiel pour Debian/Ubuntu/RHEL, ou image Docker caddy) et écrivez /etc/caddy/Caddyfile :</li>
            </ol>
            <Code text={`${domain} {\n    reverse_proxy 127.0.0.1:8787\n    request_body {\n        max_size 32MB\n    }\n}`} />
            <ol className="steps-mini" start={3}><li>Dans la configuration de Sygnx (fichier d'environnement du service ou docker-compose), puis redémarrez Sygnx et Caddy :</li></ol>
            <Code text={`SYGNX_HOST=127.0.0.1\nSYGNX_TRUST_PROXY=1\nSYGNX_PUBLIC_URL=https://${domain}`} />
            <p className="faint" style={{ fontSize: 12.5, marginBottom: 0 }}>Console accessible uniquement depuis le réseau interne ? Utilisez la validation DNS de Caddy (module de votre hébergeur DNS) ou un certificat de votre autorité interne (troisième méthode).</p>
          </div>}
          {how === 'nginx' && <div style={{ marginTop: 14 }}>
            <ol className="steps-mini">
              <li>Enregistrement DNS A : {domain} → IP du serveur ; ports 80 et 443 ouverts.</li>
              <li>Copiez deploy/nginx.conf (fourni avec Sygnx : en-têtes de sécurité, limites, proxy vers Sygnx) dans /etc/nginx/sites-available/sygnx, remplacez le nom de domaine, puis activez le site.</li>
              <li>Obtenez le certificat et son renouvellement automatique :</li>
            </ol>
            <Code text={`sudo apt install nginx certbot python3-certbot-nginx\nsudo certbot --nginx -d ${domain}\nsudo systemctl reload nginx`} />
            <ol className="steps-mini" start={4}><li>Configuration de Sygnx, puis redémarrage :</li></ol>
            <Code text={`SYGNX_HOST=127.0.0.1\nSYGNX_TRUST_PROXY=1\nSYGNX_PUBLIC_URL=https://${domain}`} />
          </div>}
          {how === 'import' && <div style={{ marginTop: 14 }}>
            <p style={{ marginTop: 0, fontSize: 13.5 }}>Pour un certificat acheté (autorité commerciale) ou délivré par l'autorité de certification interne de l'entreprise. Sygnx le vérifie (format, correspondance avec la clé, dates, nom de domaine), chiffre la clé privée et ne la réaffiche jamais.</p>
            {st.certSource === 'env' ? <div className="demo-notice" role="note"><ShieldCheck size={16} /><span>Le certificat est fourni par les fichiers du serveur (SYGNX_TLS_CERT / SYGNX_TLS_KEY) : remplacez ces fichiers puis redémarrez.</span></div> : <>
              <div className="field"><label htmlFor="tls-cert">Certificat (PEM, chaîne complète : certificat du serveur puis intermédiaires)</label>
                <textarea id="tls-cert" className="input mono" rows={5} style={{ fontSize: 11.5 }} value={cert} onChange={e => setCert(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----" />
                <label className="btn sm" style={{ alignSelf: 'flex-start' }}><Upload size={13} />Choisir un fichier .pem / .crt<input type="file" accept=".pem,.crt,.cer" hidden onChange={pick(setCert)} /></label></div>
              <div className="field"><label htmlFor="tls-key">Clé privée (PEM, non protégée par phrase de passe)</label>
                <textarea id="tls-key" className="input mono" rows={4} style={{ fontSize: 11.5 }} value={key} onChange={e => setKey(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----&#10;…&#10;-----END PRIVATE KEY-----" autoComplete="off" spellCheck={false} />
                <label className="btn sm" style={{ alignSelf: 'flex-start' }}><Upload size={13} />Choisir un fichier .key<input type="file" accept=".pem,.key" hidden onChange={pick(setKey)} /></label></div>
              <div className="row" style={{ gap: 8 }}>
                <button className="btn primary" disabled={busy || !cert.includes('BEGIN CERTIFICATE') || !key.includes('PRIVATE KEY')} onClick={importCert}>{busy ? <Loader2 size={14} className="spin" /> : <Upload size={14} />}Vérifier et importer</button>
                {st.certSource === 'console' && <button className="btn danger" onClick={() => setDel(true)}><Trash2 size={14} />Retirer le certificat</button>}
              </div>
              <p className="faint" style={{ fontSize: 12.5 }}>Après le premier import, redémarrez Sygnx en écoute sur le port HTTPS (SYGNX_HOST=0.0.0.0, SYGNX_PORT=443 ; avec Docker : « -p 443:8443 » et SYGNX_PORT=8443). Les renouvellements suivants s'appliquent à chaud, sans redémarrage. Une alerte s'affiche 30 jours avant l'expiration. Le récepteur syslog TLS utilise aussi ce certificat.</p>
            </>}
          </div>}
        </div>
      </Card>
      {del && <Modal title="Retirer le certificat ?" icon={<Trash2 size={18} />} critical onClose={() => setDel(false)}
        footer={<><button className="btn" onClick={() => setDel(false)}>Annuler</button><button className="btn danger" onClick={removeCert}><Trash2 size={14} />Retirer</button></>}>
        <p style={{ margin: 0 }}>Au prochain redémarrage, Sygnx écoutera en HTTP non chiffré (à n'utiliser que derrière un proxy HTTPS). Le récepteur syslog TLS s'arrêtera. L'action est tracée.</p>
      </Modal>}
      <div className="faint" style={{ fontSize: 12, display: 'flex', gap: 6, alignItems: 'center' }}><Globe size={13} />Toute modification de ces réglages est enregistrée dans le journal d'audit.</div>
    </>
  );
}
