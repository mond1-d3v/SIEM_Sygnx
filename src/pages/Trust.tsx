// Programme pilote, architecture et données, modèle de menace de l'agent, sécurité de Sygnx lui-même.
// Tout ce qui est affiché ici doit être vrai : ce qui n'est pas fait est marqué « prévu ».
import { Server, ShieldCheck, Bug, FileText, Lock, Check, ArrowLeft, Eye, Clock3, Handshake, ArrowUpRight, X as No, Database, Cpu } from 'lucide-react';
import { CREDITS, copyright } from '../lib/credits';
import { Card, SygnxLogo, Help } from '../components/ui';
import { PAGE_HELP } from '../data/help';

const PILOT = [
  'Gratuit pendant 6 mois, sans engagement',
  'Installation accompagnée (visio) et premier rapport NIS2 commenté',
  'Règles de détection ajustées à votre parc',
  'Accès direct au développeur pour les anomalies et les demandes',
];
const ASK = ['Un point de 30 minutes par mois sur ce qui marche et ce qui manque', 'Un témoignage, uniquement si vous êtes satisfait'];

/** Connexions sortantes du serveur Sygnx : la liste est exhaustive. */
const OUTBOUND: { what: string; to: string; sent: string; when: string }[] = [
  { what: 'Vulnérabilités exploitées (CISA KEV)', to: 'www.cisa.gov', sent: 'Rien (téléchargement du catalogue public)', when: 'Toutes les 6 h' },
  { what: 'Probabilité d\'exploitation (FIRST EPSS)', to: 'api.first.org, epss.empiricalsecurity.com', sent: 'Rien (téléchargement du fichier public)', when: 'Tous les jours' },
  { what: 'Scores CVSS (NVD, secours CVE.org)', to: 'services.nvd.nist.gov, raw.githubusercontent.com', sent: 'Des identifiants CVE publics', when: 'Au fil des CVE détectées' },
  { what: 'Nouvelle version de Sygnx', to: 'api.github.com', sent: 'Rien (lecture des versions publiées)', when: 'Tous les jours' },
  { what: 'Diagnostic d\'exposition et contrôle web', to: 'crt.sh, DNS publics, vos propres serveurs exposés', sent: 'Votre nom de domaine, une fois sa propriété prouvée', when: 'À votre demande' },
  { what: 'Pays et réputation des adresses IP', to: 'download.db-ip.com, www.spamhaus.org, feodotracker.abuse.ch, rules.emergingthreats.net', sent: 'Rien (téléchargement ; les adresses sont consultées localement)', when: 'Chaque jour et chaque mois' },
  { what: 'Horodatage RFC 3161', to: 'timestamp.digicert.com, ou l\'autorité choisie', sent: 'L\'empreinte SHA-256 d\'une signature, rien d\'autre', when: 'À chaque dossier de preuves et lot de scellés' },
  { what: 'Authentification unique (option)', to: 'Votre annuaire (Entra ID, Google, Okta…)', sent: 'Le code d\'autorisation à échanger', when: 'À chaque connexion par SSO' },
  { what: 'Réponse active (option)', to: 'Votre CrowdSec (API locale)', sent: 'L\'adresse IP à bloquer, la durée et le motif', when: 'Sur décision d\'un administrateur' },
  { what: 'Archivage froid (option)', to: 'Votre stockage S3', sent: 'Les événements des jours terminés (compressés)', when: 'Toutes les heures' },
  { what: 'Vue prestataire (option)', to: 'Les consoles de vos clients', sent: 'Leur clé API en lecture seule, pour lire leur résumé', when: 'Toutes les 5 minutes' },
  { what: 'Trivy et sa base (option)', to: 'github.com, ghcr.io', sent: 'Rien', when: 'Si vous installez Trivy, à votre demande' },
  { what: 'Notifications et connecteurs', to: 'Uniquement ceux que vous configurez', sent: 'Les alertes ou requêtes que vous avez choisies', when: 'Selon votre configuration' },
];

const AGENT_CAN = [
  'Lire les journaux système (journald, journaux d\'événements Windows)',
  'Lire l\'inventaire : système, paquets, mises à jour en attente, ports en écoute',
  'Contrôler la configuration de sécurité (pare-feu, SSH, Defender, BitLocker…) en lecture',
  'Envoyer ces données au serveur Sygnx en HTTPS, avec un secret propre à la machine',
  'Exécuter 3 actions fixes demandées par la console : rafraîchir, vérifier les mises à jour, envoyer les journaux',
];
const AGENT_CANNOT = [
  'Exécuter une commande arbitraire reçue du serveur : la liste d\'actions est figée dans l\'agent et vérifiée côté serveur',
  'Modifier la configuration de la machine : les correctifs proposés sont copiés et lancés par un administrateur',
  'Ouvrir un port en écoute : l\'agent contacte le serveur, jamais l\'inverse',
  'Lire des fichiers utilisateurs, des mots de passe ou le contenu des disques',
];

const OWN = [
  'MFA (TOTP) obligatoire pour chaque compte, secrets chiffrés au repos (AES-256-GCM)',
  'Sessions stockées sous forme d\'empreinte, cookie HttpOnly, protection anti-CSRF',
  'Politique de sécurité du contenu (CSP) stricte et Trusted Types, aucune ressource tierce',
  'Journal d\'audit chaîné par SHA-256 ; la base refuse toute modification ou suppression',
  'Conteneur en lecture seule, sans capacités Linux, no-new-privileges',
  'Aucune dépendance npm à l\'exécution : le serveur tourne avec Node seul',
  'Tests automatisés en intégration continue (parseurs, règles, corrélation, authentification, audit)',
];

const Ok = ({ children }: { children: string }) => <div className="row" style={{ gap: 9, fontSize: 13.5, alignItems: 'flex-start' }}><Check size={16} color="var(--good)" style={{ flex: 'none', marginTop: 2 }} />{children}</div>;

export default function Trust({ standalone, onBack }: { standalone?: boolean; onBack?: () => void }) {
  const body = (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Programme pilote<Help text={PAGE_HELP.trust} label="Programme pilote" /></h1>
          <p className="page-sub">10 entreprises pilotes recherchées · où vont vos données · ce que l'agent peut et ne peut pas faire</p></div>
        {standalone && <div className="page-actions"><button className="btn" onClick={onBack}><ArrowLeft size={15} />Retour</button></div>}
      </div>
      <div className="grid g-12">
        <Card className="c-7" title="Devenir entreprise pilote" sub="PME de 50 à 500 salariés concernées par NIS2, sans équipe sécurité dédiée" icon={<Handshake size={18} className="faint" />}>
          <div className="col" style={{ gap: 8, marginBottom: 12 }}>{PILOT.map(o => <Ok key={o}>{o}</Ok>)}</div>
          <div className="faint" style={{ fontSize: 12.5, marginBottom: 6 }}>En échange :</div>
          <div className="col" style={{ gap: 6, marginBottom: 14 }}>{ASK.map(o => <div key={o} className="row" style={{ gap: 9, fontSize: 13 }}><span className="faint">•</span>{o}</div>)}</div>
          <a className="btn primary" href={`${CREDITS.repo}/issues/new?title=${encodeURIComponent('Candidature entreprise pilote')}`} target="_blank" rel="noopener noreferrer">Candidater<ArrowUpRight size={15} /></a>
        </Card>
        <Card className="c-5" title="Licence" sub="Functional Source License 1.1 (FSL-1.1-ALv2)" icon={<FileText size={18} className="faint" />}>
          <p className="muted" style={{ margin: '0 0 8px', fontSize: 13 }}>Vous pouvez installer, utiliser, modifier et redistribuer Sygnx pour votre propre organisation, l'enseignement, la recherche ou vos prestations. Seule la revente d'un service concurrent est exclue. Chaque version devient Apache 2.0 deux ans après sa publication.</p>
          <p className="faint" style={{ margin: 0, fontSize: 12 }}>{CREDITS.product} est conçu et développé par {CREDITS.author} ({CREDITS.handle}). {copyright}.</p>
        </Card>

        <Card className="c-12" title="Architecture et données" sub="Sygnx s'installe chez vous : vos journaux restent sur votre serveur" icon={<Database size={18} className="faint" />}>
          <div className="row wrap" style={{ gap: 18, fontSize: 13, marginBottom: 12 }}>
            <span className="row" style={{ gap: 6 }}><Cpu size={15} className="faint" />Agents Linux et Windows → HTTPS → serveur Sygnx</span>
            <span className="row" style={{ gap: 6 }}><Server size={15} className="faint" />Pare-feu, routeurs → syslog / Beats → serveur Sygnx</span>
            <span className="row" style={{ gap: 6 }}><Lock size={15} className="faint" />Une base SQLite locale, un seul conteneur, aucun service tiers obligatoire</span>
          </div>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Connexion sortante</th><th>Vers</th><th>Ce qui est envoyé</th><th>Quand</th></tr></thead>
            <tbody>{OUTBOUND.map(o => <tr key={o.what}><td style={{ fontWeight: 600 }}>{o.what}</td><td className="mono" style={{ fontSize: 12 }}>{o.to}</td><td>{o.sent}</td><td className="faint">{o.when}</td></tr>)}</tbody>
          </table></div>
          <p className="muted" style={{ margin: '10px 0 0', fontSize: 13 }}><b>Ce qui ne sort jamais :</b> vos journaux, votre inventaire, vos comptes, vos constats. Hébergement en France possible : Sygnx tourne sur le serveur ou la VM de votre choix.</p>
        </Card>

        <Card className="c-6" title="Ce que l'agent peut faire" icon={<Eye size={18} className="faint" />}>
          <div className="col" style={{ gap: 8 }}>{AGENT_CAN.map(o => <Ok key={o}>{o}</Ok>)}</div>
        </Card>
        <Card className="c-6" title="Ce que l'agent ne peut pas faire" sub="Même si le serveur Sygnx était compromis" icon={<ShieldCheck size={18} className="faint" />}>
          <div className="col" style={{ gap: 8 }}>{AGENT_CANNOT.map(o => <div key={o} className="row" style={{ gap: 9, fontSize: 13.5, alignItems: 'flex-start' }}><No size={16} color="var(--crit)" style={{ flex: 'none', marginTop: 2 }} />{o}</div>)}</div>
        </Card>

        <Card className="c-7" title="Comment Sygnx se protège lui-même" sub="Un outil de sécurité doit l'être d'abord" icon={<Lock size={18} className="faint" />}>
          <div className="col" style={{ gap: 9 }}>{OWN.map(o => <Ok key={o}>{o}</Ok>)}</div>
        </Card>
        <Card className="c-5" title="Transparence" icon={<Bug size={18} className="faint" />}>
          <div className="list">
            <div className="list-row"><Bug size={17} className="faint" /><div className="grow"><div className="t">Signaler une faille</div><div className="s" style={{ whiteSpace: 'normal' }}>Politique de divulgation dans SECURITY.md et /.well-known/security.txt.</div></div><span className="badge good"><Check size={11} />en place</span></div>
            <div className="list-row"><ShieldCheck size={17} className="faint" /><div className="grow"><div className="t">Audit de sécurité indépendant</div><div className="s" style={{ whiteSpace: 'normal' }}>Test d'intrusion de la console par un tiers, résumé publié.</div></div><span className="badge info"><Clock3 size={11} />prévu</span></div>
            <div className="list-row"><FileText size={17} className="faint" /><div className="grow"><div className="t">Versions signées et SBOM</div><div className="s" style={{ whiteSpace: 'normal' }}>Image signée (cosign), inventaire des composants, journal des modifications.</div></div><span className="badge info"><Clock3 size={11} />prévu</span></div>
          </div>
        </Card>
      </div>
    </>
  );
  if (!standalone) return body;
  return (
    <div className="public-page">
      <header className="public-head"><SygnxLogo height={34} on="auto" /></header>
      <main className="page">{body}</main>
    </div>
  );
}
