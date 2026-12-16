// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { MapPin, Server, ShieldCheck, Bug, FileText, Lock, Check, ArrowLeft, Building, Eye, Clock3, Sparkles } from 'lucide-react';
import { CREDITS, copyright } from '../lib/credits';
import { Card, IconTile, SygnxLogo, Help } from '../components/ui';
import { toast } from '../components/toast';
import { plans } from '../data/pricing';
import { PAGE_HELP } from '../data/help';

// Engagements de souveraineté et de transparence. Les statuts sont volontairement honnêtes :
// ce qui est prévu est marqué « prévu », jamais présenté comme acquis.
const SOVEREIGN = [
  { icon: MapPin, t: 'Données hébergées en France', d: 'Deux centres de données en France, réplication entre les deux. Aucune donnée client transférée hors de l\'Union européenne.', s: 'en place', ok: true },
  { icon: Building, t: 'Opérateur européen, droit français', d: 'Contrat et hébergement soumis au droit français : pas d\'exposition aux lois extraterritoriales non européennes.', s: 'en place', ok: true },
  { icon: ShieldCheck, t: 'Qualification SecNumCloud', d: 'Hébergement sur une offre qualifiée SecNumCloud pour les clients des secteurs sensibles et du public.', s: 'prévu', ok: false },
  { icon: Server, t: 'Option sur site, même déconnectée', d: 'Sygnx s\'installe aussi chez vous (machine virtuelle), y compris sur un réseau isolé d\'Internet.', s: 'prévu', ok: false },
];
const OWN = [
  'Politique de sécurité du contenu (CSP) stricte et Trusted Types : aucun script injecté ne peut s\'exécuter',
  'Session à expiration (inactivité et durée maximale), identifiant renouvelé à chaque connexion',
  'MFA obligatoire pour toute action privilégiée (correctifs root, tests d\'intrusion)',
  'Journal d\'activité chaîné par SHA-256, vérifiable et exportable',
  'En-têtes HSTS, anti-iframe, isolation entre origines ; aucune ressource tierce (pas de CDN)',
  'Dépendances auditées : 0 vulnérabilité connue, aucun script d\'installation exécuté',
];

export default function Trust({ standalone, onBack }: { standalone?: boolean; onBack?: () => void }) {
  const body = (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Confiance, souveraineté et tarifs<Help text={PAGE_HELP.trust} label="Confiance, souveraineté et tarifs" /></h1><p className="page-sub">Où sont vos données, comment nous protégeons Sygnx lui-même, et combien cela coûte, sans surprise</p></div>
        {standalone && <div className="page-actions"><button className="btn" onClick={onBack}><ArrowLeft size={15} />Retour</button></div>}
      </div>
      <Card style={{ marginBottom: 16 }} title="Auteur et propriété" sub={CREDITS.license}>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>{CREDITS.product} est conçu et développé par <b>{CREDITS.author}</b> ({CREDITS.handle}). {copyright}. Toute reproduction, modification ou redistribution, totale ou partielle, sans autorisation écrite de l'auteur est interdite. Le certificat d'authenticité (empreintes SHA-256 du code source) est publié avec le dépôt : <span className="mono">AUTHENTICITY.md</span>.</p>
      </Card>
      <div className="grid g-12">
        {SOVEREIGN.map(x => (
          <Card key={x.t} className="c-3">
            <IconTile size="lg" color={x.ok ? 'var(--good)' : 'var(--s2)'}><x.icon size={20} /></IconTile>
            <div className="row" style={{ gap: 8, margin: '12px 0 4px' }}><b>{x.t}</b></div>
            <div className="muted" style={{ fontSize: 13 }}>{x.d}</div>
            <span className={`badge ${x.ok ? 'good' : 'info'}`} style={{ marginTop: 10 }}>{x.ok ? <Check size={11} /> : <Clock3 size={11} />}{x.s}</span>
          </Card>))}

        <Card className="c-7" title="Comment nous protégeons Sygnx" sub="Un outil de sécurité doit lui-même être irréprochable" icon={<Lock size={18} className="faint" />}>
          <div className="col" style={{ gap: 9 }}>{OWN.map(o => <div key={o} className="row" style={{ gap: 9, fontSize: 13.5, alignItems: 'flex-start' }}><Check size={16} color="var(--good)" style={{ flex: 'none', marginTop: 2 }} />{o}</div>)}</div>
        </Card>
        <Card className="c-5" title="Transparence" icon={<Eye size={18} className="faint" />}>
          <div className="list">
            <div className="list-row"><Bug size={17} className="faint" /><div className="grow"><div className="t">Signaler une faille</div><div className="s" style={{ whiteSpace: 'normal' }}>Contact et règles de divulgation dans /.well-known/security.txt (RFC 9116)</div></div><a className="btn sm" href="/.well-known/security.txt" target="_blank" rel="noopener noreferrer">Ouvrir</a></div>
            <div className="list-row"><Bug size={17} className="faint" /><div className="grow"><div className="t">Programme de bug bounty</div><div className="s" style={{ whiteSpace: 'normal' }}>Sur une plateforme européenne (type YesWeHack), avec récompenses</div></div><span className="badge info">prévu</span></div>
            <div className="list-row"><FileText size={17} className="faint" /><div className="grow"><div className="t">Rapport de test d'intrusion de Sygnx</div><div className="s" style={{ whiteSpace: 'normal' }}>Audit par un prestataire indépendant avant la mise en production ; synthèse publiée ici</div></div><span className="badge info">prévu</span></div>
            <div className="list-row"><FileText size={17} className="faint" /><div className="grow"><div className="t">RGPD et accord de sous-traitance (DPA)</div><div className="s" style={{ whiteSpace: 'normal' }}>Durées de conservation réglables, liste des sous-traitants, droit d'accès et d'effacement</div></div><button className="btn sm" onClick={() => toast('Le DPA sera disponible au lancement commercial', 'info')}>Demander</button></div>
          </div>
        </Card>

        <div className="c-12" style={{ marginTop: 6 }}><h2 style={{ fontSize: 18, margin: '0 0 2px' }}>Tarifs publics</h2><p className="muted" style={{ margin: 0, fontSize: 13 }}>Sans engagement. L'offre gratuite n'est pas limitée dans le temps.</p></div>
        {plans.map(p => (
          <Card key={p.name} className="c-3" style={p.featured ? { borderColor: 'var(--accent)', boxShadow: '0 0 0 3px var(--accent-soft)' } : undefined}>
            <div className="row"><b style={{ fontSize: 16 }}>{p.name}</b>{p.featured && <span className="badge accent" style={{ marginLeft: 'auto' }}><Sparkles size={11} />Recommandé</span>}</div>
            <div className="faint" style={{ fontSize: 12.5 }}>{p.desc}</div>
            <div style={{ margin: '12px 0' }}><span style={{ fontSize: 28, fontWeight: 800, letterSpacing: '-.03em' }}>{p.price}</span><span className="faint"> {p.per}</span></div>
            <div className="col" style={{ gap: 7 }}>{p.features.map(f => <div key={f} className="row" style={{ gap: 8, fontSize: 13, alignItems: 'flex-start' }}><Check size={15} color="var(--good)" style={{ flex: 'none', marginTop: 2 }} />{f}</div>)}</div>
          </Card>))}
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
