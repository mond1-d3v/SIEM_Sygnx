import { useCallback, useEffect, useMemo, useState } from 'react';
import { Globe, Search, ShieldCheck, Copy, CheckCircle2, Loader2, Download, Share2, RotateCw, Trash2, Mail, KeyRound, Server, Scale, Lock } from 'lucide-react';
import { Card, Modal, IconTile, SevBadge, Segmented, Help, ExportButton } from '../components/ui';
import { toast } from '../components/toast';
import { record } from '../activity/journal';
import { getSession } from '../security/session';
import { downloadReport, esc, badge, type ReportFormat } from '../lib/report';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { remoteState } from '../data/remote';
import { DOMAIN_RE, normalizeDomain, domains, useDomains, newToken, analyze, build, reports, useReports, type Facts, GRADE_COLOR, PORT_NAME, type DomainProof, type Report, type Section } from '../data/exposure';
import { PAGE_HELP } from '../data/help';

const STEPS = ['Énumération des sous-domaines (journaux de certificats, DNS)', 'Ports et services exposés', 'Certificats et protocoles TLS', 'Messagerie : SPF, DKIM, DMARC', "Fuites d'identifiants publiques", 'Vulnérabilités connues des services visibles'];
const SECTIONS: Section[] = ['Services exposés', 'Vulnérabilités', 'Certificats TLS', 'Messagerie', 'Fuites'];
const RISKY = new Set([21, 22, 3389, 8080, 3306]);

export default function Exposure() {
  const demoProofs = useDomains();
  const demoHistory = useReports();
  // Espace réel : domaines, preuves et diagnostics sont tenus par le serveur (partagés par toute l'équipe).
  const [liveProofs, setLiveProofs] = useState<DomainProof[]>([]);
  const [liveHistory, setLiveHistory] = useState<Report[]>([]);
  const load = useCallback(() => { if (!DEMO) void api<{ domains: DomainProof[]; scans: Facts[] }>('/api/exposure').then(r => { setLiveProofs(r.domains); setLiveHistory(r.scans.map(f => build(f))); }, () => undefined); }, []);
  useEffect(load, [load]);
  const proofs = DEMO ? demoProofs : liveProofs;
  const history = DEMO ? demoHistory : liveHistory;
  const admin = DEMO || remoteState().me?.role === 'admin';
  const [input, setInput] = useState('');
  const [err, setErr] = useState('');
  const [verify, setVerify] = useState<DomainProof | null>(null);
  const [running, setRunning] = useState<{ domain: string; step: number } | null>(null);
  const [shownAt, setShownAt] = useState<string | null>(null);
  const report = history.find(r => r.at === shownAt) ?? history[history.length - 1] ?? null;

  useEffect(() => {
    if (!running) return;
    if (!DEMO) { // étapes affichées pendant la vraie collecte, sans dépasser l'avant-dernière
      const t = setTimeout(() => setRunning(r => (r && r.step < STEPS.length - 2 ? { ...r, step: r.step + 1 } : r)), 4000);
      return () => clearTimeout(t);
    }
    const t = setTimeout(() => {
      if (running.step + 1 < STEPS.length) { setRunning({ ...running, step: running.step + 1 }); return; }
      const r = analyze(running.domain);
      reports.set(l => [...l, r].slice(-30));
      setShownAt(r.at); setRunning(null);
      record({ category: 'exposure', action: `Diagnostic d'exposition terminé : note ${r.grade} (${r.score}/100)`, target: r.domain, changes: [`${r.issues.length} problème(s)`, `${r.hosts.length} hôte(s) exposé(s)`, `${r.leaks} adresse(s) dans des fuites`] });
    }, 650);
    return () => clearTimeout(t);
  }, [running]);

  const submit = (e?: React.FormEvent) => {
    e?.preventDefault();
    const d = normalizeDomain(input);
    if (!DOMAIN_RE.test(d)) { setErr('Nom de domaine invalide (ex. exemple.fr).'); return; }
    setErr('');
    const p = proofs.find(x => x.domain === d);
    if (p?.verifiedAt) return start(d);
    if (!DEMO) {
      if (!admin) { setErr('Ajout de domaine réservé aux administrateurs.'); return; }
      void api<DomainProof>('/api/exposure/domains', { body: { domain: d } }).then(np => { setLiveProofs(l => [...l.filter(x => x.domain !== np.domain), np]); setVerify(np); }, e => setErr(errorText(e)));
      return;
    }
    const proof = p ?? { domain: d, token: newToken(), method: 'dns' as const, verifiedAt: null, attestedBy: null };
    if (!p) domains.set(l => [...l, proof].slice(-50));
    setVerify(proof);
  };
  const start = (d: string) => {
    setRunning({ domain: d, step: 0 });
    if (DEMO) { record({ category: 'exposure', action: "Lancement d'un diagnostic d'exposition", target: d, result: 'info' }); return; }
    api<Facts>('/api/exposure/scan', { body: { domain: d } }).then(f => {
      const r = build(f);
      setLiveHistory(l => [...l, r].slice(-30)); setShownAt(r.at);
      toast(`Diagnostic terminé : note ${r.grade}`);
    }, e => toast(errorText(e), 'crit')).finally(() => setRunning(null));
  };
  const removeDomain = (p: DomainProof) => {
    if (DEMO) { domains.set(l => l.filter(x => x.domain !== p.domain)); record({ category: 'exposure', action: 'Domaine retiré', target: p.domain }); return; }
    api(`/api/exposure/domains/${p.domain}/delete`, { method: 'POST' }).then(() => setLiveProofs(l => l.filter(x => x.domain !== p.domain)), e => toast(errorText(e), 'crit'));
  };

  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Exposition externe<Help text={PAGE_HELP.exposure} label="Exposition externe" /></h1><p className="page-sub">Ce qu'un attaquant voit de vous depuis Internet : résultat en quelques minutes, sans agent à installer</p></div>
      </div>
      <div className="grid g-12">
        <Card className="c-12">
          <form className="expo-form" onSubmit={submit} noValidate>
            <IconTile size="lg"><Globe size={22} /></IconTile>
            <div className="grow">
              <label htmlFor="expo-dom" className="expo-label">Votre nom de domaine</label>
              <div className="row" style={{ gap: 8 }}>
                <input id="expo-dom" className="input" style={{ flex: 1, height: 40 }} placeholder="exemple.fr" value={input} maxLength={253} autoCapitalize="none" spellCheck={false} onChange={e => setInput(e.target.value)} disabled={!!running} />
                <button className="btn primary" style={{ height: 40 }} disabled={!!running || !input.trim()}><Search size={15} />Analyser</button>
              </div>
              {err && <div className="field-err">{err}</div>}
              <div className="faint expo-legal"><Scale size={13} />Analyse réservée aux domaines dont vous prouvez la propriété : analyser un système sans autorisation est puni par l'article 323-1 du Code pénal.</div>
            </div>
          </form>
        </Card>

        {running && (
          <Card className="c-12" title={`Analyse de ${running.domain}`} sub="Collecte passive, sauf le test des ports courants">
            <div className="expo-steps">{STEPS.map((s, i) => (
              <div key={s} className={i < running.step ? 'done' : i === running.step ? 'on' : ''}>
                {i < running.step ? <CheckCircle2 size={16} /> : i === running.step ? <Loader2 size={16} className="spin" /> : <span className="dotc" />}{s}
              </div>))}
            </div>
          </Card>
        )}

        {report && !running && <ReportView r={report} onRerun={() => start(report.domain)} />}

        <Card className="c-6" title="Domaines vérifiés" sub="Seuls ces domaines peuvent être analysés" icon={<ShieldCheck size={18} className="faint" />}>
          <div className="list">{proofs.map(p => (
            <div className="list-row" key={p.domain}>
              <div className="grow"><div className="t mono">{p.domain}</div><div className="s">{p.verifiedAt ? `Vérifié le ${new Date(p.verifiedAt).toLocaleDateString('fr-FR')} (${p.method === 'dns' ? 'DNS TXT' : 'fichier'}) · attesté par ${p.attestedBy}` : 'En attente de vérification'}</div></div>
              {p.verifiedAt ? <button className="btn sm" onClick={() => { setInput(p.domain); start(p.domain); }} disabled={!!running}>Analyser</button> : <button className="btn sm primary" onClick={() => setVerify(p)}>Vérifier</button>}
              <button className="icon-btn" aria-label={`Retirer ${p.domain}`} onClick={() => removeDomain(p)}><Trash2 size={15} /></button>
            </div>))}
            {!proofs.length && <div className="empty" style={{ padding: 20 }}>Aucun domaine.</div>}
          </div>
        </Card>
        <Card className="c-6" title="Diagnostics précédents" sub="Suivez l'évolution de votre note">
          <div className="list">{[...history].reverse().slice(0, 8).map(r => (
            <button className="list-row" key={r.at} onClick={() => setShownAt(r.at)}>
              <span className="grade-sm" style={{ background: GRADE_COLOR[r.grade] }}>{r.grade}</span>
              <div className="grow" style={{ textAlign: 'left' }}><div className="t mono">{r.domain}</div><div className="s">{new Date(r.at).toLocaleString('fr-FR')} · {r.issues.length} problème(s)</div></div>
              <b>{r.score}/100</b>
            </button>))}
            {!history.length && <div className="empty" style={{ padding: 20 }}>Lancez votre premier diagnostic ci-dessus.</div>}
          </div>
        </Card>
      </div>
      {verify && <VerifyModal proof={verify} onClose={() => setVerify(null)} onVerified={np => { setVerify(null); if (!DEMO) setLiveProofs(l => l.map(x => (x.domain === np.domain ? np : x))); start(np.domain); }} />}
    </>
  );
}

function VerifyModal({ proof, onClose, onVerified }: { proof: DomainProof; onClose: () => void; onVerified: (p: DomainProof) => void }) {
  const [failed, setFailed] = useState('');
  const [method, setMethod] = useState(proof.method);
  const [attest, setAttest] = useState(false);
  const [checking, setChecking] = useState(false);
  const value = `sygnx-verification=${proof.token}`;
  const where = method === 'dns' ? `_sygnx-challenge.${proof.domain}  TXT  "${value}"` : `https://${proof.domain}/.well-known/sygnx-verification.txt\n\n${value}`;
  const check = () => {
    setChecking(true); setFailed('');
    if (!DEMO) {
      api<DomainProof>(`/api/exposure/domains/${proof.domain}/verify`, { body: { method, attest: true } }).then(np => {
        record({ category: 'exposure', action: 'Propriété du domaine vérifiée', target: proof.domain });
        toast(`${proof.domain} vérifié`); onVerified(np);
      }, e => setFailed(errorText(e))).finally(() => setChecking(false));
      return;
    }
    setTimeout(() => {
      const by = getSession()?.user ?? 'inconnu';
      domains.set(l => l.map(x => x.domain === proof.domain ? { ...x, method, verifiedAt: new Date().toISOString(), attestedBy: by } : x));
      record({ category: 'exposure', action: 'Propriété du domaine vérifiée', target: proof.domain, changes: [`Méthode : ${method === 'dns' ? 'enregistrement DNS TXT' : 'fichier .well-known'}`, `Attestation d'autorisation : ${by}`] });
      toast(`${proof.domain} vérifié`); onVerified({ ...proof, method, verifiedAt: new Date().toISOString(), attestedBy: by });
    }, 1400);
  };
  return (
    <Modal title={`Prouver la propriété de ${proof.domain}`} icon={<IconTile><KeyRound size={17} /></IconTile>} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Plus tard</button><button className="btn primary" disabled={!attest || checking} onClick={check}>{checking ? <Loader2 size={15} className="spin" /> : <ShieldCheck size={15} />}{checking ? 'Vérification…' : 'Vérifier'}</button></>}>
      <p className="muted" style={{ marginTop: 0 }}>Nous n'analysons que les domaines dont vous êtes responsable. Publiez la preuve ci-dessous, puis cliquez sur Vérifier.</p>
      <div className="field"><label>Méthode</label><Segmented value={method} onChange={setMethod} options={[{ v: 'dns', l: 'Enregistrement DNS TXT' }, { v: 'file', l: 'Fichier sur le site web' }]} /></div>
      <div className="field"><label>{method === 'dns' ? 'Enregistrement à créer chez votre hébergeur DNS' : 'Fichier à publier'}</label>
        <div className="code" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{where}</div>
        <button className="btn sm" style={{ alignSelf: 'flex-start' }} onClick={() => { navigator.clipboard?.writeText(value).then(() => toast('Valeur copiée', 'info'), () => toast('Copie impossible', 'crit')); }}><Copy size={13} />Copier la valeur</button>
      </div>
      {method === 'dns' ? (
        <details className="howto">
          <summary>Pas à pas chez votre hébergeur DNS (OVHcloud, Gandi, Cloudflare, Ionos…) · aucun certificat nécessaire</summary>
          <ol>
            <li>Ouvrez la <b>zone DNS</b> de <b>{proof.domain}</b> dans l'espace client de votre hébergeur de domaine.</li>
            <li>Ajoutez un enregistrement de type <b>TXT</b> :
              <dl className="howto-kv">
                <dt>Sous-domaine / nom / hôte</dt><dd className="mono">_sygnx-challenge</dd>
                <dt>Type</dt><dd className="mono">TXT</dd>
                <dt>Valeur</dt><dd className="mono">{value}</dd>
                <dt>TTL</dt><dd className="mono">300 (ou la valeur par défaut)</dd>
              </dl>
              <span className="faint">Certains hébergeurs ajoutent le domaine tout seul : n'écrivez pas <span className="mono">_sygnx-challenge.{proof.domain}</span> en entier, sinon le nom sera doublé.</span></li>
            <li>Patientez quelques minutes, puis contrôlez depuis un terminal :<div className="code">nslookup -type=TXT _sygnx-challenge.{proof.domain}</div><span className="faint">La valeur ci-dessus doit apparaître.</span></li>
            <li>Cochez l'attestation, puis cliquez sur <b>Vérifier</b>. Laissez l'enregistrement en place : il pourra être retiré quand vous ne voudrez plus analyser ce domaine.</li>
          </ol>
        </details>
      ) : (
        <p className="faint" style={{ fontSize: 12.5, margin: '0 0 10px' }}>Le fichier est lu en <b>HTTPS</b>, sans redirection : votre site doit avoir un certificat valide. Sans site HTTPS, utilisez l'enregistrement DNS TXT, qui ne demande aucun certificat.</p>
      )}
      <label className="check-line"><input type="checkbox" checked={attest} onChange={e => setAttest(e.target.checked)} />
        <span>J'atteste être responsable de ce domaine, ou disposer d'une autorisation écrite de son propriétaire, pour en faire analyser l'exposition. Mon identité et cette attestation sont enregistrées dans le journal.</span></label>
      {failed && <div className="field-err" role="alert">{failed}</div>}
      <div className="row faint" style={{ gap: 8, fontSize: 12.5, marginTop: 10 }}><Lock size={13} />{DEMO ? 'Démonstration : la vérification est simulée.' : 'Le serveur interroge le DNS (ou télécharge le fichier) en direct. La propagation DNS peut prendre quelques minutes : laissez la preuve en place.'}</div>
    </Modal>
  );
}

function ReportView({ r, onRerun }: { r: Report; onRerun: () => void }) {
  const [sec, setSec] = useState<Section | 'Tout'>('Tout');
  const counts = useMemo(() => ({ c: r.issues.filter(i => i.sev === 'critical').length, h: r.issues.filter(i => i.sev === 'high').length }), [r]);
  const shown = r.issues.filter(i => sec === 'Tout' || i.section === sec);
  const summary = `${r.domain} obtient la note ${r.grade} (${r.score}/100) au diagnostic d'exposition Sygnx : ${counts.c} problème(s) critique(s), ${counts.h} élevé(s).`;
  const exportIt = (fmt: ReportFormat) => {
    const tone = (s: string) => (s === 'critical' || s === 'high' ? 'ko' : s === 'medium' ? 'mid' : 'na');
    void downloadReport(fmt, `exposition-${r.domain}`, `Exposition externe — ${r.domain}`,
      `<h1>Diagnostic d'exposition externe — ${esc(r.domain)}</h1><p class="sub">${esc(new Date(r.at).toLocaleString('fr-FR'))} · Sygnx</p>
      <div class="kpis"><div class="kpi">Note<b>${esc(r.grade)}</b></div><div class="kpi">Score<b>${r.score}/100</b></div><div class="kpi">Hôtes exposés<b>${r.hosts.length}</b></div><div class="kpi">Adresses dans des fuites<b>${r.leaks ?? 'non vérifié'}</b></div></div>
      <h2>Problèmes détectés</h2><table><tr><th>Gravité</th><th>Problème</th><th>Recommandation</th></tr>${r.issues.map(i => `<tr><td>${badge(i.sev, tone(i.sev))}</td><td><b>${esc(i.title)}</b><br>${esc(i.detail)}</td><td>${esc(i.fix)}</td></tr>`).join('')}</table>
      <h2>Hôtes exposés</h2><table><tr><th>Hôte</th><th>Adresse</th><th>Ports</th><th>Certificat</th></tr>${r.hosts.map(h => `<tr><td>${esc(h.name)}</td><td>${esc(h.ip)}</td><td>${h.ports.map(p => esc(`${p}/${PORT_NAME[p] ?? '?'}`)).join(', ')}</td><td>${h.tls ? esc(h.tls.days < 0 ? 'expiré' : `${h.tls.days} j`) : '—'}</td></tr>`).join('')}</table>
      <h2>Messagerie</h2><p>SPF : ${esc(r.mail.spf)} · DKIM : ${r.mail.dkim ? 'présent' : 'absent'} · DMARC : ${esc(r.mail.dmarc)} · MTA-STS : ${r.mail.mtaSts ? 'présent' : 'absent'}</p>`);
    record({ category: 'export', action: "Export du rapport d'exposition", target: r.domain });
  };
  const mailRows: [string, string, boolean | null][] = [
    ['SPF', r.mail.spf === 'strict' ? 'strict (-all)' : r.mail.spf === 'souple' ? 'souple (~all)' : 'absent', r.mail.spf === 'strict' ? true : r.mail.spf === 'souple' ? null : false],
    ['DKIM', r.mail.dkim ? 'signature trouvée' : 'introuvable', r.mail.dkim],
    ['DMARC', r.mail.dmarc === 'absent' ? 'absent' : `p=${r.mail.dmarc}`, r.mail.dmarc === 'reject' || r.mail.dmarc === 'quarantine' ? true : r.mail.dmarc === 'none' ? null : false],
    ['MTA-STS', r.mail.mtaSts ? 'publié' : 'absent', r.mail.mtaSts ? true : null],
  ];
  return (
    <>
      <Card className="c-12">
        <div className="expo-head">
          <div className="grade" style={{ background: GRADE_COLOR[r.grade] }}>{r.grade}</div>
          <div className="grow">
            <div className="mono faint" style={{ fontSize: 13 }}>{r.domain}</div>
            <div style={{ fontSize: 22, fontWeight: 750, letterSpacing: '-.02em' }}>{r.score}/100 · {r.grade <= 'B' ? 'Bonne hygiène externe' : r.grade <= 'D' ? 'Exposition à réduire' : 'Exposition critique'}</div>
            <div className="row wrap" style={{ gap: 6, marginTop: 6 }}>
              <span className="badge crit">{counts.c} critique(s)</span><span className="badge serious">{counts.h} élevé(s)</span>
              <span className="badge">{r.hosts.length} hôtes exposés</span>{r.leaks !== null && <span className="badge">{r.leaks} adresse(s) dans des fuites</span>}
              {r.notes?.map(n => <div key={n} className="faint" style={{ fontSize: 12, width: '100%' }}>ℹ {n}</div>)}
              <span className="faint" style={{ fontSize: 12 }}>Analyse du {new Date(r.at).toLocaleString('fr-FR')}</span>
            </div>
          </div>
          <div className="row wrap" style={{ gap: 8 }}>
            <button className="btn" onClick={() => { navigator.clipboard?.writeText(summary).then(() => toast('Résumé copié : collez-le dans un e-mail', 'info'), () => toast('Copie impossible', 'crit')); record({ category: 'export', action: "Partage du résumé d'exposition", target: r.domain, result: 'info' }); }}><Share2 size={15} />Partager la note</button>
            <ExportButton onExport={exportIt} icon={<Download size={15} />} label="Exporter" />
            <button className="btn primary" onClick={onRerun}><RotateCw size={15} />Relancer</button>
          </div>
        </div>
      </Card>
      <Card className="c-8" title="Problèmes détectés" sub="Du plus grave au moins grave, avec la correction recommandée">
        <div className="chips" style={{ marginBottom: 4 }}>{(['Tout', ...SECTIONS] as const).map(s => <button key={s} className={`chip ${sec === s ? 'on' : ''}`} onClick={() => setSec(s)}>{s}{s !== 'Tout' && ` · ${r.issues.filter(i => i.section === s).length}`}</button>)}</div>
        <div className="list">{shown.map(i => (
          <div className="list-row" key={i.id} style={{ alignItems: 'flex-start' }}>
            <div style={{ width: 96, flex: 'none' }}><SevBadge sev={i.sev} /></div>
            <div className="grow"><b style={{ fontSize: 13.5 }}>{i.title}</b><div className="muted" style={{ fontSize: 12.5, whiteSpace: 'normal', margin: '3px 0' }}>{i.detail}</div><div style={{ fontSize: 12.5, color: 'var(--accent)' }}>→ {i.fix}</div></div>
            <span className="badge">-{i.penalty} pts</span>
          </div>))}
          {!shown.length && <div className="empty"><CheckCircle2 size={26} color="var(--good)" /><p>Rien à signaler dans cette catégorie.</p></div>}
        </div>
      </Card>
      <div className="c-4 col" style={{ gap: 16 }}>
        <Card title="Messagerie" icon={<Mail size={18} className="faint" />} sub="Protection contre l'usurpation de votre domaine">
          <div className="list">{mailRows.map(([k, v, ok]) => <div className="list-row" key={k}><b style={{ width: 70 }}>{k}</b><span className="grow muted">{v}</span><span className={`badge ${ok === true ? 'good' : ok === false ? 'crit' : 'warn'}`}>{ok === true ? 'OK' : ok === false ? 'absent' : 'à durcir'}</span></div>)}</div>
        </Card>
        <Card title="Fuites d'identifiants" icon={<KeyRound size={18} className="faint" />}>
          {r.leaks === null ? <div className="muted" style={{ fontSize: 13 }}>Non vérifié : aucune base de fuites (Have I Been Pwned Domain Search…) n'est raccordée à ce serveur.</div> : <>
          <div style={{ fontSize: 34, fontWeight: 800, color: r.leaks ? 'var(--crit)' : 'var(--good)' }}>{r.leaks}</div>
          <div className="muted" style={{ fontSize: 13 }}>adresse(s) @{r.domain} présentes dans des fuites publiques. Le détail nominatif n'est communiqué qu'aux administrateurs vérifiés.</div></>}
        </Card>
      </div>
      <Card className="c-12 flush" title="Hôtes et services exposés" icon={<Server size={18} className="faint" />} style={{ padding: 0 }}>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>Hôte</th><th>Adresse</th><th>Ports ouverts</th><th>Certificat</th><th>Émetteur</th></tr></thead>
          <tbody>{r.hosts.map(h => (
            <tr key={h.name}><td className="mono">{h.name}</td><td className="mono faint">{h.ip}</td>
              <td><div className="row wrap" style={{ gap: 4 }}>{h.ports.map(p => <span key={p} className={`badge ${RISKY.has(p) ? 'crit' : ''}`}>{p} {PORT_NAME[p]}</span>)}</div></td>
              <td>{h.tls ? <span className={`badge ${h.tls.days < 0 ? 'crit' : h.tls.days < 21 ? 'warn' : 'good'}`}>{h.tls.days < 0 ? `expiré (${-h.tls.days} j)` : `${h.tls.days} j restants`}</span> : '—'}{h.tls?.old && <span className="badge warn" style={{ marginLeft: 4 }}>TLS 1.0</span>}</td>
              <td className="faint">{h.tls?.issuer}</td></tr>))}</tbody>
        </table></div>
      </Card>
    </>
  );
}
