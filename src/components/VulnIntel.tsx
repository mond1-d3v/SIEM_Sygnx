// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Veille vulnérabilités : catalogue CISA KEV complet et fiche de n'importe quelle CVE (CVSS NVD, EPSS FIRST, KEV).
// Espace réel : données officielles servies par le serveur Sygnx. Démo : données fictives générées localement.
import { useEffect, useMemo, useState } from 'react';
import { Flame, Search, ExternalLink, Skull, Loader2, ChevronLeft, ChevronRight, ShieldAlert } from 'lucide-react';
import { Card, Segmented } from './ui';
import { DemoNotice } from './DemoNotice';
import { demoRng } from '../lib/demo';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { record } from '../activity/journal';

export interface KevItem { id: string; vendor: string; product: string; name: string; added: string; due: string; ransomware: boolean; desc: string; action: string; cwes: string[]; epss: number | null; epssPct: number | null; cvss: number | null; severity: string; vector: string }
interface Feeds { kev: number; kevAt: number | null; epss: number; epssDate?: string; cvss: number; kevWithCvss: number; cvssQueue: number; nvdKey: boolean }
interface CveCard { id: string; cvss: { score: number | null; severity: string; vector: string; version: string; source: string; published: string; desc: string; cwe: string; refs: string[] } | null; epss: { p: number; pct: number | null } | null; kev: Omit<KevItem, 'epss' | 'epssPct' | 'cvss' | 'severity' | 'vector'> | null; fleet: string[] }

const sevColor = (s: number | null) => (s == null ? 'var(--text-3)' : s >= 9 ? 'var(--crit)' : s >= 7 ? 'var(--serious)' : s >= 4 ? 'var(--warn)' : 'var(--s1)');
const pct = (p: number | null | undefined) => (p == null ? '—' : `${(p * 100).toFixed(p < 0.01 ? 2 : 1)} %`);
const date = (d: string) => (d ? new Date(d).toLocaleDateString('fr-FR') : '—');

/* ------------------------------------------------------------------ Données fictives (démo) */
const DEMO_VENDORS = [['Démo Systems', 'PareFeu OS'], ['Exemple Corp', 'Passerelle VPN'], ['Fictif Soft', 'Serveur de messagerie'], ['Acme Démo', 'Gestionnaire de fichiers'], ['Contoso Démo', 'Console d\'administration'], ['Démo Networks', 'Routeur SD-WAN']];
function demoKev(): KevItem[] {
  const r = demoRng('kev-demo');
  return Array.from({ length: 36 }, (_, i) => {
    const [vendor, product] = DEMO_VENDORS[i % DEMO_VENDORS.length];
    const d = new Date(Date.UTC(2026, 11, 14) - i * 86_400_000 * (1 + Math.floor(r() * 3)));
    const cvss = Math.round((6 + r() * 4) * 10) / 10;
    return { id: `CVE-2026-9${String(1000 + i * 37).padStart(4, '0')}`, vendor, product, name: `${product} — faille fictive n° ${i + 1}`, added: d.toISOString().slice(0, 10), due: new Date(d.getTime() + 21 * 86_400_000).toISOString().slice(0, 10),
      ransomware: r() < 0.2, desc: 'Vulnérabilité inventée pour la démonstration : elle n\'existe pas.', action: 'Appliquer le correctif de l\'éditeur (exemple).', cwes: ['CWE-787'], epss: Math.round(r() * 0.9 * 1e5) / 1e5, epssPct: r(), cvss, severity: cvss >= 9 ? 'critical' : 'high', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' };
  });
}
function demoCard(id: string): CveCard {
  const r = demoRng(id);
  const score = Math.round((3 + r() * 7) * 10) / 10;
  const inKev = r() < 0.35;
  return {
    id, fleet: r() < 0.5 ? ['web-front-01', 'db-pg-primary'].slice(0, 1 + Math.floor(r() * 2)) : [],
    cvss: { score, severity: score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N', version: '3.1', source: 'Démo (fictif)', published: '2026-11-02', desc: 'Fiche inventée pour la démonstration. Dans l\'espace réel, Sygnx affiche ici la description officielle de la NVD.', cwe: 'CWE-79', refs: [] },
    epss: { p: Math.round(r() * 0.6 * 1e4) / 1e4, pct: r() },
    kev: inKev ? { id, vendor: 'Démo Systems', product: 'Produit fictif', name: 'Exemple d\'entrée KEV', added: '2026-11-20', due: '2026-12-11', ransomware: false, desc: 'Entrée fictive.', action: 'Exemple d\'action requise.', cwes: [] } : null,
  };
}

/* ------------------------------------------------------------------ Catalogue CISA KEV */
export function KevCatalog({ onOpen }: { onOpen: (id: string) => void }) {
  const [q, setQ] = useState('');
  const [rw, setRw] = useState(false);
  const [sort, setSort] = useState<'added' | 'epss' | 'cvss'>('added');
  const [page, setPage] = useState(0);
  const [live, setData] = useState<{ total: number; ransomware: number; items: KevItem[]; feeds?: Feeds } | null>(null);
  const [err, setErr] = useState('');
  const per = 25;
  const demo = useMemo(() => {
    if (!DEMO) return null;
    const all = demoKev();
    const l = all.filter(k => (!q || `${k.id} ${k.vendor} ${k.product} ${k.name}`.toLowerCase().includes(q.toLowerCase())) && (!rw || k.ransomware))
      .sort((a, b) => sort === 'epss' ? (b.epss ?? 0) - (a.epss ?? 0) : sort === 'cvss' ? (b.cvss ?? 0) - (a.cvss ?? 0) : b.added.localeCompare(a.added));
    return { total: l.length, ransomware: all.filter(k => k.ransomware).length, items: l.slice(page * per, page * per + per) };
  }, [q, rw, sort, page]);
  const data = demo ?? live;
  useEffect(() => {
    if (DEMO) return;
    const ctl = new AbortController();
    const t = setTimeout(() => {
      api<{ total: number; ransomware: number; items: KevItem[]; feeds: Feeds }>(`/api/vulns/kev?q=${encodeURIComponent(q)}&ransomware=${rw ? 1 : 0}&sort=${sort}&offset=${page * per}&limit=${per}`, { signal: ctl.signal })
        .then(d => { setData(d); setErr(''); }, e => { if (!(e instanceof DOMException)) setErr(errorText(e)); });
    }, 250);
    return () => { clearTimeout(t); ctl.abort(); };
  }, [q, rw, sort, page]);
  const f = live?.feeds;
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / per));
  return (
    <>
      {DEMO && <DemoNotice what="Ce catalogue contient des failles inventées (identifiants CVE-2026-9xxxx inexistants)." />}
      <Card className="flush">
        <div style={{ padding: '16px 16px 0' }}>
          <div className="row wrap" style={{ gap: 10 }}>
            <div className="search" style={{ maxWidth: 380 }}><Search size={15} /><input value={q} maxLength={100} onChange={e => { setQ(e.target.value); setPage(0); }} placeholder="CVE, éditeur, produit (ex. Fortinet, Exchange)…" /></div>
            <button className={`chip ${rw ? 'on' : ''}`} onClick={() => { setRw(x => !x); setPage(0); }}><Skull size={13} />Utilisées par des rançongiciels{data ? ` · ${data.ransomware}` : ''}</button>
            <div className="row" style={{ marginLeft: 'auto', gap: 8 }}><span className="faint" style={{ fontSize: 12.5 }}>Trier par</span>
              <Segmented value={sort} onChange={v => { setSort(v); setPage(0); }} options={[{ v: 'added', l: 'Ajout' }, { v: 'epss', l: 'EPSS' }, { v: 'cvss', l: 'CVSS' }]} /></div>
          </div>
          <p className="faint" style={{ fontSize: 12, margin: '10px 0 12px' }}>
            {DEMO ? 'Démo : 36 entrées fictives.' : f ? <>Catalogue officiel CISA KEV : <b>{f.kev}</b> failles exploitées{f.kevAt ? ` (mis à jour le ${new Date(f.kevAt).toLocaleDateString('fr-FR')})` : ''} · EPSS FIRST : {f.epss.toLocaleString('fr-FR')} CVE notées{f.epssDate ? ` au ${date(f.epssDate)}` : ''} · CVSS NVD récupéré pour {f.kevWithCvss} / {f.kev} entrées KEV{f.cvssQueue ? ` (récupération en cours : ${f.cvssQueue} restantes${f.nvdKey ? '' : ', plus rapide avec une clé API NVD : SYGNX_NVD_KEY'})` : ''}.</> : 'Chargement du catalogue…'}
          </p>
          {err && <div className="field-err" style={{ marginBottom: 10 }}>{err}</div>}
        </div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>CVE</th><th>Éditeur · produit</th><th>CVSS</th><th>EPSS</th><th>Ajout KEV</th><th>Échéance CISA</th></tr></thead>
          <tbody>{(data?.items ?? []).map(k => (
            <tr key={k.id} className="clickable" onClick={() => onOpen(k.id)}>
              <td><div className="row" style={{ gap: 6 }}><b className="mono">{k.id}</b>{k.ransomware && <span className="badge crit" title="Utilisée dans des campagnes de rançongiciel"><Skull size={11} />Rançongiciel</span>}</div><div className="muted" style={{ fontSize: 12.5, maxWidth: 420 }}>{k.name}</div></td>
              <td style={{ fontSize: 13 }}><b>{k.vendor}</b><div className="faint">{k.product}</div></td>
              <td>{k.cvss != null ? <b style={{ color: sevColor(k.cvss) }}>{k.cvss.toFixed(1)}</b> : <span className="faint" title="Score en cours de récupération auprès de la NVD">…</span>}</td>
              <td style={{ width: 140 }}><div className="row" style={{ gap: 8 }}><div className="meter" style={{ flex: 1 }}><span style={{ width: `${(k.epss ?? 0) * 100}%`, background: (k.epss ?? 0) > .3 ? 'var(--crit)' : (k.epss ?? 0) > .05 ? 'var(--warn)' : 'var(--s1)' }} /></div><b className="num" style={{ fontSize: 12 }}>{pct(k.epss)}</b></div></td>
              <td className="muted" style={{ whiteSpace: 'nowrap' }}>{date(k.added)}</td>
              <td className="muted" style={{ whiteSpace: 'nowrap' }}>{date(k.due)}</td>
            </tr>))}</tbody>
        </table></div>
        {data && !data.items.length && <div className="empty">Aucune entrée ne correspond.</div>}
        {!data && !err && <div className="empty"><Loader2 size={18} className="spin" /></div>}
        {pages > 1 && <div className="row" style={{ justifyContent: 'flex-end', gap: 8, padding: 12 }}>
          <span className="faint" style={{ fontSize: 12.5 }}>Page {page + 1} / {pages} · {data?.total} entrée(s)</span>
          <button className="icon-btn" aria-label="Page précédente" disabled={page === 0} onClick={() => setPage(p => p - 1)}><ChevronLeft size={15} /></button>
          <button className="icon-btn" aria-label="Page suivante" disabled={page + 1 >= pages} onClick={() => setPage(p => p + 1)}><ChevronRight size={15} /></button>
        </div>}
      </Card>
    </>
  );
}

/* ------------------------------------------------------------------ Fiche CVE */
export function CveLookup({ initial }: { initial?: string }) {
  const [id, setId] = useState(initial ?? '');
  const [card, setCard] = useState<CveCard | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const look = (raw: string) => {
    const v = raw.trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,7}$/.test(v)) { setErr('Identifiant CVE invalide (ex. CVE-2024-3400).'); return; }
    setErr(''); setBusy(true);
    if (DEMO) { setTimeout(() => { setCard(demoCard(v)); setBusy(false); record({ category: 'hunting', action: `Consultation de la fiche ${v} (démo)`, result: 'info' }); }, 500); return; }
    api<CveCard>(`/api/vulns/cve/${v}`).then(c => { setCard(c); record({ category: 'hunting', action: `Consultation de la fiche ${v}`, result: 'info' }); }, e => setErr(errorText(e))).finally(() => setBusy(false));
  };
  useEffect(() => { if (!initial) return; const t = setTimeout(() => look(initial), 0); return () => clearTimeout(t); }, [initial]); // eslint-disable-line react-hooks/exhaustive-deps
  const c = card?.cvss;
  return (
    <>
      {DEMO && <DemoNotice what="La fiche affichée est inventée, quel que soit l'identifiant saisi." />}
      <Card style={{ marginBottom: 16 }}>
        <form className="row wrap" style={{ gap: 10 }} onSubmit={e => { e.preventDefault(); look(id); }}>
          <div className="search" style={{ flex: 1, maxWidth: 420 }}><Search size={15} /><input value={id} maxLength={20} onChange={e => setId(e.target.value)} placeholder="CVE-2024-3400" className="mono" spellCheck={false} /></div>
          <button className="btn primary" disabled={busy || !id.trim()}>{busy ? <Loader2 size={15} className="spin" /> : <Search size={15} />}Rechercher</button>
          <span className="faint" style={{ fontSize: 12.5 }}>Sources : NIST NVD (CVSS), FIRST EPSS, CISA KEV</span>
        </form>
        {err && <div className="field-err" style={{ marginTop: 8 }}>{err}</div>}
      </Card>
      {card && (
        <Card title={<span className="mono">{card.id}</span>} sub={c?.source ? `Score : ${c.source}${c.published ? ` · publiée le ${date(c.published)}` : ''}` : 'Aucune donnée CVSS trouvée'}
          right={!DEMO && <a className="btn sm" href={`https://nvd.nist.gov/vuln/detail/${card.id}`} target="_blank" rel="noopener noreferrer"><ExternalLink size={14} />Fiche NVD</a>}>
          <div className="intel-grid">
            <div className="stat-mini"><span className="l">CVSS {c?.version}</span><span className="v" style={{ color: sevColor(c?.score ?? null) }}>{c?.score ?? '—'}</span></div>
            <div className="stat-mini"><span className="l">EPSS (30 j)</span><span className="v">{pct(card.epss?.p)}</span></div>
            <div className="stat-mini"><span className="l">Centile EPSS</span><span className="v">{card.epss?.pct != null ? `${Math.round(card.epss.pct * 100)}e` : '—'}</span></div>
            <div className="stat-mini"><span className="l">CISA KEV</span><span className="v" style={{ color: card.kev ? 'var(--crit)' : undefined }}>{card.kev ? 'Exploitée' : 'Non listée'}</span></div>
          </div>
          {c?.vector && <div className="mono faint" style={{ fontSize: 12, marginBottom: 10, wordBreak: 'break-all' }}>{c.vector}{c.cwe ? ` · ${c.cwe}` : ''}</div>}
          {c?.desc && <p style={{ marginTop: 0, fontSize: 13.5 }}>{c.desc}</p>}
          {card.kev && <div className="row" style={{ alignItems: 'flex-start', gap: 10, padding: 12, borderRadius: 12, background: 'var(--crit-soft)', marginBottom: 12, fontSize: 13 }}>
            <Flame size={16} color="var(--crit)" style={{ flex: 'none', marginTop: 1 }} />
            <div><b>Activement exploitée (CISA KEV)</b> · {card.kev.vendor} {card.kev.product} · ajoutée le {date(card.kev.added)}, correction exigée avant le {date(card.kev.due)}{card.kev.ransomware ? ' · utilisée par des rançongiciels' : ''}.<div className="muted" style={{ marginTop: 4 }}>{card.kev.action}</div></div>
          </div>}
          <div className="row" style={{ gap: 8, fontSize: 13 }}><ShieldAlert size={15} className="faint" />{card.fleet.length ? <>Présente sur votre parc : <b>{card.fleet.join(', ')}</b></> : 'Aucune machine de votre parc n\'a cette CVE en attente de correctif.'}</div>
          {c?.refs.length ? <div style={{ marginTop: 12 }}><div className="faint" style={{ fontSize: 12, marginBottom: 4 }}>Références</div>{c.refs.map(u => <div key={u} style={{ fontSize: 12.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}><a href={u} target="_blank" rel="noopener noreferrer">{u}</a></div>)}</div> : null}
        </Card>
      )}
    </>
  );
}
