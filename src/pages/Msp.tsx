// Vue prestataire : les organisations clientes, chacune dans sa propre instance Sygnx, agrégées par leur résumé
// (clé API en lecture seule). Aucune donnée brute ne quitte la console du client.
import { useCallback, useEffect, useState } from 'react';
import { AlarmClock, Building2, ExternalLink, KeyRound, Loader2, Plus, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import { Card, Help, Modal, OtpInput, Ring } from '../components/ui';
import { DemoNotice } from '../components/DemoNotice';
import { toast } from '../components/toast';
import { scoreColor } from '../components/meta';
import { api, errorText } from '../data/api';
import { DEMO } from '../data/mock';
import { ago, currentUser } from '../data/remote';

interface Summary { org: string; version: string; at: number; score: number | null; agents: { total: number; live: number }; incidents: { open: number; critical: number; high: number; oldest: number | null }; coverage: { score: number; gaps: string[] }; nis2: { open: number; overdue: number; next: { incidentId: number; stage: string; dueAt: number } | null }; key: { scope: string; expiresAt: number } | null }
interface Org { id: number; name: string; url: string; createdBy: string; createdAt: number; lastTry: number | null; lastOk: number | null; lastError: string | null; summary: Summary | null }

const H = 3_600_000, D = 24 * H;
const t0 = Date.now();
const demoSum = (o: Partial<Summary>): Summary => ({ org: '', version: '1.4.0', at: t0 - 120_000, score: 80, agents: { total: 10, live: 10 }, incidents: { open: 0, critical: 0, high: 0, oldest: null }, coverage: { score: 80, gaps: [] }, nis2: { open: 0, overdue: 0, next: null }, key: { scope: 'read', expiresAt: t0 + 200 * D }, ...o });
const DEMO_ORGS: Org[] = [
  { id: 1, name: 'Cabinet Morel Avocats', url: 'https://siem.morel-avocats.fr', createdBy: 'visiteur-demo', createdAt: t0 - 90 * D, lastTry: t0 - 120_000, lastOk: t0 - 120_000, lastError: null, summary: demoSum({ org: 'Cabinet Morel', score: 91, agents: { total: 14, live: 14 }, coverage: { score: 95, gaps: ['Exposition Internet'] } }) },
  { id: 2, name: 'Transports Gaillard', url: 'https://sygnx.gaillard-transports.fr', createdBy: 'visiteur-demo', createdAt: t0 - 60 * D, lastTry: t0 - 120_000, lastOk: t0 - 120_000, lastError: null, summary: demoSum({ org: 'Transports Gaillard', score: 58, agents: { total: 42, live: 37 }, incidents: { open: 3, critical: 1, high: 2, oldest: t0 - 5 * H }, coverage: { score: 61, gaps: ['Réseau et pare-feu', 'Activité des processus', 'Identités cloud et SaaS'] }, nis2: { open: 1, overdue: 0, next: { incidentId: 77, stage: 'Notification d\'incident', dueAt: t0 + 41 * H } } }) },
  { id: 3, name: 'Clinique Saint-Roch', url: 'https://securite.clinique-saintroch.fr', createdBy: 'visiteur-demo', createdAt: t0 - 30 * D, lastTry: t0 - 120_000, lastOk: t0 - 120_000, lastError: null, summary: demoSum({ org: 'Clinique Saint-Roch', score: 74, agents: { total: 63, live: 61 }, incidents: { open: 1, critical: 0, high: 1, oldest: t0 - 26 * H }, coverage: { score: 83, gaps: ['Identités cloud et SaaS'] } }) },
  { id: 4, name: 'Mairie de Valcourt', url: 'https://sygnx.valcourt.fr', createdBy: 'visiteur-demo', createdAt: t0 - 12 * D, lastTry: t0 - 120_000, lastOk: t0 - 3 * H, lastError: 'console injoignable (adresse, pare-feu ou certificat)', summary: demoSum({ org: 'Mairie de Valcourt', at: t0 - 3 * H, score: 66, agents: { total: 18, live: 15 }, coverage: { score: 70, gaps: ['Réseau et pare-feu'] }, key: { scope: 'read', expiresAt: t0 + 9 * D } }) },
];

const left = (ms: number) => { const h = Math.round(ms / H); return Math.abs(h) >= 48 ? `${Math.round(h / 24)} j` : `${h} h`; };

export default function Msp() {
  const admin = DEMO || currentUser().role === 'admin';
  const [orgs, setOrgs] = useState<Org[] | null>(() => (DEMO ? DEMO_ORGS : null));
  const [busy, setBusy] = useState(false);
  const [add, setAdd] = useState(false);
  const [del, setDel] = useState<Org | null>(null);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 60_000); return () => clearInterval(t); }, []);
  const load = useCallback(() => { if (!DEMO && admin) api<{ orgs: Org[] }>('/api/msp').then(r => setOrgs(r.orgs), e => toast(errorText(e), 'crit')); }, [admin]);
  useEffect(() => { load(); if (DEMO) return; const t = setInterval(() => { if (!document.hidden) load(); }, 60_000); return () => clearInterval(t); }, [load]);
  const refresh = async () => {
    setBusy(true);
    try { if (DEMO) await new Promise(r => setTimeout(r, 700)); else setOrgs((await api<{ orgs: Org[] }>('/api/msp/refresh', { body: {} })).orgs); toast('Résumés mis à jour', 'good'); }
    catch (e) { toast(errorText(e), 'crit'); }
    finally { setBusy(false); }
  };
  if (!admin) return <Card><div className="empty">Vue réservée aux administrateurs.</div></Card>;
  const list = orgs ?? [];
  const crit = list.reduce((a, o) => a + (o.summary?.incidents.critical ?? 0), 0);
  const nis2 = list.filter(o => o.summary?.nis2.next).length;
  const down = list.filter(o => o.lastError).length;
  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Organisations clientes<Help label="Vue prestataire" text="Pour les prestataires (infogérance, MSSP) : chaque client garde sa propre console Sygnx, avec ses données, ses comptes et ses clés. Cette page agrège leurs résumés (score, incidents, couverture, échéances NIS2), lus avec une clé API en lecture seule créée chez le client. Aucun événement ni nom de compte ne quitte la console du client." /></h1>
          <p className="page-sub">Une console par client, cloisonnement total ; ici, leurs résumés en un coup d'œil</p></div>
        <div className="row" style={{ gap: 8, marginLeft: 'auto' }}>
          <button className="btn" disabled={busy || !list.length} onClick={() => void refresh()}>{busy ? <Loader2 size={15} className="spin" /> : <RefreshCw size={15} />}Actualiser</button>
          <button className="btn primary" onClick={() => setAdd(true)}><Plus size={15} />Ajouter un client</button>
        </div>
      </div>
      {DEMO && <DemoNotice what="Les organisations et leurs résumés sont fictifs ; aucune console n'est contactée." />}
      {orgs === null ? <Card><div className="empty"><Loader2 size={16} className="spin" /> Chargement…</div></Card> : !list.length ? (
        <Card><div className="empty" style={{ padding: 32 }}>
          <Building2 size={28} className="faint" />
          <div style={{ marginTop: 10 }}><b>Aucun client pour l'instant.</b></div>
          <div className="faint" style={{ maxWidth: 560, margin: '6px auto 14px' }}>Dans la console du client : Paramètres › Clés API › nouvelle clé en <b>lecture seule</b>. Puis ajoutez ici l'adresse de sa console et cette clé.</div>
          <button className="btn primary" onClick={() => setAdd(true)}><Plus size={15} />Ajouter un client</button>
        </div></Card>
      ) : <>
        <div className="grid g-12" style={{ marginBottom: 16 }}>
          <Card className="c-3"><div className="faint">Clients</div><div style={{ fontSize: 28, fontWeight: 700 }}>{list.length}</div></Card>
          <Card className="c-3"><div className="faint">Incidents critiques ouverts</div><div style={{ fontSize: 28, fontWeight: 700, color: crit ? 'var(--crit)' : undefined }}>{crit}</div></Card>
          <Card className="c-3"><div className="faint">Échéances NIS2 en cours</div><div style={{ fontSize: 28, fontWeight: 700, color: nis2 ? 'var(--warn-ink)' : undefined }}>{nis2}</div></Card>
          <Card className="c-3"><div className="faint">Consoles injoignables</div><div style={{ fontSize: 28, fontWeight: 700, color: down ? 'var(--crit)' : undefined }}>{down}</div></Card>
        </div>
        <Card className="flush">
          <table className="table">
            <thead><tr><th>Client</th><th>Score</th><th>Incidents ouverts</th><th>Couverture</th><th>Agents</th><th>NIS2</th><th>Synchronisation</th><th /></tr></thead>
            <tbody>{[...list].sort((a, b) => (b.summary?.incidents.critical ?? 0) - (a.summary?.incidents.critical ?? 0) || (a.summary?.score ?? 101) - (b.summary?.score ?? 101)).map(o => {
              const s = o.summary;
              const expiring = s?.key && s.key.expiresAt - now < 14 * D;
              return (
                <tr key={o.id}>
                  <td><b>{o.name}</b><div className="faint mono" style={{ fontSize: 11.5 }}>{o.url.replace(/^https?:\/\//, '')}{s ? ` · v${s.version}` : ''}</div></td>
                  <td>{s?.score != null ? <Ring value={s.score} size={38} stroke={4} color={scoreColor(s.score)}><b style={{ fontSize: 11 }}>{s.score}</b></Ring> : <span className="faint">—</span>}</td>
                  <td>{s ? (s.incidents.open ? <><span className={`badge ${s.incidents.critical ? 'crit' : 'warn'}`}>{s.incidents.open}</span>{s.incidents.critical ? <span className="faint" style={{ fontSize: 12 }}> dont {s.incidents.critical} critique(s)</span> : null}</> : <span className="faint">aucun</span>) : '—'}</td>
                  <td>{s ? <span title={s.coverage.gaps.length ? `Angles morts : ${s.coverage.gaps.join(', ')}` : 'Aucun angle mort'}>{s.coverage.score} %{s.coverage.gaps.length ? <span className="faint" style={{ fontSize: 12 }}> · {s.coverage.gaps[0]}{s.coverage.gaps.length > 1 ? '…' : ''}</span> : null}</span> : '—'}</td>
                  <td>{s ? <span className={s.agents.live < s.agents.total ? 'crit-text' : undefined}>{s.agents.live} / {s.agents.total}</span> : '—'}</td>
                  <td>{s?.nis2.next ? <span className="badge warn" title={`Incident n°${s.nis2.next.incidentId}`}><AlarmClock size={12} />{s.nis2.next.stage} · {s.nis2.next.dueAt > now ? `dans ${left(s.nis2.next.dueAt - now)}` : `en retard de ${left(now - s.nis2.next.dueAt)}`}</span> : <span className="faint">—</span>}</td>
                  <td>{o.lastError ? <span className="crit-text row" style={{ gap: 4, fontSize: 12.5 }} title={o.lastError}><ShieldAlert size={13} />{o.lastError}</span> : <span className="faint">{o.lastOk ? ago(o.lastOk) : '—'}</span>}
                    {expiring && <div className="row" style={{ gap: 4, fontSize: 12, color: 'var(--warn-ink)' }}><KeyRound size={12} />clé expire dans {left(s!.key!.expiresAt - now)}</div>}
                    {s?.key?.scope === 'write' && <div className="faint" style={{ fontSize: 12 }}>clé en écriture : une clé en lecture seule suffit</div>}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    {DEMO ? <button className="btn ghost sm" onClick={() => toast('Démonstration : console fictive.', 'info')}><ExternalLink size={13} />Console</button>
                      : <a className="btn ghost sm" href={o.url} target="_blank" rel="noopener noreferrer"><ExternalLink size={13} />Console</a>}
                    <button className="btn ghost sm" aria-label={`Retirer ${o.name}`} onClick={() => setDel(o)}><Trash2 size={13} /></button>
                  </td>
                </tr>
              );
            })}</tbody>
          </table>
        </Card>
      </>}
      {add && <AddModal onClose={() => setAdd(false)} onDone={o => { setAdd(false); if (o) setOrgs(l => [...(l ?? []), o]); }} />}
      {del && <DeleteModal org={del} onClose={() => setDel(null)} onDone={() => { setOrgs(l => (l ?? []).filter(x => x.id !== del.id)); setDel(null); }} />}
    </>
  );
}

function AddModal({ onClose, onDone }: { onClose: () => void; onDone: (o: Org | null) => void }) {
  const [name, setName] = useState('');
  const [url, setUrl] = useState('https://');
  const [key, setKey] = useState('');
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 700)); toast('Démonstration : ajout simulé, aucune console contactée.', 'info'); onDone(null); return; }
      const r = await api<{ org: Org }>('/api/msp/orgs', { body: { name: name.trim(), url: url.trim(), key: key.trim(), otp } });
      toast(`${r.org.name} ajouté · résumé reçu`, 'good'); onDone(r.org);
    } catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };
  const ok = name.trim().length >= 2 && /^https:\/\/\S+$/.test(url.trim()) && /^sgx_[A-Za-z0-9_-]{40,64}$/.test(key.trim()) && (DEMO || otp.length === 6);
  return (
    <Modal title="Ajouter un client" icon={<Building2 size={16} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn primary" disabled={!ok || busy} onClick={() => void go()}>{busy ? <Loader2 size={14} className="spin" /> : <Plus size={14} />}Tester et ajouter</button></>}>
      <p className="faint" style={{ marginTop: 0, fontSize: 13 }}>Chez le client : Paramètres › Clés API › nouvelle clé en <b>lecture seule</b>. Sygnx lit seulement son résumé ; la clé est chiffrée ici et ne s'affiche plus.</p>
      <div className="field"><label htmlFor="msp-n">Nom du client</label><input id="msp-n" className="input" value={name} onChange={e => setName(e.target.value)} maxLength={80} /></div>
      <div className="field"><label htmlFor="msp-u">Adresse de sa console</label><input id="msp-u" className="input mono" value={url} onChange={e => setUrl(e.target.value)} maxLength={300} placeholder="https://siem.client.fr" /></div>
      <div className="field"><label htmlFor="msp-k">Clé API (lecture seule)</label><input id="msp-k" className="input mono" type="password" value={key} onChange={e => setKey(e.target.value)} maxLength={80} autoComplete="off" placeholder="sgx_…" /></div>
      {!DEMO && <div className="field"><label>Votre code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
    </Modal>
  );
}

function DeleteModal({ org, onClose, onDone }: { org: Org; onClose: () => void; onDone: () => void }) {
  const [otp, setOtp] = useState('');
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 500)); toast('Démonstration : retrait simulé.', 'info'); onDone(); return; }
      await api(`/api/msp/orgs/${org.id}/delete`, { body: { otp } });
      toast(`${org.name} retiré · pensez à révoquer la clé chez le client`, 'good'); onDone();
    } catch (e) { toast(errorText(e), 'crit'); setOtp(''); }
    finally { setBusy(false); }
  };
  return (
    <Modal title={`Retirer ${org.name}`} icon={<Trash2 size={16} />} critical onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Annuler</button><button className="btn danger" disabled={busy || (!DEMO && otp.length !== 6)} onClick={() => void go()}>{busy ? <Loader2 size={14} className="spin" /> : <Trash2 size={14} />}Retirer</button></>}>
      <p style={{ marginTop: 0 }}>La clé API est effacée de cette console. La console du client n'est pas touchée : révoquez aussi la clé chez lui (Paramètres › Clés API).</p>
      {!DEMO && <div className="field"><label>Votre code de double authentification</label><OtpInput value={otp} onChange={setOtp} /></div>}
    </Modal>
  );
}
