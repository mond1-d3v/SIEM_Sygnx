// Scellement des journaux (vérification à la demande) et pseudonymisation RGPD (état, levée tracée d'un pseudonyme).
import { useEffect, useState } from 'react';
import { CheckCircle2, Fingerprint, Loader2, Play, ShieldAlert, ShieldCheck, UserSearch } from 'lucide-react';
import { Card, Modal } from '../ui';
import { toast } from '../toast';
import { api, errorText } from '../../data/api';
import { DEMO } from '../../data/mock';

interface Seals { batches: number; lastAt: number | null; stamped: number; days: number; firstDay: string | null; lastDay: string | null }
interface Verdict { ok: boolean; batches: number; stamped: number; days: number; altered: number; purged: number; problems: { day: string; cat: string; detail?: string }[]; chain: { batch: number; ok: boolean; reason?: string }[] }
interface Privacy { pseudoDays: number; pseudoIps: boolean; legalHold: boolean; pseudonymized: number; lastRun: { at: number; events: number; days: number; blocked: string[] } | null }
const nf = (n: number) => n.toLocaleString('fr-FR');
const CAT: Record<string, string> = { alerts: 'alertes', events: 'événements' };
const DEMO_SEALS: Seals = { batches: 41, lastAt: Date.now() - 3_100_000, stamped: 41, days: 41, firstDay: '2026-11-11', lastDay: new Date(Date.now() - 86_400_000).toISOString().slice(0, 10) };

export function IntegritySettings({ admin }: { admin: boolean }) {
  const [seals, setSeals] = useState<Seals | null>(() => (DEMO ? DEMO_SEALS : null));
  const [priv, setPriv] = useState<Privacy | null>(() => (DEMO ? { pseudoDays: 180, pseudoIps: false, legalHold: false, pseudonymized: 0, lastRun: null } : null));
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [busy, setBusy] = useState<'' | 'verify' | 'seal' | 'pseudo'>('');
  const [lookup, setLookup] = useState(false);
  const load = () => {
    if (DEMO) return;
    api<Seals>('/api/seals').then(setSeals, e => toast(errorText(e), 'crit'));
    if (admin) api<Privacy>('/api/privacy').then(setPriv, () => undefined);
  };
  useEffect(load, [admin]);
  const verify = async () => {
    setBusy('verify');
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 900)); setVerdict({ ok: true, batches: 41, stamped: 41, days: 82, altered: 0, purged: 0, problems: [], chain: [] }); return; }
      setVerdict(await api<Verdict>('/api/seals/verify', { body: {} }));
    } catch (e) { toast(errorText(e), 'crit'); }
    finally { setBusy(''); }
  };
  const act = async (what: 'seal' | 'pseudo') => {
    setBusy(what);
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 600)); toast('Démonstration : opération simulée.', 'info'); return; }
      if (what === 'seal') { const r = await api<{ entries: number; batch: number | null; timestampError?: string }>('/api/seals/run', { body: {} }); toast(r.batch ? `Lot n°${r.batch} : ${r.entries} empreinte(s) de jour${r.timestampError ? ' (sans horodatage)' : ', horodaté'}` : 'Tout est déjà scellé', 'good'); }
      else { const r = await api<{ events: number; days: number; blocked: string[] }>('/api/privacy/run', { body: {} }); toast(r.blocked.length ? `${r.blocked.length} jour(s) refusé(s) : scellé non conforme` : `${nf(r.events)} événement(s) pseudonymisé(s) sur ${r.days} jour(s)`, r.blocked.length ? 'crit' : 'good'); }
      load();
    } catch (e) { toast(errorText(e), 'crit'); }
    finally { setBusy(''); }
  };
  return (
    <>
      <Card className="set-group">
        <div className="gh"><b>Scellement des journaux</b><div>Chaque nuit, une empreinte SHA-256 chaînée de chaque jour terminé (alertes et événements) est signée en Ed25519 et horodatée RFC 3161, chaque lot étant lié au précédent. Une ligne modifiée ou supprimée hors purge de rétention est détectée et datée au jour près.</div></div>
        <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
          <div>
            <div className="lb">{seals ? (seals.batches ? `${nf(seals.days)} jour(s) scellé(s) en ${nf(seals.batches)} lot(s)` : 'Aucun jour scellé pour l\'instant') : <Loader2 size={14} className="spin" />}</div>
            <div className="ds">{seals?.batches ? <>Du {seals.firstDay} au {seals.lastDay} · {seals.stamped === seals.batches ? 'tous horodatés' : `${nf(seals.stamped)} horodaté(s) sur ${nf(seals.batches)}`}{seals.lastAt ? ` · dernier lot ${new Date(seals.lastAt).toLocaleString('fr-FR')}` : ''}</> : 'Le premier lot est créé au premier passage après minuit (UTC).'}</div>
          </div>
          <div className="ctl row" style={{ gap: 6 }}>
            {admin && <button className="btn" disabled={!!busy} onClick={() => void act('seal')}>{busy === 'seal' ? <Loader2 size={14} className="spin" /> : <Fingerprint size={14} />}Sceller maintenant</button>}
            <button className="btn primary" disabled={!!busy} onClick={() => void verify()}>{busy === 'verify' ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}Vérifier l'intégrité</button>
          </div>
        </div>
        {verdict && (
          <div className="set-row" style={{ display: 'block' }} role="status">
            <div className="lb row" style={{ gap: 6 }}>{verdict.ok ? <CheckCircle2 size={16} className="good-text" /> : <ShieldAlert size={16} className="crit-text" />}{verdict.ok ? 'Journaux intègres' : `${verdict.altered} anomalie(s) détectée(s)`}</div>
            <div className="ds">{nf(verdict.days)} empreinte(s) recalculée(s), {nf(verdict.batches)} lot(s) dont {nf(verdict.stamped)} horodaté(s) vérifié(s){verdict.purged ? `, ${verdict.purged} jour(s) purgé(s) par la rétention` : ''}.</div>
            {!verdict.ok && <ul style={{ margin: '8px 0 0', paddingLeft: 18 }}>
              {verdict.problems.slice(0, 12).map(p => <li key={`${p.day}${p.cat}`}><span className="mono">{p.day}</span> ({CAT[p.cat] ?? p.cat}) : {p.detail}</li>)}
              {verdict.chain.filter(c => !c.ok).slice(0, 6).map(c => <li key={`b${c.batch}`}>Lot n°{c.batch} : {c.reason}</li>)}
            </ul>}
          </div>
        )}
      </Card>
      {admin && priv && (
        <Card className="set-group">
          <div className="gh"><b>Données personnelles</b><div>Le délai se règle plus haut dans « Données personnelles (RGPD) ». La pseudonymisation crée une nouvelle version du scellé du jour, avec son motif : la valeur probante est conservée.</div></div>
          <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}>
            <div>
              <div className="lb">{priv.pseudoDays ? `Pseudonymisation après ${priv.pseudoDays} jours${priv.pseudoIps ? ', adresses IP comprises' : ''}` : 'Pseudonymisation désactivée'}{priv.legalHold ? ' · suspendue (gel légal)' : ''}</div>
              <div className="ds">{nf(priv.pseudonymized)} événement(s) pseudonymisé(s){priv.lastRun ? ` · dernier passage ${new Date(priv.lastRun.at).toLocaleString('fr-FR')}` : ''}{priv.lastRun?.blocked.length ? ` · ${priv.lastRun.blocked.length} jour(s) refusé(s) : scellé non conforme` : ''}</div>
            </div>
            <div className="ctl row" style={{ gap: 6 }}>
              <button className="btn" onClick={() => setLookup(true)}><UserSearch size={14} />Retrouver une personne</button>
              <button className="btn" disabled={!!busy || !priv.pseudoDays || priv.legalHold} onClick={() => void act('pseudo')}>{busy === 'pseudo' ? <Loader2 size={14} className="spin" /> : <Play size={14} />}Pseudonymiser maintenant</button>
            </div>
          </div>
          {lookup && <LookupModal onClose={() => setLookup(false)} />}
        </Card>
      )}
    </>
  );
}

function LookupModal({ onClose }: { onClose: () => void }) {
  const [value, setValue] = useState('');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<{ pseudonym: string; events: number } | null>(null);
  const go = async () => {
    setBusy(true);
    try {
      if (DEMO) { await new Promise(r => setTimeout(r, 500)); setRes({ pseudonym: 'p:3f9a1c07be52', events: 0 }); return; }
      setRes(await api<{ pseudonym: string; events: number }>('/api/privacy/lookup', { body: { value: value.trim(), reason: reason.trim() } }));
    } catch (e) { toast(errorText(e), 'crit'); }
    finally { setBusy(false); }
  };
  const copy = () => { if (res) void navigator.clipboard.writeText(res.pseudonym).then(() => toast('Pseudonyme copié', 'good')); };
  return (
    <Modal title="Retrouver une personne" icon={<UserSearch size={16} />} onClose={onClose}
      footer={<><button className="btn" onClick={onClose}>Fermer</button><button className="btn primary" disabled={busy || value.trim().length < 2 || reason.trim().length < 5} onClick={() => void go()}>{busy ? <Loader2 size={14} className="spin" /> : <UserSearch size={14} />}Calculer le pseudonyme</button></>}>
      <p className="faint" style={{ fontSize: 13, marginTop: 0 }}>Pour une demande d'accès RGPD ou une enquête : le pseudonyme obtenu se recherche ensuite dans la Recherche. Chaque levée est inscrite au journal d'audit avec son motif.</p>
      <div className="field"><label htmlFor="pl-v">Compte, e-mail ou adresse IP</label><input id="pl-v" className="input mono" value={value} onChange={e => { setValue(e.target.value); setRes(null); }} maxLength={254} autoComplete="off" /></div>
      <div className="field"><label htmlFor="pl-r">Motif</label><input id="pl-r" className="input" value={reason} onChange={e => setReason(e.target.value)} maxLength={200} placeholder="Demande d'accès du 12/12, enquête incident n°…" /></div>
      {res && <div className="set-row" style={{ gridTemplateColumns: 'minmax(0,1fr) auto', padding: '8px 0' }}><div><div className="lb mono">{res.pseudonym}</div><div className="ds">{nf(res.events)} événement(s) pseudonymisé(s) concerné(s)</div></div><button className="btn sm" onClick={copy}>Copier</button></div>}
    </Modal>
  );
}
