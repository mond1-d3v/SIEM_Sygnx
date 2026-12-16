// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { VERSION } from '../lib/version';
import { useEffect, useLayoutEffect, useRef, useState, type ComponentType } from 'react';
import { copyright } from '../lib/credits';
import { ChevronDown, PanelLeftClose, PanelLeftOpen, Search, X } from 'lucide-react';
import { agentStats } from '../data/mock';
import { readJson, writeJson, isStringArray } from '../security/storage';

export type NavItem = { id: string; label: string; icon: ComponentType<{ size?: number; strokeWidth?: number }>; badge?: { n: number | string; tone?: 'crit' | 'warn' } };
export type NavGroup = { name: string; items: NavItem[] };

export function Sidebar({ groups, current, collapsed, onCollapse, open }: { groups: NavGroup[]; current: string; collapsed: boolean; onCollapse: (v: boolean) => void; open: boolean }) {
  const [q, setQ] = useState('');
  const [closed, setClosed] = useState<string[]>(() => readJson('vigilo-nav-closed', isStringArray, []));
  const [tip, setTip] = useState<{ label: string; hint?: string; y: number } | null>(null);
  const [ind, setInd] = useState<{ top: number; show: boolean }>({ top: 0, show: false });
  const scroller = useRef<HTMLDivElement>(null);
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});

  useEffect(() => { writeJson('vigilo-nav-closed', closed); }, [closed]);
  // Raccourci clavier « [ » pour réduire / déplier le menu.
  useEffect(() => {
    const k = (e: KeyboardEvent) => { const t = e.target as HTMLElement; if (e.key === '[' && !/INPUT|TEXTAREA|SELECT/.test(t.tagName)) onCollapse(!collapsed); };
    window.addEventListener('keydown', k); return () => window.removeEventListener('keydown', k);
  }, [collapsed, onCollapse]);

  const ql = q.trim().toLowerCase();
  const visible = groups.map(g => ({ ...g, items: g.items.filter(i => !ql || i.label.toLowerCase().includes(ql)) })).filter(g => g.items.length);
  const isClosed = (g: string) => !ql && !collapsed && closed.includes(g);

  // Indicateur de sélection qui glisse d'un élément à l'autre.
  useLayoutEffect(() => {
    const place = () => {
      const el = refs.current[current]; const sc = scroller.current;
      if (!el || !sc || el.closest('.nav-items.closed')) { setInd(i => ({ ...i, show: false })); return; }
      setInd({ top: el.getBoundingClientRect().top - sc.getBoundingClientRect().top + sc.scrollTop, show: true });
    };
    place(); const t = setTimeout(place, 280); return () => clearTimeout(t);
  }, [current, collapsed, closed, ql]);

  const fleet = Math.max(1, agentStats.active + agentStats.degraded + agentStats.disconnected + agentStats.pending);
  return (
    <aside className={`sidebar ${open ? 'open' : ''}`} onMouseLeave={() => setTip(null)}>
      <div className="side-search">
        <label className="search"><Search size={14} /><input value={q} onChange={e => setQ(e.target.value)} placeholder="Filtrer le menu" />{q && <X size={14} style={{ cursor: 'pointer' }} onClick={() => setQ('')} />}</label>
      </div>
      <div className="side-scroll" ref={scroller}>
        <div className="nav-indicator" style={{ top: ind.top, opacity: ind.show ? 1 : 0 }} />
        {visible.map(g => (
          <div className="nav-sec" key={g.name}>
            <button className={`nav-group ${isClosed(g.name) ? 'closed' : ''}`} onClick={() => setClosed(c => c.includes(g.name) ? c.filter(x => x !== g.name) : [...c, g.name])}>
              {g.name}<ChevronDown size={13} className="chev" />
            </button>
            <div className={`nav-items ${isClosed(g.name) ? 'closed' : ''}`}><div>
              {g.items.map(r => (
                <button key={r.id} ref={el => { refs.current[r.id] = el; }} className={`nav-item ${r.id === current ? 'active' : ''}`}
                  onClick={() => { location.hash = r.id; }}
                  onMouseEnter={e => collapsed && setTip({ label: r.label, hint: r.badge ? String(r.badge.n) : undefined, y: e.currentTarget.getBoundingClientRect().top + 18 })}
                  onMouseLeave={() => setTip(null)}>
                  <span className="nav-ico"><r.icon size={17} strokeWidth={1.9} /></span>
                  <span className="lbl">{r.label}</span>
                  {r.badge && <span className={`nav-badge ${r.badge.tone ?? ''}`}>{r.badge.n}</span>}
                  {r.badge?.tone === 'crit' && <span className="nav-dot" />}
                </button>
              ))}
            </div></div>
          </div>
        ))}
        {!visible.length && <div className="faint" style={{ padding: 14, fontSize: 12.5 }}>Aucune page ne correspond.</div>}
      </div>
      <div className="side-foot">
        <div className="agent-health" onClick={() => { location.hash = 'machines'; }}>
          <div className="row" style={{ marginBottom: 8 }}><b style={{ fontSize: 12.5 }}>Santé des agents</b><span className="live-tag" style={{ marginLeft: 'auto' }}>{agentStats.active} / {fleet}</span></div>
          <div className="meter" style={{ display: 'flex', height: 6, gap: 2, background: 'none' }}>
            <span style={{ width: `${agentStats.active / fleet * 100}%`, background: 'var(--good)' }} />
            <span style={{ width: `${agentStats.degraded / fleet * 100}%`, background: 'var(--warn)' }} />
            <span style={{ width: `${agentStats.disconnected / fleet * 100}%`, background: 'var(--crit)' }} />
            <span style={{ width: `${agentStats.pending / fleet * 100}%`, background: 'var(--text-3)' }} />
          </div>
          <div className="faint" style={{ marginTop: 8, fontSize: 11.5 }}>Sygnx v{VERSION} · {copyright}</div>
        </div>
        <button className="collapse-btn" onClick={() => { setTip(null); onCollapse(!collapsed); }} aria-label={collapsed ? 'Déplier le menu' : 'Réduire le menu'}
          onMouseEnter={e => collapsed && setTip({ label: 'Déplier le menu', hint: '[', y: e.currentTarget.getBoundingClientRect().top + 17 })} onMouseLeave={() => setTip(null)}>
          {collapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}<span className="t">Réduire le menu</span><span className="kbd">[</span>
        </button>
      </div>
      {tip && collapsed && <div className="side-tip" style={{ top: tip.y }}>{tip.label}{tip.hint && <small>{tip.hint}</small>}</div>}
    </aside>
  );
}
