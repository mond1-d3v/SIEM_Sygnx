// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { X, AlertOctagon, Info, CheckCircle2 } from 'lucide-react';
import type { Sev } from '../data/mock';
import { LOGOS } from '../assets/logos';
import { sevMeta, levelColor } from './meta';
import { subscribeToasts, type ToastT } from './toast';

/* ------------------------------------------------------------------ Logos officiels */
const LABELS: Record<string, string> = {
  ad: 'Active Directory', aws: 'Amazon Web Services', azure: 'Microsoft Azure', gcp: 'Google Cloud', windows: 'Windows', openvas: 'Greenbone OpenVAS',
  grype: 'Anchore Grype', lynis: 'Lynis (CISOfy)', nuclei: 'ProjectDiscovery Nuclei', pingcastle: 'PingCastle (Netwrix)', vmware: 'VMware vSphere',
};
/** Tuile « icône d'application » : fond blanc dans les deux thèmes pour respecter les couleurs officielles. */
export function BrandIcon({ name, size = 40, plain = false, title }: { name: string; size?: number; plain?: boolean; title?: string }) {
  const l = LOGOS[name];
  const label = title ?? LABELS[name] ?? name.charAt(0).toUpperCase() + name.slice(1);
  if (name === 'sygnx') return <div className="brand-icon sygnx-tile" title={title ?? 'Sygnx'} style={{ width: size, height: size, borderRadius: Math.max(6, size * 0.24) }}><SygnxMark size={size * 0.62} /></div>;
  if (!l) {
    // Pas de logo officiel disponible : monogramme sobre, couleur stable dérivée du nom.
    let h = 0; for (const c of name) h = (h * 31 + c.charCodeAt(0)) % 360;
    const mono = label.replace(/[^A-Za-zÀ-ÿ0-9 ]/g, '').split(/\s+/).filter(Boolean).slice(0, 2).map(w => w[0]).join('').toUpperCase() || '?';
    return <div className="brand-icon mono-tile" title={label} style={{ width: size, height: size, borderRadius: Math.max(6, size * 0.24), fontSize: size * 0.36, background: `linear-gradient(135deg, hsl(${h} 62% 52%), hsl(${(h + 40) % 360} 62% 40%))` }}>{mono}</div>;
  }
  if (l.raster) return (
    <div className="brand-icon" title={label} style={{ width: size, height: size, borderRadius: Math.max(6, size * 0.24), boxShadow: plain ? undefined : 'inset 0 0 0 1px rgba(15,30,60,.08)' }}>
      <img src={l.src} alt={label} width={size} height={size} loading="lazy" decoding="async" style={{ objectFit: 'cover' }} />
    </div>
  );
  const pad = l.ratio > 1.6 ? 0.14 : 0.2;
  return (
    <div className="brand-icon" title={label} style={{ width: size, height: size, borderRadius: Math.max(6, size * 0.24), background: plain ? 'transparent' : '#fff', boxShadow: plain ? undefined : 'inset 0 0 0 1px rgba(15,30,60,.1)', padding: size * pad }}>
      <img src={l.src} alt={label} loading="lazy" decoding="async" style={{ width: '100%', height: '100%', objectFit: 'contain' }} />
    </div>
  );
}

/** Symbole Sygnx (triangle « S »), découpé de brand/logo_principal.png (script de découpe : voir brand/). */
export function SygnxMark({ size = 30 }: { size?: number }) {
  return <img src={size > 48 ? '/logos/sygnx-192.png' : '/logos/sygnx-64.png'} width={size} height={size} alt="Sygnx" draggable={false} style={{ display: 'block', flex: 'none' }} />;
}
/**
 * Logo complet : symbole + logotype « SYGNX » (X en bleu de marque).
 * on="dark" : lettres claires (fonds sombres) ; on="auto" : suit le thème clair / sombre.
 */
export function SygnxLogo({ height = 28, on = 'dark', baseline }: { height?: number; on?: 'dark' | 'auto'; baseline?: boolean }) {
  const wm = Math.round(height * 0.46); // hauteur du logotype, alignée sur le symbole
  return (
    <span className="sygnx-logo" style={{ gap: Math.round(height * 0.22) }}>
      <img src={height > 48 ? '/logos/sygnx-192.png' : '/logos/sygnx-64.png'} width={height} height={height} alt="" draggable={false} />
      <span className="sygnx-logo-txt">
        {on === 'dark' ? <img src="/logos/sygnx-wordmark-light.png" height={wm} width={Math.round(wm * 560 / 96)} alt="Sygnx" draggable={false} />
          : <><img className="wm-on-light" src="/logos/sygnx-wordmark-dark.png" height={wm} width={Math.round(wm * 560 / 96)} alt="Sygnx" draggable={false} /><img className="wm-on-dark" src="/logos/sygnx-wordmark-light.png" height={wm} width={Math.round(wm * 560 / 96)} alt="" draggable={false} /></>}
        {baseline && <span className="sygnx-baseline" style={{ fontSize: Math.max(8, Math.round(height * 0.14)) }}>Next-gen security operations</span>}
      </span>
    </span>
  );
}

/* ------------------------------------------------------------------ Severity */
export function SevBadge({ sev, label }: { sev: Sev | string; label?: string }) {
  const m = sevMeta[sev] ?? sevMeta.info;
  return <span className={`badge ${m.cls}`}><m.Icon size={12} strokeWidth={2.5} />{label ?? m.label}</span>;
}

/* ------------------------------------------------------------------ Card */
export function Card({ title, sub, icon, right, children, className = '', style, onClick }: {
  title?: ReactNode; sub?: ReactNode; icon?: ReactNode; right?: ReactNode; children?: ReactNode; className?: string; style?: React.CSSProperties; onClick?: () => void;
}) {
  return (
    <section className={`card ${className}`} style={style} onClick={onClick}>
      {(title || right) && (
        <div className="card-head">
          {icon}
          <div style={{ minWidth: 0 }}>
            {title && <h3 className="card-title">{title}</h3>}
            {sub && <div className="card-sub">{sub}</div>}
          </div>
          {right && <div className="right">{right}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function IconTile({ children, color, size = '' }: { children: ReactNode; color?: string; size?: '' | 'lg' | 'xl' }) {
  return <div className={`icon-tile ${size}`} style={color ? { background: `color-mix(in srgb, ${color} 15%, transparent)`, color } : undefined}>{children}</div>;
}

/* ------------------------------------------------------------------ Animated number */
export function AnimatedNumber({ value, decimals = 0, suffix = '' }: { value: number; decimals?: number; suffix?: string }) {
  const [shown, setShown] = useState(value);
  const from = useRef(value);
  useEffect(() => {
    const start = performance.now(); const a = from.current; const b = value; let raf = 0;
    const loop = (t: number) => {
      const k = Math.min(1, (t - start) / 600); const e = 1 - Math.pow(1 - k, 3);
      const v = a + (b - a) * e; setShown(v); from.current = v;
      if (k < 1) raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, [value]);
  return <span className="num">{shown.toLocaleString('fr-FR', { minimumFractionDigits: decimals, maximumFractionDigits: decimals })}{suffix}</span>;
}

/* ------------------------------------------------------------------ Ring gauge */

export function Ring({ value, max = 100, size = 120, stroke = 11, color, children }: { value: number; max?: number; size?: number; stroke?: number; color?: string; children?: ReactNode }) {
  // L'arc part de 0 au montage puis suit la valeur (animation unique, aucun effet en boucle).
  const [shown, setShown] = useState(0);
  useEffect(() => { const id = requestAnimationFrame(() => setShown(value)); return () => cancelAnimationFrame(id); }, [value]);
  const r = (size - stroke) / 2; const c = 2 * Math.PI * r; const pct = Math.max(0, Math.min(1, shown / max));
  const col = color ?? levelColor(value);
  return (
    <div style={{ position: 'relative', width: size, height: size, flex: 'none' }}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--fill)" strokeWidth={stroke} />
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={col} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - pct)} style={{ transition: 'stroke-dashoffset 1.2s cubic-bezier(.2,.8,.2,1), stroke .4s' }} />
      </svg>
      <div style={{ position: 'absolute', inset: 0, display: 'grid', placeItems: 'center', textAlign: 'center' }}>{children}</div>
    </div>
  );
}

export function Meter({ value, color, label, right, icon }: { value: number; color?: string; label?: ReactNode; right?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="metric-row">
      {(label || right) && <div className="top">{icon}<span className="muted">{label}</span><span className="v">{right}</span></div>}
      <div className="meter"><span style={{ width: `${Math.max(0, Math.min(100, value))}%`, background: color ?? levelColor(value) }} /></div>
    </div>
  );
}

/* ------------------------------------------------------------------ Sparkline */
export function Sparkline({ data, color = 'var(--s1)', height = 40, max, fill = true }: { data: number[]; color?: string; height?: number; max?: number; fill?: boolean }) {
  const id = useId(); const w = 200;
  const hi = max ?? Math.max(...data) * 1.1; const lo = max ? 0 : Math.min(...data) * 0.9;
  const pts = data.map((v, i) => [(i / (data.length - 1)) * w, height - ((v - lo) / (hi - lo || 1)) * (height - 4) - 2]);
  const d = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join('');
  return (
    <svg viewBox={`0 0 ${w} ${height}`} width="100%" height={height} preserveAspectRatio="none" style={{ display: 'block' }}>
      <defs><linearGradient id={id} x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor={color} stopOpacity=".28" /><stop offset="1" stopColor={color} stopOpacity="0" /></linearGradient></defs>
      {fill && <path d={`${d}L${w},${height}L0,${height}Z`} fill={`url(#${id})`} />}
      <path d={d} fill="none" stroke={color} strokeWidth={2} vectorEffect="non-scaling-stroke" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}

/* ------------------------------------------------------------------ Line / area chart with crosshair */
export interface LineSeries { name: string; data: number[]; color: string; }
export function LineChart({ series, height = 220, max, unit = '', labels, area = true }: { series: LineSeries[]; height?: number; max?: number; unit?: string; labels?: string[]; area?: boolean }) {
  const ref = useRef<HTMLDivElement>(null); const [w, setW] = useState(600); const [hover, setHover] = useState<number | null>(null);
  const gid = useId();
  useEffect(() => {
    const ro = new ResizeObserver(e => setW(e[0].contentRect.width)); if (ref.current) ro.observe(ref.current); return () => ro.disconnect();
  }, []);
  const n = series[0].data.length; const padL = 40, padB = 22, padT = 8;
  const hi = max ?? niceMax(Math.max(...series.flatMap(s => s.data)));
  const x = (i: number) => padL + (i / (n - 1)) * (w - padL - 4);
  const y = (v: number) => padT + (1 - v / hi) * (height - padT - padB);
  const ticks = [0, 0.25, 0.5, 0.75, 1].map(t => t * hi);
  const fmt = (v: number) => (v >= 1000 ? `${(v / 1000).toFixed(1)}k` : Math.round(v).toString());
  return (
    <div className="chart" ref={ref} style={{ height }}
      onMouseMove={e => { const r = ref.current!.getBoundingClientRect(); const i = Math.round(((e.clientX - r.left - padL) / (w - padL - 4)) * (n - 1)); setHover(i >= 0 && i < n ? i : null); }}
      onMouseLeave={() => setHover(null)}>
      <svg width={w} height={height}>
        <defs>{series.map((s, k) => <linearGradient key={k} id={`${gid}${k}`} x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor={s.color} stopOpacity=".22" /><stop offset="1" stopColor={s.color} stopOpacity="0" /></linearGradient>)}</defs>
        <g className="axis">
          {ticks.map((t, i) => <g key={i}><line className="gridline" x1={padL} x2={w} y1={y(t)} y2={y(t)} /><text x={padL - 8} y={y(t) + 4} textAnchor="end">{fmt(t)}</text></g>)}
          {labels && labels.map((l, i) => (i % Math.ceil(n / 6) === 0 ? <text key={i} x={x(i)} y={height - 4} textAnchor="middle">{l}</text> : null))}
        </g>
        {series.map((s, k) => {
          const d = s.data.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join('');
          return <g key={k}>
            {area && <path d={`${d}L${x(n - 1)},${y(0)}L${x(0)},${y(0)}Z`} fill={`url(#${gid}${k})`} />}
            <path d={d} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
          </g>;
        })}
        {hover !== null && <g>
          <line x1={x(hover)} x2={x(hover)} y1={padT} y2={height - padB} stroke="var(--text-3)" strokeDasharray="3 3" />
          {series.map((s, k) => <circle key={k} cx={x(hover)} cy={y(s.data[hover])} r={4.5} fill={s.color} stroke="var(--card)" strokeWidth={2} />)}
        </g>}
      </svg>
      {hover !== null && (
        <div className="chart-tip" style={{ left: Math.min(Math.max(x(hover), 80), w - 80), top: Math.min(...series.map(s => y(s.data[hover]))) }}>
          {labels && <div className="tt">{labels[hover]}</div>}
          {series.map((s, k) => <div className="row" key={k}><i style={{ width: 8, height: 8, borderRadius: 2, background: s.color }} />{s.name}<b>{fmt(s.data[hover])}{unit}</b></div>)}
        </div>
      )}
    </div>
  );
}
function niceMax(v: number) { const p = Math.pow(10, Math.floor(Math.log10(v || 1))); return Math.ceil((v * 1.1) / p) * p; }

/* ------------------------------------------------------------------ Stacked bars with tooltip */
export function StackedBars({ data, keys, height = 200, labels }: { data: Record<string, number>[]; keys: { key: string; name: string; color: string }[]; height?: number; labels: string[] }) {
  const ref = useRef<HTMLDivElement>(null); const [w, setW] = useState(600); const [hover, setHover] = useState<number | null>(null);
  useEffect(() => { const ro = new ResizeObserver(e => setW(e[0].contentRect.width)); if (ref.current) ro.observe(ref.current); return () => ro.disconnect(); }, []);
  const padL = 40, padB = 22, padT = 6; const n = data.length;
  const totals = data.map(d => keys.reduce((a, k) => a + d[k.key], 0)); const hi = niceMax(Math.max(...totals));
  const bw = Math.max(0, w - padL) / n; const barW = Math.max(1, bw - (bw > 14 ? 6 : 2));
  const y = (v: number) => padT + (1 - v / hi) * (height - padT - padB);
  return (
    <div className="chart" ref={ref} style={{ height }} onMouseLeave={() => setHover(null)}>
      <svg width={w} height={height}>
        <g className="axis">{[0, 0.5, 1].map(t => <g key={t}><line className="gridline" x1={padL} x2={w} y1={y(t * hi)} y2={y(t * hi)} /><text x={padL - 8} y={y(t * hi) + 4} textAnchor="end">{t * hi >= 1000 ? `${(t * hi / 1000).toFixed(1)}k` : t * hi}</text></g>)}
          {labels.map((l, i) => (i % 3 === 0 ? <text key={i} x={padL + i * bw + bw / 2} y={height - 4} textAnchor="middle">{l}</text> : null))}</g>
        {data.map((d, i) => {
          let acc = 0;
          return <g key={i} onMouseEnter={() => setHover(i)} opacity={hover === null || hover === i ? 1 : 0.45} style={{ transition: 'opacity .15s' }}>
            <rect x={padL + i * bw} y={padT} width={bw} height={height - padB - padT} fill="transparent" />
            {keys.map((k, j) => {
              const v = d[k.key]; const y1 = y(acc + v); const h = Math.max(0, y(acc) - y1 - (j < keys.length - 1 ? 0 : 0)); acc += v;
              const top = j === keys.length - 1;
              return <rect key={k.key} x={padL + i * bw + (bw - barW) / 2} y={y1 + (j ? 1 : 0)} width={barW} height={Math.max(0, h - (j ? 2 : 0))} rx={top ? 4 : 1} fill={k.color} />;
            })}
          </g>;
        })}
      </svg>
      {hover !== null && (
        <div className="chart-tip" style={{ left: Math.min(Math.max(padL + hover * bw + bw / 2, 90), w - 90), top: y(totals[hover]) }}>
          <div className="tt">{labels[hover]}</div>
          {[...keys].reverse().map(k => <div className="row" key={k.key}><i style={{ width: 8, height: 8, borderRadius: 2, background: k.color }} />{k.name}<b>{data[hover][k.key].toLocaleString('fr-FR')}</b></div>)}
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ Donut */
export function Donut({ parts, size = 150, stroke = 18, center }: { parts: { label: string; value: number; color: string }[]; size?: number; stroke?: number; center?: ReactNode }) {
  const [hover, setHover] = useState<number | null>(null);
  const total = parts.reduce((a, p) => a + p.value, 0); const r = (size - stroke) / 2; const c = 2 * Math.PI * r; const gap = 3;
  const lens = parts.map(p => (total ? (p.value / total) * c : 0));
  const offs = lens.map((_, i) => lens.slice(0, i).reduce((a, b) => a + b, 0));
  return (
    <div style={{ position: 'relative', width: size, height: size, flex: 'none' }}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }}>
        {parts.map((p, i) => {
          const len = lens[i]; return (
            <circle key={i} cx={size / 2} cy={size / 2} r={r} fill="none" stroke={p.color} strokeWidth={hover === i ? stroke + 4 : stroke}
              strokeDasharray={`${Math.max(0, len - gap)} ${c}`} strokeDashoffset={-offs[i]} style={{ transition: 'stroke-width .15s', cursor: 'default' }}
              onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} />);
        })}
      </svg>
      <div style={{ position: 'absolute', inset: 0, display: 'grid', placeItems: 'center', textAlign: 'center', pointerEvents: 'none' }}>
        {hover !== null ? <div><div style={{ fontSize: 22, fontWeight: 700 }}>{parts[hover].value}</div><div className="faint" style={{ fontSize: 11.5 }}>{parts[hover].label}</div></div> : center}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ Modal / Drawer */
export function Modal({ title, icon, onClose, children, footer, wide, critical, steps, step = 0 }: { title: ReactNode; icon?: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean; critical?: boolean; steps?: string[]; step?: number }) {
  useEffect(() => { const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose(); window.addEventListener('keydown', k); return () => window.removeEventListener('keydown', k); }, [onClose]);
  // Rendu au niveau du document : la fenêtre reste centrée à l'écran quel que soit le défilement ou les effets de la page.
  return createPortal(
    <div className={`overlay ${critical ? 'critical' : ''}`} onMouseDown={e => e.target === e.currentTarget && !critical && onClose()}>
      <div className={`modal ${wide ? 'wide' : ''}`} role="dialog" aria-modal>
        <div className="modal-head">{icon}<h3>{title}</h3><button className="icon-btn" style={{ marginLeft: 'auto' }} onClick={onClose} aria-label="Fermer"><X size={18} /></button></div>
        {steps && <div className="modal-steps">{steps.map((t, i) => <div key={t} className={`st ${i === step ? 'on' : i < step ? 'done' : ''}`}><i />{i + 1}. {t}</div>)}</div>}
        {children}
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>, document.body,
  );
}
/** Saisie d'un code TOTP à 6 chiffres : avance automatique, retour arrière, collage. */
export function OtpInput({ value, onChange, autoFocus }: { value: string; onChange: (v: string) => void; autoFocus?: boolean }) {
  const refs = useRef<(HTMLInputElement | null)[]>([]);
  useEffect(() => { if (autoFocus) refs.current[0]?.focus(); }, [autoFocus]);
  const set = (i: number, d: string) => { const a = value.padEnd(6, ' ').split(''); a[i] = d || ' '; onChange(a.join('').trimEnd().replace(/ /g, '')); };
  return (
    <div className="otp split" onPaste={e => { const t = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6); if (t) { e.preventDefault(); onChange(t); refs.current[Math.min(5, t.length)]?.focus(); } }}>
      {Array.from({ length: 6 }, (_, i) => (
        <input key={i} ref={el => { refs.current[i] = el; }} inputMode="numeric" maxLength={1} aria-label={`Chiffre ${i + 1}`} className={value[i] ? 'filled' : ''} value={value[i] ?? ''}
          onChange={e => { const d = e.target.value.replace(/\D/g, '').slice(-1); set(i, d); if (d) refs.current[i + 1]?.focus(); }}
          onKeyDown={e => { if (e.key === 'Backspace' && !value[i]) refs.current[i - 1]?.focus(); }} />
      ))}
    </div>
  );
}
export function Drawer({ onClose, children }: { onClose: () => void; children: ReactNode }) {
  useEffect(() => { const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose(); window.addEventListener('keydown', k); return () => window.removeEventListener('keydown', k); }, [onClose]);
  return createPortal(<div className="overlay drawer-overlay" onMouseDown={e => e.target === e.currentTarget && onClose()}><div className="drawer">{children}</div></div>, document.body);
}

/* ------------------------------------------------------------------ Toasts */
export function Toaster() {
  const [list, setList] = useState<ToastT[]>([]);
  useEffect(() => {
    let seq = 0; const timers = new Set<number>();
    const off = subscribeToasts(t => { const id = ++seq; setList(l => [...l.slice(-4), { ...t, id }]); const h = window.setTimeout(() => { timers.delete(h); setList(l => l.filter(x => x.id !== id)); }, 3800); timers.add(h); });
    return () => { off(); timers.forEach(clearTimeout); };
  }, []);
  return <div className="toast-wrap">{list.map(t => {
    const I = t.kind === 'good' ? CheckCircle2 : t.kind === 'crit' ? AlertOctagon : Info;
    return <div className="toast" key={t.id}><I size={18} color={t.kind === 'good' ? 'var(--good)' : t.kind === 'crit' ? 'var(--crit)' : 'var(--accent)'} />{t.text}</div>;
  })}</div>;
}

/* ------------------------------------------------------------------ Misc */
export function Toggle({ on, onChange }: { on: boolean; onChange: (v: boolean) => void }) {
  return <button className={`toggle ${on ? 'on' : ''}`} onClick={() => onChange(!on)} role="switch" aria-checked={on} />;
}
export function Segmented<T extends string>({ value, options, onChange }: { value: T; options: { v: T; l: ReactNode }[]; onChange: (v: T) => void }) {
  return <div className="segmented">{options.map(o => <button key={o.v} className={value === o.v ? 'on' : ''} onClick={() => onChange(o.v)}>{o.l}</button>)}</div>;
}
export function SevCounts({ c, h, m, l }: { c: number; h: number; m: number; l: number }) {
  const items = [{ n: c, s: 'crit', t: 'C' }, { n: h, s: 'serious', t: 'H' }, { n: m, s: 'warn', t: 'M' }, { n: l, s: 'info', t: 'L' }];
  return <div className="row" style={{ gap: 5 }}>{items.map(i => <span key={i.t} className={`badge ${i.n ? i.s : ''}`} title={`${i.n} ${i.t}`} style={{ minWidth: 34, justifyContent: 'center' }}>{i.t} {i.n}</span>)}</div>;
}

/* ------------------------------------------------------------------ Aide contextuelle « ? » */
/**
 * Petit « ? » qui explique un outil ou un indicateur. S'ouvre au survol, au focus clavier ou au clic
 * (utile sur écran tactile) ; la bulle est positionnée en fixe pour ne jamais être rognée par une carte.
 */
export function Help({ text, label = 'Aide', tone }: { text: string; label?: string; tone?: 'onDark' }) {
  const ref = useRef<HTMLSpanElement>(null);
  const id = useId();
  const [pos, setPos] = useState<{ x: number; y: number; below: boolean } | null>(null);
  const show = () => {
    const r = ref.current?.getBoundingClientRect(); if (!r) return;
    const x = Math.min(Math.max(r.left + r.width / 2, 150), window.innerWidth - 150);
    const below = r.top < 140;
    setPos({ x, y: below ? r.bottom + 8 : r.top - 8, below });
  };
  const hide = () => setPos(null);
  useEffect(() => {
    if (!pos) return;
    const k = (e: KeyboardEvent) => e.key === 'Escape' && hide();
    window.addEventListener('keydown', k); window.addEventListener('scroll', hide, true);
    return () => { window.removeEventListener('keydown', k); window.removeEventListener('scroll', hide, true); };
  }, [pos]);
  return (
    <>
      {/* span focusable plutôt que <button> : le « ? » peut ainsi se trouver dans une tuile cliquable sans bouton imbriqué */}
      <span ref={ref} role="button" tabIndex={0} className={`help-q ${tone === 'onDark' ? 'on-dark' : ''}`} aria-label={`${label} : à quoi ça sert ?`} aria-describedby={pos ? id : undefined}
        onMouseEnter={show} onMouseLeave={hide} onFocus={show} onBlur={hide}
        onClick={e => { e.stopPropagation(); e.preventDefault(); if (pos) hide(); else show(); }}
        onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); if (pos) hide(); else show(); } }}>?</span>
      {/* Portail vers <body> : une carte animée (transform) rognerait sinon une bulle en position fixe. */}
      {pos && createPortal(<div id={id} role="tooltip" className={`help-tip ${pos.below ? 'below' : ''}`} style={{ left: pos.x, top: pos.y }}>{text}</div>, document.body)}
    </>
  );
}

/* ------------------------------------------------------------------ Export PDF / HTML */
export function ExportButton({ label, onExport, primary, icon }: { label: ReactNode; onExport: (fmt: 'pdf' | 'html') => void; primary?: boolean; icon?: ReactNode }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const off = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', off); document.addEventListener('keydown', esc);
    return () => { document.removeEventListener('mousedown', off); document.removeEventListener('keydown', esc); };
  }, [open]);
  const pick = (f: 'pdf' | 'html') => { setOpen(false); onExport(f); };
  return (
    <div className="export-btn" ref={ref}>
      <button className={`btn ${primary ? 'primary' : ''}`} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(o => !o)}>{icon}{label}<span className="caret" aria-hidden>▾</span></button>
      {open && (
        <div className="export-menu" role="menu">
          <button role="menuitem" onClick={() => pick('pdf')}><b>PDF</b><span>Document A4 paginé, prêt à envoyer ou imprimer</span></button>
          <button role="menuitem" onClick={() => pick('html')}><b>HTML</b><span>Page web autonome, consultable hors ligne</span></button>
        </div>
      )}
    </div>
  );
}
