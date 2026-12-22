// Indicateur de couverture : ce que Sygnx voit réellement (mesuré sur les données reçues), et ce qui manque.
import { ArrowRight, Check, CircleDashed, Radar, Timer } from 'lucide-react';
import { Card, Ring } from './ui';
import { useCoverage, type Area } from '../data/coverage';
import { go } from '../store';
import { scoreColor } from './meta';

const Icon = ({ a }: { a: Area }) => (a.state === 'ok' ? <Check size={14} className="good-text" /> : a.state === 'partial' ? <CircleDashed size={14} style={{ color: 'var(--warn)' }} /> : <CircleDashed size={14} className="faint" />);

export function CoverageCard({ className = 'c-12' }: { className?: string }) {
  const c = useCoverage();
  if (!c) return null;
  return (
    <Card className={className} title="Couverture" sub="Ce que Sygnx voit réellement, mesuré sur les données reçues ces 7 derniers jours"
      icon={<div className="icon-tile" style={{ background: 'var(--accent-soft)', color: 'var(--accent)' }}><Radar size={17} /></div>}
      right={c.milestones.minutesToValue !== null ? <span className="badge" title="Du premier compte créé aux premiers constats"><Timer size={12} />Première valeur en {c.milestones.minutesToValue} min</span> : undefined}>
      <div className="cov">
        <div className="cov-score">
          <Ring value={c.score} size={96} stroke={9} color={scoreColor(c.score)}><b style={{ fontSize: 24 }}>{c.score}<small style={{ fontSize: 12 }}> %</small></b></Ring>
          <div className="faint" style={{ fontSize: 12, textAlign: 'center', maxWidth: 140 }}>{c.gaps.length ? `${c.gaps.length} angle(s) mort(s)` : 'Aucun angle mort détecté'}</div>
        </div>
        <ul className="cov-list">
          {c.areas.map(a => (
            <li key={a.id} className={`cov-${a.state}`}>
              <Icon a={a} />
              <div className="grow"><b>{a.label}</b><span className="faint"> · {a.detail}</span>{a.state !== 'ok' && <div><button className="link" onClick={go(a.route)}>{a.fix}<ArrowRight size={12} /></button></div>}</div>
              <span className="cov-bar" aria-hidden><i style={{ width: `${Math.round(a.value * 100)}%` }} /></span>
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}
