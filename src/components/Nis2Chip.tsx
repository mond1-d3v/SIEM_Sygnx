// Compte à rebours NIS2 dans la barre d'application : prochaine échéance légale d'une déclaration ouverte.
// Rouge à moins de 6 h ou en retard ; invisible s'il n'y a aucune déclaration ouverte.
import { useEffect, useState } from 'react';
import { AlarmClock } from 'lucide-react';
import { left, nextStage, useDeclarations } from '../data/nis2';

export function Nis2Chip() {
  const decls = useDeclarations();
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const i = setInterval(() => setNow(Date.now()), 30_000); return () => clearInterval(i); }, []);
  const next = decls.filter(d => !d.closedAt).map(d => ({ d, s: nextStage(d) })).filter(x => x.s).sort((a, b) => a.s!.dueAt - b.s!.dueAt)[0];
  if (!next) return null;
  const s = next.s!, urgent = s.overdue || s.dueAt - now < 6 * 3_600_000;
  return (
    <a href="#nis2" className={`nis2-chip ${urgent ? '' : 'calm'}`} title={`Incident #${next.d.incidentId} — ${s.label} avant le ${new Date(s.dueAt).toLocaleString('fr-FR')}`}>
      <AlarmClock size={14} />NIS2<span className="lbl"> · {s.label.toLowerCase()}</span> · {left(s.dueAt)}
    </a>
  );
}
