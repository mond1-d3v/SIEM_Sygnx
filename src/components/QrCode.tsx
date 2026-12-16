// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
import { useMemo } from 'react';
import { qrMatrix } from '../lib/qr';

/** QR code en SVG (un seul tracé, aucun HTML brut). Fond blanc et marge de 4 modules, comme l'exige la norme. */
export default function QrCode({ text, size = 184, label }: { text: string; size?: number; label: string }) {
  const { d, n } = useMemo(() => {
    const m = qrMatrix(text);
    let path = '';
    m.forEach((row, y) => row.forEach((on, x) => { if (on) path += `M${x + 4} ${y + 4}h1v1h-1z`; }));
    return { d: path, n: m.length + 8 };
  }, [text]);
  return (
    <svg className="qr" width={size} height={size} viewBox={`0 0 ${n} ${n}`} role="img" aria-label={label} shapeRendering="crispEdges">
      <rect width={n} height={n} fill="#fff" />
      <path d={d} fill="#0b1226" />
    </svg>
  );
}
