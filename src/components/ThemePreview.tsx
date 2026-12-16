// © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
// Miniature d'interface pour choisir un thème (clair, sombre, ou les deux pour « système »).
import type { ThemePref } from '../theme';

const PAL = {
  light: { bg: '#eef1f6', side: '#f6f8fb', card: '#ffffff', line: '#dde3ec' },
  dark: { bg: '#0b1226', side: '#0a1024', card: '#111a35', line: '#1e2a4a' },
};

function Mini({ t }: { t: 'light' | 'dark' }) {
  const p = PAL[t];
  return (
    <div style={{ position: 'absolute', inset: 0, display: 'grid', gridTemplateRows: '16px 1fr', background: p.bg }}>
      <div style={{ background: '#0b1226', display: 'flex', alignItems: 'center', gap: 4, padding: '0 6px' }}>
        <i style={{ width: 7, height: 7, borderRadius: 2, background: '#2563eb' }} /><i style={{ width: 22, height: 3, borderRadius: 2, background: '#94a3b8', opacity: .6 }} />
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 3fr', gap: 6, padding: 6 }}>
        <div style={{ borderRadius: 5, background: p.side, border: `1px solid ${p.line}` }} />
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
          {[0, 1, 2, 3].map(i => <div key={i} style={{ borderRadius: 5, background: i === 0 ? 'linear-gradient(135deg,#0b1226,#14296b)' : p.card, border: i ? `1px solid ${p.line}` : 0 }} />)}
        </div>
      </div>
    </div>
  );
}

export function ThemePreview({ t, height = 96 }: { t: ThemePref; height?: number }) {
  return (
    <div style={{ position: 'relative', height, width: '100%', borderRadius: 10, overflow: 'hidden', border: '1px solid var(--border)' }} aria-hidden>
      {t === 'system' ? <>
        <Mini t="light" />
        <div style={{ position: 'absolute', inset: 0, clipPath: 'polygon(62% 0, 100% 0, 100% 100%, 38% 100%)' }}><Mini t="dark" /></div>
      </> : <Mini t={t} />}
    </div>
  );
}
