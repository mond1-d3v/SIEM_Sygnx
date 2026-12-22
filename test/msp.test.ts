// Vue prestataire : un résumé reçu d'une autre console est revalidé et borné (texte, nombres, structure).
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { cleanSummary } = await import('../server/msp.ts');

test('résumé distant : format exigé, textes nettoyés et tronqués, nombres bornés', () => {
  assert.throws(() => cleanSummary({ org: 'x' }), /réponse inattendue/);
  assert.throws(() => cleanSummary(null), /réponse inattendue/);
  const s = cleanSummary({
    format: 'sygnx-summary/1', org: 'Client\u0000\u001b[31m' + 'x'.repeat(500), version: '1.4.0', at: 1, score: 140,
    agents: { total: -5, live: 'beaucoup' }, incidents: { open: 3, critical: 1e20, high: 2, oldest: 'hier' },
    coverage: { score: 55, gaps: ['a', 'b', 'c', 'd', { x: 1 }] }, nis2: { open: 1, overdue: 0, next: { incidentId: 4, stage: '<img src=x onerror=alert(1)>', dueAt: 5 } },
    key: { scope: 'admin', expiresAt: 9 }, extra: 'ignoré',
  });
  assert.equal(s.org.length, 80); assert.ok([...s.org].every(ch => ch.charCodeAt(0) >= 32), 'aucun caractère de contrôle');
  assert.equal(s.score, 100);
  assert.deepEqual(s.agents, { total: 0, live: 0 });
  assert.equal(s.incidents.critical, 1e7); assert.equal(s.incidents.oldest, 0);
  assert.deepEqual(s.coverage.gaps, ['a', 'b', 'c']);
  assert.equal(s.key!.scope, 'read');
  assert.ok(!('extra' in s));
  assert.equal(s.nis2.next!.stage, '<img src=x onerror=alert(1)>', 'texte conservé tel quel : React l\'échappe à l\'affichage');
});
