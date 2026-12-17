// Scripts d'agents servis aux machines : format imposé et empreinte affichée dans la console.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

const { agentScript, agentHashes, AGENT_FILES } = await import('../server/agentfiles.ts');

test('scripts servis : sans BOM, LF pour bash, CRLF pour PowerShell', () => {
  const sh = agentScript('linux/sygnx-agent.sh');
  const ps = agentScript('windows/sygnx-agent.ps1');
  assert.ok(sh && ps);
  assert.notEqual(sh.charCodeAt(0), 0xfeff);
  assert.notEqual(ps.charCodeAt(0), 0xfeff);
  assert.ok(!sh.includes('\r\n'));
  assert.ok(!/[^\r]\n/.test(ps), 'chaque fin de ligne PowerShell est CRLF');
  assert.ok(sh.includes('SYGNX_AGENT_SCRIPT') && ps.includes('SYGNX_AGENT_SCRIPT'));
});

test('empreintes : SHA-256 du texte exact servi', () => {
  const h = agentHashes();
  const sha = (t: string) => createHash('sha256').update(t, 'utf8').digest('hex');
  assert.equal(h.linux, sha(agentScript('linux/sygnx-agent.sh')!));
  assert.equal(h.windows, sha(agentScript('windows/sygnx-agent.ps1')!));
  assert.match(h.linux!, /^[0-9a-f]{64}$/);
});

test('seuls les scripts d\'agent sont exposés', () => {
  assert.deepEqual(new Set(Object.values(AGENT_FILES)), new Set(['linux/sygnx-agent.sh', 'windows/sygnx-agent.ps1']));
  assert.equal(agentScript('inexistant/sygnx-agent.sh'), null);
});
