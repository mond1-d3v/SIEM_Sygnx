// Scripts du paquet de l'agent Linux : choix entre mise à jour, enrôlement (environnement ou fichier) et instructions.
// L'agent est remplacé par un faux qui note ses paramètres ; l'installation réelle de l'agent a ses propres tests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const bash = spawnSync('bash', ['-c', 'echo ok'], { encoding: 'utf8' }).stdout?.trim() === 'ok';
const POSTINST = join(import.meta.dirname, '..', 'packaging', 'linux', 'postinst');
const FAKE = `#!/usr/bin/env bash
# SYGNX_AGENT_SCRIPT
SYGNX_TOKEN="\${SYGNX_TOKEN:-__SYGNX_TOKEN__}"
echo "args=$* url=$SYGNX_URL token=$SYGNX_TOKEN ca=\${SYGNX_CA_FILE:-}" >> "$(dirname "$0")/calls.log"
[ "$SYGNX_TOKEN" != refuse ]
`;
function root() {
  const r = mkdtempSync(join(tmpdir(), 'sxpkg-'));
  mkdirSync(join(r, 'usr/share/sygnx-agent'), { recursive: true });
  mkdirSync(join(r, 'usr/local/bin'), { recursive: true });
  mkdirSync(join(r, 'etc/sygnx'), { recursive: true });
  writeFileSync(join(r, 'usr/share/sygnx-agent/sygnx-agent.sh'), FAKE, { mode: 0o755 });
  return r;
}
const run = (r: string, env: Record<string, string> = {}, arg = 'configure') =>
  spawnSync('bash', [POSTINST.replace(/\\/g, '/'), arg], { encoding: 'utf8', env: { PATH: process.env.PATH ?? '', SYGNX_PKG_TEST_ROOT: r.replace(/\\/g, '/'), ...env } });
const calls = (r: string) => (existsSync(join(r, 'usr/share/sygnx-agent/calls.log')) ? readFileSync(join(r, 'usr/share/sygnx-agent/calls.log'), 'utf8').trim().split('\n') : []);

test('postinst : enrôlement, fichier de déploiement, échec non bloquant, mise à jour, instructions', { skip: !bash && 'bash absent' }, () => {
  // Paramètres par l'environnement.
  let r = root();
  let p = run(r, { SYGNX_URL: 'https://console.exemple', SYGNX_TOKEN: 'sgx_enr_abc' });
  assert.equal(p.status, 0, p.stderr);
  assert.deepEqual(calls(r), ['args=install url=https://console.exemple token=sgx_enr_abc ca=']);
  rmSync(r, { recursive: true });

  // Fichier de déploiement de masse : lu sans être exécuté, puis effacé après succès.
  r = root();
  writeFileSync(join(r, 'etc/sygnx/enroll.env'), 'SYGNX_URL="https://siem.lan"\nSYGNX_TOKEN=sgx_enr_def\nSYGNX_CA_FILE=/etc/ssl/ca.pem\n$(touch PWNED)\n');
  p = run(r);
  assert.equal(p.status, 0, p.stderr);
  assert.deepEqual(calls(r), ['args=install url=https://siem.lan token=sgx_enr_def ca=/etc/ssl/ca.pem']);
  assert.equal(existsSync(join(r, 'etc/sygnx/enroll.env')), false);
  assert.equal(existsSync('PWNED'), false);
  rmSync(r, { recursive: true });

  // Enrôlement refusé : le paquet reste installé (code 0), fichier conservé, message d'aide.
  r = root();
  writeFileSync(join(r, 'etc/sygnx/enroll.env'), 'SYGNX_URL=https://siem.lan\nSYGNX_TOKEN=refuse\n');
  p = run(r);
  assert.equal(p.status, 0);
  assert.match(p.stderr, /enrôlement a échoué/);
  assert.equal(existsSync(join(r, 'etc/sygnx/enroll.env')), true);
  rmSync(r, { recursive: true });

  // Machine déjà enrôlée : programme remplacé (jeton neutralisé), aucun réenrôlement.
  r = root();
  writeFileSync(join(r, 'etc/sygnx/auth.hdr'), 'Authorization: Bearer a.b\n');
  writeFileSync(join(r, 'usr/local/bin/sygnx-agent'), '#!/bin/sh\n# ancien\n', { mode: 0o755 });
  p = run(r, { SYGNX_URL: 'https://x', SYGNX_TOKEN: 'sgx_enr_zzz' }, '2');
  assert.equal(p.status, 0, p.stderr);
  assert.deepEqual(calls(r), []);
  const bin = readFileSync(join(r, 'usr/local/bin/sygnx-agent'), 'utf8');
  assert.match(bin, /SYGNX_AGENT_SCRIPT/);
  assert.match(bin, /^SYGNX_TOKEN="\$\{SYGNX_TOKEN:-\}"$/m);
  rmSync(r, { recursive: true });

  // Rien de fourni : instructions, aucun appel.
  r = root();
  p = run(r);
  assert.equal(p.status, 0);
  assert.match(p.stdout, /pas encore enrôlée/);
  assert.deepEqual(calls(r), []);
  // Appel de dpkg sans rapport (abort-upgrade…) : rien.
  p = run(r, { SYGNX_URL: 'https://x', SYGNX_TOKEN: 't' }, 'abort-upgrade');
  assert.equal(p.status, 0); assert.deepEqual(calls(r), []);
  rmSync(r, { recursive: true });
});
