// Température lue par l'agent Linux : capteurs hwmon reconnus, repli sur les zones thermiques, valeurs aberrantes
// ignorées. La fonction read_temp de l'agent est extraite et exécutée sur un faux /sys.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const bash = spawnSync('bash', ['-c', 'echo ok'], { encoding: 'utf8' }).stdout?.trim() === 'ok';
const AGENT = readFileSync(join(import.meta.dirname, '..', 'agent', 'linux', 'sygnx-agent.sh'), 'utf8');
const FN = /^read_temp\(\) \{[\s\S]*?^\}$/m.exec(AGENT)?.[0] ?? '';

function sys(files: Record<string, string>) {
  const r = mkdtempSync(join(tmpdir(), 'sxtemp-'));
  for (const [p, v] of Object.entries(files)) {
    mkdirSync(join(r, p, '..'), { recursive: true });
    writeFileSync(join(r, p), v + '\n');
  }
  return r;
}
function readTemp(root: string) {
  const fn = FN.replaceAll('/sys/class/', `${root.replace(/\\/g, '/')}/sys/class/`);
  const p = spawnSync('bash', ['-c', `${fn}\nread_temp`], { encoding: 'utf8' });
  assert.equal(p.status, 0, p.stderr);
  assert.equal(p.stderr, '');
  return p.stdout;
}

test('read_temp : fonction présente dans l\'agent', () => { assert.ok(FN.includes('hwmon')); });

test('read_temp : capteurs processeur, repli, absence et valeurs aberrantes', { skip: !bash && 'bash absent' }, () => {
  const cases: [Record<string, string>, string][] = [
    // Intel : maximum des cœurs ; la batterie et le disque ne comptent pas.
    [{ 'sys/class/hwmon/hwmon0/name': 'coretemp', 'sys/class/hwmon/hwmon0/temp1_input': '61000', 'sys/class/hwmon/hwmon0/temp2_input': '73500',
       'sys/class/hwmon/hwmon1/name': 'nvme', 'sys/class/hwmon/hwmon1/temp1_input': '80000', 'sys/class/hwmon/hwmon2/name': 'BAT1' }, '73'],
    // AMD.
    [{ 'sys/class/hwmon/hwmon3/name': 'k10temp', 'sys/class/hwmon/hwmon3/temp1_input': '48250' }, '48'],
    // Pas de hwmon processeur : zones thermiques du noyau.
    [{ 'sys/class/hwmon/hwmon0/name': 'AC1', 'sys/class/thermal/thermal_zone0/temp': '42000', 'sys/class/thermal/thermal_zone1/temp': '55000' }, '55'],
    // WSL, VM, conteneur : aucun capteur → rien (la console affiche « non disponible »).
    [{ 'sys/class/hwmon/hwmon0/name': 'AC1', 'sys/class/hwmon/hwmon1/name': 'BAT1' }, ''],
    // Valeurs illisibles ou aberrantes ignorées.
    [{ 'sys/class/hwmon/hwmon0/name': 'coretemp', 'sys/class/hwmon/hwmon0/temp1_input': 'N/A', 'sys/class/thermal/thermal_zone0/temp': '-5000' }, ''],
    [{ 'sys/class/thermal/thermal_zone0/temp': '255000' }, ''],
  ];
  for (const [files, want] of cases) {
    const r = sys(files);
    try { assert.equal(readTemp(r), want, JSON.stringify(files)); } finally { rmSync(r, { recursive: true, force: true }); }
  }
});
