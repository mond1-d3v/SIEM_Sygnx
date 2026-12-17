// Règles sur un événement : correspondances multiples, règle principale = la plus grave, extraction de champs.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { classify, isPublicIp, setRuleConfig } = await import('../server/rules.ts');
const ids = (r: { rules: { id: string }[] }) => r.rules.map(x => x.id);

test('échec SSH : règle SX-5710, IP et compte extraits', () => {
  const r = classify('Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2', 'sshd', 'info', {});
  assert.equal(r.rule.id, 'SX-5710');
  assert.equal(r.fields.src_ip, '203.0.113.45');
  assert.equal(r.fields.user, 'admin');
});

test('les champs fournis par la source priment sur l\'extraction', () => {
  const r = classify('Failed password for root from 203.0.113.45 port 1 ssh2', 'sshd', 'info', { src_ip: '198.51.100.1' });
  assert.equal(r.fields.src_ip, '198.51.100.1');
});

test('RDP depuis Internet : deux règles, la plus grave en tête', () => {
  const r = classify('An account was successfully logged on.', 'windows-security', 'info', { event_id: '4624', logon_type: '10', src_ip: '203.0.113.9', user: 'admin' });
  assert.deepEqual(ids(r), ['SX-60125', 'SX-60124']);
  assert.equal(r.rule.level, 11);
});

test('RDP depuis le réseau interne : connexion simple', () => {
  const r = classify('logon', 'windows-security', 'info', { event_id: '4624', logon_type: '10', src_ip: '10.1.2.3' });
  assert.deepEqual(ids(r), ['SX-60124']);
});

test('rançongiciel : suppression des clichés instantanés', () => {
  for (const cmd of ['vssadmin.exe delete shadows /all /quiet', 'wmic shadowcopy delete', 'wbadmin delete catalog -quiet', 'bcdedit /set {default} recoveryenabled No']) {
    const r = classify('A new process has been created.', 'windows-security', 'info', { event_id: '4688', cmd });
    assert.equal(r.rule.id, 'SX-61001', cmd);
    assert.equal(r.rule.level, 15);
    assert.equal(r.rule.mitre, 'T1490');
  }
  assert.notEqual(classify('x', 'windows-security', 'info', { event_id: '4688', cmd: 'vssadmin list shadows' }).rule.id, 'SX-61001');
});

test('PowerShell encodé', () => {
  const r = classify('proc', 'windows-security', 'info', { event_id: '4688', cmd: 'powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA' });
  assert.equal(r.rule.id, 'SX-61002');
  assert.ok(classify('proc', 'windows-security', 'info', { event_id: '4688', cmd: 'powershell.exe -File C:\\scripts\\backup.ps1' }).rule.id.startsWith('SX-L'));
});

test('journaux effacés : Windows (1102, 104) et Linux (sudo rm /var/log)', () => {
  assert.equal(classify('cleared', 'windows-security', 'info', { event_id: '1102' }).rule.id, 'SX-60201');
  assert.equal(classify('cleared', 'system', 'info', { event_id: '104', provider: 'Microsoft-Windows-Eventlog' }).rule.id, 'SX-60202');
  assert.equal(classify('alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/rm -f /var/log/auth.log', 'sudo', 'info', {}).rule.id, 'SX-5501');
});

test('ajout au groupe sudo par usermod', () => {
  assert.equal(classify('alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo mallory', 'sudo', 'info', {}).rule.id, 'SX-5903');
});

test('Defender désactivé et groupe privilégié modifié', () => {
  assert.equal(classify('rtp off', 'defender', 'warning', { event_id: '5001' }).rule.id, 'SX-62001');
  assert.equal(classify('member added', 'windows-security', 'info', { event_id: '4732', group: 'Administrateurs' }).rule.level, 12);
});

test('sans règle : niveau déduit de la gravité de la source', () => {
  assert.equal(classify('rien', 'app', 'warning', {}).rule.id, 'SX-L5');
  assert.equal(classify('rien', 'app', 'critical', {}).rule.level, 12);
});

test('niveau imposé par un connecteur, champs internes retirés', () => {
  const r = classify('alerte EDR', 'crowdstrike', 'info', { sygnx_level: '13', sygnx_rule: 'CS-1', sygnx_mitre: 'T1055', host_id: 'x' });
  assert.equal(r.rule.id, 'CS-1');
  assert.equal(r.rule.level, 13);
  assert.equal(r.fields.sygnx_level, undefined);
  assert.equal(r.fields.host_id, 'x');
});

test('règles désactivées, niveau ajusté et règle de l\'organisation', () => {
  setRuleConfig({ disabled: ['SX-5710'], overrides: { 'SX-1002': 3 }, custom: [{ id: 'ORG-1', title: 'Compte de service', level: 9, msg: /svc_backup/ }] });
  try {
    assert.ok(!ids(classify('Failed password for root from 203.0.113.1 port 1 ssh2', 'sshd', 'info', {})).includes('SX-5710'));
    assert.equal(classify('Out of memory: Killed process', 'kernel', 'error', {}).rule.level, 3);
    assert.equal(classify('Failed password for svc_backup from 203.0.113.1 port 1 ssh2', 'sshd', 'info', {}).rule.id, 'ORG-1');
  } finally { setRuleConfig({ disabled: [], overrides: {}, custom: [] }); }
});

test('isPublicIp', () => {
  for (const ip of ['203.0.113.5', '8.8.8.8', '2001:db8::1', '::ffff:198.51.100.2']) assert.ok(isPublicIp(ip), ip);
  for (const ip of ['10.0.0.1', '172.16.4.4', '192.168.1.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', 'fe80::1', 'fd00::1', '::1', '-', '', undefined, '999.1.1.1']) assert.ok(!isPublicIp(ip), String(ip));
});
