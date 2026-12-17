// Analyse des journaux reçus : syslog RFC 3164 / RFC 5424, clé=valeur (FortiGate), documents Beats (ECS).
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const { parseSyslog, fromBeat } = await import('../server/ingest.ts');
const lines = readFileSync(new URL('./fixtures/syslog.txt', import.meta.url), 'utf8').trim().split(/\r?\n/);
const NOW = Date.parse('2026-12-17T12:00:00Z');

test('RFC 3164 : hôte, programme, PID et gravité', () => {
  const p = parseSyslog(lines[0], NOW);
  assert.equal(p.host, 'srv-web01');
  assert.equal(p.app, 'sshd');
  assert.equal(p.fields.pid, '2211');
  assert.equal(p.level, 'info'); // <38> = auth.info
  assert.match(p.msg, /^Failed password for invalid user admin/);
});

test('RFC 5424 + clé=valeur FortiGate : champs normalisés', () => {
  const p = parseSyslog(lines[4], NOW);
  assert.equal(p.host, 'fw-paris');
  assert.equal(p.app, 'fortigate');
  assert.equal(p.ts, Date.parse('2026-12-17T09:16:00.123Z'));
  assert.equal(p.fields.src_ip, '10.0.0.12');
  assert.equal(p.fields.dst_ip, '203.0.113.80');
  assert.equal(p.fields.dstport, '443');
  assert.equal(p.fields.action, 'accept');
  assert.equal(p.fields.devname, 'FGT-PARIS');
});

test('pfSense filterlog : programme reconnu', () => {
  const p = parseSyslog(lines[5], NOW);
  assert.equal(p.host, 'pfsense');
  assert.equal(p.app, 'filterlog');
});

test('priorité 11 (user.err) → niveau error', () => {
  assert.equal(parseSyslog(lines[6], NOW).level, 'error');
});

test('caractères de contrôle neutralisés, message borné', () => {
  const p = parseSyslog('<13>Dec 17 09:00:00 h app: a\u0000b\u001bc' + 'x'.repeat(10_000), NOW);
  assert.ok(![...p.msg].some(ch => ch.charCodeAt(0) < 32));
  assert.ok(p.msg.length <= 2000);
});

test('horodatage aberrant ramené à la réception', () => {
  const p = parseSyslog('<165>1 1999-01-01T00:00:00Z h app - - - vieux', NOW);
  assert.equal(p.ts, NOW);
});

test('Winlogbeat 4625 : canal, event_id, compte et IP source', () => {
  const doc = JSON.parse(readFileSync(new URL('./fixtures/winlogbeat-4625.json', import.meta.url), 'utf8')) as Record<string, unknown>;
  const src = { id: 'b1', kind: 'beats', name: 'beats', device: 'windows', match: null, key_hash: null, enabled: 1, created_by: 't', created_at: 0, last_seen: null, received: 0, dropped: 0, last_host: null } as const;
  const e = fromBeat(doc, { ...src }, NOW)!;
  assert.equal(e.source, 'windows-security');
  assert.equal(e.host, 'dc01.corp.example');
  assert.equal(e.fields.event_id, '4625');
  assert.equal(e.fields.user, 'j.martin');
  assert.equal(e.fields.src_ip, '203.0.113.45');
  assert.equal(e.ts, Date.parse('2026-12-17T08:30:00.000Z'));
});
