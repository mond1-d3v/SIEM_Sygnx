// Règles Sigma : lecteur YAML, compilation (modificateurs, conditions, sources), moteur, archive ZIP, export ECS.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { crc32, deflateRawSync } from 'node:zlib';

const { parseYaml, YamlError } = await import('../server/yaml.ts');
const { compileSigma, compileSigmaText, Ctx, SigmaEngine } = await import('../server/sigma.ts');
const { readZip, ZipError } = await import('../server/zip.ts');
const { toEcs } = await import('../server/ecs.ts');
const { classify, setSigmaMatcher } = await import('../server/rules.ts');

test('YAML : formes utilisées par Sigma, et refus explicites', () => {
  const [d] = parseYaml(`title: Test: deux-points # commentaire
id: 1234abcd-0000
tags:
    - attack.t1059.001
    - 'attack.execution'
description: |
    Ligne 1
    Ligne # pas un commentaire

    Ligne 3
note: >-
    plié
    ici
detection:
    sel:
        - Image|endswith: '\\cmd.exe'
          CommandLine|contains:
              - "a\\"b"
              - 'it''s'
        - User: null
    flow: [a, 'b, c', 3]
    map: {x: 1, y: deux}
    condition: sel
level: high
number: 4688
float: 1.5
yes: true
`);
  assert.deepEqual(JSON.parse(JSON.stringify(d)), {
    title: 'Test: deux-points', id: '1234abcd-0000', tags: ['attack.t1059.001', 'attack.execution'],
    description: 'Ligne 1\nLigne # pas un commentaire\n\nLigne 3\n', note: 'plié ici',
    detection: { sel: [{ 'Image|endswith': '\\cmd.exe', 'CommandLine|contains': ['a"b', "it's"] }, { User: null }], flow: ['a', 'b, c', 3], map: { x: 1, y: 'deux' }, condition: 'sel' },
    level: 'high', number: 4688, float: 1.5, yes: true,
  });
  assert.equal(parseYaml('a: 1\n---\nb: 2\n...\n').length, 2);
  for (const bad of ['a: &x 1\nb: *x', 'a: 1\na: 2', '__proto__: 1', 'a:\n\t- 1', "a: 'non fermée", 'a: 1\n  b: 2', '%YAML 1.2\n---\na: 1', '? complexe\n: 1', 'a: {__proto__: 1}'])
    assert.throws(() => parseYaml(bad), YamlError, JSON.stringify(bad));
  // Imbrication excessive : refusée, pas de débordement de pile.
  assert.throws(() => parseYaml(Array.from({ length: 60 }, (_, i) => `${' '.repeat(i * 2)}k${i}:`).join('\n') + ' 1'), YamlError);
  assert.throws(() => parseYaml('a: 1'.padEnd(600_000, ' ')), YamlError);
  assert.equal(Object.getPrototypeOf(parseYaml('a: 1')[0]), null, 'aucun prototype : pas de pollution possible');
});

const rule = (detection: string, logsource = 'product: windows\n    category: process_creation', extra = '') =>
  `title: T\nid: 0b7c1c1a-1111-2222-3333-444455556666\nstatus: test\nlogsource:\n    ${logsource}\ndetection:\n${detection}\nlevel: high\ntags:\n    - attack.execution\n    - attack.t1059.001\n${extra}`;
const proc = (fields: Record<string, string>, source = 'sysmon') => new Ctx({ msg: 'Process Create', source, fields: { event_id: source === 'sysmon' ? '1' : '4688', ...fields } });
function compiled(text: string) { const r = compileSigma(parseYaml(text)[0]); if (!r.ok) throw new Error(r.error); return r.rule; }

test('Sigma : modificateurs, jokers, casse, valeurs nulles', () => {
  const r = compiled(rule(`    sel:
        Image|endswith: '\\certutil.exe'
        CommandLine|contains|all:
            - 'urlcache'
            - ' -f '
    condition: sel`));
  assert.equal(r.rule.id, 'SIGMA-0B7C1C1A11'); assert.equal(r.rule.level, 11); assert.equal(r.rule.mitre, 'T1059.001'); assert.equal(r.rule.tactic, 'Exécution');
  assert.ok(r.test(proc({ Image: 'C:\\Windows\\System32\\CERTUTIL.EXE', CommandLine: 'certutil -URLcache -f http://x' })), 'insensible à la casse');
  assert.ok(r.test(proc({ image: 'C:\\Windows\\certutil.exe', cmd: 'certutil urlcache -f x' }, 'windows-security')), 'noms Sygnx et événement 4688');
  assert.ok(!r.test(proc({ Image: 'C:\\certutil.exe', CommandLine: 'certutil -urlcache' })), '« all » exige toutes les valeurs');
  assert.ok(!r.test(new Ctx({ msg: '', source: 'sysmon', fields: { event_id: '3', Image: 'C:\\certutil.exe', CommandLine: 'urlcache -f ' } })), 'mauvais identifiant d\'événement');
  assert.ok(!r.test(new Ctx({ msg: '', source: 'sshd', fields: { Image: 'C:\\certutil.exe', CommandLine: 'urlcache -f ' } })), 'mauvaise source');

  const w = compiled(rule(`    sel:
        CommandLine: '*\\\\temp\\\\*.ps?'
        User: null
    esc:
        CommandLine|contains: 'a\\*b'
    condition: sel or esc`));
  assert.ok(w.test(proc({ CommandLine: 'run C:\\Temp\\x.ps1' })), 'jokers * et ?');
  assert.ok(!w.test(proc({ CommandLine: 'run C:\\Temp\\x.ps1', User: 'bob' })), 'null = champ absent');
  assert.ok(w.test(proc({ CommandLine: 'xa*by', User: 'bob' })), 'astérisque échappé = littéral');
  assert.ok(!w.test(proc({ CommandLine: 'xaZZby', User: 'bob' })));

  const m = compiled(rule(`    a:
        CommandLine|re: '(?i)^POWERSHELL.*-enc'
    b:
        DestinationIp|cidr: '10.0.0.0/8'
    c:
        CommandLine|windash|contains: ' -nop '
    d:
        CommandLine|base64offset|contains: 'IEX (New-Object'
    e:
        ParentImage|exists: true
    f:
        dst_port|gte: 1024
    g:
        User|fieldref: TargetUserName
    h:
        CommandLine|cased: 'ABC'
    condition: 1 of them`));
  const one = (f: Record<string, string>) => m.test(proc(f));
  assert.ok(one({ CommandLine: 'powershell -enc AAAA' }), 're avec drapeau (?i)');
  assert.ok(one({ DestinationIp: '10.20.30.40' }) && !one({ DestinationIp: '11.0.0.1' }), 'cidr');
  assert.ok(one({ CommandLine: 'x /nop y' }) && one({ CommandLine: 'x \u2013nop y' }), 'windash');
  const enc = Buffer.from('xxIEX (New-Object Net.WebClient)').toString('base64');
  assert.ok(one({ CommandLine: `powershell -e ${enc}` }), 'base64offset');
  assert.ok(one({ ParentImage: 'x' }) && !one({ Other: 'x' }), 'exists');
  assert.ok(one({ dst_port: '8080' }) && !one({ dst_port: '80' }) && !one({ dst_port: 'abc' }), 'comparaison numérique');
  assert.ok(one({ User: 'Bob', TargetUserName: 'bob' }) && !one({ User: 'bob', TargetUserName: 'alice' }), 'fieldref');
  assert.ok(one({ CommandLine: 'ABC' }) && !one({ CommandLine: 'abc' }), 'cased');
});

test('Sigma : conditions, mots-clés, sources Linux', () => {
  const c = compiled(rule(`    s1:
        CommandLine|contains: 'a'
    s2:
        CommandLine|contains: 'b'
    filter_main:
        CommandLine|contains: 'ok'
    _hidden:
        CommandLine|contains: 'zzz'
    condition: (all of s*) and not 1 of filter_*`));
  assert.ok(c.test(proc({ CommandLine: 'ab' })));
  assert.ok(!c.test(proc({ CommandLine: 'ab ok' })));
  assert.ok(!c.test(proc({ CommandLine: 'a' })));
  const them = compiled(rule(`    a:
        CommandLine: 'x'
    _b:
        CommandLine: 'y'
    condition: all of them`));
  assert.ok(them.test(proc({ CommandLine: 'x' })), '« them » ignore les sélections préfixées par _');
  const kw = compiled(rule(`    keywords:
        - 'Failed password for root'
        - 'authentication failure'
    condition: keywords`, 'product: linux\n    service: auth'));
  assert.ok(kw.test(new Ctx({ msg: 'Failed password for ROOT from 1.2.3.4', source: 'sshd', fields: {} })));
  assert.ok(!kw.test(new Ctx({ msg: 'Failed password for root', source: 'sysmon', fields: {} })), 'source Windows exclue');
  const list = compiled(rule(`    a:
        CommandLine: 'x'
    b:
        CommandLine: 'y'
    condition:
        - a
        - b`));
  assert.ok(list.test(proc({ CommandLine: 'y' })), 'liste de conditions = OU');

  const refuse = (text: string, re: RegExp) => { const r = compileSigma(parseYaml(text)[0]); assert.ok(!r.ok && re.test(r.error), r.ok ? 'acceptée' : r.error); };
  refuse(rule(`    a:\n        CommandLine: x\n    condition: a | count() > 5`), /agrégations/);
  refuse(rule(`    a:\n        CommandLine|utf16: x\n    condition: a`), /modificateur/);
  refuse(rule(`    a:\n        CommandLine: x\n    condition: a and b`), /inconnue/);
  refuse(rule(`    a:\n        CommandLine: x\n    condition: (a`), /parenthèse/);
  refuse(rule(`    a:\n        CommandLine|re: '(a+)+$'\n    condition: a`), /refusée/);
  refuse(rule(`    a:\n        CommandLine|re: '([a-z]'\n    condition: a`), /invalide/);
  refuse(rule(`    a:\n        CommandLine: x\n    condition: a`, 'product: aws\n    service: cloudtrail'), /non collectée/);
  refuse(rule(`    a:\n        CommandLine: x\n    condition: a`, 'product: linux\n    category: process_creation'), /auditd/);
  refuse(rule(`    a:\n        CommandLine: x\n    condition: a`).replace('level: high', 'level: énorme'), /niveau/);
  refuse('title: x\nlogsource:\n    product: windows\n', /detection/);
  assert.match(compileSigmaText('a: [').error ?? '', /YAML illisible/);
});

test('Sigma : moteur indexé par source et branchement dans la classification', () => {
  const docs = compileSigmaText(`${rule(`    a:\n        CommandLine|contains: 'vssadmin delete shadows'\n    condition: a`)}\n---\n${rule(`    k:\n        - 'Accepted password for root'\n    condition: k`, 'product: linux\n    service: sshd').replace('0b7c1c1a-1111', '9b7c1c1a-1111')}`);
  const ok = docs.results.flatMap(r => (r.ok ? [r.rule] : []));
  assert.equal(ok.length, 2);
  const eng = new SigmaEngine(ok);
  assert.deepEqual(eng.match('x', 'windows-security', { event_id: '4688', cmd: 'vssadmin delete shadows /all' }).map(r => r.id), ['SIGMA-0B7C1C1A11']);
  assert.deepEqual(eng.match('Accepted password for root from 1.2.3.4', 'sshd', {}).map(r => r.id), ['SIGMA-9B7C1C1A11']);
  assert.deepEqual(eng.match('Accepted password for root', 'sudo', {}), []);
  setSigmaMatcher((m, s, f) => eng.match(m, s, f));
  const c = classify('Accepted password for root from 1.2.3.4 port 22 ssh2', 'sshd', 'info', {});
  assert.ok(c.rules.some(r => r.id === 'SIGMA-9B7C1C1A11'), 'règle Sigma retenue aux côtés des règles intégrées');
  setSigmaMatcher(() => { throw new Error('panne'); });
  assert.doesNotThrow(() => classify('x', 'sshd', 'info', {}));
  setSigmaMatcher(null);
});

/** Archive ZIP minimale (deflate), pour éprouver le lecteur. */
function makeZip(files: { name: string; data: Buffer; store?: boolean; badCrc?: boolean }[]): Buffer {
  const locals: Buffer[] = [], centrals: Buffer[] = []; let off = 0;
  for (const f of files) {
    const comp = f.store ? f.data : deflateRawSync(f.data), name = Buffer.from(f.name);
    const crc = f.badCrc ? (crc32(f.data) ^ 1) >>> 0 : crc32(f.data);
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(f.store ? 0 : 8, 8); lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(f.data.length, 22); lh.writeUInt16LE(name.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(f.store ? 0 : 8, 10); ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(f.data.length, 24); ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, name, comp); centrals.push(ch, name); off += 30 + name.length + comp.length;
  }
  const cd = Buffer.concat(centrals), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, end]);
}
test('ZIP : lecture, filtre, et archives hostiles', () => {
  const z = makeZip([{ name: 'rules/a.yml', data: Buffer.from('title: a') }, { name: 'rules/b.yml', data: Buffer.from('title: b'), store: true }, { name: 'README.md', data: Buffer.from('x') }]);
  assert.deepEqual(readZip(z, { filter: n => n.endsWith('.yml') }).map(e => [e.name, e.data.toString()]), [['rules/a.yml', 'title: a'], ['rules/b.yml', 'title: b']]);
  assert.throws(() => readZip(makeZip([{ name: 'a', data: Buffer.from('x'), badCrc: true }])), ZipError, 'CRC faux');
  assert.throws(() => readZip(makeZip([{ name: 'bomb', data: Buffer.alloc(9 * 2 ** 20) }])), ZipError, 'entrée trop grosse');
  assert.throws(() => readZip(makeZip(Array.from({ length: 30 }, (_, i) => ({ name: `f${i}`, data: Buffer.alloc(1024) }))), { maxTotalBytes: 20 * 1024 }), ZipError, 'total trop gros');
  assert.throws(() => readZip(Buffer.from('pas une archive')), ZipError);
  assert.throws(() => readZip(z.subarray(0, z.length - 30)), ZipError, 'archive tronquée');
});

test('ECS : emplacements normalisés, rien de perdu', () => {
  const d = toEcs({ id: 42, at: Date.UTC(2026, 11, 22, 10), host: 'pc-compta-07', source: 'sysmon', level: 'warning', msg: 'Process Create', rule: 'SIGMA-0B7C1C1A11', rlevel: 11, mitre: 'T1059.001', rules: ['SX-L3'],
    fields: { event_id: '1', Image: 'C:\\Windows\\System32\\certutil.exe', CommandLine: 'certutil -urlcache', ParentImage: 'C:\\x\\cmd.exe', src_ip: '2.10.5.7', src_country: 'FR', src_reputation: 'Spamhaus DROP', dst_port: '443', user: 'bob', custom_thing: 'v' } }) as Record<string, Record<string, unknown>>;
  assert.equal(d['@timestamp'], '2026-12-22T10:00:00.000Z');
  assert.deepEqual(d.event, { id: '42', kind: 'alert', severity: 11, dataset: 'sygnx.sysmon', module: 'sysmon', code: '1' });
  assert.deepEqual(d.process, { executable: 'C:\\Windows\\System32\\certutil.exe', command_line: 'certutil -urlcache', name: 'certutil.exe', parent: { executable: 'C:\\x\\cmd.exe', name: 'cmd.exe' } });
  assert.deepEqual(d.source, { ip: '2.10.5.7', geo: { country_iso_code: 'FR' } });
  assert.deepEqual(d.destination, { port: 443 });
  assert.deepEqual(d.threat, { framework: 'MITRE ATT&CK', technique: { id: ['T1059'], subtechnique: { id: ['T1059.001'] } }, indicator: { provider: 'Spamhaus DROP' } });
  assert.deepEqual(d.rule, { id: 'SIGMA-0B7C1C1A11', ruleset: 'sigma', reference: 'SX-L3' });
  assert.deepEqual(d.labels, { src_reputation: 'Spamhaus DROP', custom_thing: 'v' });
  assert.equal((d.user as Record<string, unknown>).name, 'bob');
});
