// Langage de recherche : filtres, alias ECS, exclusions, préfixes, texte libre, et refus des saisies invalides.
import './setup.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const { parseQuery, tokenize, QueryError } = await import('../server/query.ts');

test('découpage avec guillemets', () => {
  assert.deepEqual(tokenize('host:"srv web" échec -source:cron'), ['host:"srv web"', 'échec', '-source:cron']);
});

test('filtres de colonnes et niveau', () => {
  const p = parseQuery('host:dc01 level>=10 source:sshd');
  assert.deepEqual(p.where, ['host = ? COLLATE NOCASE', 'rlevel >= ?', 'source = ? COLLATE NOCASE']);
  assert.deepEqual(p.params, ['dc01', 10, 'sshd']);
  assert.equal(p.fts, null);
});

test('alias ECS → champs Sygnx', () => {
  const p = parseQuery('source.ip:203.0.113.5 user.name:admin event.code:4625');
  assert.deepEqual(p.params, ['$."src_ip"', '203.0.113.5', '$."user"', 'admin', '$."event_id"', '4625']);
});

test('exclusion et préfixe (caractères LIKE échappés)', () => {
  const p = parseQuery('-host:srv-test* rule:SX-COR-*');
  assert.equal(p.where[0], "NOT (host LIKE ? ESCAPE '\\')");
  assert.equal(p.params[0], 'srv-test%');
  assert.match(p.where[1], /json_each\(events\.rules\)/);
  assert.equal(p.params[1], 'SX-COR-%');
  assert.equal(parseQuery('user:a_b%*').params[1], 'a\\_b\\%%');
});

test('texte libre → phrases FTS5 sans opérateur injectable', () => {
  const p = parseQuery('échec "mot de passe" OR NEAR(x)');
  assert.equal(p.fts, '"échec" AND "mot de passe" AND "OR" AND "NEAR(x)"');
});

test('saisies refusées', () => {
  assert.throws(() => parseQuery('level>=99'), QueryError);
  assert.throws(() => parseQuery('host>=a'), QueryError);
});
