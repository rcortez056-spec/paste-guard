'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const PG = require('../examples/paste-guard.js');
const fx = require('./fixtures.js');

const ids = (text, opts) => PG.scan(text, opts).map((f) => f.id);

test('finds each kind of key and token', () => {
  const cases = [
    ['aws-access-key', fx.awsKey],
    ['github-token', fx.githubToken],
    ['github-token', fx.githubPat],
    ['anthropic-key', fx.anthropicKey],
    ['openai-key', fx.openaiKey],
    ['stripe-key', fx.stripeKey],
    ['slack-token', fx.slackToken],
    ['google-api-key', fx.googleKey],
    ['jwt', fx.jwt],
    ['private-key', fx.privateKey]
  ];
  for (const [id, secret] of cases) {
    const found = PG.scan('before ' + secret + ' after');
    assert.equal(found.length, 1, id + ' should be one finding');
    assert.equal(found[0].id, id);
    assert.equal(found[0].match, secret);
  }
});

test('an Anthropic key is not also reported as an OpenAI-style key', () => {
  assert.deepEqual(ids(fx.anthropicKey), ['anthropic-key']);
});

test('private key is one finding covering the whole block', () => {
  const text = 'a\n' + fx.privateKey + '\nb';
  const [f] = PG.scan(text);
  assert.equal(f.match, fx.privateKey);
  assert.equal(f.line, 2);
});

test('private key with no END line still flags what was pasted', () => {
  const half = fx.privateKey.split('\n').slice(0, 2).join('\n');
  assert.deepEqual(ids(half), ['private-key']);
});

test('bearer token is flagged, placeholders are not', () => {
  assert.deepEqual(ids('Authorization: Bearer abcdefghij0123456789xyz'), ['bearer-token']);
  assert.deepEqual(ids('Authorization: Bearer <your-token-goes-here-123>'), []);
  assert.deepEqual(ids('Authorization: Bearer ${TOKEN_FROM_ENV_VARIABLE}'), []);
});

test('a JWT inside a Bearer header is reported once, as the JWT', () => {
  const found = PG.scan('Authorization: Bearer ' + fx.jwt);
  assert.equal(found.length, 1);
  assert.equal(found[0].match, fx.jwt);
});

test('password in a URL: only the password is flagged', () => {
  const text = 'postgres://admin:s3cretPass9@db.internal:5432/app';
  const found = PG.scan(text);
  assert.equal(found.length, 1);
  assert.equal(found[0].id, 'url-password');
  assert.equal(found[0].match, 's3cretPass9');
});

test('URL without a password is left alone', () => {
  assert.deepEqual(ids('https://example.com/path?x=1'), []);
  assert.deepEqual(ids('git clone https://github.com/someone/repo'), []);
});

test('secret assignments: .env, JSON and YAML styles', () => {
  assert.deepEqual(ids('DB_PASSWORD=hunter2hunter2'), ['secret-assignment']);
  assert.deepEqual(ids('{"api_key": "k9f8d7s6a5d4"}'), ['secret-assignment']);
  assert.deepEqual(ids('client_secret: "Ab3dEf6hIj9k"'), ['secret-assignment']);
});

test('the flagged part of an assignment is the value, not the name', () => {
  const [f] = PG.scan('DB_PASSWORD=hunter2hunter2');
  assert.equal(f.match, 'hunter2hunter2');
});

test('assignments that are clearly not secrets are skipped', () => {
  assert.deepEqual(ids('password=changeme123'), []);
  assert.deepEqual(ids('API_KEY=your_api_key_here'), []);
  assert.deepEqual(ids('token = process.env.GITHUB_TOKEN'), []);
  assert.deepEqual(ids('password: ${DB_PASSWORD}'), []);
  assert.deepEqual(ids('secret=short'), []);
  // A plain word has no digit or symbol, so it reads as a name, not a secret.
  assert.deepEqual(ids('token: tokenizerConfig'), []);
});

test('credit cards need a valid Luhn checksum', () => {
  assert.deepEqual(ids('card ' + fx.card + ' ok'), ['credit-card']);
  assert.deepEqual(ids('card 4111-1111-1111-1111 ok'), ['credit-card']);
  assert.deepEqual(ids('card 4111 1111 1111 1112 ok'), []);
  assert.deepEqual(ids('order 1234567890123456'), []);
});

test('long digit runs inside bigger numbers are not cards', () => {
  assert.deepEqual(ids('id 94111111111111111111111'), []);
});

test('SSNs follow the issuing rules', () => {
  assert.deepEqual(ids('ssn ' + fx.ssn), ['ssn']);
  assert.deepEqual(ids('ssn 000-12-3456'), []);
  assert.deepEqual(ids('ssn 666-12-3456'), []);
  assert.deepEqual(ids('ssn 900-12-3456'), []);
  assert.deepEqual(ids('ssn 123-00-6789'), []);
  assert.deepEqual(ids('ssn 123-45-0000'), []);
});

test('dates and similar dashed numbers are not SSNs', () => {
  assert.deepEqual(ids('2026-12-14'), []);
  assert.deepEqual(ids('ref 1123-45-67890'), []);
});

test('emails and US phone numbers', () => {
  assert.deepEqual(ids('mail jane.doe+tag@example.co.uk now'), ['email']);
  assert.deepEqual(ids('call (619) 555-0147'), ['us-phone']);
  assert.deepEqual(ids('call 619-555-0147'), ['us-phone']);
  assert.deepEqual(ids('call +1 619.555.0147'), ['us-phone']);
  assert.deepEqual(ids('version 1.2.3 build 12345'), []);
});

test('severity is set per detector', () => {
  const sev = Object.fromEntries(PG.scan(fx.awsKey + ' a@b.co 619-555-0147').map((f) => [f.id, f.severity]));
  assert.deepEqual(sev, { 'aws-access-key': 'high', email: 'low', 'us-phone': 'medium' });
});

test('findings come back in text order with line numbers', () => {
  const text = ['one', 'two ' + fx.awsKey, 'three', 'four a@b.co'].join('\n');
  const found = PG.scan(text);
  assert.deepEqual(found.map((f) => [f.id, f.line]), [['aws-access-key', 2], ['email', 4]]);
  assert.ok(found[0].start < found[1].start);
});

test('offsets stay correct after emoji and other multi-unit characters', () => {
  const text = '\u{1F600}\u{1F600} key ' + fx.awsKey;
  const [f] = PG.scan(text);
  assert.equal(text.slice(f.start, f.end), fx.awsKey);
});

test('ignore option skips a detector', () => {
  const text = 'a@b.co ' + fx.awsKey;
  assert.deepEqual(ids(text, { ignore: ['email'] }), ['aws-access-key']);
});

test('redact replaces findings with labels and keeps everything else', () => {
  const text = 'key=' + fx.awsKey + ' mail a@b.co.';
  const out = PG.redact(text, PG.scan(text));
  assert.equal(out, 'key=[REDACTED:aws-access-key] mail [REDACTED:email].');
});

test('redacted output scans clean', () => {
  const text = [fx.awsKey, fx.githubToken, fx.card, fx.ssn, 'a@b.co', fx.privateKey, 'DB_PASSWORD=hunter2hunter2'].join('\n');
  const out = PG.redact(text, PG.scan(text));
  assert.deepEqual(PG.scan(out), []);
});

test('redact can leave out findings the user chose to keep', () => {
  const text = 'a@b.co ' + fx.awsKey;
  const keep = PG.scan(text).filter((f) => f.id !== 'email');
  assert.equal(PG.redact(text, keep), 'a@b.co [REDACTED:aws-access-key]');
});

test('block style caps the bar length so it does not reveal the length', () => {
  const text = fx.awsKey;
  const out = PG.redact(text, PG.scan(text), { style: 'block' });
  assert.equal(out, '█'.repeat(12));
});

test('segments rebuild the original text exactly', () => {
  const text = 'x ' + fx.awsKey + ' y a@b.co\nz';
  const parts = PG.segments(text, PG.scan(text));
  assert.equal(parts.map((p) => p.text).join(''), text);
  assert.equal(parts.filter((p) => p.finding).length, 2);
});

test('mask shows enough to recognise but not to use', () => {
  assert.equal(PG.mask(fx.awsKey), 'AKI…LE');
  assert.equal(PG.mask('abcdefgh'), 'a•••••••');
  assert.equal(PG.mask('-----BEGIN RSA PRIVATE KEY-----\nabc'), '-----BEGIN R…');
  assert.ok(!PG.mask(fx.githubToken).includes(fx.githubToken.slice(8, 20)));
});

test('summarize counts by severity and type', () => {
  const s = PG.summarize(PG.scan(fx.awsKey + ' ' + fx.githubToken + ' a@b.co'));
  assert.equal(s.total, 3);
  assert.equal(s.high, 2);
  assert.equal(s.low, 1);
  assert.deepEqual(s.byType, { 'aws-access-key': 1, 'github-token': 1, email: 1 });
});

test('empty and odd input does not throw', () => {
  assert.deepEqual(PG.scan(''), []);
  assert.deepEqual(PG.scan(null), []);
  assert.deepEqual(PG.scan(undefined), []);
  assert.deepEqual(PG.scan(12345), []);
  assert.equal(PG.redact('', []), '');
});

test('pathological input stays fast', () => {
  const inputs = ['a.'.repeat(60000), '-'.repeat(120000), '1 '.repeat(60000), 'password' + '='.repeat(50000), 'x'.repeat(120000)];
  for (const text of inputs) {
    const t0 = Date.now();
    PG.scan(text);
    assert.ok(Date.now() - t0 < 2000, 'scan took too long on ' + text.slice(0, 12));
  }
});

test('plain prose and code produce no findings', () => {
  const text = [
    'The quick brown fox jumps over the lazy dog.',
    'const total = items.reduce((a, b) => a + b.price, 0);',
    'See https://example.com/docs for details. Meeting at 3:30 on 2026-12-14.',
    'Invoice 20261214 total $1,249.50 (12 items)'
  ].join('\n');
  assert.deepEqual(PG.scan(text), []);
});

test('detector list is exposed for the UI', () => {
  assert.ok(PG.detectors.length >= 14);
  assert.ok(PG.detectors.every((d) => d.id && d.label && d.severity));
});
