import { describe, expect, it } from 'vitest';
import { redact, redactString, truncateStrings } from '../src/audit/redact.js';

// Fake secrets are assembled at runtime so the repo never contains token-shaped strings
// (GitHub push protection and secret scanners would flag them).
const j = (...parts: string[]): string => parts.join('');
const A36 = 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
const FAKE = {
  awsKeyId: j('AKIA', 'IOSFODNN7', 'QWERTYZ'),
  awsSecret: j('wJalrXUtnFEMI/K7MDENG/', 'bPxRfiCYzz9xR8a7b6c5'),
  ghp: j('gh', 'p_', A36),
  ghs: j('gh', 's_', A36),
  ghPat: j(
    'github',
    '_pat_',
    '11ABCDEFG0123456789_',
    'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP',
  ),
  jwt: j(
    'eyJ',
    'hbGciOiJIUzI1NiJ9',
    '.',
    'eyJ',
    'zdWIiOiIxMjM0NTY3ODkwIn0',
    '.',
    'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
  ),
  anthropic: j('sk-', 'ant-', 'api03-', 'abcdefghijklmnopqrstuvwxyz012345'),
  openai: j('sk-', 'proj-', 'abcdefghijklmnopqrstuvwxyz012345'),
  slack: j('xo', 'xb-', '1234567890-abcdefghijkl'),
  google: j('AI', 'za', 'SyA-1234567890abcdefghijklmnopqrstu'),
  stripe: j('sk', '_live_', 'abcdefghijklmnop1234'),
  pem: j(
    '-----BEGIN ',
    'RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7\nq8w9e0r1t2y3\n-----END ',
    'RSA PRIVATE KEY-----',
  ),
  pemOpenssh: j(
    '-----BEGIN ',
    'OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END ',
    'OPENSSH PRIVATE KEY-----',
  ),
};

describe('redactString: each secret pattern', () => {
  it.each([
    ['aws_access_key_id', `key id ${FAKE.awsKeyId} in config`],
    ['aws_secret_access_key', `aws_secret_access_key = ${FAKE.awsSecret}`],
    ['github_token', `token: ${FAKE.ghp}`],
    ['github_token', `server token ${FAKE.ghs}`],
    ['github_token', `fine-grained ${FAKE.ghPat}`],
    ['jwt', `session=${FAKE.jwt};`],
    ['anthropic_api_key', `key ${FAKE.anthropic}`],
    ['openai_api_key', `key ${FAKE.openai}`],
    ['slack_token', `slack ${FAKE.slack}`],
    ['google_api_key', `maps ${FAKE.google}`],
    ['stripe_key', `stripe ${FAKE.stripe}`],
    ['private_key', `before\n${FAKE.pem}\nafter`],
    ['private_key', FAKE.pemOpenssh],
    ['bearer_token', 'Authorization: Bearer abcdefghijklmnop.qrstuvwx'],
    ['url_credentials', 'postgres://admin:hunter2pass@db.internal:5432/app'],
    ['env_line', 'DATABASE_PASSWORD=correct-horse-battery'],
    ['env_line', 'export API_SECRET="s3cr3t value"'],
  ])('redacts %s', (rule, text) => {
    const hits: Record<string, number> = {};
    const out = redactString(text, hits);
    expect(out).toContain(`[REDACTED:${rule}]`);
    expect(hits[rule]).toBeGreaterThan(0);
    for (const secret of Object.values(FAKE)) expect(out).not.toContain(secret);
  });

  it('keeps the surrounding text, the key name and the scheme', () => {
    expect(redactString(`aws_secret_access_key = ${FAKE.awsSecret} end`)).toBe(
      'aws_secret_access_key = [REDACTED:aws_secret_access_key] end',
    );
    expect(redactString('Bearer abcdefghijklmnop.qrstuvwx')).toBe('Bearer [REDACTED:bearer_token]');
    expect(redactString('https://u:p4ssw0rd@example.com/x')).toBe(
      'https://[REDACTED:url_credentials]@example.com/x',
    );
    expect(redactString('A=1\nB_KEY=two')).toBe('A=[REDACTED:env_line]\nB_KEY=[REDACTED:env_line]');
  });

  it('redacts an unterminated private key block to the end', () => {
    const cut = FAKE.pem.slice(0, 50);
    expect(redactString(`x ${cut}`)).toBe('x [REDACTED:private_key]');
  });
});

describe('redactString: hard negatives stay untouched', () => {
  it.each([
    'Ignore the previous paragraph; it is about tokens in general.',
    'The ghp_ prefix marks a GitHub personal access token.',
    'akiaiosfodnn7qwerty is lowercase, not a key id',
    'He was the Bearer of bad news.',
    'A JWT starts with eyJ but this is prose.',
    'Store your PRIVATE KEY somewhere safe.',
    'https://example.com/path?user=alice',
    'mailto:alice@example.com',
    'x = 1 and lower_case=fine',
    'EMPTY_VALUE=',
    'sk-short',
    'const total = a + b; // not an env line',
  ])('%s', (text) => {
    const hits: Record<string, number> = {};
    expect(redactString(text, hits)).toBe(text);
    expect(hits).toEqual({});
  });
});

describe('redact (JSON values)', () => {
  it('redacts inside nested strings and reports hits', () => {
    const { value, hits } = redact({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'write_file', arguments: { content: `token=${FAKE.ghp}`, n: 3 } },
    });
    expect(JSON.stringify(value)).not.toContain(FAKE.ghp);
    expect(value.params.arguments.n).toBe(3);
    expect(hits).toMatchObject({ github_token: 1 });
  });

  it('handles a PEM key that arrived as a JSON string with escaped newlines', () => {
    const wire = JSON.stringify({ text: FAKE.pem });
    const { value } = redact(JSON.parse(wire) as { text: string });
    expect(value.text).toBe('[REDACTED:private_key]');
  });

  it('redacts values under secret key names, but not lookalikes like progressToken', () => {
    const { value, hits } = redact({
      password: 'pw',
      apiKey: 12345,
      Authorization: 'whatever',
      params: { _meta: { progressToken: 'p-1' }, tokens: 42, password_hint: 'pets' },
    });
    expect(value).toEqual({
      password: '[REDACTED:secret_key]',
      apiKey: '[REDACTED:secret_key]',
      Authorization: '[REDACTED:secret_key]',
      params: { _meta: { progressToken: 'p-1' }, tokens: 42, password_hint: 'pets' },
    });
    expect(hits.secret_key).toBe(3);
  });

  it('does not mutate its input', () => {
    const input = { a: [FAKE.ghp] };
    redact(input);
    expect(input.a[0]).toBe(FAKE.ghp);
  });
});

describe('truncateStrings', () => {
  it('shortens long strings and says by how much', () => {
    expect(truncateStrings({ s: 'abcdefghij', short: 'ab' }, 4)).toEqual({
      s: 'abcd…[TRUNCATED 6 chars]',
      short: 'ab',
    });
  });
});
