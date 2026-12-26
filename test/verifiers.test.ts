import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { after, before, describe, test } from 'node:test';
import { createOpenSSL, type OpenSSL } from '../src/openssl.ts';
import type { Extension, SignatureOptions, Subject } from 'node-pki-schema';

/**
 * What OpenSSL's and Go's verifiers make of the constraints cert3 issues. Where the two differ, both results are
 * asserted, so a change in either shows up here. Go runs only where `go` is on the PATH (CI installs it).
 */

const run = promisify(execFile);
const VALIDITY = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' };
const CA: Extension = { name: 'basicConstraints', ca: true };
const IDENTIFIERS: Extension[] = [{ name: 'subjectKeyIdentifier' }, { name: 'authorityKeyIdentifier' }];

const hasGo = await run('go', ['version']).then(
  () => true,
  () => false,
);

let scratch: string;
let openssl: OpenSSL;
let rootKey: string;
let root: string;
let goVerify: string;
let count = 0;

const cn = (value: string): Subject => [[{ type: 'commonName', value }]];

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-verifiers-test-'));
  openssl = await createOpenSSL({ tmpdir: scratch });
  rootKey = (await openssl.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey;
  root = (
    await openssl.certificate.selfSign({
      key: { pem: rootKey },
      subject: cn('Root'),
      validity: VALIDITY,
      extensions: [CA, { name: 'subjectKeyIdentifier' }],
    })
  ).certificate;
  if (hasGo) {
    goVerify = join(scratch, process.platform === 'win32' ? 'verify.exe' : 'verify');
    await run('go', ['build', '-o', goVerify, join(import.meta.dirname, 'verify', 'main.go')], {
      env: { ...process.env, GO111MODULE: 'off' },
    });
  }
});

after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

/** A CA under the root, with the extensions given */
async function intermediate(
  extensions: Extension[],
  signature: SignatureOptions = {},
): Promise<{ pem: string; key: string }> {
  const key = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  const { csr } = await openssl.csr.create({ key: { pem: key }, subject: cn('Intermediate') });
  const { certificate } = await openssl.certificate.sign({
    csr,
    ca: { certificate: root, key: { pem: rootKey } },
    subject: [[{ type: 'organizationName', value: 'Org' }], [{ type: 'commonName', value: 'Intermediate' }]],
    validity: VALIDITY,
    extensions: [CA, ...IDENTIFIERS, ...extensions],
    signature,
  });
  return { pem: certificate, key };
}

/** A leaf under the CA, with the subject and subjectAltName given */
async function leaf(
  ca: { pem: string; key: string },
  subject: Subject,
  names: Extension[],
  signature: SignatureOptions = {},
): Promise<string> {
  const key = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  const { csr } = await openssl.csr.create({ key: { pem: key }, subject: cn('x') });
  return (
    await openssl.certificate.sign({
      csr,
      ca: { certificate: ca.pem, key: { pem: ca.key } },
      subject,
      validity: VALIDITY,
      extensions: [{ name: 'basicConstraints', ca: false }, ...IDENTIFIERS, ...names],
      signature,
    })
  ).certificate;
}

async function file(pem: string): Promise<string> {
  const path = join(scratch, `${++count}.pem`);
  await writeFile(path, pem);
  return path;
}

/** 'ok', or OpenSSL's error for the leaf */
async function opensslVerdict(intermediatePem: string, leafPem: string, options: string[] = []): Promise<string> {
  const args = [
    ...['verify', ...options, '-CAfile', await file(root), '-untrusted', await file(intermediatePem)],
    await file(leafPem),
  ];
  return run('openssl', args).then(
    () => 'ok',
    (error: { stdout?: string; stderr?: string }) =>
      /error \d+ at \d+ depth lookup: (.*)/.exec(`${error.stdout ?? ''}${error.stderr ?? ''}`)?.[1] ?? 'failed',
  );
}

/** 'ok', or Go's error for the leaf */
async function goVerdict(intermediatePem: string, leafPem: string): Promise<string> {
  const { stdout } = await run(goVerify, [`${await file(root)},${await file(intermediatePem)},${await file(leafPem)}`]);
  return stdout.trim();
}

const dns = (...values: string[]): Extension[] => [
  { name: 'subjectAltName', names: values.map((value) => ({ type: 'dns', value })) },
];
const ip = (value: string): Extension[] => [{ name: 'subjectAltName', names: [{ type: 'ip', value }] }];

describe('verifiers: name constraints', () => {
  test('DNS and IP constraints: OpenSSL and Go agree', async () => {
    const ca = await intermediate([
      {
        name: 'nameConstraints',
        permitted: [
          { type: 'dns', value: 'example.com' },
          { type: 'ip', value: '10.0.0.0/8' },
        ],
        excluded: [{ type: 'dns', value: 'bad.example.com' }],
      },
    ]);
    const cases: [string, Extension[], boolean][] = [
      ['the domain itself', dns('example.com'), true],
      ['a name under it', dns('a.b.example.com'), true],
      ['another domain', dns('evil.test'), false],
      ['a name that only ends the same', dns('notexample.com'), false],
      ['an excluded name', dns('bad.example.com'), false],
      ['a name under an excluded one', dns('x.bad.example.com'), false],
      ['an address in the range', ip('10.1.2.3'), true],
      ['an address outside it', ip('192.0.2.1'), false],
    ];
    for (const [what, names, allowed] of cases) {
      const pem = await leaf(ca, cn('leaf'), names);
      const openSSL = await opensslVerdict(ca.pem, pem);
      assert.equal(openSSL === 'ok', allowed, `OpenSSL, ${what}: ${openSSL}`);
      if (hasGo) {
        const go = await goVerdict(ca.pem, pem);
        assert.equal(go === 'ok', allowed, `Go, ${what}: ${go}`);
      }
    }
  });

  test('where they differ: a subject common name without subjectAltName, and email hosts', async () => {
    const ca = await intermediate([
      {
        name: 'nameConstraints',
        permitted: [
          { type: 'dns', value: 'example.com' },
          { type: 'email', value: 'example.com' },
        ],
      },
    ]);
    // OpenSSL checks a common name that looks like a host name when there is no subjectAltName; Go doesn't
    const common = await leaf(ca, cn('evil.test'), []);
    assert.match(await opensslVerdict(ca.pem, common), /permitted subtree violation/);
    if (hasGo) assert.equal(await goVerdict(ca.pem, common), 'ok');
    // an email host constraint is that host only for OpenSSL; Go takes its subdomains too
    const email = await leaf(ca, cn('leaf'), [
      { name: 'subjectAltName', names: [{ type: 'email', value: 'a@x.example.com' }] },
    ]);
    assert.match(await opensslVerdict(ca.pem, email), /permitted subtree violation/);
    if (hasGo) assert.equal(await goVerdict(ca.pem, email), 'ok');
  });

  test('Go reads every constraint form cert3 issues', async () => {
    const ca = await intermediate([
      {
        name: 'nameConstraints',
        critical: false,
        permitted: [
          { type: 'dns', value: 'example.com' },
          { type: 'email', value: "o'brien+tag@example.com" },
          { type: 'email', value: 'a.b#c$d@example.com' },
          { type: 'email', value: 'example.com' },
          { type: 'email', value: '.example.com' },
          { type: 'uri', value: 'example.com' },
          { type: 'uri', value: '.example.com' },
          { type: 'ip', value: '10.0.0.0/8' },
          { type: 'ip', value: '2001:db8::/32' },
          { type: 'dirName', value: [[{ type: 'organizationName', value: 'Org' }]] },
        ],
        excluded: [
          { type: 'ip', value: '0.0.0.0/0' },
          { type: 'ip', value: '::/0' },
        ],
      },
    ]);
    const subject: Subject = [[{ type: 'organizationName', value: 'Org' }], [{ type: 'commonName', value: 'leaf' }]];
    const pem = await leaf(ca, subject, dns('a.example.com'));
    assert.equal(await opensslVerdict(ca.pem, pem), 'ok');
    if (hasGo) assert.equal(await goVerdict(ca.pem, pem), 'ok');
  });

  test('where they differ: URI hosts', async () => {
    const ca = await intermediate([{ name: 'nameConstraints', permitted: [{ type: 'uri', value: 'example.com' }] }]);
    const pem = await leaf(ca, cn('leaf'), [
      { name: 'subjectAltName', names: [{ type: 'uri', value: 'https://a.example.com/' }] },
    ]);
    // a URI host constraint is that host only for OpenSSL; Go takes its subdomains too
    assert.match(await opensslVerdict(ca.pem, pem), /permitted subtree violation/);
    if (hasGo) assert.equal(await goVerdict(ca.pem, pem), 'ok');
  });

  test('a critical directory name constraint: OpenSSL applies it, Go rejects every certificate', async () => {
    const constraint = {
      permitted: [{ type: 'dirName' as const, value: [[{ type: 'organizationName' as const, value: 'Org' }]] }],
    };
    const subject: Subject = [[{ type: 'organizationName', value: 'Org' }], [{ type: 'commonName', value: 'a' }]];
    const critical = await intermediate([{ name: 'nameConstraints', ...constraint }]);
    const inside = await leaf(critical, subject, dns('a.example.com'));
    assert.equal(await opensslVerdict(critical.pem, inside), 'ok');
    const outside = await leaf(critical, [[{ type: 'organizationName', value: 'Other' }]], dns('a.example.com'));
    assert.match(await opensslVerdict(critical.pem, outside), /permitted subtree violation/);
    if (hasGo) assert.equal(await goVerdict(critical.pem, inside), 'x509: unhandled critical extension');
    // non-critical, Go ignores the directory name constraint
    const lenient = await intermediate([{ name: 'nameConstraints', critical: false, ...constraint }]);
    const either = await leaf(lenient, [[{ type: 'organizationName', value: 'Other' }]], dns('a.example.com'));
    assert.match(await opensslVerdict(lenient.pem, either), /permitted subtree violation/);
    if (hasGo) assert.equal(await goVerdict(lenient.pem, either), 'ok');
  });
});

describe('verifiers: policy constraints and RSA-PSS', () => {
  test('both read policyConstraints and inhibitAnyPolicy', async () => {
    const lenient = await intermediate([
      { name: 'policyConstraints', inhibitPolicyMapping: 0 },
      { name: 'inhibitAnyPolicy', skipCerts: 1 },
    ]);
    const pem = await leaf(lenient, cn('leaf'), dns('a.example.com'));
    assert.equal(await opensslVerdict(lenient.pem, pem), 'ok');
    if (hasGo) assert.equal(await goVerdict(lenient.pem, pem), 'ok');
  });

  test('inhibitAnyPolicy 0 stops anyPolicy counting below the CA: in Go always, in OpenSSL with -policy_check', async () => {
    // the CA names a policy and the leaf claims anyPolicy, which stands for that policy unless it is inhibited
    const policy: Extension = { name: 'certificatePolicies', policies: [{ oid: '1.2.3.4' }] };
    const anyPolicy: Extension = { name: 'certificatePolicies', policies: [{ oid: '2.5.29.32.0' }] };
    const explicit: Extension = { name: 'policyConstraints', requireExplicitPolicy: 0 };
    const allowing = await intermediate([policy, explicit]);
    const inhibiting = await intermediate([policy, explicit, { name: 'inhibitAnyPolicy', skipCerts: 0 }]);
    const under = async (ca: { pem: string; key: string }) =>
      leaf(ca, cn('leaf'), [...dns('a.example.com'), anyPolicy]);
    const allowed = await under(allowing);
    const inhibited = await under(inhibiting);
    // OpenSSL meets an explicit policy only against a policy the caller accepts
    const check = ['-policy_check', '-policy', '1.2.3.4'];
    assert.equal(await opensslVerdict(allowing.pem, allowed, check), 'ok');
    assert.match(await opensslVerdict(inhibiting.pem, inhibited, check), /no explicit policy/);
    if (hasGo) {
      assert.equal(await goVerdict(allowing.pem, allowed), 'ok');
      assert.match(await goVerdict(inhibiting.pem, inhibited), /polic/);
    }
  });

  test('requireExplicitPolicy 0 refuses a leaf without policies: in Go always, in OpenSSL with -policy_check', async () => {
    const strict = await intermediate([{ name: 'policyConstraints', requireExplicitPolicy: 0 }]);
    const pem = await leaf(strict, cn('leaf'), dns('a.example.com'));
    // OpenSSL checks policies only when asked to
    assert.equal(await opensslVerdict(strict.pem, pem), 'ok');
    assert.match(await opensslVerdict(strict.pem, pem, ['-policy_check']), /no explicit policy/);
    if (hasGo) assert.match(await goVerdict(strict.pem, pem), /polic/);
  });

  test('both verify PSS signatures for each hash', async () => {
    const pssRoot = await openssl.key.generate({ algorithm: 'RSA', bits: 2048 });
    for (const hash of ['sha256', 'sha384', 'sha512'] as const) {
      const ca = { pem: '', key: pssRoot.privateKey };
      ca.pem = (
        await openssl.certificate.sign({
          csr: (await openssl.csr.create({ key: { pem: pssRoot.privateKey }, subject: cn('PSS CA') })).csr,
          ca: { certificate: root, key: { pem: rootKey } },
          subject: cn('PSS CA'),
          validity: VALIDITY,
          extensions: [CA, ...IDENTIFIERS],
          signature: { padding: 'pss', hash },
        })
      ).certificate;
      const pem = await leaf(ca, cn('leaf'), dns('a.example.com'), { padding: 'pss', hash });
      assert.equal(await opensslVerdict(ca.pem, pem), 'ok', hash);
      if (hasGo) assert.equal(await goVerdict(ca.pem, pem), 'ok', hash);
    }
  });

  // the Linux job installs Go; the Windows job tests with OpenSSL alone
  test(
    'Go is installed in the Linux CI job',
    { skip: process.env.CI === undefined || process.platform !== 'linux' },
    () => {
      assert.ok(hasGo, 'the Linux CI job must install Go for the verifier tests');
    },
  );
});
