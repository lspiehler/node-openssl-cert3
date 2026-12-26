import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { after, before, describe, test } from 'node:test';
import { createOpenSSL, type OpenSSL } from '../src/openssl.ts';
import type { CrlEntry, CrlExtension, Extension, KeyAlgorithm, SignatureOptions, Subject } from 'node-pki-schema';

/**
 * What OpenSSL's and Go's verifiers make of the CRLs cert3 issues. OpenSSL checks a certificate against the
 * partition its crlDistributionPoints names (issuingDistributionPoint, RFC 5280 6.3.3); Go only reads CRLs and checks
 * their signatures, so it is asked that. Go runs only where `go` is on the PATH (CI installs it).
 */

const run = promisify(execFile);
const VALIDITY = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' };
// every check runs at this moment, inside each CRL's thisUpdate and nextUpdate
const AT = String(Date.UTC(2027, 0, 1) / 1000);
const URL_1 = 'http://pki.example.com/partition-1.crl';
const URL_2 = 'http://pki.example.com/partition-2.crl';
const URL_CA = 'http://pki.example.com/ca.crl';

const hasGo = await run('go', ['version']).then(
  () => true,
  () => false,
);

let scratch: string;
let openssl: OpenSSL;
let rootKey: string;
let root: string;
let goCheck: string;
let count = 0;

const cn = (value: string): Subject => [[{ type: 'commonName', value }]];
const points = (url: string): Extension => ({
  name: 'crlDistributionPoints',
  points: [{ fullName: [{ type: 'uri', value: url }] }],
});

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-crl-verifiers-test-'));
  openssl = await createOpenSSL({ tmpdir: scratch });
  rootKey = (await openssl.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey;
  root = (
    await openssl.certificate.selfSign({
      key: { pem: rootKey },
      subject: cn('Root'),
      validity: VALIDITY,
      extensions: [
        { name: 'basicConstraints', ca: true },
        { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
        { name: 'subjectKeyIdentifier' },
      ],
    })
  ).certificate;
  if (hasGo) {
    goCheck = join(scratch, process.platform === 'win32' ? 'verify-crl.exe' : 'verify-crl');
    await run('go', ['build', '-o', goCheck, join(import.meta.dirname, 'verify-crl', 'main.go')], {
      env: { ...process.env, GO111MODULE: 'off' },
    });
  }
});

after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

/** A certificate signed by the root, pointing at the CRL url */
async function issue(serialNumber: string, url: string, ca = false): Promise<string> {
  const key = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  const { csr } = await openssl.csr.create({ key: { pem: key }, subject: cn('x') });
  return (
    await openssl.certificate.sign({
      csr,
      ca: { certificate: root, key: { pem: rootKey } },
      subject: cn(`${ca ? 'CA' : 'leaf'} ${serialNumber}`),
      validity: VALIDITY,
      serialNumber,
      extensions: [
        { name: 'basicConstraints', ca },
        { name: 'subjectKeyIdentifier' },
        { name: 'authorityKeyIdentifier' },
        points(url),
      ],
    })
  ).certificate;
}

/** A CRL of the root's, revoking the serial numbers given (with keyCompromise, or as the entries given) */
async function crl(serials: (string | CrlEntry)[], extensions: CrlExtension[], number = '01'): Promise<string> {
  const entries: CrlEntry[] = serials.map((serial) =>
    typeof serial === 'string'
      ? { serialNumber: serial, revocationDate: '2026-12-01T00:00:00Z', reason: 'keyCompromise' }
      : serial,
  );
  return (
    await openssl.crl.create({
      ca: { certificate: root, key: { pem: rootKey } },
      thisUpdate: '2026-12-24T18:00:00Z',
      nextUpdate: '2027-01-24T18:00:00Z',
      number,
      entries,
      extensions: [{ name: 'authorityKeyIdentifier' }, ...extensions],
    })
  ).crl;
}

const partition = (url: string, only: 'onlyContainsUserCerts' | 'onlyContainsCACerts'): CrlExtension => ({
  name: 'issuingDistributionPoint',
  fullName: [{ type: 'uri', value: url }],
  [only]: true,
});

async function file(pem: string): Promise<string> {
  const path = join(scratch, `${++count}.pem`);
  await writeFile(path, pem);
  return path;
}

/** 'ok', or OpenSSL's error for the certificate, checked against the CRLs */
async function verdict(certificate: string, crls: string[], options: string[] = []): Promise<string> {
  const args = ['verify', '-crl_check', ...options, '-attime', AT, '-CAfile', await file(root)];
  for (const each of crls) args.push('-CRLfile', await file(each));
  args.push(await file(certificate));
  return run('openssl', args).then(
    () => 'ok',
    (error: { stdout?: string; stderr?: string }) =>
      /error \d+ at \d+ depth lookup: (.*)/.exec(`${error.stdout ?? ''}${error.stderr ?? ''}`)?.[1] ?? 'failed',
  );
}

describe('verifiers: partitioned CRLs', () => {
  test('OpenSSL checks each certificate against the partition its crlDistributionPoints names', async () => {
    const revokedIn1 = await issue('0a01', URL_1);
    const goodIn1 = await issue('0a02', URL_1);
    const revokedIn2 = await issue('0b01', URL_2);
    const goodIn2 = await issue('0b02', URL_2);
    const crl1 = await crl(['0a01'], [partition(URL_1, 'onlyContainsUserCerts')]);
    const crl2 = await crl(['0b01'], [partition(URL_2, 'onlyContainsUserCerts')]);
    assert.equal(await verdict(revokedIn1, [crl1]), 'certificate revoked');
    assert.equal(await verdict(goodIn1, [crl1]), 'ok');
    assert.equal(await verdict(revokedIn2, [crl1, crl2]), 'certificate revoked');
    assert.equal(await verdict(goodIn2, [crl2, crl1]), 'ok');
    // the other partition's CRL doesn't cover the certificate, so its status is unknown
    assert.equal(await verdict(revokedIn2, [crl1]), 'different CRL scope');
    assert.equal(await verdict(goodIn1, [crl2]), 'different CRL scope');
  });

  test('OpenSSL keeps CA certificates and end-entity certificates to their own CRLs', async () => {
    const ca = await issue('0c01', URL_CA, true);
    const user = await issue('0c02', URL_CA);
    const caOnly = await crl(['0c01'], [partition(URL_CA, 'onlyContainsCACerts')]);
    const userOnly = await crl([], [partition(URL_CA, 'onlyContainsUserCerts')]);
    assert.equal(await verdict(ca, [caOnly]), 'certificate revoked');
    assert.equal(await verdict(user, [userOnly]), 'ok');
    assert.equal(await verdict(ca, [userOnly]), 'different CRL scope');
    assert.equal(await verdict(user, [caOnly]), 'different CRL scope');
  });

  test('OpenSSL takes a partition by reason only for its reasons', async () => {
    const leaf = await issue('0d01', URL_1);
    const revoked = await issue('0d02', URL_1);
    const keyOnly = await crl(
      ['0d02'],
      [
        {
          name: 'issuingDistributionPoint',
          fullName: [{ type: 'uri', value: URL_1 }],
          onlySomeReasons: ['keyCompromise'],
        },
      ],
    );
    // one reason isn't all of them: OpenSSL needs CRLs that cover every reason, and combines CRLs by reason only
    // with -extended_crl
    assert.equal(await verdict(leaf, [keyOnly]), 'unable to get certificate CRL');
    const rest = await crl(
      [],
      [
        {
          name: 'issuingDistributionPoint',
          fullName: [{ type: 'uri', value: URL_1 }],
          onlySomeReasons: [
            'cACompromise',
            'affiliationChanged',
            'superseded',
            'cessationOfOperation',
            'certificateHold',
            'privilegeWithdrawn',
            'aACompromise',
          ],
        },
      ],
      '02',
    );
    assert.equal(await verdict(leaf, [keyOnly, rest], ['-extended_crl']), 'ok');
    assert.equal(await verdict(revoked, [keyOnly, rest], ['-extended_crl']), 'certificate revoked');
    assert.equal(await verdict(leaf, [keyOnly], ['-extended_crl']), 'unable to get certificate CRL');
  });
});

describe('verifiers: delta CRLs', () => {
  const DELTA_URL = 'http://pki.example.com/delta.crl';
  const freshest: CrlExtension = { name: 'freshestCRL', points: [{ fullName: [{ type: 'uri', value: DELTA_URL }] }] };
  const held = (serialNumber: string): CrlEntry => ({
    serialNumber,
    revocationDate: '2026-12-01T00:00:00Z',
    reason: 'certificateHold',
  });

  test('OpenSSL combines a complete CRL and its delta with -use_deltas', async () => {
    const leaf = await issue('0e01', URL_CA);
    const base = await crl([], [freshest], '05');
    const delta = await crl(['0e01'], [{ name: 'deltaCRLIndicator', baseCrlNumber: '05' }], '06');
    assert.equal(await verdict(leaf, [base]), 'ok');
    assert.equal(await verdict(leaf, [base, delta], ['-use_deltas']), 'certificate revoked');
    // without -use_deltas the delta is never read
    assert.equal(await verdict(leaf, [base, delta]), 'ok');
  });

  test('a base number given with leading zeros still makes a delta OpenSSL uses', async () => {
    const leaf = await issue('0e02', URL_CA);
    const base = await crl([], [freshest], '05');
    const delta = await crl(['0e02'], [{ name: 'deltaCRLIndicator', baseCrlNumber: '0005' }], '06');
    assert.equal(await verdict(leaf, [base, delta], ['-use_deltas']), 'certificate revoked');
  });

  test('removeFromCRL in a delta takes a held certificate off the complete CRL', async () => {
    const leaf = await issue('0e03', URL_CA);
    const base = await crl([held('0e03')], [freshest], '05');
    const delta = await crl(
      [{ ...held('0e03'), reason: 'removeFromCRL' }],
      [{ name: 'deltaCRLIndicator', baseCrlNumber: '05' }],
      '06',
    );
    assert.equal(await verdict(leaf, [base], ['-use_deltas']), 'certificate revoked');
    assert.equal(await verdict(leaf, [base, delta], ['-use_deltas']), 'ok');
  });

  test('OpenSSL looks for a delta only when the certificate or the complete CRL has freshestCRL', async () => {
    const leaf = await issue('0e04', URL_CA);
    const base = await crl([], [], '05');
    const delta = await crl(['0e04'], [{ name: 'deltaCRLIndicator', baseCrlNumber: '05' }], '06');
    assert.equal(await verdict(leaf, [base, delta], ['-use_deltas']), 'ok');
  });
});

// the Linux CI job installs Go, so there the suite runs and fails without it instead of being skipped
const goRequired = process.env.CI !== undefined && process.platform === 'linux';

describe('verifiers: Go reads the CRLs cert3 issues', { skip: !hasGo && !goRequired }, () => {
  test('every signature, a partition and a delta CRL', async () => {
    assert.ok(hasGo, 'the Linux CI job must install Go for the verifier tests');
    const cases: [string, KeyAlgorithm, SignatureOptions, CrlExtension[]][] = [
      ['RSA', { algorithm: 'RSA', bits: 2048 }, {}, [partition(URL_1, 'onlyContainsUserCerts')]],
      ['RSA-PSS', { algorithm: 'RSA', bits: 2048 }, { padding: 'pss' }, []],
      ['ECDSA', { algorithm: 'EC', curve: 'P-384' }, { hash: 'sha384' }, []],
      ['Ed25519', { algorithm: 'ED25519' }, {}, [{ name: 'deltaCRLIndicator', baseCrlNumber: '01' }]],
    ];
    for (const [what, algorithm, signature, extensions] of cases) {
      const key = (await openssl.key.generate(algorithm)).privateKey;
      const ca = (
        await openssl.certificate.selfSign({
          key: { pem: key },
          subject: cn(what),
          validity: VALIDITY,
          extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
        })
      ).certificate;
      const { crl: pem } = await openssl.crl.create({
        ca: { certificate: ca, key: { pem: key } },
        thisUpdate: '2026-12-24T18:00:00Z',
        nextUpdate: '2027-01-24T18:00:00Z',
        number: '2a',
        entries: [
          { serialNumber: '0b', revocationDate: '2026-12-01T00:00:00Z', reason: 'superseded' },
          { serialNumber: '0a', revocationDate: '2026-12-01T00:00:00Z' },
        ],
        extensions: [{ name: 'authorityKeyIdentifier' }, ...extensions],
        signature,
      });
      const { stdout } = await run(goCheck, [`${await file(ca)},${await file(pem)}`]);
      assert.equal(stdout.trim(), 'ok 2a a,b', what);
    }
  });
});
