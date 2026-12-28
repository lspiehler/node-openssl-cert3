// The OpenSSL reader: certificates and CSRs read into node-pki-schema's parse results, typed or raw by ADR 0003, and
// read or refused exactly as openssl x509 and openssl req read or refuse them
import assert from 'node:assert/strict';
import { createCipheriv, createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import {
  OTHER_NAME_OIDS,
  csrOptionsFrom,
  signOptionsFrom,
  type Extension,
  type ParsedCertificate,
  type ParsedExtension,
  type SignOptions,
  type Subject,
} from 'node-pki-schema';
import { signatureAlgorithmFrom } from 'node-pki-schema/internal';
import {
  CN,
  ECDSA_SHA256,
  OID,
  SPKI,
  ascii,
  attribute,
  certificate,
  cn,
  csr,
  extension,
  name,
  pem,
  signed,
  tlv,
  utf8,
} from '../test/build.ts';
import { child, parse, pemBody } from '../test/der.ts';
import { opensslRun as runOpenssl } from '../test/openssl.ts';
import { replay } from '../test/replay.ts';
import { Cert3Error, openSSLRefused } from './errors.ts';
import { createOpenSSL, type Command, type OpenSSL, type RunResult } from './openssl.ts';
import { parseCertificate, parseCsr } from './parse.ts';
import type { Ciphers } from './ciphers.ts';

// inputs without an encryption header: the cipher list isn't asked for
const NO_CIPHERS: Ciphers = () => Promise.reject(new Error('no cipher list expected'));

let scratch: string;
let openssl: OpenSSL;
let caKey: string;
let caCertificate: string;
let leafKey: string;
let leafCsr: string;

const VALIDITY = { notBefore: '2026-12-24T15:00:00Z', notAfter: '2027-12-24T15:00:00Z' };
const subjectOf = (value: string): Subject => [[{ type: 'commonName', value }]];

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-parse-test-'));
  await writeFile(join(scratch, 'empty.cnf'), '');
  openssl = await createOpenSSL({ tmpdir: scratch });
  caKey = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  leafKey = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  caCertificate = (
    await openssl.certificate.selfSign({
      key: { pem: caKey },
      subject: subjectOf('Reader Test CA'),
      validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' },
      extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
    })
  ).certificate;
  ({ csr: leafCsr } = await openssl.csr.create({ key: { pem: leafKey }, subject: subjectOf('csr') }));
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

/** Runs openssl on the input from standard input, as the reader runs it: its exit code and standard output */
async function opensslRun(input: string | Buffer, args: string[]): Promise<{ code: number | null; stdout: string }> {
  const { code, stdout } = await runOpenssl(args, input, join(scratch, 'empty.cnf'));
  return { code, stdout: stdout.toString() };
}

/** The work's result, and that it took under 15 s */
async function quickly<T>(work: () => Promise<T>): Promise<T> {
  const start = performance.now();
  const result = await work();
  const seconds = (performance.now() - start) / 1000;
  assert.ok(seconds < 15, `${seconds.toFixed(1)} s`);
  return result;
}

/** Whether openssl x509 (or req) reads the input from standard input, as the reader runs it */
async function opensslReads(input: string | Buffer, command: 'x509' | 'req'): Promise<boolean> {
  return (await opensslRun(input, [command, '-noout'])).code === 0;
}

/** The reader's result, or the code it failed with, and that it read or refused exactly as openssl x509 does */
async function read(der: Buffer | string): Promise<ParsedCertificate | 'UNREADABLE_INPUT'> {
  const reads = await opensslReads(der, 'x509');
  try {
    const { certificate: parsed } = await openssl.certificate.parse(der);
    assert.ok(reads, 'the reader read what openssl x509 refuses');
    return parsed;
  } catch (error) {
    assert.ok(error instanceof Cert3Error, String(error));
    assert.equal(error.code, 'UNREADABLE_INPUT', error.message);
    assert.equal(error.step, 'parse certificate');
    assert.ok(!reads, `the reader refused what openssl x509 reads: ${error.message}`);
    return 'UNREADABLE_INPUT';
  }
}

async function readOk(der: Buffer | string): Promise<ParsedCertificate> {
  const parsed = await read(der);
  assert.notEqual(parsed, 'UNREADABLE_INPUT');
  return parsed as ParsedCertificate;
}

const ofExtension = async (
  content: string,
  critical = false,
  oid: string = OID.subjectAltName,
): Promise<ParsedExtension> => {
  const parsed = await readOk(certificate({ extensions: [extension(oid, content, critical)] }));
  return parsed.extensions[0]!;
};

function tbsOf(certificatePem: string): string {
  return child(parse(pemBody(certificatePem)), 0).bytes.toString('hex');
}

const sign = (changes: Partial<SignOptions>) =>
  openssl.certificate.sign({
    csr: leafCsr,
    ca: { certificate: caCertificate, key: { pem: caKey } },
    subject: subjectOf('host01.example.com'),
    validity: VALIDITY,
    serialNumber: '2a',
    ...changes,
  });

describe('certificate.parse: what cert3 issues', () => {
  const EVERY: Extension[] = [
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier' },
    { name: 'basicConstraints', ca: true, pathLength: 0 },
    { name: 'keyUsage', usages: ['digitalSignature', 'keyCertSign', 'cRLSign', 'decipherOnly'] },
    { name: 'extendedKeyUsage', usages: ['serverAuth', 'clientAuth', '1.2.3.4.5'] },
    {
      name: 'certificatePolicies',
      policies: [
        { oid: '2.23.140.1.2.1' },
        {
          oid: '1.3.6.1.4.1.99999.1',
          qualifiers: [
            { cps: 'https://example.com/cps' },
            { userNotice: { explicitText: 'Ünïcode notice', organization: 'Example', noticeNumbers: [1, 2] } },
            { userNotice: { explicitText: 'visible', encoding: 'visible' } },
            { userNotice: { organization: 'Org only' } },
          ],
        },
      ],
    },
    {
      name: 'crlDistributionPoints',
      points: [
        { fullName: [{ type: 'uri', value: 'http://crl.example.com/a.crl' }] },
        {
          fullName: [{ type: 'uri', value: 'http://crl.example.com/b.crl' }],
          reasons: ['keyCompromise', 'cACompromise'],
          crlIssuer: [{ type: 'dirName', value: subjectOf('CRL Issuer') }],
        },
      ],
    },
    {
      name: 'authorityInfoAccess',
      access: [
        { method: 'ocsp', location: { type: 'uri', value: 'http://ocsp.example.com' } },
        { method: 'caIssuers', location: { type: 'uri', value: 'http://example.com/ca.crt' } },
        { method: '1.3.6.1.5.5.7.48.5', location: { type: 'dns', value: 'repo.example.com' } },
      ],
    },
    { name: 'tlsFeature', features: ['status_request', 99] },
    {
      name: 'nameConstraints',
      permitted: [
        { type: 'dns', value: 'example.com' },
        { type: 'email', value: '.example.com' },
        { type: 'uri', value: '.example.com' },
        { type: 'ip', value: '10.0.0.0/8' },
        { type: 'ip', value: '2001:db8::/32' },
        { type: 'dirName', value: [[{ type: 'organizationName', value: 'Example' }]] },
      ],
      excluded: [{ type: 'dns', value: 'bad.example.com' }],
    },
    { name: 'policyConstraints', requireExplicitPolicy: 0, inhibitPolicyMapping: 2 },
    { name: 'inhibitAnyPolicy', skipCerts: 1 },
    {
      name: 'subjectAltName',
      names: [
        { type: 'dns', value: 'host01.example.com' },
        { type: 'ip', value: '192.0.2.1' },
        { type: 'ip', value: '2001:db8::1' },
        { type: 'email', value: 'admin@example.com' },
        { type: 'uri', value: 'https://example.com/' },
        { type: 'registeredId', value: '1.2.3.4' },
        { type: 'dirName', value: [[{ type: 'commonName', value: 'dir' }], [{ type: 'countryName', value: 'US' }]] },
        { type: 'otherName', oid: OTHER_NAME_OIDS.userPrincipalName, value: { utf8: 'host$@example.com' } },
        { type: 'otherName', oid: '1.2.3.5', value: { ia5: 'ia5' } },
        { type: 'otherName', oid: '1.2.3.6', value: { printable: 'Printable' } },
        { type: 'otherName', oid: '1.2.3.7', value: { bmp: 'bmp ✓' } },
        { type: 'otherName', oid: OTHER_NAME_OIDS.microsoftSid, value: { octetString: '0102030405' } },
        { type: 'otherName', oid: '1.2.3.8', value: { utcTime: '491231235959Z' } },
        { type: 'otherName', oid: '1.2.3.9', value: { generalizedTime: '20500101000000Z' } },
        {
          type: 'otherName',
          oid: OTHER_NAME_OIDS.permanentIdentifier,
          value: { permanentIdentifier: { identifierValue: 'id', assigner: '1.2.3.10' } },
        },
        {
          type: 'otherName',
          oid: OTHER_NAME_OIDS.hardwareModuleName,
          value: { der: tlv('30', '06082b06010401827f01', tlv('04', '0011')) },
        },
      ],
    },
    { oid: '1.2.3.4.99', critical: true, der: '0500' },
  ];

  test('every extension reads back typed, and signs back to the same certificate', async () => {
    const issued = await sign({
      subject: [
        [{ type: 'countryName', value: 'US' }],
        [{ type: 'organizationName', value: 'Exämple' }],
        [{ type: 'commonName', value: 'host01.example.com' }],
      ],
      extensions: EVERY,
      ordering: 'asGiven',
    });
    const { certificate: parsed } = await openssl.certificate.parse(issued.certificate);
    assert.deepEqual(
      parsed.extensions.map((each) => ('name' in each ? each.name : each.oid)),
      EVERY.map((each) => ('name' in each ? each.name : each.oid)),
    );
    assert.equal(parsed.version, 3);
    assert.equal(parsed.serialNumber, '2a');
    assert.deepEqual(parsed.validity, VALIDITY);
    assert.deepEqual(parsed.signatureAlgorithm, { scheme: 'ecdsa', hash: 'sha256' });
    assert.equal(parsed.publicKey.algorithm, 'EC');
    assert.deepEqual(parsed.issuer, [[{ type: 'commonName', value: 'Reader Test CA', encoding: 'utf8' }]]);
    // signOptionsFrom leaves the authority's key identifier out, so it is checked here: the CA's own
    const ca = (await openssl.certificate.parse(caCertificate)).certificate;
    const keyIdentifierOf = (list: ParsedExtension[], name: string) =>
      list.find((each) => 'name' in each && each.name === name) as { keyIdentifier?: string } | undefined;
    const caKeyIdentifier = keyIdentifierOf(ca.extensions, 'subjectKeyIdentifier')?.keyIdentifier;
    assert.match(caKeyIdentifier ?? '', /^[0-9a-f]{40}$/);
    assert.equal(keyIdentifierOf(parsed.extensions, 'authorityKeyIdentifier')?.keyIdentifier, caKeyIdentifier);
    const again = await sign(signOptionsFrom(parsed));
    assert.equal(tbsOf(again.certificate), tbsOf(issued.certificate));
  });

  test('takes DER as bytes; the input is a placeholder, and the recipe replays to the same DER', async () => {
    const issued = await sign({ extensions: [{ name: 'basicConstraints', ca: false }] });
    const der = pemBody(issued.certificate);
    const fromPem = await openssl.certificate.parse(issued.certificate);
    const fromDer = await openssl.certificate.parse(der);
    assert.deepEqual(fromDer.certificate, fromPem.certificate);
    assert.deepEqual(fromDer.recipe.steps[0]?.argv, ['openssl', 'x509', '-passin', 'pass:', '-outform', 'DER']);
    for (const { recipe } of [fromPem, fromDer]) {
      assert.deepEqual(recipe.steps[0]?.stdin, { secret: 'certificate' });
      assert.deepEqual(recipe.files, { 'default.cnf': recipe.files['default.cnf'] });
    }
    const { stdout } = await replay(scratch, fromPem.recipe, { certificate: issued.certificate });
    assert.deepEqual(stdout, der);
  });

  test('every key type, with its name and size', async () => {
    for (const [algorithm, expected] of [
      [
        { algorithm: 'RSA', bits: 2048 },
        { algorithm: 'RSA', bits: 2048 },
      ],
      [
        { algorithm: 'EC', curve: 'P-384' },
        { algorithm: 'EC', curve: 'P-384' },
      ],
      [{ algorithm: 'ED25519' }, { algorithm: 'ED25519' }],
      [{ algorithm: 'ML-DSA-44' }, { algorithm: 'ML-DSA-44' }],
    ] as const) {
      const key = (await openssl.key.generate(algorithm)).privateKey;
      const self = await openssl.certificate.selfSign({
        key: { pem: key },
        subject: subjectOf('k'),
        validity: VALIDITY,
      });
      const { certificate: parsed } = await openssl.certificate.parse(self.certificate);
      const { der, ...named } = parsed.publicKey;
      assert.deepEqual(named, expected);
      assert.match(der, /^30/);
    }
  });

  test("node-pki-schema's golden AD CS computer certificate reads back as its parse result", async () => {
    const TEMPLATE = '3014060c2b0601040182371508010203020164020104';
    const extensions: Extension[] = [
      { oid: '1.3.6.1.4.1.311.21.7', critical: false, der: TEMPLATE },
      { name: 'extendedKeyUsage', critical: false, usages: ['clientAuth', 'serverAuth'] },
      { name: 'keyUsage', critical: true, usages: ['digitalSignature', 'keyEncipherment'] },
      {
        name: 'subjectAltName',
        critical: true,
        names: [
          { type: 'otherName', oid: OTHER_NAME_OIDS.userPrincipalName, value: { utf8: 'WS01$@example.com' } },
          { type: 'dns', value: 'ws01.example.com' },
        ],
      },
      { name: 'subjectKeyIdentifier', critical: false, keyIdentifier: '5e0f6a1b2c3d4e5f60718293a4b5c6d7e8f90a1b' },
    ];
    const subject: Subject = [[{ type: 'commonName', value: 'ws01.example.com', encoding: 'printable' }]];
    const issued = await sign({ subject, extensions, ordering: 'asGiven' });
    const { certificate: parsed } = await openssl.certificate.parse(issued.certificate);
    assert.deepEqual(parsed.subject, subject);
    // signing writes no authorityKeyIdentifier where none is listed
    assert.deepEqual(parsed.extensions, [
      {
        name: 'microsoftTemplateInformation',
        critical: false,
        template: '1.3.6.1.4.1.311.21.8.1.2.3',
        majorVersion: 100,
        minorVersion: 4,
      },
      ...extensions.slice(1),
    ]);
  });
});

describe('certificate.parse: typed or raw, as node-pki-schema ADR 0003 decision 5 says', () => {
  test('an extension whose typed form would write other bytes comes back raw, as sent', async () => {
    const cases: [string, string, string][] = [
      ['basicConstraints with an explicit cA FALSE', OID.basicConstraints, '3003010100'],
      ['keyUsage with a trailing zero octet', OID.keyUsage, '0303078000'],
      [
        'an authorityKeyIdentifier with an issuer and serial',
        '0603551d23',
        tlv('30', tlv('80', '01'), tlv('82', '05')),
      ],
      [
        'a distribution point with a relative name',
        '0603551d1f',
        tlv('30', tlv('30', tlv('a0', tlv('a1', tlv('30', '0603550403', tlv('0c', '61')))))),
      ],
      [
        'a notice in a BMPString with half a surrogate pair',
        '0603551d20',
        tlv('30', tlv('30', '0603290101', tlv('30', tlv('30', '06082b06010505070202', tlv('30', tlv('1e', 'd800')))))),
      ],
      [
        'a name constraint with a minimum',
        '0603551d1e',
        tlv('30', tlv('a0', tlv('30', tlv('82', ascii('a.com')), '800101'))),
      ],
      ['a value that is not one element', OID.subjectAltName, ascii('hello')],
      ['an empty value', OID.subjectAltName, ''],
      ['a BER length', OID.subjectAltName, `308104${tlv('82', '6161')}`],
      ['an empty subjectAltName', OID.subjectAltName, '3000'],
    ];
    for (const [label, oid, content] of cases) {
      const parsed = await readOk(certificate({ extensions: [extension(oid, content, true)] }));
      const [only] = parsed.extensions;
      assert.ok(only !== undefined && !('name' in only), `${label}: ${JSON.stringify(only)}`);
      assert.equal(only.der, content, label);
      assert.equal(only.critical, true, label);
    }
  });

  test('a name that would write other bytes is raw inside a typed subjectAltName', async () => {
    const bad = [
      tlv('87', '0a000001ffffff00'),
      tlv('82', 'e9'),
      tlv('a4', name(['0603550406', tlv('03', '')])),
      tlv('a3', '0500'),
      `8281026161`,
    ];
    const content = tlv('30', tlv('82', ascii('ok.example.com')), ...bad);
    const parsed = await ofExtension(content);
    assert.ok('name' in parsed && parsed.name === 'subjectAltName', JSON.stringify(parsed));
    assert.deepEqual(parsed.names, [
      { type: 'dns', value: 'ok.example.com' },
      ...bad.map((der) => ({ type: 'raw', der })),
    ]);
  });

  test("an otherName value that can't be typed is { der }, as sent", async () => {
    const values = [tlv('0c', 'c080'), tlv('17', ascii('2601010000Z')), tlv('02', '05'), tlv('30', '0500')];
    const content = tlv(
      '30',
      ...values.map((value) => tlv('a0', '06032a0304', tlv('a0', value))),
      // permanentIdentifier only under its own identifier
      tlv('a0', '06032a0305', tlv('a0', tlv('30', tlv('0c', '61')))),
    );
    const parsed = await ofExtension(content);
    assert.ok('name' in parsed && parsed.name === 'subjectAltName');
    assert.deepEqual(parsed.names, [
      ...values.map((der) => ({ type: 'otherName', oid: '1.2.3.4', value: { der } })),
      { type: 'otherName', oid: '1.2.3.5', value: { der: tlv('30', tlv('0c', '61')) } },
    ]);
  });

  test('critical as sent: an explicit FALSE and a TRUE that is not ff are read as booleans', async () => {
    const usage = '03020780';
    for (const [flag, critical] of [
      ['010100', false],
      ['010101', true],
    ] as const) {
      const parsed = await readOk(certificate({ extensions: [tlv('30', OID.keyUsage, flag, tlv('04', usage))] }));
      assert.deepEqual(parsed.extensions[0], { name: 'keyUsage', critical, usages: ['digitalSignature'] });
    }
  });
});

describe('certificate.parse: fields, read or refused as openssl x509 does', () => {
  test('versions, serial numbers and unique identifiers', async () => {
    assert.equal((await readOk(certificate({ version: '' }))).version, 1);
    assert.equal((await readOk(certificate({ version: 'a003020103' }))).version, 4);
    assert.equal((await readOk(certificate({ version: 'a0030201ff' }))).version, 0);
    assert.equal((await readOk(certificate({ serial: '0201ff' }))).serialNumber, '-01');
    assert.equal((await readOk(certificate({ serial: '020100' }))).serialNumber, '00');
    assert.equal(await read(certificate({ serial: '02020001' })), 'UNREADABLE_INPUT');
    const unique = await readOk(
      certificate({ version: 'a003020101', after: `${tlv('81', '0001')}${tlv('82', '00ff')}` }),
    );
    assert.equal(unique.issuerUniqueId, tlv('81', '0001'));
    assert.equal(unique.subjectUniqueId, tlv('82', '00ff'));
  });

  test('times: canonical, kept as sent, without a moment, or refused', async () => {
    const time = (tag: string, text: string) => tlv(tag, ascii(text));
    const cases: [string, ParsedCertificate['validity'] | 'UNREADABLE_INPUT'][] = [
      [time('17', '260101000000Z'), { notBefore: '2026-01-01T00:00:00Z' }],
      [
        time('17', '260101000000+0100'),
        { notBefore: '2025-12-31T23:00:00Z', notBeforeDer: time('17', '260101000000+0100') },
      ],
      [time('17', '2601010000Z'), 'UNREADABLE_INPUT'],
      [
        time('18', '20260101000000Z'),
        { notBefore: '2026-01-01T00:00:00Z', notBeforeDer: time('18', '20260101000000Z') },
      ],
      [
        time('18', '20260101000000.5Z'),
        { notBefore: '2026-01-01T00:00:00Z', notBeforeDer: time('18', '20260101000000.5Z') },
      ],
      [time('17', '261301000000Z'), { notBeforeDer: time('17', '261301000000Z') }],
      [time('17', '26010100000Z'), 'UNREADABLE_INPUT'],
    ];
    for (const [notBefore, expected] of cases) {
      const parsed = await read(certificate({ notBefore }));
      if (expected === 'UNREADABLE_INPUT') assert.equal(parsed, expected);
      else {
        assert.notEqual(parsed, 'UNREADABLE_INPUT');
        assert.deepEqual(
          (parsed as ParsedCertificate).validity,
          { ...expected, notAfter: '2036-01-01T00:00:00Z' },
          notBefore,
        );
      }
    }
  });

  test('subject values: text, der as sent, or refused with the certificate', async () => {
    const value = async (element: string) => {
      const parsed = await read(certificate({ subject: name(['06032a0304', element]) }));
      return parsed === 'UNREADABLE_INPUT' ? parsed : parsed.subject[0]?.[0];
    };
    assert.deepEqual(await value(tlv('14', 'e9')), { type: '1.2.3.4', value: 'é', encoding: 'teletex' });
    assert.deepEqual(await value(tlv('1e', '00610062')), { type: '1.2.3.4', value: 'ab', encoding: 'bmp' });
    assert.deepEqual(await value(tlv('30', tlv('0c', '61'))), { type: '1.2.3.4', der: tlv('30', tlv('0c', '61')) });
    assert.deepEqual(await value(tlv('03', '0041')), { type: '1.2.3.4', der: tlv('03', '0041') });
    assert.equal(await value(tlv('0c', 'c080')), 'UNREADABLE_INPUT');
    assert.equal(await value(tlv('04', '41')), 'UNREADABLE_INPUT');
    assert.equal(await value(tlv('03', '')), 'UNREADABLE_INPUT');
  });

  test('PEM as openssl x509 reads it: text around it, the first certificate, damage refused', async () => {
    const one = pem(certificate(), 'CERTIFICATE');
    const two = pem(certificate({ serial: '020102' }), 'CERTIFICATE');
    assert.equal((await readOk(`some text\n${one}more text\n`)).serialNumber, '01');
    assert.equal((await readOk(`${one}${two}`)).serialNumber, '01');
    assert.equal(
      (await readOk(`-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n${two}`)).serialNumber,
      '02',
    );
    for (const damaged of [
      one.replace(/\n[A-Za-z0-9+/]{10}/, '\n!!!!!!!!!!'),
      one.replace('-----END CERTIFICATE-----', '-----END X509 CRL-----'),
      one.slice(0, 60),
      'not a certificate',
    ]) {
      assert.equal(await read(damaged), 'UNREADABLE_INPUT');
    }
  });

  test('refuses what is not input, and keeps other failures', async () => {
    for (const input of ['', Buffer.alloc(0), 5, undefined]) {
      await assert.rejects(openssl.certificate.parse(input as string), (error: unknown) => {
        assert.ok(error instanceof Cert3Error);
        assert.equal(error.code, 'INVALID_OPTION');
        return true;
      });
    }
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(openssl.certificate.parse(pem(certificate(), 'CERTIFICATE'), { signal: controller.signal }), {
      code: 'ABORTED',
    });
  });
});

describe('csr.parse', () => {
  const san = (dns: string) => extension(OID.subjectAltName, tlv('30', tlv('82', ascii(dns))));
  const request = (...dns: string[]) => tlv('30', ...dns.map(san));
  const P9 = OID.extensionRequest;
  const MS = OID.microsoftExtensionRequest;
  const CP = OID.challengePassword;

  async function parsed(attributes: string[]) {
    const input = csr(attributes);
    assert.ok(await opensslReads(input, 'req'));
    return (await openssl.csr.parse(input)).csr;
  }

  const names = (csrResult: Awaited<ReturnType<typeof parsed>>) =>
    csrResult.requestedExtensions.map((each) => ('name' in each && each.name === 'subjectAltName' ? each.names : each));

  test('the extension request OpenSSL 3.5 reads, and every other one kept in other', async () => {
    const dns = (value: string) => [[{ type: 'dns', value }]];
    let result = await parsed([attribute(P9, request('a.example'))]);
    assert.deepEqual(names(result), dns('a.example'));
    assert.equal(result.requestedExtensionsFrom, 'pkcs9');
    assert.deepEqual(result.attributes.other, []);

    result = await parsed([attribute(P9, request('a.example'), request('b.example'))]);
    assert.deepEqual(names(result), dns('a.example'));
    assert.equal(result.attributes.other.length, 1);

    result = await parsed([attribute(P9, '3000'), attribute(MS, request('ms.example'))]);
    assert.deepEqual(names(result), dns('ms.example'));
    assert.equal(result.requestedExtensionsFrom, 'microsoft');
    assert.deepEqual(result.attributes.other, [{ oid: '1.2.840.113549.1.9.14', values: ['3000'] }]);

    for (const attributes of [[attribute(P9)], [attribute(P9, '020101'), attribute(MS, request('ms.example'))]]) {
      result = await parsed(attributes);
      assert.deepEqual(result.requestedExtensions, []);
      assert.equal(result.requestedExtensionsFrom, undefined);
      assert.equal(result.attributes.other.length, attributes.length);
    }

    result = await parsed([attribute(P9, request('first.example')), attribute(P9, request('second.example'))]);
    assert.deepEqual(names(result), dns('first.example'));
    assert.equal(result.attributes.other.length, 1);
  });

  test('a challenge password with its string type, characters the type does not allow included', async () => {
    for (const [value, challengePassword, challengePasswordEncoding, again] of [
      [tlv('13', ascii('Az 09')), 'Az 09', 'printable', true],
      [tlv('13', ascii('a_b')), 'a_b', 'printable', false],
      [tlv('16', ascii('a_b')), 'a_b', 'ia5', true],
      [tlv('1e', '00e96f22'), 'é漢', 'bmp', true],
      [tlv('14', 'e9'), 'é', 'teletex', true],
      [tlv('0c', utf8('x'.repeat(16384))), 'x'.repeat(16384), 'utf8', true],
    ] as const) {
      const result = await parsed([attribute(CP, value)]);
      assert.deepEqual(result.attributes, { challengePassword, challengePasswordEncoding, other: [] });
      const options = csrOptionsFrom({ ...result, subject: [[{ type: 'commonName', value: 'x', encoding: 'utf8' }]] });
      const made = await openssl.csr.create({ key: { pem: leafKey }, ...options });
      const { attributes } = (await openssl.csr.parse(made.csr)).csr;
      assert.equal(attributes.challengePassword, challengePassword);
      assert.equal(attributes.challengePasswordEncoding, again ? challengePasswordEncoding : 'utf8');
    }
    // too long, empty and sent in pieces: as sent, in other
    for (const value of [
      tlv('0c', utf8('x'.repeat(16385))),
      tlv('13', ''),
      tlv('2c', tlv('0c', '61')),
      tlv('13', '610a'),
    ]) {
      const result = await parsed([attribute(CP, value)]);
      assert.deepEqual(result.attributes, { other: [{ oid: '1.2.840.113549.1.9.7', values: [value] }] });
    }
  });

  test('a challenge password as text only once, with one value of a string type its check takes', async () => {
    let result = await parsed([attribute(CP, tlv('0c', utf8('secret one')))]);
    assert.equal(result.attributes.challengePassword, 'secret one');
    assert.deepEqual(result.attributes.other, []);
    for (const attributes of [
      [attribute(CP, tlv('0c', '61'), tlv('0c', '62'))],
      [attribute(CP, tlv('0c', '61')), attribute(CP, tlv('13', '62'))],
      [attribute(CP, '020101')],
      [attribute(CP)],
    ]) {
      result = await parsed(attributes);
      assert.equal(result.attributes.challengePassword, undefined);
      assert.equal(result.attributes.other.length, attributes.length);
    }
    result = await parsed([attribute(OID.unstructuredName, tlv('13', ascii('unit 7')))]);
    assert.equal(result.attributes.unstructuredName, 'unit 7');
  });

  test('a CSR cert3 makes reads back and is made again with the same content; the CSR stays out of the recipe', async () => {
    const made = await openssl.csr.create({
      key: { pem: leafKey },
      subject: subjectOf('device'),
      extensions: [{ name: 'subjectAltName', names: [{ type: 'dns', value: 'device.example.com' }] }],
      attributes: { challengePassword: 'the challenge' },
    });
    const { csr: result, recipe } = await openssl.csr.parse(made.csr);
    assert.equal(result.attributes.challengePassword, 'the challenge');
    assert.equal(result.version, 1);
    assert.deepEqual(result.signatureAlgorithm, { scheme: 'ecdsa', hash: 'sha256' });
    assert.doesNotMatch(JSON.stringify(recipe), /the challenge|BEGIN CERTIFICATE REQUEST/);
    assert.deepEqual(recipe.steps[0]?.stdin, { secret: 'CSR' });
    assert.deepEqual(result.requestedExtensions, [
      { name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'device.example.com' }] },
    ]);
    assert.deepEqual(result.subject, [[{ type: 'commonName', value: 'device', encoding: 'utf8' }]]);
    const again = await openssl.csr.create({ key: { pem: leafKey }, ...csrOptionsFrom(result) });
    assert.deepEqual((await openssl.csr.parse(again.csr)).csr, result);
    // made again to the same request info, byte for byte
    const infoOf = (text: string) => child(parse(pemBody(text)), 0).bytes.toString('hex');
    assert.equal(infoOf(again.csr), infoOf(made.csr));
  });

  test('refuses what openssl req refuses', async () => {
    for (const input of [pem(certificate(), 'CERTIFICATE'), 'junk', csr([]).replace(/\n[A-Za-z0-9+/]{4}/, '\n####')]) {
      assert.equal(await opensslReads(input, 'req'), false);
      await assert.rejects(openssl.csr.parse(input), { code: 'UNREADABLE_INPUT', step: 'parse CSR' });
    }
  });
});

// node-pki-signer's PEM cases (test/differential/pem.test.ts): the reader reads exactly what openssl reads from
// standard input, and refuses the rest
describe('PEM and BER edge cases, as openssl reads them', () => {
  const lines = (text: string) => text.trimEnd().split('\n');
  const withData = (text: string, change: (data: string[]) => string[]) => {
    const all = lines(text);
    return [all[0], ...change(all.slice(1, -1)), all.at(-1), ''].join('\n');
  };
  const wrap = (text: string, width: number) =>
    withData(text, (data) => data.join('').match(new RegExp(`.{1,${width}}`, 'g')) ?? []);

  /** The DER with each constructed element given an indefinite length */
  function indefinite(der: Buffer): Buffer {
    const walk = (node: ReturnType<typeof parse>): Buffer =>
      (node.tag & 0x20) !== 0
        ? Buffer.concat([Buffer.from([node.tag, 0x80]), ...node.children.map(walk), Buffer.from([0, 0])])
        : node.bytes;
    return walk(parse(der));
  }

  async function same(kind: 'x509' | 'req', input: string, expected: 'read' | 'refused'): Promise<void> {
    assert.equal(await opensslReads(input, kind), expected === 'read', 'openssl');
    const parsing = kind === 'x509' ? openssl.certificate.parse(input) : openssl.csr.parse(input);
    if (expected === 'read') await parsing;
    else await assert.rejects(parsing, { code: 'UNREADABLE_INPUT' });
  }

  test('CSRs', async () => {
    const text = leafCsr;
    const cases: [string, 'read' | 'refused'][] = [
      [text.replace(/\n/g, '\r\n'), 'read'],
      [`\uFEFF${text}`, 'read'],
      [`Certificate Request:\n${text}`, 'read'],
      [wrap(text, 76), 'read'],
      [wrap(text, 300), 'read'],
      [text.replace(/CERTIFICATE REQUEST/g, 'NEW CERTIFICATE REQUEST'), 'read'],
      [withData(text, (data) => data.map((line) => `${line.slice(0, 9)} \t${line.slice(9)}`)), 'read'],
      [caCertificate + text, 'read'],
      [pem(indefinite(pemBody(text)), 'CERTIFICATE REQUEST'), 'read'],
      [withData(text, (data) => [data[0] ?? '', '', ...data.slice(1)]), 'refused'],
      [withData(text, (data) => ['Proc-Type: 4,ENCRYPTED', '', ...data]), 'refused'],
      [withData(text, (data) => [`${data[0] ?? ''}-`, ...data.slice(1)]), 'refused'],
      [text.replace('END CERTIFICATE REQUEST', 'END CERTIFICATE'), 'refused'],
      [`-----BEGIN CERTIFICATE-----\n#\n-----END CERTIFICATE-----\n${text}`, 'refused'],
    ];
    for (const [input, expected] of cases) await same('req', input, expected);
  });

  test('certificates', async () => {
    const text = caCertificate;
    const cases: [string, 'read' | 'refused'][] = [
      [`-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n${text}`, 'read'],
      [leafCsr + caKey + text, 'read'],
      [text.replace(/CERTIFICATE/g, 'TRUSTED CERTIFICATE'), 'read'],
      [text.replace(/CERTIFICATE/g, 'X509 CERTIFICATE'), 'read'],
      [withData(text, (data) => ['A: b', '', ...data]), 'read'],
      [pem(indefinite(pemBody(text)), 'CERTIFICATE'), 'read'],
      [withData(text, (data) => ['Proc-Type: 4,ENCRYPTED', '', ...data]), 'refused'],
      [leafCsr, 'refused'],
    ];
    for (const [input, expected] of cases) await same('x509', input, expected);
  });

  test('indefinite lengths: the same values, and the public key as it was sent', async () => {
    const definite = (await openssl.certificate.parse(caCertificate)).certificate;
    const ber = (await openssl.certificate.parse(indefinite(pemBody(caCertificate)))).certificate;
    // openssl x509 keeps the signed part as it was sent, so the key's bytes are BER
    assert.match(ber.publicKey.der, /^30803080/);
    assert.deepEqual(
      { ...ber, publicKey: { ...ber.publicKey, der: '' } },
      {
        ...definite,
        publicKey: { ...definite.publicKey, der: '' },
      },
    );
  });
});

// node-pki-schema ADR 0003 rule 1: a parse fails only where OpenSSL fails
describe('what OpenSSL keeps opaque or reads in either form, read as OpenSSL reads it', () => {
  const nested = (depth: number) => Array.from({ length: depth }).reduce<string>((inner) => tlv('30', inner), '0500');

  test('a value OpenSSL never looks into is kept as sent, whatever it holds', async () => {
    for (const value of ['3003010200', '3002ff00', '300500000c0141', nested(66), '3080' + nested(3) + '0000']) {
      const parsed = await readOk(certificate({ subject: name([CN, value]) }));
      assert.deepEqual(parsed.subject, [[{ type: 'commonName', der: value }]]);
    }
    // an algorithm's parameters
    const parameters = '3003010200';
    const parsed = await readOk(certificate({ signature: tlv('30', '06082a8648ce3d040302', parameters) }));
    assert.deepEqual(parsed.signatureAlgorithm, signatureAlgorithmFrom('1.2.840.10045.4.3.2', parameters));
    // a CSR attribute's value
    const input = csr([attribute('0603550461', '3002ff00')]);
    assert.ok(await opensslReads(input, 'req'));
    assert.deepEqual((await openssl.csr.parse(input)).csr.attributes.other, [
      { oid: '2.5.4.97', values: ['3002ff00'] },
    ]);
  });

  test('a SEQUENCE OF or SET OF sent primitive', async () => {
    assert.deepEqual((await readOk(certificate({ subject: '1000' }))).subject, []);
    const rdn = tlv('30', tlv('11', tlv('30', CN, tlv('0c', utf8('aa')))));
    assert.deepEqual((await readOk(certificate({ subject: rdn }))).subject, [
      [{ type: 'commonName', value: 'aa', encoding: 'utf8' }],
    ]);
    // the extensions, a list sent primitive: each extension still typed
    const list = tlv('a3', tlv('10', extension(OID.basicConstraints, '3000')));
    assert.deepEqual((await readOk(certificate({ after: list }))).extensions, [
      { name: 'basicConstraints', critical: false, ca: false },
    ]);
    // a list inside an extension has no typed form sent primitive: the extension is raw, as sent
    assert.deepEqual(await ofExtension(tlv('10', tlv('82', ascii('a.example')))), {
      oid: '2.5.29.17',
      critical: false,
      der: tlv('10', tlv('82', ascii('a.example'))),
    });
    // a CSR's attributes and an attribute's values
    const request = tlv('30', extension(OID.subjectAltName, tlv('30', tlv('82', ascii('a.example')))));
    for (const input of [
      csr([attribute(OID.extensionRequest, request)], cn('x'), '80'),
      csr([tlv('30', OID.extensionRequest, tlv('11', request))]),
    ]) {
      assert.ok(await opensslReads(input, 'req'));
      const { csr: parsed } = await openssl.csr.parse(input);
      assert.deepEqual(parsed.requestedExtensions, [
        { name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'a.example' }] },
      ]);
    }
  });

  test('constructed strings joined as asn1_collect joins them: six levels at most, no end-of-contents inside', async () => {
    const wrapped = (levels: number, inner = tlv('04', '3000')) =>
      Array.from({ length: levels }).reduce<string>((value) => tlv('24', value), inner);
    const basic = (value: string) => tlv('30', OID.basicConstraints, value);
    assert.deepEqual((await readOk(certificate({ extensions: [basic(wrapped(6))] }))).extensions, [
      { name: 'basicConstraints', critical: false, ca: false },
    ]);
    assert.equal(await read(certificate({ extensions: [basic(wrapped(7))] })), 'UNREADABLE_INPUT');
    assert.equal(
      await read(certificate({ extensions: [basic(tlv('24', tlv('04', '3000'), '0000'))] })),
      'UNREADABLE_INPUT',
    );
    // in a CSR's extension request, OpenSSL reads no extension at all, and the attribute stays in other
    for (const value of [wrapped(7), tlv('24', tlv('04', '3000'), '0000')]) {
      const input = csr([attribute(OID.extensionRequest, tlv('30', basic(value)))]);
      assert.ok(await opensslReads(input, 'req'));
      const { csr: parsed } = await openssl.csr.parse(input);
      assert.deepEqual(parsed.requestedExtensions, []);
      assert.equal(parsed.attributes.other.length, 1);
    }
    const input = csr([attribute(OID.extensionRequest, tlv('30', basic(wrapped(6))))]);
    assert.deepEqual((await openssl.csr.parse(input)).csr.requestedExtensions, [
      { name: 'basicConstraints', critical: false, ca: false },
    ]);
  });
});

describe('typed as the schema types it', () => {
  test('an RSA-PSS key, with its size', async () => {
    const { publicKey } = generateKeyPairSync('rsa-pss', { modulusLength: 2048 });
    const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
    const parsed = await readOk(certificate({ spki }));
    assert.deepEqual({ ...parsed.publicKey, der: '' }, { algorithm: 'RSA-PSS', bits: 2048, der: '' });
  });

  test('an IPv4-mapped IPv6 address, as ipText writes it', async () => {
    assert.deepEqual(await ofExtension(tlv('30', tlv('87', '00000000000000000000ffffc0000201'))), {
      name: 'subjectAltName',
      critical: false,
      names: [{ type: 'ip', value: '::ffff:192.0.2.1' }],
    });
  });

  test("raw bytes only in the smallest part: signing's rules about raw bytes never decide a parse", async () => {
    // BER that signing would never write: an otherName value and a directory name's value
    const otherName = tlv('a0', '06082b06010505070804', tlv('a0', '0c8103616263'));
    const value = '3080' + '0500' + '0000';
    const dirName = tlv('a4', name([CN, value]));
    assert.deepEqual(await ofExtension(tlv('30', otherName, dirName)), {
      name: 'subjectAltName',
      critical: false,
      names: [
        { type: 'otherName', oid: '1.3.6.1.5.5.7.8.4', value: { der: '0c8103616263' } },
        { type: 'dirName', value: [[{ type: 'commonName', der: value }]] },
      ],
    });
    // a name whose inner TLV is broken is the raw part, and the extension stays typed
    const broken = tlv('a4', tlv('30', tlv('31', tlv('30', CN, '2c050c0161'))));
    const brokenUpn = tlv('a0', '060a2b060104018237140203', tlv('a0', '2c050c0161'));
    assert.deepEqual(await ofExtension(tlv('30', broken, brokenUpn, tlv('82', '6161'))), {
      name: 'subjectAltName',
      critical: false,
      names: [
        { type: 'raw', der: broken },
        { type: 'raw', der: brokenUpn },
        { type: 'dns', value: 'aa' },
      ],
    });
    const constraints = tlv('30', tlv('a0', tlv('30', dirName)));
    assert.deepEqual(await ofExtension(constraints, true, '0603551d1e'), {
      name: 'nameConstraints',
      critical: true,
      permitted: [{ type: 'dirName', value: [[{ type: 'commonName', der: value }]] }],
    });
  });

  test("an email 'copy' or 'move' is raw in a subjectAltName, where signing refuses it, and typed anywhere else", async () => {
    const CRL_DISTRIBUTION_POINTS = '0603551d1f';
    const AUTHORITY_INFO_ACCESS = '06082b06010505070101';
    const OCSP = '06082b06010505073001';
    for (const value of ['copy', 'move']) {
      const der = tlv('81', ascii(value));
      const email = { type: 'email', value };
      assert.deepEqual(await ofExtension(tlv('30', der, tlv('82', '6161'))), {
        name: 'subjectAltName',
        critical: false,
        names: [
          { type: 'raw', der },
          { type: 'dns', value: 'aa' },
        ],
      });
      const points = tlv('30', tlv('30', tlv('a0', tlv('a0', der)), tlv('a2', der)));
      assert.deepEqual(await ofExtension(points, false, CRL_DISTRIBUTION_POINTS), {
        name: 'crlDistributionPoints',
        critical: false,
        points: [{ fullName: [email], crlIssuer: [email] }],
      });
      const access = tlv('30', tlv('30', OCSP, der));
      assert.deepEqual(await ofExtension(access, false, AUTHORITY_INFO_ACCESS), {
        name: 'authorityInfoAccess',
        critical: false,
        access: [{ method: 'ocsp', location: email }],
      });
      assert.deepEqual(await ofExtension(tlv('30', tlv('a0', tlv('30', der))), true, '0603551d1e'), {
        name: 'nameConstraints',
        critical: true,
        permitted: [email],
      });
    }
    // only the exact word is OpenSSL's instruction
    for (const value of ['Copy', ' copy', 'move ', 'copy@example.com']) {
      assert.deepEqual(await ofExtension(tlv('30', tlv('81', ascii(value)))), {
        name: 'subjectAltName',
        critical: false,
        names: [{ type: 'email', value }],
      });
    }
  });

  test('a certificate with such an email outside a subjectAltName signs back to the same certificate', async () => {
    const email = { type: 'email' as const, value: 'copy' };
    const extensions: Extension[] = [
      { name: 'crlDistributionPoints', critical: false, points: [{ fullName: [email], crlIssuer: [email] }] },
      { name: 'authorityInfoAccess', critical: false, access: [{ method: 'ocsp', location: email }] },
    ];
    // the subject has an emailAddress, which is what 'copy' would copy
    const subject: Subject = [[{ type: 'emailAddress', value: 'a@example.com' }]];
    const issued = await sign({ subject, extensions, ordering: 'asGiven' });
    const { certificate: parsed } = await openssl.certificate.parse(issued.certificate);
    assert.deepEqual(parsed.extensions, extensions);
    const again = await sign(signOptionsFrom(parsed));
    assert.equal(tbsOf(again.certificate), tbsOf(issued.certificate));
  });
});

describe('Ed448 and SLH-DSA signatures named pure, as node-pki-schema 1bf9e2e names them', () => {
  const slhDsa = ['SHA2', 'SHAKE'].flatMap((hash) =>
    ['128s', '128f', '192s', '192f', '256s', '256f'].map((size) => `SLH-DSA-${hash}-${size}`),
  );

  /** A key the host's openssl makes; cert3's own key.generate makes none of these */
  async function makeKey(algorithm: string): Promise<string> {
    const { code, stdout } = await opensslRun('', ['genpkey', '-algorithm', algorithm]);
    assert.equal(code, 0, algorithm);
    return stdout;
  }

  test('a certificate and a CSR openssl signs read back { scheme: pure, algorithm }, with the key named', async () => {
    // side by side: the small ("s") parameter sets take up to a second or so for each signature
    await Promise.all(
      ['ED448', ...slhDsa].map(async (algorithm) => {
        // a throwaway test key, in a file: openssl req reads no key from standard input
        const keyFile = join(scratch, `${algorithm}.key.pem`);
        await writeFile(keyFile, await makeKey(algorithm));
        const made = ['req', '-new', '-key', keyFile, '-subj', '/CN=pure'];
        const [selfSigned, request] = await Promise.all([
          opensslRun('', [...made, '-x509', '-days', '1']),
          opensslRun('', made),
        ]);
        assert.equal(selfSigned.code, 0, algorithm);
        assert.equal(request.code, 0, algorithm);
        for (const read of [
          (await openssl.certificate.parse(selfSigned.stdout)).certificate,
          (await openssl.csr.parse(request.stdout)).csr,
        ]) {
          assert.deepEqual(read.signatureAlgorithm, { scheme: 'pure', algorithm }, algorithm);
          assert.equal(read.publicKey.algorithm, algorithm);
        }
      }),
    );
  });

  test('an AlgorithmIdentifier with parameters, which none of them takes, reads as other', async () => {
    for (const [algorithm, type, oid] of [
      ['ED448', '06032b6571', '1.3.101.113'],
      ['SLH-DSA-SHA2-128s', '0609608648016503040314', '2.16.840.1.101.3.4.3.20'],
    ] as const) {
      const plain = tlv('30', type);
      const withNull = tlv('30', type, '0500');
      const spki = (identifier: string) => tlv('30', identifier, tlv('03', '00', '5a'.repeat(32)));
      const readBoth = async (signature: string, key: string) => {
        const info = tlv('30', '020100', cn('x'), key, 'a000');
        const request = pem(signed(info, signature), 'CERTIFICATE REQUEST');
        assert.ok(await opensslReads(request, 'req'));
        return [await readOk(certificate({ signature, spki: key })), (await openssl.csr.parse(request)).csr];
      };
      for (const read of await readBoth(withNull, spki(plain))) {
        assert.deepEqual(read.signatureAlgorithm, { scheme: 'other', oid, parameters: '0500' });
        assert.deepEqual(read.publicKey, { algorithm, der: spki(plain) });
      }
      for (const read of await readBoth(plain, spki(withNull))) {
        assert.deepEqual(read.signatureAlgorithm, { scheme: 'pure', algorithm });
        assert.deepEqual(read.publicKey, { algorithm: 'other', oid, der: spki(withNull) });
      }
    }
  });

  test('cert3 signs with those keys without a hash, and openssl verifies what it signed', async () => {
    // the 12 SLH-DSA parameter sets sign alike; one small and one fast set stand for them
    for (const algorithm of ['ED448', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128f']) {
      const key = { pem: await makeKey(algorithm) };
      const self = await openssl.certificate.selfSign({
        key,
        subject: subjectOf('pure'),
        validity: VALIDITY,
        extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
      });
      // a leaf with its own key of the same type: the CA's key signs it, and it carries the CSR's
      const leafPem = await makeKey(algorithm);
      const { csr: request } = await openssl.csr.create({ key: { pem: leafPem }, subject: subjectOf('leaf') });
      const requested = await opensslRun(request, ['req', '-verify', '-noout']);
      assert.equal(requested.code, 0, algorithm);
      const leaf = await openssl.certificate.sign({
        csr: request,
        ca: { certificate: self.certificate, key },
        subject: subjectOf('leaf'),
        validity: VALIDITY,
        serialNumber: '2b',
      });
      // the CA certificate's own signature too (-check_ss_sig: openssl verify skips a trust anchor's otherwise), at a
      // moment inside VALIDITY (2026-12-25T15:00:00Z)
      const caFile = join(scratch, `${algorithm}.ca.pem`);
      await writeFile(caFile, self.certificate);
      const verify = ['verify', '-check_ss_sig', '-attime', '1798210800', '-CAfile', caFile];
      const verified = await opensslRun(leaf.certificate, verify);
      assert.equal(verified.code, 0, algorithm);
      assert.equal(verified.stdout.trim(), 'stdin: OK', algorithm);

      const { certificate: issued } = await openssl.certificate.parse(leaf.certificate);
      const leafKeyDer = createPublicKey(leafPem).export({ type: 'spki', format: 'der' }).toString('hex');
      assert.deepEqual(issued.publicKey, { algorithm, der: leafKeyDer });
      for (const read of [
        (await openssl.certificate.parse(self.certificate)).certificate,
        (await openssl.csr.parse(request)).csr,
        issued,
      ]) {
        assert.deepEqual(read.signatureAlgorithm, { scheme: 'pure', algorithm }, algorithm);
      }
    }
  });

  test('a hash or a padding for those keys is refused, naming the key type', async () => {
    for (const algorithm of ['ED448', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128f']) {
      const key = { pem: await makeKey(algorithm) };
      const type = algorithm.toLowerCase();
      const padding = `signature.padding applies only to RSA keys, and this is a ${type} key; leave signature.padding out`;
      for (const [signature, message] of [
        [
          { hash: 'sha256' },
          `signature.hash applies only to RSA and EC keys, and this is a ${type} key, which signs without a separate hash; leave signature.hash out`,
        ],
        [{ padding: 'pss' }, padding],
        [{ padding: 'pkcs1' }, padding],
      ] as const) {
        await assert.rejects(
          openssl.certificate.selfSign({ key, subject: subjectOf('pure'), validity: VALIDITY, signature }),
          {
            name: 'Cert3Error',
            code: 'INVALID_OPTION',
            step: 'self-sign certificate',
            message: `self-sign certificate: ${message}`,
          },
        );
      }
    }
  });
});

describe('the input as OpenSSL takes it', () => {
  test('bytes go to openssl x509 as they are: DER that holds a PEM block reads as that block, as openssl x509 reads it', async () => {
    const parsed = await readOk(certificate({ subject: name([CN, tlv('0c', utf8(`\n${caCertificate}`))]) }));
    assert.deepEqual(parsed.subject, [[{ type: 'commonName', value: 'Reader Test CA', encoding: 'utf8' }]]);
  });

  test('a CSR as a string or as the bytes of its PEM, the same; a DER CSR refused as openssl req refuses it', async () => {
    const fromText = await openssl.csr.parse(leafCsr);
    assert.deepEqual((await openssl.csr.parse(new Uint8Array(Buffer.from(leafCsr)))).csr, fromText.csr);
    const der = pemBody(leafCsr);
    assert.equal(await opensslReads(der, 'req'), false);
    await assert.rejects(openssl.csr.parse(der), {
      code: 'UNREADABLE_INPUT',
      step: 'parse CSR',
      message: /pass the CSR in PEM form \(-----BEGIN CERTIFICATE REQUEST-----\)$/,
    });
    for (const input of ['', new Uint8Array(0), 5, undefined]) {
      await assert.rejects(openssl.csr.parse(input as string), { code: 'INVALID_OPTION' });
    }
  });

  test("a CSR's signatureAlgorithm as it was sent, not as openssl req writes it again", async () => {
    const info = tlv('30', '020100', cn('x'), SPKI, 'a000');
    const sent = tlv('30', '06082a8648ce3d040302', '02810105');
    const input = pem(signed(info, sent), 'CERTIFICATE REQUEST');
    assert.ok(await opensslReads(input, 'req'));
    const { csr: parsed } = await openssl.csr.parse(input);
    assert.deepEqual(parsed.signatureAlgorithm, signatureAlgorithmFrom('1.2.840.10045.4.3.2', '02810105'));
    const plain = pem(signed(info, ECDSA_SHA256), 'CERTIFICATE REQUEST');
    assert.deepEqual((await openssl.csr.parse(plain)).csr.signatureAlgorithm, { scheme: 'ecdsa', hash: 'sha256' });
    // and for a DER CSR openssl req reads after a CSR block it refuses (one with a header), from those bytes
    const refused = plain.replace('-----\n', '-----\nX-Note: hi\n\n');
    const after = Buffer.concat([Buffer.from(refused), signed(info, sent)]);
    // given these bytes, OpenSSL on Windows reads them in text mode, where the DER CSR's random bytes can hold 0x1a or
    // CR LF; cert3 gives it just the DER CSR (pem.ts)
    if (process.platform !== 'win32') assert.ok(await opensslReads(after, 'req'));
    const { csr: read } = await openssl.csr.parse(after);
    assert.deepEqual(read.signatureAlgorithm, signatureAlgorithmFrom('1.2.840.10045.4.3.2', '02810105'));
  });

  test('options read once: a throwing getter or null is refused as an option', async () => {
    const throwing = {
      get signal(): AbortSignal {
        throw new TypeError('boom');
      },
    };
    for (const options of [throwing, null, { other: 1 }]) {
      await assert.rejects(openssl.certificate.parse(caCertificate, options as never), { code: 'INVALID_OPTION' });
      await assert.rejects(openssl.csr.parse(leafCsr, options as never), { code: 'INVALID_OPTION' });
    }
  });
});

describe('secrets', () => {
  test('a private key or CSR given as a certificate never reaches the recipe', async () => {
    const { recipe } = await openssl.certificate.parse(leafCsr + caKey + caCertificate);
    assert.doesNotMatch(JSON.stringify(recipe), /PRIVATE KEY|CERTIFICATE REQUEST/);
    const error = await openssl.certificate.parse(caKey).catch((caught: unknown) => caught);
    assert.ok(error instanceof Cert3Error);
    assert.equal(error.code, 'UNREADABLE_INPUT');
    assert.doesNotMatch(JSON.stringify(error.recipe), /PRIVATE KEY/);
  });

  test(
    'nothing is written to a file: every input and DER goes through standard input and output',
    { skip: process.platform === 'win32' },
    async () => {
      const log = join(scratch, 'commands.log');
      const bin = join(scratch, 'openssl-logged');
      await writeFile(bin, `#!/bin/sh\necho "$* | $(ls -A | tr '\\n' ' ')" >> '${log}'\nexec openssl "$@"\n`);
      await chmod(bin, 0o755);
      const logged = await createOpenSSL({ tmpdir: scratch, bin });
      const made = await logged.csr.create({
        key: { pem: leafKey },
        subject: subjectOf('device'),
        attributes: { challengePassword: 'the challenge' },
      });
      await writeFile(log, '');
      await logged.csr.parse(made.csr);
      await logged.certificate.parse(caCertificate);
      const lines = (await readFile(log, 'utf8')).trim().split('\n');
      assert.ok(lines.length >= 4 && lines.length <= 6, lines.join('\n'));
      for (const line of lines) {
        assert.doesNotMatch(line.split(' | ')[0] ?? '', /-out |-in /);
        assert.equal(line.split(' | ')[1]?.trim(), 'default.cnf');
      }
    },
  );
});

describe('hostile input, in bounded time', () => {
  test('64 KiB values: a BIT STRING, an OBJECT IDENTIFIER arc, an opaque value', async () => {
    const bits = tlv('03', '00' + 'ff'.repeat(65536));
    assert.deepEqual(await quickly(() => ofExtension(bits, false, OID.keyUsage)), {
      oid: '2.5.29.15',
      critical: false,
      der: bits,
    });
    const arc = tlv('06', '2a' + '81'.repeat(65535) + '01');
    const usage = await quickly(() => ofExtension(tlv('30', arc), false, '0603551d25'));
    assert.ok('name' in usage || 'der' in usage);
    const opaque = tlv('30', '0500'.repeat(32768));
    assert.deepEqual((await quickly(() => readOk(certificate({ subject: name([CN, opaque]) })))).subject, [
      [{ type: 'commonName', der: opaque }],
    ]);
  });

  test('many elements: a list longer than a call takes arguments still writes back', async () => {
    const oids: string[] = [];
    for (let i = 0; i < 150000; i++) {
      const arcs = [(i >> 14) & 127, (i >> 7) & 127, i & 127];
      oids.push(`06052a03${arcs.map((arc) => arc.toString(16).padStart(2, '0')).join('')}`);
    }
    const usages = tlv('30', oids.join(''));
    const read = await quickly(() => ofExtension(usages, false, '0603551d25'));
    assert.ok('name' in read && read.name === 'extendedKeyUsage', JSON.stringify(read).slice(0, 200));
    assert.equal(read.usages.length, 150000);
  });
});

/** A run that spawns openssl itself, so a test can change what it printed */
function directRun(change: (command: Command, stdout: Buffer) => Buffer = (_command, stdout) => stdout) {
  return async (step: string, command: Command): Promise<RunResult> => {
    const { code, stdout } = await runOpenssl(
      command.args as string[],
      command.stdin?.content,
      join(scratch, 'empty.cnf'),
    );
    if (code !== 0) throw openSSLRefused(step, `exited with ${code ?? 'none'}`, {});
    return { stdout: change(command, stdout), outputs: {}, warnings: [], recipe: { files: {}, steps: [] } } as never;
  };
}

const isAsn1parse = (command: Command) => command.args[0] === 'asn1parse';
const dropLastLine = (stdout: Buffer) => {
  const lines = stdout.toString('latin1').trimEnd().split('\n');
  return Buffer.from(`${lines.slice(0, -1).join('\n')}\n`, 'latin1');
};

describe("asn1parse's verdict decides", () => {
  test('asn1parse crashing is no verdict: it is thrown as it is, not taken as asn1parse refusing the bytes', async () => {
    const crash = new Cert3Error('OPENSSL_FAILED', 'parse certificate', 'OpenSSL was stopped by SIGSEGV (it crashed)');
    const direct = directRun();
    const run = (step: string, command: Command) =>
      isAsn1parse(command) ? Promise.reject(crash) : direct(step, command);
    await assert.rejects(parseCertificate(run, caCertificate), (error) => error === crash);
  });

  test('a certificate or CSR asn1parse reads otherwise is OPENSSL_FAILED', async () => {
    const run = directRun((command, stdout) => (isAsn1parse(command) ? dropLastLine(stdout) : stdout));
    await assert.rejects(parseCertificate(run, caCertificate), { code: 'OPENSSL_FAILED', step: 'parse certificate' });
    await assert.rejects(parseCsr(run, NO_CIPHERS, leafCsr), { code: 'OPENSSL_FAILED', step: 'parse CSR' });
    // and the same input, read as it is, reads
    assert.ok((await parseCertificate(directRun(), caCertificate)).certificate);
  });

  test("a typed extension asn1parse doesn't confirm is raw, as sent", async () => {
    const content = tlv('30', tlv('82', ascii('a.example')));
    const der = certificate({ extensions: [extension(OID.subjectAltName, content)] });
    let length = 0;
    const run = directRun((command, stdout) => {
      if (command.args[0] === 'x509') length = stdout.length;
      // every run that holds more than the certificate: its extensions' values
      return isAsn1parse(command) && Buffer.byteLength(command.stdin?.content ?? '') !== length
        ? dropLastLine(stdout)
        : stdout;
    });
    const { certificate: parsed } = await parseCertificate(run, der);
    assert.deepEqual(parsed.extensions, [{ oid: '2.5.29.17', critical: false, der: content }]);
    assert.deepEqual((await parseCertificate(directRun(), der)).certificate.extensions, [
      { name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'a.example' }] },
    ]);
  });

  test("the CSR's signatureAlgorithm as sent is confirmed too", async () => {
    const info = tlv('30', '020100', cn('x'), SPKI, 'a000');
    const input = pem(signed(info, tlv('30', '06082a8648ce3d040302', '02810105')), 'CERTIFICATE REQUEST');
    let length = 0;
    const run = directRun((command, stdout) => {
      if (command.args[0] === 'req') length = stdout.length;
      if (!isAsn1parse(command)) return stdout;
      // the sent algorithm comes right after the request OpenSSL wrote: its line taken away
      const lines = stdout.toString('latin1').split('\n');
      return Buffer.from(
        lines.filter((line) => !line.startsWith(`${String(length).padStart(5)}:d=0`)).join('\n'),
        'latin1',
      );
    });
    await assert.rejects(parseCsr(run, NO_CIPHERS, input), { code: 'OPENSSL_FAILED' });
    assert.ok((await parseCsr(directRun(), NO_CIPHERS, input)).csr);
  });

  test("an element OpenSSL read that the reader can't walk is UNREADABLE_INPUT, not a raw error", async () => {
    const run = directRun((command, stdout) =>
      command.args[0] === 'x509' ? Buffer.from('30033001ff', 'hex') : stdout,
    );
    await assert.rejects(parseCertificate(run, caCertificate), { code: 'UNREADABLE_INPUT', step: 'parse certificate' });
  });
});

describe('OpenSSL never waits for a passphrase', () => {
  const DEK = 'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n';
  const encrypt = (block: string) => block.replace(/^(-----BEGIN [^\n]*-----\n)/, `$1${DEK}`);

  /** A CSR block really encrypted as PEM_do_header decrypts it (AES-128-CBC, key EVP_BytesToKey(MD5, passphrase, iv[0..8])) */
  const reallyEncrypted = (der: Buffer, passphrase: string): string => {
    const iv = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
    const key = createHash('md5').update(passphrase).update(iv.subarray(0, 8)).digest();
    const cipher = createCipheriv('aes-128-cbc', key, iv);
    const data = Buffer.concat([cipher.update(der), cipher.final()])
      .toString('base64')
      .replace(/.{64}/g, '$&\n');
    return `-----BEGIN CERTIFICATE REQUEST-----\n${DEK}${data.trimEnd()}\n-----END CERTIFICATE REQUEST-----\n`;
  };

  test('an encrypted CSR block is refused without running OpenSSL, even where its passphrase follows it', async () => {
    // piped to openssl req with no terminal, the rest of the input is read as the passphrase, and this one reads: a
    // deliberate exception to "fail only where OpenSSL fails", since what OpenSSL does then depends on the terminal
    const input = `${reallyEncrypted(pemBody(leafCsr), 'rest-of-input')}rest-of-input\n`;
    const commands: Command[] = [];
    const run = (_step: string, command: Command): Promise<RunResult> => {
      commands.push(command);
      return Promise.reject(new Error('OpenSSL must not run'));
    };
    // the binary's cipher list, given here: AES-128-CBC, with an IV of 16 bytes
    const ciphers = () => Promise.resolve(new Map([['aes-128-cbc', 16]]));
    await assert.rejects(parseCsr(run, ciphers, input), { code: 'UNREADABLE_INPUT', step: 'parse CSR' });
    assert.deepEqual(commands, []);
  });

  test('a command with no standard input gets none: a prompt reading it ends at once', async () => {
    const result = await quickly(() =>
      openssl
        .run('parse CSR', {
          args: ['req', '-in', 'csr.pem', '-outform', 'DER'],
          files: { 'csr.pem': { content: Buffer.from(encrypt(leafCsr)), secret: 'CSR' } },
        })
        .then(
          () => 'read',
          (caught: unknown) => (caught instanceof Cert3Error ? caught.code : caught),
        ),
    );
    assert.equal(result, 'OPENSSL_FAILED');
  });

  test('an encrypted block x509 meets is not read, and the next certificate is, as with an empty passphrase', async () => {
    const encryptedKey = encrypt(caKey);
    const input = encryptedKey + caCertificate;
    const reads = await opensslRun(input, ['x509', '-passin', 'pass:', '-noout']);
    assert.equal(reads.code, 0);
    assert.deepEqual((await quickly(() => openssl.certificate.parse(input))).certificate.subject, [
      [{ type: 'commonName', value: 'Reader Test CA', encoding: 'utf8' }],
    ]);
    // an encrypted certificate alone is refused
    await assert.rejects(
      quickly(() => openssl.certificate.parse(encrypt(caCertificate))),
      { code: 'UNREADABLE_INPUT', step: 'parse certificate' },
    );
  });

  test('an encrypted CSR block is refused before OpenSSL runs, with the text of OpenSSL refusing it', async () => {
    const input = encrypt(leafCsr);
    const error = await quickly(() =>
      openssl.csr.parse(input).then(
        () => undefined,
        (caught: unknown) => caught,
      ),
    );
    assert.ok(error instanceof Cert3Error);
    assert.equal(error.code, 'UNREADABLE_INPUT');
    // the text a CSR OpenSSL refuses gets
    await assert.rejects(openssl.csr.parse('x'), { code: 'UNREADABLE_INPUT', message: error.message });
    // and the run itself, were it asked, ends at once: standard input ends, and there is no terminal or console
    const run = await quickly(() =>
      openssl
        .run('parse CSR', { args: ['req', '-outform', 'DER'], stdin: { content: Buffer.from(input), secret: 'CSR' } })
        .then(
          () => 'read',
          (caught: unknown) => (caught instanceof Cert3Error ? caught.code : caught),
        ),
    );
    assert.equal(run, 'OPENSSL_FAILED');
  });
});

describe('the cross-reader round (node-pki-signer2 probes)', () => {
  test('an RSA key whose modulus is zero or empty has no size: other', async () => {
    for (const modulus of ['020100', '0200']) {
      const key = tlv('30', modulus, '0203010001');
      const spki = tlv('30', tlv('30', '06092a864886f70d010101', '0500'), tlv('03', '00', key));
      const parsed = await readOk(certificate({ spki }));
      assert.deepEqual(parsed.publicKey, { algorithm: 'other', oid: '1.2.840.113549.1.1.1', der: spki });
    }
  });

  test('an element of universal tag 0 with content is read where OpenSSL reads any element', async () => {
    for (const value of ['000161', '2003040161']) {
      const signature = tlv('30', '06082a8648ce3d040302', value);
      const parsed = await readOk(certificate({ signature }));
      assert.deepEqual(parsed.signatureAlgorithm, signatureAlgorithmFrom('1.2.840.10045.4.3.2', value));
      // the key's parameters
      const spki = tlv('30', tlv('30', '06072a8648ce3d0201', value), SPKI.slice(SPKI.indexOf('034200')));
      assert.equal((await readOk(certificate({ spki }))).publicKey.algorithm, 'other');
      // a CSR attribute's value, and the CSR's own signature algorithm
      const input = csr([attribute('0603550461', value)]);
      assert.ok(await opensslReads(input, 'req'));
      assert.deepEqual((await openssl.csr.parse(input)).csr.attributes.other, [{ oid: '2.5.4.97', values: [value] }]);
      const sent = pem(signed(tlv('30', '020100', cn('x'), SPKI, 'a000'), signature), 'CERTIFICATE REQUEST');
      assert.deepEqual(
        (await openssl.csr.parse(sent)).csr.signatureAlgorithm,
        signatureAlgorithmFrom('1.2.840.10045.4.3.2', value),
      );
    }
    // inside an extension, only the smallest part is raw: an otherName's value, a name
    assert.deepEqual(
      await ofExtension(tlv('30', tlv('a0', '06032a0307', tlv('a0', '000161')), '000161', tlv('82', '6161'))),
      {
        name: 'subjectAltName',
        critical: false,
        names: [
          { type: 'otherName', oid: '1.2.3.7', value: { der: '000161' } },
          { type: 'raw', der: '000161' },
          { type: 'dns', value: 'aa' },
        ],
      },
    );
  });

  test('end-of-contents octets as an item of a definite-length SAN are the smallest raw part', async () => {
    assert.deepEqual(await ofExtension('30050000820161'), {
      name: 'subjectAltName',
      critical: false,
      names: [
        { type: 'raw', der: '0000' },
        { type: 'dns', value: 'a' },
      ],
    });
    // and inside a name, the name is raw
    assert.deepEqual(await ofExtension(tlv('30', tlv('a4', tlv('30', '0000')), '820161')), {
      name: 'subjectAltName',
      critical: false,
      names: [
        { type: 'raw', der: 'a40430020000' },
        { type: 'dns', value: 'a' },
      ],
    });
  });

  test("an OBJECT IDENTIFIER too long for asn1parse's text: in the signature algorithm, an extension's id, a usage", async () => {
    const content = '2a' + '81'.repeat(2000) + '01';
    const long = tlv('06', content);
    const parsed = await readOk(certificate({ signature: tlv('30', long) }));
    assert.equal(parsed.signatureAlgorithm.scheme, 'other');
    const [extensionWithId] = (await readOk(certificate({ extensions: [tlv('30', long, tlv('04', '0500'))] })))
      .extensions;
    assert.ok(extensionWithId !== undefined && 'oid' in extensionWithId && extensionWithId.der === '0500');
    const usage = await ofExtension(tlv('30', long), false, '0603551d25');
    assert.ok('name' in usage && usage.name === 'extendedKeyUsage');
  });

  test("a CSR's PEM block found by OpenSSL's line rules: a BEGIN that doesn't start its line starts nothing", async () => {
    const info = tlv('30', '020100', cn('x'), SPKI, 'a000');
    const real = pem(signed(info, ECDSA_SHA256), 'CERTIFICATE REQUEST');
    const fake = pem(signed(info, tlv('30', '06082a8648ce3d040302', '02810105')), 'CERTIFICATE REQUEST');
    const indented = (lines: (index: number, last: number) => boolean) => {
      const all = fake.trimEnd().split('\n');
      return `${all.map((line, index) => (lines(index, all.length - 1) ? ` ${line}` : line)).join('\n')}\n${real}`;
    };
    for (const input of [
      ` ${fake}${real}`,
      `x${fake}${real}`,
      indented((index, last) => index === 0 || index === last),
    ]) {
      assert.ok(await opensslReads(input, 'req'));
      assert.deepEqual((await openssl.csr.parse(input)).csr.signatureAlgorithm, { scheme: 'ecdsa', hash: 'sha256' });
    }
    // the first block OpenSSL takes is the one read, as sent: with its END line indented, the data ends there, and the
    // block runs to the next END line; indented base64 lines are data
    for (const input of [
      fake + real,
      indented((index, last) => index === last),
      indented((index, last) => index > 0 && index < last),
    ]) {
      assert.ok(await opensslReads(input, 'req'));
      assert.deepEqual(
        (await openssl.csr.parse(input)).csr.signatureAlgorithm,
        signatureAlgorithmFrom('1.2.840.10045.4.3.2', '02810105'),
      );
    }
  });

  test('an extension request OpenSSL on this version reads, or reads no extension from', async () => {
    // an extnValue with a long-form zero length, last in its extension: OpenSSL before 3.5.9 can't read it
    const input = csr([attribute(OID.extensionRequest, tlv('30', tlv('30', '06032a0304', '048100')))]);
    const { code, stdout: text } = await opensslRun(input, ['req', '-noout', '-text']);
    assert.equal(code, 0);
    const { csr: parsed } = await openssl.csr.parse(input);
    if (text.includes('Requested Extensions')) {
      assert.deepEqual(parsed.requestedExtensions, [{ oid: '1.2.3.4', critical: false, der: '' }]);
    } else {
      assert.deepEqual(parsed.requestedExtensions, []);
      assert.equal(parsed.attributes.other.length, 1);
    }
  });

  test('a time whose header DER would write otherwise is kept as sent', async () => {
    const time = ascii('260101000000Z');
    for (const notBefore of [`17810d${time}`, `1782000d${time}`, `1f170d${time}`]) {
      const parsed = await readOk(certificate({ notBefore }));
      assert.equal(parsed.validity.notBefore, '2026-01-01T00:00:00Z');
      assert.equal(parsed.validity.notBeforeDer, notBefore);
    }
    assert.equal((await readOk(certificate({ notBefore: `170d${time}` }))).validity.notBeforeDer, undefined);
  });

  test('a BIT STRING longer than any typed form is never expanded', async () => {
    const { bitsOf } = await import('./reader.ts');
    const { readNode } = await import('./tree.ts');
    const bits = (hex: string) => bitsOf(readNode(Buffer.from(hex, 'hex'), 0)!);
    assert.deepEqual(bits('0303008001'), [0, 15]);
    assert.equal(bits('030400800000'), undefined);
  });
});

describe('the fixtures, counted', () => {
  test('every certificate and CSR in the fixtures reads', async () => {
    const { count, inputs } = await import('../test/corpus-count.ts');
    const folder = join(import.meta.dirname, '..', 'test', 'fixtures');
    const certificates = await count(openssl, 'cert', await inputs(join(folder, 'certificates')));
    const requests = await count(openssl, 'csr', await inputs(join(folder, 'csrs')));
    // every one read, and nothing in them raw: all typed
    assert.deepEqual(certificates, { inputs: 3, parsed: 3, refused: {}, raw: {} });
    assert.deepEqual(requests, { inputs: 5, parsed: 5, refused: {}, raw: {} });
  });
});
