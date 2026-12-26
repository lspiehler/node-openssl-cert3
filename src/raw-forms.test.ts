// The four raw forms node-pki-schema 0.2 takes, so that a parse result signs back: written byte for byte where
// OpenSSL's config can, refused with a fix where it can't
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import {
  OTHER_NAME_OIDS,
  csrOptionsFrom,
  signOptionsFrom,
  type CrlExtension,
  type Extension,
  type GeneralName,
  type ParsedCertificate,
  type ParsedCsr,
  type SignOptions,
  type Subject,
} from 'node-pki-schema';
import { certificate as builtCertificate, cn as builtCn, extension, pem, PRIVATE_KEY } from '../test/build.ts';
import { child, oid, parse, pemBody, type Node } from '../test/der.ts';
import { Cert3Error, isRefusal } from './errors.ts';
import { compareVersions, createOpenSSL, type OpenSSL } from './openssl.ts';

let scratch: string;
let openssl: OpenSSL;
let caKey: string;
let caCertificate: string;
let caKeyIdentifier: string;
let leafKey: string;
let csr: string;

const VALIDITY = { notBefore: '2026-12-24T15:00:00Z', notAfter: '2027-12-24T15:00:00Z' };
const cn = (value: string): Subject => [[{ type: 'commonName', value }]];
const CA: Extension = { name: 'basicConstraints', ca: true };

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-raw-test-'));
  openssl = await createOpenSSL({ tmpdir: scratch });
  caKey = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  leafKey = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  caCertificate = (
    await openssl.certificate.selfSign({
      key: { pem: caKey },
      subject: cn('Raw Test CA'),
      validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' },
      extensions: [CA, { name: 'subjectKeyIdentifier' }],
    })
  ).certificate;
  caKeyIdentifier = extensionsOf(caCertificate)
    .find((extension) => extension.oid === '2.5.29.14')!
    .value.subarray(2)
    .toString('hex');
  ({ csr } = await openssl.csr.create({ key: { pem: leafKey }, subject: cn('from the CSR') }));
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

interface Issued {
  oid: string;
  critical: boolean;
  value: Buffer;
}

function readExtensions(list: Node | undefined): Issued[] {
  return (list === undefined ? [] : list.children).map((extension) => ({
    oid: oid(child(extension, 0)),
    critical: extension.children.length === 3 && child(extension, 1).content[0] === 0xff,
    value: child(extension, extension.children.length - 1).content,
  }));
}

function extensionsOf(certificate: string): Issued[] {
  const tbs = child(parse(pemBody(certificate)), 0);
  const list = tbs.children.find((node) => node.tag === 0xa3);
  return readExtensions(list === undefined ? undefined : child(list, 0));
}

function options(changes: Partial<SignOptions>): SignOptions {
  return {
    csr,
    ca: { certificate: caCertificate, key: { pem: caKey } },
    subject: cn('host01.example.com'),
    validity: VALIDITY,
    ...changes,
  };
}

async function sign(changes: Partial<SignOptions>): Promise<Issued[]> {
  const { certificate } = await openssl.certificate.sign(options(changes));
  assert.ok(new X509Certificate(certificate).verify(new X509Certificate(caCertificate).publicKey));
  return extensionsOf(certificate);
}

async function refused(promise: Promise<unknown>, message: string): Promise<void> {
  const error = await promise.then(
    () => assert.fail('expected a refusal'),
    (caught: unknown) => caught,
  );
  assert.ok(error instanceof Cert3Error, String(error));
  assert.equal(error.code, 'INVALID_OPTION');
  assert.equal(error.message, message);
}

const tlv = (tag: string, ...parts: string[]) => {
  const body = parts.join('');
  const length = body.length / 2;
  const size = length < 128 ? '' : length < 256 ? '81' : '82';
  return `${tag}${size}${length.toString(16).padStart(length < 256 ? 2 : 4, '0')}${body}`;
};
const ascii = (text: string) => Buffer.from(text).toString('hex');
const hex = (issued: Issued | undefined) => issued?.value.toString('hex');

describe('raw forms: a named extension given as { oid, critical, der }', () => {
  test('is issued byte for byte, critical as given, in the place of its name', async () => {
    const san = tlv('30', tlv('82', ascii('a.example.com')), tlv('87', '0a000001'));
    const usage = '030205a0';
    const issued = await sign({
      extensions: [
        { oid: '2.5.29.17', critical: true, der: san },
        { name: 'extendedKeyUsage', usages: ['serverAuth'] },
        { oid: '2.5.29.15', critical: false, der: usage },
      ],
      ordering: 'recommended',
    });
    // keyUsage comes before extendedKeyUsage and subjectAltName in the recommended order, under its identifier too
    const expected = ['2.5.29.15', '2.5.29.37', '2.5.29.17'];
    assert.deepEqual(
      issued.filter(({ oid: id }) => expected.includes(id)).map(({ oid: id }) => id),
      expected,
    );
    const find = (id: string) => issued.find((extension) => extension.oid === id);
    assert.equal(hex(find('2.5.29.17')), san);
    assert.equal(find('2.5.29.17')?.critical, true);
    assert.equal(hex(find('2.5.29.15')), usage);
    assert.equal(find('2.5.29.15')?.critical, false);
  });

  test('every named extension, CA constraints included, issued as given', async () => {
    const given: Extension[] = [
      { oid: '2.5.29.19', critical: true, der: '30060101ff020100' },
      { oid: '2.5.29.30', critical: true, der: tlv('30', tlv('a0', tlv('30', tlv('82', ascii('example.com'))))) },
      { oid: '2.5.29.36', critical: true, der: '3003800100' },
      { oid: '2.5.29.54', critical: true, der: '020100' },
      { oid: '2.5.29.32', critical: false, der: tlv('30', tlv('30', '0603551d20')) },
      { oid: '1.3.6.1.5.5.7.1.24', critical: false, der: '3003020105' },
    ];
    const issued = await sign({ extensions: given, ordering: 'asGiven' });
    for (const extension of given) {
      if (!('der' in extension)) continue;
      const found = issued.find(({ oid: id }) => id === extension.oid);
      assert.equal(hex(found), extension.der, extension.oid);
      assert.equal(found?.critical, extension.critical, extension.oid);
    }
  });

  test('a subject or authority key identifier as der is the one issued: OpenSSL computes none beside it', async () => {
    const subject = tlv('04', '0102030405');
    const authority = tlv('30', tlv('80', '0a0b0c'));
    const issued = await sign({
      extensions: [
        { oid: '2.5.29.14', critical: false, der: subject },
        { oid: '2.5.29.35', critical: false, der: authority },
      ],
    });
    assert.deepEqual(
      issued.map((extension) => [extension.oid, hex(extension)]),
      [
        ['2.5.29.14', subject],
        ['2.5.29.35', authority],
      ],
    );
    // given alone, the other is still computed or left out as before
    const alone = await sign({ extensions: [{ oid: '2.5.29.14', critical: false, der: subject }] });
    assert.deepEqual(
      alone.map((extension) => extension.oid),
      ['2.5.29.14'],
    );
  });

  test('a key identifier of 2 bytes or less is refused in a certificate, which OpenSSL would leave out', async () => {
    await refused(
      openssl.certificate.sign(options({ extensions: [{ oid: '2.5.29.14', critical: false, der: '0400' }] })),
      "sign certificate: extensions[0].der is subjectKeyIdentifier in 2 bytes, which OpenSSL leaves out of a certificate (2 bytes or less reads as 'none'); give a keyIdentifier, or leave the extension out",
    );
    await refused(
      openssl.certificate.selfSign({
        key: { pem: leafKey },
        subject: cn('self'),
        validity: VALIDITY,
        extensions: [{ oid: '2.5.29.35', critical: false, der: '3000' }],
      }),
      "self-sign certificate: extensions[0].der is authorityKeyIdentifier in 2 bytes, which OpenSSL leaves out of a certificate (2 bytes or less reads as 'none'); give a keyIdentifier, or leave the extension out",
    );
    // a CSR keeps it
    const { csr: request } = await openssl.csr.create({
      key: { pem: leafKey },
      subject: cn('csr'),
      extensions: [{ oid: '2.5.29.14', critical: false, der: '0400' }],
    });
    const info = child(parse(pemBody(request)), 0);
    const attribute = child(info, 3, 0);
    const requested = readExtensions(child(attribute, 1, 0));
    assert.deepEqual(
      requested.map((extension) => [extension.oid, hex(extension)]),
      [['2.5.29.14', '0400']],
    );
  });

  test('a key identifier of 3 bytes or more is issued: the first length OpenSSL keeps', async () => {
    const issued = await sign({
      extensions: [
        { oid: '2.5.29.14', critical: false, der: '0401aa' },
        { oid: '2.5.29.35', critical: false, der: '30028000' },
      ],
    });
    assert.deepEqual(
      issued.map((extension) => [extension.oid, hex(extension)]),
      [
        ['2.5.29.14', '0401aa'],
        ['2.5.29.35', '30028000'],
      ],
    );
  });

  test('an authority key identifier as der, given alone, is the only key identifier issued', async () => {
    const authority = tlv('30', tlv('80', '0a0b0c'));
    const issued = await sign({ extensions: [{ oid: '2.5.29.35', critical: false, der: authority }] });
    assert.deepEqual(
      issued.map((extension) => [extension.oid, hex(extension)]),
      [['2.5.29.35', authority]],
    );
  });

  test("self-signed: an authorityKeyIdentifier can't copy a subjectKeyIdentifier given as der that isn't an OCTET STRING", async () => {
    const selfSign = (der: string) =>
      openssl.certificate.selfSign({
        key: { pem: leafKey },
        subject: cn('self'),
        validity: VALIDITY,
        extensions: [{ oid: '2.5.29.14', critical: false, der }, { name: 'authorityKeyIdentifier' }],
      });
    // OpenSSL 3.5.5 crashes on the first and fails on the second ('unable to get issuer keyid')
    for (const der of ['30030101ff', '020101']) {
      await refused(
        selfSign(der),
        "self-sign certificate: authorityKeyIdentifier repeats the subjectKeyIdentifier in a self-signed certificate, and the subjectKeyIdentifier given as der isn't an OCTET STRING OpenSSL can copy; give authorityKeyIdentifier a keyIdentifier, or as der",
      );
    }
    // one OpenSSL decodes as an OCTET STRING is copied, a constructed one as its pieces joined
    const constructed = await selfSign('2403040161');
    assert.equal(
      extensionsOf(constructed.certificate)
        .find((extension) => extension.oid === '2.5.29.35')
        ?.value.toString('hex'),
      tlv('30', tlv('80', '61')),
    );
    const { certificate } = await selfSign('0403010203');
    assert.deepEqual(
      extensionsOf(certificate).map((extension) => [extension.oid, hex(extension)]),
      [
        ['2.5.29.14', '0403010203'],
        ['2.5.29.35', tlv('30', tlv('80', '010203'))],
      ],
    );
  });

  test("a CA certificate whose subjectKeyIdentifier isn't an OCTET STRING, which OpenSSL crashes on", async () => {
    for (const der of ['020101', '0101ff', '30030101ff']) {
      const odd = (
        await openssl.certificate.selfSign({
          key: { pem: caKey },
          subject: cn('Odd CA'),
          validity: VALIDITY,
          extensions: [CA, { oid: '2.5.29.14', critical: false, der }],
        })
      ).certificate;
      const ca = { certificate: odd, key: { pem: caKey } };
      // OpenSSL 3.5.5 dies on a signal signing with it, whatever the extensions, a raw authorityKeyIdentifier too
      for (const extensions of [
        [],
        [{ name: 'authorityKeyIdentifier', keyIdentifier: '0a0b0c' }],
        [{ oid: '2.5.29.35', critical: false, der: tlv('30', tlv('80', '0a0b0c')) }],
      ] as Extension[][]) {
        await refused(
          openssl.certificate.sign({ ...options({ extensions }), ca }),
          "sign certificate: ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, and OpenSSL crashes signing with such a CA certificate; issue the CA certificate again with a subjectKeyIdentifier that is an OCTET STRING",
        );
      }
      const crl = (extensions: CrlExtension[]) =>
        openssl.crl.create({
          ca,
          thisUpdate: '2026-12-24T18:00:00Z',
          nextUpdate: '2027-01-24T18:00:00Z',
          number: '01',
          entries: [],
          extensions,
        });
      // a CRL only crashes copying it
      await refused(
        crl([{ name: 'authorityKeyIdentifier' }]),
        "create CRL: ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, which OpenSSL can't copy into authorityKeyIdentifier; give authorityKeyIdentifier a keyIdentifier",
      );
      await crl([]);
      await crl([{ name: 'authorityKeyIdentifier', keyIdentifier: '0a0b' }]);
    }
  });

  // subjectKeyIdentifier values: what OpenSSL does copying each into authorityKeyIdentifier. 'crash' it can't decode
  // it, and before 3.5.9 dies on a signal (3.5.9, in the Windows job, refuses it), 'empty' it decodes to no bytes,
  // which OpenSSL refuses to copy without crashing, and a hex string it copies
  const wrapped = (value: string, times: number): string =>
    times === 0 ? value : wrapped(`24${(value.length / 2).toString(16).padStart(2, '0')}${value}`, times - 1);
  type Outcome = 'crash' | 'empty' | { copies: string };
  const all = (outcome: Outcome, values: string[]) => values.map((value): [string, Outcome] => [value, outcome]);
  const IDENTIFIERS: [value: string, outcome: Outcome][] = [
    // another type, at the start or as the extension's whole value
    ...all('crash', ['0101ff', '020101', '30030101ff', '0c02aabb', '8402aabb', '4402aabb']),
    // cut short: no length, 81 and no length octet, 20 octets said and 2 given, a tag cut in its high form
    ...all('crash', ['04', '0481', '04140102', '2402', '1f04']),
    // the indefinite form for a primitive one, a piece cut short, end-of-contents octets inside a definite length,
    // seven constructed levels where asn1_collect takes six, no end-of-contents octets
    ...all('crash', ['0480', '2406040201020402', '24050000040161', '2404000004', wrapped('0401aa', 7), '2480048100']),
    // a long-form zero length with nothing after it: asn1_get_length before 3.5.9 asks for one byte more
    // (in a definite constructed one, its limit is that one's end: bytes after it don't count)
    ...all('crash', ['048100', '04820000', '2403048100', '2403048100ff', '1f048100']),
    // a long-form zero inside an indefinite one is never at a limit: its end-of-contents octets follow
    ...all('empty', [
      '0400',
      '2400',
      '24800000',
      '1f0400',
      '24800481000000',
      '240724800481000000',
      '2480248004810000000000',
    ]),
    // bytes after a whole one are left out; lengths in the long form, those with zeros first too
    ['040201020500', { copies: '0102' }],
    ['048102010200', { copies: '0102' }],
    ['0489000000000000000001aa', { copies: 'aa' }],
    // the high tag number form, and pieces of any tag joined, as deep as six constructed levels
    ['1f0402aabb', { copies: 'aabb' }],
    ['1f800402aabb', { copies: 'aabb' }],
    ['240404020102', { copies: '0102' }],
    ['2480040201020000', { copies: '0102' }],
    ['2403040161', { copies: '61' }],
    ['24030101ff', { copies: 'ff' }],
    ['240504030101ff', { copies: '0101ff' }],
    [wrapped('0401aa', 6), { copies: 'aa' }],
    ['24800401aa0000ff', { copies: 'aa' }],
  ];

  // CA certificates in forms OpenSSL reads, built byte by byte (OpenSSL writes none of them)
  const BASIC = extension('0603551d13', '30030101ff', true);
  const identifier = (value: string) => extension('0603551d0e', value);
  const FORMS: [label: string, parts: { extensions?: string[]; after?: string }, outcome: Outcome][] = [
    [
      'an extnValue sent constructed, holding 0101ff',
      { extensions: [BASIC, tlv('30', '0603551d0e', tlv('24', tlv('04', '0101ff')))] },
      'crash',
    ],
    [
      'an extnValue sent constructed, holding 04020102',
      { extensions: [BASIC, tlv('30', '0603551d0e', tlv('24', tlv('04', '04020102')))] },
      { copies: '0102' },
    ],
    [
      'an extnValue in pieces 0402 and 0102',
      { extensions: [BASIC, tlv('30', '0603551d0e', tlv('24', tlv('04', '0402'), tlv('04', '0102')))] },
      { copies: '0102' },
    ],
    [
      'Extensions sent primitive, holding 0101ff',
      { after: tlv('a3', tlv('10', BASIC, identifier('0101ff'))) },
      'crash',
    ],
    [
      'Extensions sent primitive, holding 04020102',
      { after: tlv('a3', tlv('10', BASIC, identifier('04020102'))) },
      { copies: '0102' },
    ],
    // OpenSSL copies the first subjectKeyIdentifier
    [
      '0101ff, then a second subjectKeyIdentifier 04020102',
      { extensions: [BASIC, identifier('0101ff'), identifier('04020102')] },
      'crash',
    ],
    [
      '04020102, then a second subjectKeyIdentifier 0101ff',
      { extensions: [BASIC, identifier('04020102'), identifier('0101ff')] },
      { copies: '0102' },
    ],
    ...IDENTIFIERS.map(([value, outcome]): [string, { extensions: string[] }, Outcome] => [
      value,
      { extensions: [BASIC, identifier(value)] },
      outcome,
    ]),
  ];

  test("a CA certificate's subjectKeyIdentifier: refused where OpenSSL dies on a signal copying it, copied as OpenSSL copies it otherwise", async () => {
    const crl = (ca: { certificate: string; key: { pem: string } }, extensions: CrlExtension[]) =>
      openssl.crl.create({
        ca,
        thisUpdate: '2026-12-24T18:00:00Z',
        nextUpdate: '2027-01-24T18:00:00Z',
        number: '01',
        entries: [],
        extensions,
      });
    const sign = (ca: { certificate: string; key: { pem: string } }) =>
      openssl.certificate.sign({ ...options({ extensions: [{ name: 'authorityKeyIdentifier' }] }), ca });
    const fixed = compareVersions(openssl.version, '3.5.9') >= 0;
    for (const [label, parts, outcome] of FORMS) {
      const ca = {
        certificate: pem(builtCertificate({ subject: builtCn('Cut CA'), ...parts }), 'CERTIFICATE'),
        key: { pem: PRIVATE_KEY },
      };
      // what OpenSSL itself does given the CA certificate, copying its identifier as cert3 asks it to
      const direct = await openssl
        .run('sign directly', {
          args: [
            ...['req', '-x509', '-in', '-', '-CA', 'ca.pem', '-CAkey', 'key.pem', '-days', '1'],
            ...['-addext', 'authorityKeyIdentifier=keyid:always'],
          ],
          files: { 'ca.pem': { content: ca.certificate }, 'key.pem': { content: PRIVATE_KEY, secret: 'key' } },
          stdin: { content: csr },
        })
        .then(
          () => 'signs',
          (error: unknown) => (isRefusal(error) ? 'refuses' : 'crashes'),
        );
      const expected =
        outcome === 'crash' ? (fixed ? 'refuses' : 'crashes') : outcome === 'empty' ? 'refuses' : 'signs';
      assert.equal(direct, expected, label);
      if (outcome === 'crash') {
        await refused(
          sign(ca),
          "sign certificate: ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, and OpenSSL crashes signing with such a CA certificate; issue the CA certificate again with a subjectKeyIdentifier that is an OCTET STRING",
        );
        await refused(
          crl(ca, [{ name: 'authorityKeyIdentifier' }]),
          "create CRL: ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, which OpenSSL can't copy into authorityKeyIdentifier; give authorityKeyIdentifier a keyIdentifier",
        );
      } else if (outcome === 'empty') {
        // OpenSSL refusing it, named by explain
        await assert.rejects(
          sign(ca),
          (error) =>
            error instanceof Cert3Error && isRefusal(error.cause) && error.message.includes('no subjectKeyIdentifier'),
          label,
        );
      } else {
        const { certificate } = await sign(ca);
        const authority = extensionsOf(certificate).find((issued) => issued.oid === '2.5.29.35');
        assert.equal(authority?.value.toString('hex'), tlv('30', tlv('80', outcome.copies)), label);
        await crl(ca, [{ name: 'authorityKeyIdentifier' }]);
      }
      // without authorityKeyIdentifier the identifier isn't copied: OpenSSL makes the CRL without crashing
      assert.match((await crl(ca, [])).crl, /^-----BEGIN X509 CRL-----/, label);
    }
  });

  // CA certificates whose PEM block OpenSSL reads its own way (load_cert through OSSL_STORE: a file BIO, so pieces as
  // fgets reads them, then pem2der, which ignores a header of up to 10 bytes), each with what is put after BEGIN and
  // whether OpenSSL reads the certificate. 'unread' ones OpenSSL refuses to load, and cert3 refuses before it runs
  const PEM_FORMS: [after: string, read: boolean][] = [
    ['', true],
    // headers of up to 10 bytes, their line feeds counted, are ignored, as are a NUL and what follows it on a line
    ['A: b\n\n', true],
    ['A: b\nB: c\n\n', true],
    ['Xy: 01234\n\n', true],
    ['A\0: b\n\n', true],
    ['A: b\r\n\r\n', true],
    ['A: b\n \n', true],
    // 11 bytes are taken as an encryption header; a line starting with a NUL ends the input; base64 OpenSSL refuses
    ['Xy: 012345\n\n', false],
    ['A: bc\nB: d\n\n', false],
    ['\0\n', false],
    ['\0x\n', false],
    ['\0A: b\n\n', false],
    ['!', false],
  ];

  // one text for certificate.sign and crl.create, whatever keeps the certificate from being read
  const unreadable =
    "ca.certificate isn't a certificate OpenSSL reads without a passphrase: its PEM block has a header, its base64 or its DER can't be read, or an extension's value holds a zero length in the long form (such as 048100), which OpenSSL 3.5.0 to 3.5.8 can't read; give the CA certificate as OpenSSL writes it, its base64 lines alone between the BEGIN and END lines, or issue it again without such a length";

  test("a CA certificate whose DER can't be read is refused, as OpenSSL refuses to load it", async () => {
    const fixed = compareVersions(openssl.version, '3.5.9') >= 0;
    const cut = (extensions: string[]) => builtCertificate({ subject: builtCn('Cut CA'), extensions });
    const cases: [der: Buffer, cutZero: boolean][] = [
      // no certificate at all, and an extension whose value isn't an OCTET STRING
      [Buffer.from('000000', 'hex'), false],
      [cut([BASIC, tlv('30', '0603551d0e', '0101ff')]), false],
      // an extnValue with a long-form zero length ending a piece or ending the extension, which OpenSSL 3.5.0 to 3.5.8
      // refuse to load and 3.5.9 signs with: sent primitive or constructed, in another extension, and after a piece
      // that holds a whole OCTET STRING, in an Extensions list sent constructed and one sent primitive
      [cut([tlv('30', '0603551d13', '048100'), identifier('04030401aa')]), true],
      [cut([tlv('30', '0603551d13', '248100'), identifier('04030401aa')]), true],
      [cut([tlv('30', '0603551d13', '2403048100'), identifier('04030401aa')]), true],
      [cut([BASIC, tlv('30', '0603551d0e', '240804030401aa048100')]), true],
      [
        builtCertificate({
          subject: builtCn('Cut CA'),
          after: tlv('a3', tlv('10', tlv('30', '0603551d13', '2403048100'), identifier('04030401aa'))),
        }),
        true,
      ],
      [
        builtCertificate({
          subject: builtCn('Cut CA'),
          after: tlv('a3', tlv('10', BASIC, tlv('30', '0603551d0e', '240804030401aa048100'))),
        }),
        true,
      ],
    ];
    for (const [der, cutZero] of cases) {
      const ca = { certificate: pem(der, 'CERTIFICATE'), key: { pem: PRIVATE_KEY } };
      const direct = await openssl
        .run('sign directly', {
          args: ['req', '-x509', '-in', '-', '-CA', 'ca.pem', '-CAkey', 'key.pem', '-days', '1'],
          files: { 'ca.pem': { content: ca.certificate }, 'key.pem': { content: PRIVATE_KEY, secret: 'key' } },
          stdin: { content: csr },
        })
        .then(
          () => 'signs',
          (error: unknown) => (isRefusal(error) ? 'refuses' : 'crashes'),
        );
      // an OpenSSL-only signing refusal (ADR 0007 decisions 7 and 8): OpenSSL 3.5.9 signs with the cut zero, and cert3
      // refuses it on every version, as 3.5.0 to 3.5.8 refuse to load it
      assert.equal(direct, cutZero && fixed ? 'signs' : 'refuses', der.toString('hex'));
      await refused(openssl.certificate.sign({ ...options({}), ca }), `sign certificate: ${unreadable}`);
      // whether the CRL copies the key identifier or not
      for (const extensions of [[{ name: 'authorityKeyIdentifier' }], []] as CrlExtension[][]) {
        await refused(
          openssl.crl.create({
            ca,
            thisUpdate: '2026-12-24T18:00:00Z',
            nextUpdate: '2027-01-24T18:00:00Z',
            number: '01',
            entries: [],
            extensions,
          }),
          `create CRL: ${unreadable}`,
        );
      }
    }
  });

  test("the CA certificate is read as OpenSSL reads its file, and one that can't be read so is refused", async () => {
    const fixed = compareVersions(openssl.version, '3.5.9') >= 0;
    for (const [value, copies] of [
      ['0101ff', false],
      ['04020102', true],
    ] as const) {
      const built = pem(
        builtCertificate({ subject: builtCn('Cut CA'), extensions: [BASIC, identifier(value)] }),
        'CERTIFICATE',
      );
      for (const [after, read] of PEM_FORMS) {
        const certificate = built.replace('-----\n', `-----\n${after}`);
        const label = `${value} ${JSON.stringify(after)}`;
        const ca = { certificate, key: { pem: PRIVATE_KEY } };
        const direct = await openssl
          .run('sign directly', {
            args: [
              ...['req', '-x509', '-in', '-', '-CA', 'ca.pem', '-CAkey', 'key.pem', '-days', '1'],
              ...['-addext', 'authorityKeyIdentifier=keyid:always'],
            ],
            files: { 'ca.pem': { content: certificate }, 'key.pem': { content: PRIVATE_KEY, secret: 'key' } },
            stdin: { content: csr },
          })
          .then(
            () => 'signs',
            (error: unknown) => (isRefusal(error) ? 'refuses' : 'crashes'),
          );
        assert.equal(direct, !read ? 'refuses' : copies ? 'signs' : fixed ? 'refuses' : 'crashes', label);
        const sign = openssl.certificate.sign({ ...options({ extensions: [{ name: 'authorityKeyIdentifier' }] }), ca });
        const crl = openssl.crl.create({
          ca,
          thisUpdate: '2026-12-24T18:00:00Z',
          nextUpdate: '2027-01-24T18:00:00Z',
          number: '01',
          entries: [],
          extensions: [{ name: 'authorityKeyIdentifier' }],
        });
        if (!read) {
          await refused(sign, `sign certificate: ${unreadable}`);
          await refused(crl, `create CRL: ${unreadable}`);
        } else if (copies) {
          await sign;
          await crl;
        } else {
          await refused(
            sign,
            "sign certificate: ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, and OpenSSL crashes signing with such a CA certificate; issue the CA certificate again with a subjectKeyIdentifier that is an OCTET STRING",
          );
          await refused(
            crl,
            "create CRL: ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, which OpenSSL can't copy into authorityKeyIdentifier; give authorityKeyIdentifier a keyIdentifier",
          );
        }
      }
    }
  });

  test('an authority key identifier as der before the subject one is refused with asGiven, as by name', async () => {
    await refused(
      openssl.certificate.sign(
        options({
          extensions: [
            { oid: '2.5.29.35', critical: false, der: tlv('30', tlv('80', '0a0b0c')) },
            { name: 'subjectKeyIdentifier' },
          ],
          ordering: 'asGiven',
        }),
      ),
      'sign certificate: extensions[0] is authorityKeyIdentifier, which OpenSSL always issues after subjectKeyIdentifier; list it after subjectKeyIdentifier',
    );
  });
});

describe('raw forms: an otherName value given as { der }', () => {
  // RFC 4108 hardwareModuleName: SEQUENCE { hwType OBJECT IDENTIFIER, hwSerialNum OCTET STRING }
  const hardwareModule = tlv('30', '06082b06010401827f01', tlv('04', '00112233445566778899'));
  const values = [
    hardwareModule,
    // a SET whose elements aren't in DER order keeps its order
    tlv('31', '020105', '020101'),
    tlv('a3', tlv('0c', ascii('tagged')), tlv('9f2a', 'ff')),
    tlv('7f2a', '0500'),
    tlv('30'),
    tlv('13', ascii('printable')),
    tlv('17', ascii('491231235959+0100')),
    tlv('1e', 'd800'),
    tlv('03', '0780'),
    tlv('01', '01'),
  ];

  test('is issued byte for byte, in a certificate, a CSR and a CRL', async () => {
    const names: GeneralName[] = values.map((der) => ({
      type: 'otherName',
      oid: OTHER_NAME_OIDS.hardwareModuleName,
      value: { der },
    }));
    const expected = values.map((der) => tlv('a0', '06082b06010505070804', tlv('a0', der)));
    const issued = await sign({ extensions: [{ name: 'subjectAltName', names }] });
    assert.equal(hex(issued[0]), tlv('30', ...expected));

    const { csr: request } = await openssl.csr.create({
      key: { pem: leafKey },
      subject: cn('csr'),
      extensions: [{ name: 'subjectAltName', names }],
    });
    const requested = readExtensions(child(parse(pemBody(request)), 0, 3, 0, 1, 0));
    assert.equal(hex(requested[0]), tlv('30', ...expected));

    const { crl } = await openssl.crl.create({
      ca: { certificate: caCertificate, key: { pem: caKey } },
      thisUpdate: '2026-12-24T18:00:00Z',
      nextUpdate: '2027-01-24T18:00:00Z',
      number: '01',
      entries: [],
      extensions: [{ name: 'issuingDistributionPoint', fullName: names.slice(0, 2) }],
    });
    const tbs = child(parse(pemBody(crl)), 0);
    const list = tbs.children.find((node) => node.tag === 0xa0);
    const idp = readExtensions(child(list!, 0)).find((extension) => extension.oid === '2.5.29.28');
    assert.equal(hex(idp), tlv('30', tlv('a0', tlv('a0', ...expected.slice(0, 2)))));
  });

  test('is issued byte for byte in every other place a general name goes', async () => {
    const [first, second] = values.map((der): GeneralName => ({ type: 'otherName', oid: '1.2.3.4', value: { der } }));
    const [one, two] = values.map((der) => tlv('a0', '06032a0304', tlv('a0', der)));
    const issued = await sign({
      extensions: [
        { name: 'authorityInfoAccess', access: [{ method: 'ocsp', location: first! }] },
        { name: 'crlDistributionPoints', points: [{ fullName: [first!], crlIssuer: [second!] }] },
      ],
      ordering: 'asGiven',
    });
    const find = (id: string) => hex(issued.find((extension) => extension.oid === id));
    assert.equal(find('1.3.6.1.5.5.7.1.1'), tlv('30', tlv('30', '06082b06010505073001', one!)));
    assert.equal(find('2.5.29.31'), tlv('30', tlv('30', tlv('a0', tlv('a0', one!)), tlv('a2', two!))));

    const { csr: request } = await openssl.csr.create({
      key: { pem: leafKey },
      subject: cn('csr'),
      extensions: [{ name: 'authorityInfoAccess', access: [{ method: 'caIssuers', location: second! }] }],
    });
    const requested = readExtensions(child(parse(pemBody(request)), 0, 3, 0, 1, 0));
    assert.equal(hex(requested[0]), tlv('30', tlv('30', '06082b06010505073002', two!)));

    const { crl } = await openssl.crl.create({
      ca: { certificate: caCertificate, key: { pem: caKey } },
      thisUpdate: '2026-12-24T18:00:00Z',
      nextUpdate: '2027-01-24T18:00:00Z',
      number: '01',
      entries: [],
      extensions: [{ name: 'freshestCRL', points: [{ fullName: [first!, second!] }] }],
    });
    const list = child(parse(pemBody(crl)), 0).children.find((node) => node.tag === 0xa0);
    const freshest = readExtensions(child(list!, 0)).find((extension) => extension.oid === '2.5.29.46');
    assert.equal(hex(freshest), tlv('30', tlv('30', tlv('a0', tlv('a0', one!, two!)))));
  });

  test("is refused where OpenSSL's config would write other bytes", async () => {
    const cases: [string, string][] = [
      [tlv('24', '0401aa', '0401bb'), 'it has a constructed universal element other than SEQUENCE or SET'],
      [tlv('03', '0701'), 'it has a BIT STRING whose unused bits are not zero'],
      [tlv('02', '0001'), 'it has an INTEGER that is empty or has a needless leading octet'],
      [tlv('30', '0102ffff'), 'it has a BOOLEAN that is not one octet'],
      [tlv('a3', 'ff'), "a constructed element's content isn't a series of DER elements"],
    ];
    for (const [der, why] of cases) {
      await refused(
        openssl.certificate.sign(
          options({
            extensions: [{ name: 'subjectAltName', names: [{ type: 'otherName', oid: '1.2.3.4', value: { der } }] }],
          }),
        ),
        `sign certificate: extensions[0].names[0].value.der can't be written exactly by OpenSSL's config: ${why}; give the whole extension as { oid, critical, der }`,
      );
    }
  });
});

describe('raw forms refused: a general name or a name value given as der', () => {
  const rawName: GeneralName = { type: 'raw', der: tlv('82', ascii('a.example.com')) };
  const typedFix = "is a general name given as der, which OpenSSL's config can't write; give it in its typed form";
  const nameFix = `${typedFix}, or give the whole extension as { oid, critical, der }`;
  const crl = (extensions: CrlExtension[]) =>
    openssl.crl.create({
      ca: { certificate: caCertificate, key: { pem: caKey } },
      thisUpdate: '2026-12-24T18:00:00Z',
      nextUpdate: '2027-01-24T18:00:00Z',
      number: '01',
      entries: [],
      extensions,
    });
  // [3] x400Address and [5] ediPartyName, which have no typed form
  const x400 = { type: 'raw', der: tlv('a3', tlv('30', tlv('06', '2a03'))) } as const;
  const ediParty = { type: 'raw', der: tlv('a5', tlv('a1', tlv('0c', ascii('party')))) } as const;

  test('a general name, wherever it is', async () => {
    const at = (extensions: Extension[], path: string) =>
      refused(openssl.certificate.sign(options({ extensions })), `sign certificate: ${path} ${nameFix}`);
    await at(
      [{ name: 'subjectAltName', names: [{ type: 'dns', value: 'b.example.com' }, rawName] }],
      'extensions[0].names[1]',
    );
    await at(
      [{ name: 'authorityInfoAccess', access: [{ method: 'ocsp', location: rawName }] }],
      'extensions[0].access[0].location',
    );
    await at(
      [{ name: 'crlDistributionPoints', points: [{ fullName: [rawName] }] }],
      'extensions[0].points[0].fullName[0]',
    );
    await at(
      [
        {
          name: 'crlDistributionPoints',
          points: [{ fullName: [{ type: 'dns', value: 'a.example' }], crlIssuer: [rawName] }],
        },
      ],
      'extensions[0].points[0].crlIssuer[0]',
    );
    await refused(
      openssl.certificate.sign(options({ extensions: [{ name: 'subjectAltName', names: [x400] }] })),
      "sign certificate: extensions[0].names[0] is an x400Address given as der, which OpenSSL's config has no form for; give the whole extension as { oid, critical, der }",
    );
  });

  test('in a CRL, only the typed form: node-pki-schema takes issuingDistributionPoint and freshestCRL only by name', async () => {
    await refused(
      crl([{ name: 'issuingDistributionPoint', fullName: [rawName] }]),
      `create CRL: extensions[0].fullName[0] ${typedFix}`,
    );
    await refused(
      crl([{ name: 'freshestCRL', points: [{ fullName: [rawName] }] }]),
      `create CRL: extensions[0].points[0].fullName[0] ${typedFix}`,
    );
    // the choice is read from the tag in either case of hex
    for (const [name, what] of [
      [x400, 'an x400Address'],
      [ediParty, 'an ediPartyName'],
      [{ type: 'raw', der: x400.der.toUpperCase() }, 'an x400Address'],
      [{ type: 'raw', der: ediParty.der.toUpperCase() }, 'an ediPartyName'],
    ] as const) {
      await refused(
        crl([{ name: 'issuingDistributionPoint', fullName: [name] }]),
        `create CRL: extensions[0].fullName[0] is ${what} given as der, which can't be issued in a CRL: OpenSSL's config has no form for it, and this CRL extension can't be given as der; leave the name out`,
      );
    }
    await refused(
      crl([
        {
          name: 'freshestCRL',
          points: [{ fullName: [{ type: 'otherName', oid: '1.2.3.4', value: { der: '02020001' } }] }],
        },
      ]),
      "create CRL: extensions[0].points[0].fullName[0].value.der can't be issued in a CRL: OpenSSL's config can't write it exactly (it has an INTEGER that is empty or has a needless leading octet), and this CRL extension can't be given as der; leave the name out",
    );
  });

  test('a name value, in a subject or a directory name', async () => {
    const der: Subject = [[{ type: 'commonName', value: 'x' }], [{ type: 'countryName', der: tlv('0c', ascii('US')) }]];
    const subjectFix =
      "is given as der, which OpenSSL can't write in a name: it makes a name's values from text; give it as { type, value }";
    await refused(openssl.certificate.sign(options({ subject: der })), `sign certificate: subject[1][0] ${subjectFix}`);
    await refused(
      openssl.certificate.selfSign({ key: { pem: leafKey }, subject: der, validity: VALIDITY }),
      `self-sign certificate: subject[1][0] ${subjectFix}`,
    );
    await refused(
      openssl.csr.create({ key: { pem: leafKey }, subject: der }),
      `create CSR: subject[1][0] ${subjectFix}`,
    );
    await refused(
      openssl.certificate.sign(
        options({ extensions: [{ name: 'subjectAltName', names: [{ type: 'dirName', value: der }] }] }),
      ),
      `sign certificate: extensions[0].names[0].value[1][0] ${subjectFix}, or give the whole extension as { oid, critical, der }`,
    );
    await refused(
      openssl.crl.create({
        ca: { certificate: caCertificate, key: { pem: caKey } },
        thisUpdate: '2026-12-24T18:00:00Z',
        nextUpdate: '2027-01-24T18:00:00Z',
        number: '01',
        entries: [],
        extensions: [{ name: 'issuingDistributionPoint', nameRelativeToCRLIssuer: der[1]! }],
      }),
      `create CRL: extensions[0].nameRelativeToCRLIssuer[0] ${subjectFix}`,
    );
    await refused(
      crl([{ name: 'issuingDistributionPoint', fullName: [{ type: 'dirName', value: der }] }]),
      `create CRL: extensions[0].fullName[0].value[1][0] ${subjectFix}`,
    );
    await refused(
      openssl.certificate.sign(
        options({
          extensions: [CA, { name: 'nameConstraints', permitted: [{ type: 'dirName', value: der }] }],
        }),
      ),
      `sign certificate: extensions[1].permitted[0].value[1][0] ${subjectFix}, or give the whole extension as { oid, critical, der }`,
    );
  });

  test('a value no name holds gets the text node-pki-schema gives both libraries, not the one about text', async () => {
    const wrongType = "starts with byte 05, which isn't a type OpenSSL reads in a name; give the value as text";
    const wrongContent =
      "starts with byte 0c, but its content isn't valid for that type; give valid content, in one piece";
    for (const [der, text] of [
      ['0500', wrongType],
      ['0c01ff', wrongContent],
    ] as const) {
      const title = [{ type: 'title', der }];
      const dirName: GeneralName = { type: 'dirName', value: [title] };
      const key = { pem: leafKey };
      await refused(
        openssl.certificate.sign(options({ subject: [title] })),
        `sign certificate: subject[0][0].der ${text}`,
      );
      await refused(openssl.csr.create({ key, subject: [title] }), `create CSR: subject[0][0].der ${text}`);
      await refused(
        openssl.certificate.sign(options({ extensions: [{ name: 'subjectAltName', names: [dirName] }] })),
        `sign certificate: extensions[0].names[0].value[0][0].der ${text}`,
      );
      await refused(
        crl([{ name: 'issuingDistributionPoint', nameRelativeToCRLIssuer: title }]),
        `create CRL: extensions[0].nameRelativeToCRLIssuer[0].der ${text}`,
      );
    }
  });
});

describe("raw forms: node-pki-schema's golden examples sign back", () => {
  // node-pki-schema src/parsed.test.ts: a computer certificate as AD CS issues it, and its CSR
  const SPKI =
    '3059301306072a8648ce3d020106082a8648ce3d0301070342000495cb447d81da080e828a848d4ab9e01a40656d779347a3a69443d8cdd53cc812d407028569110cb9f086b38b85ca495d559f57008baecc7e8548d97abc2e0efd';
  const TEMPLATE = '3014060c2b0601040182371508010203020164020104';
  const APPLICATION_POLICIES = '3018300a06082b06010505070302300a06082b06010505070301';
  const CDP_URI = 'ldap:///CN=Example%20Issuing%20CA,CN=ca01,CN=CDP,CN=Public%20Key%20Services,DC=example,DC=com';
  const AIA_URI = 'ldap:///CN=Example%20Issuing%20CA,CN=AIA,CN=Public%20Key%20Services,DC=example,DC=com';
  const SKI = '5e0f6a1b2c3d4e5f60718293a4b5c6d7e8f90a1b';
  const UPN = 'WS01$@example.com';
  const COMPUTER: ParsedCertificate = {
    subject: [[{ type: 'commonName', value: 'ws01.example.com', encoding: 'printable' }]],
    validity: { notBefore: '2026-12-24T15:00:00Z', notAfter: '2027-12-24T15:00:00Z' },
    extensions: [
      { oid: '1.3.6.1.4.1.311.21.7', critical: false, der: TEMPLATE },
      { name: 'extendedKeyUsage', critical: false, usages: ['clientAuth', 'serverAuth'] },
      { name: 'keyUsage', critical: true, usages: ['digitalSignature', 'keyEncipherment'] },
      { oid: '1.3.6.1.4.1.311.21.10', critical: false, der: APPLICATION_POLICIES },
      {
        name: 'subjectAltName',
        critical: true,
        names: [
          { type: 'otherName', oid: OTHER_NAME_OIDS.userPrincipalName, value: { utf8: UPN } },
          { type: 'dns', value: 'ws01.example.com' },
        ],
      },
      { name: 'subjectKeyIdentifier', critical: false, keyIdentifier: SKI },
      { name: 'authorityKeyIdentifier', critical: false, keyIdentifier: '0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3' },
      { name: 'crlDistributionPoints', critical: false, points: [{ fullName: [{ type: 'uri', value: CDP_URI }] }] },
      {
        name: 'authorityInfoAccess',
        critical: false,
        access: [{ method: 'caIssuers', location: { type: 'uri', value: AIA_URI } }],
      },
    ],
    ordering: 'asGiven',
    version: 3,
    serialNumber: '1a000000046b1c5e7f8a9b0c2d000000000004',
    signatureAlgorithm: { scheme: 'pkcs1', hash: 'sha256' },
    issuer: [[{ type: 'commonName', value: 'Example Issuing CA', encoding: 'printable' }]],
    publicKey: { algorithm: 'EC', curve: 'P-256', der: SPKI },
  };
  const COMPUTER_CSR: ParsedCsr = {
    subject: [[{ type: 'commonName', value: 'ws01.example.com', encoding: 'utf8' }]],
    requestedExtensions: [
      { oid: '1.3.6.1.4.1.311.20.2', critical: false, der: '1e0e004d0061006300680069006e0065' },
      { name: 'subjectAltName', critical: false, names: [{ type: 'dns', value: 'ws01.example.com' }] },
      { name: 'keyUsage', critical: true, usages: ['digitalSignature', 'keyEncipherment'] },
    ],
    requestedExtensionsFrom: 'pkcs9',
    attributes: { other: [] },
    ordering: 'asGiven',
    version: 1,
    publicKey: { algorithm: 'EC', curve: 'P-256', der: SPKI },
    signatureAlgorithm: { scheme: 'ecdsa', hash: 'sha256' },
  };

  test('the AD CS computer certificate', async () => {
    const { certificate } = await openssl.certificate.sign(options(signOptionsFrom(COMPUTER)));
    const tbs = child(parse(pemBody(certificate)), 0);
    // the subject in a PrintableString, as given
    assert.equal(
      child(tbs, 5).bytes.toString('hex'),
      tlv('30', tlv('31', tlv('30', '0603550403', tlv('13', ascii('ws01.example.com'))))),
    );
    const upn = tlv('a0', '060a2b060104018237140203', tlv('a0', tlv('0c', ascii(UPN))));
    const uri = (value: string) => tlv('86', ascii(value));
    assert.deepEqual(
      extensionsOf(certificate).map((extension) => [extension.oid, extension.critical, hex(extension)]),
      [
        ['1.3.6.1.4.1.311.21.7', false, TEMPLATE],
        ['2.5.29.37', false, '301406082b0601050507030206082b06010505070301'],
        ['2.5.29.15', true, '030205a0'],
        ['1.3.6.1.4.1.311.21.10', false, APPLICATION_POLICIES],
        ['2.5.29.17', true, tlv('30', upn, tlv('82', ascii('ws01.example.com')))],
        ['2.5.29.14', false, tlv('04', SKI)],
        // the CA signing it decides the authority's identifier
        ['2.5.29.35', false, tlv('30', tlv('80', caKeyIdentifier))],
        ['2.5.29.31', false, tlv('30', tlv('30', tlv('a0', tlv('a0', uri(CDP_URI)))))],
        ['1.3.6.1.5.5.7.1.1', false, tlv('30', tlv('30', '06082b06010505073002', uri(AIA_URI)))],
      ],
    );
  });

  test("the computer's CSR, made again with the same content", async () => {
    const { csr: request } = await openssl.csr.create({ key: { pem: leafKey }, ...csrOptionsFrom(COMPUTER_CSR) });
    const requested = readExtensions(child(parse(pemBody(request)), 0, 3, 0, 1, 0));
    assert.deepEqual(
      requested.map((extension) => [extension.oid, extension.critical, hex(extension)]),
      [
        ['1.3.6.1.4.1.311.20.2', false, '1e0e004d0061006300680069006e0065'],
        ['2.5.29.17', false, tlv('30', tlv('82', ascii('ws01.example.com')))],
        ['2.5.29.15', true, '030205a0'],
      ],
    );
  });
});
