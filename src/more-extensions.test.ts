// The extensions of Microsoft, OCSP and Certificate Transparency, and the forms that are typed though signing refuses
// them (node-pki-schema ADR 0006), written by OpenSSL and read back
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import {
  EXTENSION_OIDS,
  signOptionsFrom,
  type Extension,
  type ParsedExtension,
  type SignedCertificateTimestamp,
  type Validity,
} from 'node-pki-schema';
import { ascii, tlv } from '../test/build.ts';
import { Cert3Error } from './errors.ts';
import { createOpenSSL, type OpenSSL } from './openssl.ts';

let scratch: string;
let openssl: OpenSSL;
let key: string;

const validity: Validity = { notBefore: '2026-12-24T15:00:00Z', notAfter: '2027-12-24T15:00:00Z' };

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-more-extensions-'));
  openssl = await createOpenSSL({ tmpdir: scratch });
  key = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

const issue = async (extensions: Extension[]) =>
  (await openssl.certificate.selfSign({ key: { pem: key }, subject: [], validity, extensions, ordering: 'asGiven' }))
    .certificate;
const read = async (certificate: string) => (await openssl.certificate.parse(certificate)).certificate;

/** The extension as { oid, critical, der } issued and read, whatever the reader makes of it */
async function readDer(oid: string, der: string): Promise<ParsedExtension> {
  const [extension] = (await read(await issue([{ oid, critical: false, der }]))).extensions;
  assert.ok(extension);
  return extension;
}

/** The extnValue's content OpenSSL wrote, found by reading the certificate's bytes for the identifier */
async function written(extension: Extension): Promise<string> {
  const pem = await issue([extension]);
  const der = Buffer.from(pem.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64');
  const { stdout } = await openssl.run('list', {
    args: ['asn1parse', '-inform', 'DER'],
    stdin: { content: der },
  });
  const lines = stdout.toString('latin1').split('\n');
  const values = lines.filter((line) => /d=5 .*OCTET STRING/.test(line));
  assert.equal(values.length, 1, stdout.toString('latin1'));
  return /\[HEX DUMP\]:([0-9A-F]+)/.exec(values[0] ?? '')?.[1]?.toLowerCase() ?? '';
}

const TIMESTAMP: SignedCertificateTimestamp = {
  logId: 'ab'.repeat(32),
  timestamp: '2013-04-05T17:04:16.089Z',
  algorithm: 'ecdsa',
  signature: '3003020101',
};
const SCT = `00${'ab'.repeat(32)}0000013ddb27ded90000040300053003020101`;
const SID = 'S-1-5-21-1004336348-1177238915-682003330-1105';

type Named = Extract<
  ParsedExtension,
  {
    name:
      | 'basicConstraints'
      | 'extendedKeyUsage'
      | 'tlsFeature'
      | 'certificatePolicies'
      | 'microsoftTemplateInformation'
      | 'microsoftTemplateName'
      | 'microsoftApplicationPolicies'
      | 'microsoftSid'
      | 'ocspNoCheck'
      | 'signedCertificateTimestamps';
  }
>;

const CASES: [Named, string][] = [
  [{ name: 'microsoftTemplateInformation', critical: false, template: '1.2.840.1' }, '300606042a864801'],
  [
    { name: 'microsoftTemplateInformation', critical: false, template: '1.3.6.1.4.1.311.21.8.1', majorVersion: 100 },
    tlv('30', '060a2b060104018237150801', '020164'),
  ],
  [
    {
      name: 'microsoftTemplateInformation',
      critical: true,
      template: '1.2.3',
      majorVersion: 128,
      minorVersion: 4294967295,
    },
    tlv('30', '06022a03', '02020080', '020500ffffffff'),
  ],
  [{ name: 'microsoftTemplateName', critical: false, templateName: 'Mé漢', encoding: 'bmp' }, '1e06004d00e96f22'],
  [{ name: 'microsoftTemplateName', critical: false, templateName: 'Mé', encoding: 'utf8' }, '0c034dc3a9'],
  [
    {
      name: 'microsoftApplicationPolicies',
      critical: false,
      policies: [{ oid: '1.3.6.1.5.5.7.3.2' }, { oid: '1.2.3' }],
    },
    tlv('30', tlv('30', '06082b06010505070302'), tlv('30', '06022a03')),
  ],
  [
    { name: 'microsoftSid', critical: false, sid: SID },
    tlv('30', tlv('a0', '060a2b060104018237190201', tlv('a0', tlv('04', ascii(SID))))),
  ],
  [{ name: 'ocspNoCheck', critical: false }, '0500'],
  [{ name: 'signedCertificateTimestamps', critical: false, timestamps: [TIMESTAMP] }, tlv('04', '0036', '0034', SCT)],
  [
    {
      name: 'certificatePolicies',
      critical: false,
      policies: [
        { oid: '1.2.3', qualifiers: [{ userNotice: { explicitText: 'Hé漢', encoding: 'bmp' } }, { cps: 'http://c' }] },
      ],
    },
    tlv(
      '30',
      tlv(
        '30',
        '06022a03',
        tlv(
          '30',
          tlv('30', '06082b06010505070202', tlv('30', '1e06004800e96f22')),
          tlv('30', '06082b06010505070201', tlv('16', ascii('http://c'))),
        ),
      ),
    ),
  ],
  // one anywhere in the list takes the whole extension to der
  [
    {
      name: 'certificatePolicies',
      critical: false,
      policies: [
        { oid: '1.2.3' },
        {
          oid: '1.2.4',
          qualifiers: [
            { userNotice: { explicitText: 'é', encoding: 'utf8' } },
            { userNotice: { explicitText: 'é', encoding: 'bmp' } },
          ],
        },
      ],
    },
    tlv(
      '30',
      tlv('30', '06022a03'),
      tlv(
        '30',
        '06022a04',
        tlv(
          '30',
          tlv('30', '06082b06010505070202', tlv('30', '0c02c3a9')),
          tlv('30', '06082b06010505070202', tlv('30', '1e0200e9')),
        ),
      ),
    ),
  ],
];

describe('more named extensions', () => {
  for (const [extension, der] of CASES) {
    test(`${extension.name} ${JSON.stringify(extension).length} is written, read and signed again`, async () => {
      assert.equal(await written(extension), der);
      const parsed = await read(await issue([extension]));
      assert.deepEqual(parsed.extensions, [extension]);
      assert.deepEqual(signOptionsFrom(parsed).extensions, [extension]);
      // given as der, it reads the same
      assert.deepEqual(await readDer(EXTENSION_OIDS[extension.name], der), { ...extension, critical: false });
    });
  }

  test('defaults: a template name is a BMPString, and none is critical', async () => {
    const parsed = await read(
      await issue([{ name: 'microsoftTemplateName', templateName: 'Machine' }, { name: 'ocspNoCheck' }]),
    );
    assert.deepEqual(parsed.extensions, [
      { name: 'microsoftTemplateName', critical: false, templateName: 'Machine', encoding: 'bmp' },
      { name: 'ocspNoCheck', critical: false },
    ]);
  });

  test('timestamps: several, with extensions, by RSA, and the most the list holds', async () => {
    for (const timestamps of [
      [TIMESTAMP, { ...TIMESTAMP, extensions: '0001', algorithm: 'rsa' as const }, TIMESTAMP],
      [{ ...TIMESTAMP, signature: 'ab'.repeat(65535 - 49) }],
    ]) {
      const parsed = await read(await issue([{ name: 'signedCertificateTimestamps', timestamps }]));
      assert.deepEqual(parsed.extensions, [{ name: 'signedCertificateTimestamps', critical: false, timestamps }]);
    }
  });

  test('what no typed form holds is raw, as sent', async () => {
    const list = (...timestamps: string[]) => {
      const vector = (hex: string) => `${(hex.length / 2).toString(16).padStart(4, '0')}${hex}`;
      return tlv('04', vector(timestamps.map(vector).join('')));
    };
    const sid = (oid: string, value: string) => tlv('a0', oid, tlv('a0', value));
    const SID_OID = '060a2b060104018237190201';
    const raw: [keyof typeof EXTENSION_OIDS, string][] = [
      ['microsoftTemplateInformation', tlv('30', '020101')],
      ['microsoftTemplateInformation', tlv('30', '06022a03', '0201ff')],
      ['microsoftTemplateInformation', tlv('30', '06022a03', '02050100000000')],
      ['microsoftTemplateInformation', tlv('30', '06022a03', '020101', '020101', '020101')],
      ['microsoftTemplateInformation', tlv('30', '06022a03', '02020001')],
      ['microsoftTemplateInformation', tlv('30', '06022a03', '0500', '020101')],
      ['microsoftTemplateName', tlv('13', ascii('Machine'))],
      ['microsoftTemplateName', '1e00'],
      ['microsoftTemplateName', '1e03004100'],
      ['microsoftTemplateName', '1e04d83dde00'],
      ['microsoftTemplateName', '0c020a61'],
      ['microsoftApplicationPolicies', '3000'],
      [
        'microsoftSid',
        tlv('30', sid(SID_OID, tlv('04', ascii('S-1-5-18'))), sid(SID_OID, tlv('04', ascii('S-1-5-19')))),
      ],
      ['microsoftSid', tlv('30', sid(SID_OID, tlv('0c', ascii('S-1-5-18'))))],
      ['microsoftSid', tlv('30', sid(SID_OID, tlv('04', ascii('S-1-5-018'))))],
      ['microsoftSid', tlv('30', sid('06022a03', tlv('04', ascii('S-1-5-18'))))],
      ['microsoftSid', tlv('30', tlv('82', ascii('S-1-5-18')))],
      ['microsoftSid', '3000'],
      ['ocspNoCheck', '3000'],
      ['ocspNoCheck', '050100'],
      ['signedCertificateTimestamps', list()],
      ['signedCertificateTimestamps', list(SCT, `01${SCT.slice(2)}`)],
      ['signedCertificateTimestamps', list(SCT.replace('0000040300', '0000050300'))],
      ['signedCertificateTimestamps', list(SCT.replace('0000040300', '0000040200'))],
      ['signedCertificateTimestamps', list(`${SCT}00`)],
      ['signedCertificateTimestamps', list(SCT.slice(0, -2))],
      ['signedCertificateTimestamps', list(SCT.replace('0000013ddb27ded9', 'ffffffffffffffff'))],
      ['signedCertificateTimestamps', tlv('04', `${list(SCT).slice(4)}00`)],
      ['signedCertificateTimestamps', tlv('04', '00')],
      ['signedCertificateTimestamps', '0400'],
      ['signedCertificateTimestamps', '3000'],
    ];
    const parsed = await Promise.all(raw.map(([name, der]) => readDer(EXTENSION_OIDS[name], der)));
    raw.forEach(([name, der], i) => {
      assert.deepEqual(parsed[i], { oid: EXTENSION_OIDS[name], critical: false, der }, `${name} ${der}`);
    });
  });
});

describe('typed though signing refuses it', () => {
  const EKU = '06082b06010505070302';
  const REFUSED: [Named, string][] = [
    [{ name: 'basicConstraints', critical: false, ca: false, pathLength: 0 }, '3003020100'],
    [
      { name: 'extendedKeyUsage', critical: false, usages: ['clientAuth', '1.2.3', 'clientAuth'] },
      tlv('30', EKU, '06022a03', EKU),
    ],
    [{ name: 'tlsFeature', critical: false, features: ['status_request', 'status_request'] }, '3006020105020105'],
    [
      { name: 'certificatePolicies', critical: false, policies: [{ oid: '1.2.3' }, { oid: '1.2.3' }] },
      '300c300406022a03300406022a03',
    ],
    [
      { name: 'microsoftApplicationPolicies', critical: false, policies: [{ oid: '1.2.3' }, { oid: '1.2.3' }] },
      '300c300406022a03300406022a03',
    ],
  ];

  for (const [extension, der] of REFUSED) {
    test(`${extension.name} is read typed, refused typed, and signed again as der`, async () => {
      const oid = EXTENSION_OIDS[extension.name];
      const parsed = await read(await issue([{ oid, critical: false, der }]));
      assert.deepEqual(parsed.extensions, [extension]);
      await assert.rejects(issue([extension]), (error: unknown) => {
        assert.ok(error instanceof Cert3Error);
        return error.code === 'INVALID_OPTION';
      });
      const { extensions } = signOptionsFrom(parsed);
      assert.deepEqual(extensions, [{ oid, critical: false, der }]);
      assert.deepEqual((await read(await issue(extensions))).extensions, [extension]);
    });
  }

  test('one wrong in another way too is raw', async () => {
    for (const [name, der] of [
      ['basicConstraints', '30030201ff'],
      ['extendedKeyUsage', '3000'],
      ['tlsFeature', '30060201050201ff'],
    ] as const) {
      assert.deepEqual(await readDer(EXTENSION_OIDS[name], der), { oid: EXTENSION_OIDS[name], critical: false, der });
    }
  });
});
