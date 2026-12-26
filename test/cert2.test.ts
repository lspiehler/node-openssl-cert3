import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { before, describe, test } from 'node:test';
import { createOpenSSL, type OpenSSL } from '../src/openssl.ts';
import type { Extension, StringEncoding, Subject } from 'node-pki-schema';
import { child, parse, pemBody, type Node } from './der.ts';

// node-openssl-cert2 formats its dates in local time
process.env.TZ = 'UTC';

interface Cert2 {
  x509: {
    CASignCSR(params: object, callback: (error: unknown, result: { data: string }) => void): void;
  };
  crl: {
    generate(params: object, callback: (error: unknown, result: { data: string }) => void): void;
    generateIndex(database: unknown[][]): string;
  };
}
const Cert2 = createRequire(import.meta.url)('node-openssl-cert2') as new (options: object) => Cert2;

/**
 * What node-openssl-cert2 can express comes out of cert3 as the same bytes: signed with an RSA key, whose signatures
 * are repeatable, with the serial number node-openssl-cert2 picked.
 */
describe('the same certificate as node-openssl-cert2', { skip: process.platform === 'win32' }, () => {
  let openssl: OpenSSL;
  let cert2: Cert2;
  let key: string;
  let ca: string;
  let csr: string;

  before(async () => {
    openssl = await createOpenSSL();
    cert2 = new Cert2({ binpath: 'openssl' });
    key = (await openssl.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey;
    const name = [[{ type: 'organizationName', value: 'Ünï' }], [{ type: 'commonName', value: 'CA' }]];
    ca = (
      await openssl.certificate.selfSign({
        key: { pem: key },
        subject: name,
        validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' },
        extensions: [{ name: 'subjectKeyIdentifier' }, { name: 'basicConstraints', ca: true }],
      })
    ).certificate;
    const leaf = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
    ({ csr } = await openssl.csr.create({ key: { pem: leaf }, subject: name }));
  });

  const IDENTIFIERS: Extension[] = [{ name: 'subjectKeyIdentifier' }, { name: 'authorityKeyIdentifier' }];
  const common: Subject = [[{ type: 'commonName', value: 'host01.example.com' }]];
  const cases: Record<
    string,
    {
      old: { subject?: unknown; extensions?: object; hash?: string };
      new: {
        subject?: Subject;
        extensions?: Extension[];
        stringEncoding?: StringEncoding;
        signature?: { hash: 'sha384' };
      };
      years?: [string, string];
    }
  > = {
    'a bare certificate': { old: {}, new: {} },
    'an empty subject with names': {
      old: { subject: null, extensions: { SANs: { DNS: ['a.example.com'] } } },
      new: {
        subject: [],
        extensions: [{ name: 'subjectAltName', names: [{ type: 'dns', value: 'a.example.com' }] }],
      },
    },
    'a full subject, in another order, with special characters': {
      old: {
        subject: {
          commonName: ['one', 'two/+\\$"#'],
          emailAddress: 'a@example.com',
          countryName: 'US',
          organizationName: 'Grüße, Inc.',
          domainComponent: ['example', 'com'],
        },
      },
      new: {
        subject: [
          [{ type: 'commonName', value: 'one' }],
          [{ type: 'commonName', value: 'two/+\\$"#' }],
          [{ type: 'emailAddress', value: 'a@example.com' }],
          [{ type: 'countryName', value: 'US' }],
          [{ type: 'organizationName', value: 'Grüße, Inc.' }],
          [{ type: 'domainComponent', value: 'example' }],
          [{ type: 'domainComponent', value: 'com' }],
        ],
      },
    },
    'a server certificate': {
      old: {
        hash: 'sha384',
        extensions: {
          basicConstraints: { critical: true, CA: false },
          keyUsage: { critical: true, usages: ['digitalSignature', 'keyEncipherment'] },
          extendedKeyUsage: { critical: false, usages: ['serverAuth', 'clientAuth'] },
          SANs: { DNS: ['a.example.com', 'b.example.com'], IP: ['192.0.2.1', '2001:db8::1'] },
          crlDistributionPoints: ['http://pki.example.com/a.crl', 'http://pki.example.com/b.crl'],
          authorityInfoAccess: { caIssuers: ['http://pki.example.com/ca.crt'], OCSP: ['http://ocsp.example.com'] },
          tlsfeature: ['status_request'],
        },
      },
      new: {
        signature: { hash: 'sha384' },
        extensions: [
          { name: 'basicConstraints', critical: true, ca: false },
          { name: 'keyUsage', usages: ['digitalSignature', 'keyEncipherment'] },
          { name: 'extendedKeyUsage', usages: ['serverAuth', 'clientAuth'] },
          {
            name: 'subjectAltName',
            names: [
              { type: 'dns', value: 'a.example.com' },
              { type: 'dns', value: 'b.example.com' },
              { type: 'ip', value: '192.0.2.1' },
              { type: 'ip', value: '2001:db8::1' },
            ],
          },
          {
            name: 'crlDistributionPoints',
            // one point per address, as node-openssl-cert2 writes them
            points: [
              { fullName: [{ type: 'uri', value: 'http://pki.example.com/a.crl' }] },
              { fullName: [{ type: 'uri', value: 'http://pki.example.com/b.crl' }] },
            ],
          },
          {
            name: 'authorityInfoAccess',
            access: [
              { method: 'ocsp', location: { type: 'uri', value: 'http://ocsp.example.com' } },
              { method: 'caIssuers', location: { type: 'uri', value: 'http://pki.example.com/ca.crt' } },
            ],
          },
          { name: 'tlsFeature', features: ['status_request'] },
        ],
      },
    },
    'a subordinate CA with policies': {
      old: {
        extensions: {
          basicConstraints: { critical: true, CA: true, pathlen: 0 },
          keyUsage: { critical: true, usages: ['keyCertSign', 'cRLSign'] },
          policies: [
            {
              policyIdentifier: '2.23.140.1.2.1',
              CPS: ['https://cps.example.com'],
              userNotice: [{ explicitText: 'Terms apply', organization: 'Example Org', noticeNumbers: [1, 2] }],
            },
            { policyIdentifier: '2.5.29.32.0' },
          ],
        },
      },
      new: {
        extensions: [
          { name: 'basicConstraints', ca: true, pathLength: 0 },
          { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
          {
            name: 'certificatePolicies',
            policies: [
              {
                oid: '2.23.140.1.2.1',
                qualifiers: [
                  { cps: 'https://cps.example.com' },
                  {
                    userNotice: {
                      explicitText: 'Terms apply',
                      encoding: 'visible',
                      organization: 'Example Org',
                      noticeNumbers: [1, 2],
                    },
                  },
                ],
              },
              { oid: '2.5.29.32.0' },
            ],
          },
        ],
      },
    },
    'dates on both sides of 2050': { old: {}, new: {}, years: ['2049', '2050'] },
  };

  for (const [name, { old, new: changes, years = ['2026', '2027'] }] of Object.entries(cases)) {
    test(name, async () => {
      const [notBefore, notAfter] = years.map((year) => `${year}-12-17T18:00:00Z`) as [string, string];
      const expected = await new Promise<string>((resolve, reject) => {
        const options = {
          hash: 'sha256',
          subject: { commonName: 'host01.example.com' },
          startdate: new Date(notBefore),
          enddate: new Date(notAfter),
          ...old,
        };
        cert2.x509.CASignCSR({ csr, ca, key, options }, (error, result) => {
          if (error) reject(new Error(JSON.stringify(error)));
          else resolve(result.data);
        });
      });
      const bytes = pemBody(expected);
      const { certificate } = await openssl.certificate.sign({
        csr,
        ca: { certificate: ca, key: { pem: key } },
        subject: common,
        validity: { notBefore, notAfter },
        serialNumber: child(parse(bytes), 0, 1).content.toString('hex'),
        ...changes,
        extensions: [...IDENTIFIERS, ...(changes.extensions ?? [])],
      });
      assert.equal(pemBody(certificate).toString('hex'), bytes.toString('hex'));
    });
  }
});

/** The time an ASN.1 UTCTime holds, as cert3 takes it */
function utcTime(node: Node): string {
  const text = node.content.toString();
  return `20${text.slice(0, 2)}-${text.slice(2, 4)}-${text.slice(4, 6)}T${text.slice(6, 8)}:${text.slice(8, 10)}:${text.slice(10, 12)}Z`;
}

/**
 * node-openssl-cert2's CRLs have no CRL number and no CRL extensions (they are version 2 only because of the entries'
 * reason codes). cert3 always adds a CRL number (RFC 5280 5.2.3), so the bytes can't match. The rest does: the version,
 * the signature algorithm, the issuer, the times and every entry, reasons included.
 */
describe('the same CRL fields as node-openssl-cert2', { skip: process.platform === 'win32' }, () => {
  test('issuer, times and entries', async () => {
    const openssl = await createOpenSSL();
    const cert2 = new Cert2({ binpath: 'openssl' });
    const key = (await openssl.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey;
    const ca = (
      await openssl.certificate.selfSign({
        key: { pem: key },
        subject: [[{ type: 'organizationName', value: 'Ünï' }], [{ type: 'commonName', value: 'CA' }]],
        validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' },
        extensions: [{ name: 'basicConstraints', ca: true }],
      })
    ).certificate;
    const revoked = (date: string, reason: string | null, serial: string) => [
      'R',
      new Date('2030-01-01T00:00:00Z'),
      new Date(date),
      reason,
      serial,
      'unknown',
      '/CN=x',
    ];
    const database = [
      revoked('2026-12-01T12:00:00Z', 'keyCompromise', '0A1B'),
      revoked('2026-12-02T12:00:00Z', 'certificateHold', '00FF01'),
      revoked('2026-12-03T12:00:00Z', 'unspecified', '7D'),
      revoked('2026-12-04T12:00:00Z', 'superseded', '01'),
      ['V', new Date('2030-01-01T00:00:00Z'), null, null, '02', 'unknown', '/CN=y'],
    ];
    const old = await new Promise<string>((resolve, reject) => {
      cert2.crl.generate({ key, ca, crldays: 30, database: cert2.crl.generateIndex(database) }, (error, result) => {
        if (error) reject(new Error(JSON.stringify(error)));
        else resolve(result.data);
      });
    });
    const before = child(parse(pemBody(old)), 0);
    // no CRL extensions
    assert.equal(before.children.length, 6);
    const { crl } = await openssl.crl.create({
      ca: { certificate: ca, key: { pem: key } },
      thisUpdate: utcTime(child(before, 3)),
      nextUpdate: utcTime(child(before, 4)),
      number: '01',
      entries: [
        { serialNumber: '0A1B', revocationDate: '2026-12-01T12:00:00Z', reason: 'keyCompromise' },
        { serialNumber: '00FF01', revocationDate: '2026-12-02T12:00:00Z', reason: 'certificateHold' },
        { serialNumber: '7D', revocationDate: '2026-12-03T12:00:00Z', reason: 'unspecified' },
        { serialNumber: '01', revocationDate: '2026-12-04T12:00:00Z', reason: 'superseded' },
      ],
    });
    const after = child(parse(pemBody(crl)), 0);
    const fields = ['version', 'signature', 'issuer', 'thisUpdate', 'nextUpdate', 'revokedCertificates'];
    for (const [index, field] of fields.entries()) {
      assert.equal(child(after, index).bytes.toString('hex'), child(before, index).bytes.toString('hex'), field);
    }
  });
});
