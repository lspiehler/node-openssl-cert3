import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createCipheriv, createHash, createPrivateKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { after, before, describe, test } from 'node:test';
import { child, inner, names, oid, parse, pemBody, TAG, type Node } from '../test/der.ts';
import { replay } from '../test/replay.ts';
import { Cert3Error, type ErrorCode } from './errors.ts';
import { createOpenSSL, type OpenSSL } from './openssl.ts';
import type { CreateCrlOptions, CrlEntry, CrlExtension, Subject } from 'node-pki-schema';

const exec = promisify(execFile);

let scratch: string;
let openssl: OpenSSL;
let rsaKey: string;
let rsaCa: string;
let count = 0;

const THIS_UPDATE = '2026-12-24T18:00:00Z';
const NEXT_UPDATE = '2027-01-24T18:00:00Z';
const CA_VALIDITY = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' };
const cn = (value: string): Subject => [[{ type: 'commonName', value }]];
const uri = (value: string) => ({ type: 'uri' as const, value });

/** A self-signed CA with a subjectKeyIdentifier, for the key given */
async function selfSigned(key: string, name = 'Test CA', identifier = true): Promise<string> {
  const extensions = [{ name: 'basicConstraints' as const, ca: true }];
  return (
    await openssl.certificate.selfSign({
      key: { pem: key },
      subject: cn(name),
      validity: CA_VALIDITY,
      serialNumber: '01',
      extensions: identifier ? [...extensions, { name: 'subjectKeyIdentifier' }] : extensions,
    })
  ).certificate;
}

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-crl-test-'));
  openssl = await createOpenSSL({ tmpdir: scratch });
  rsaKey = (await openssl.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey;
  rsaCa = await selfSigned(rsaKey);
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

function options(changes: Record<string, unknown> = {}): CreateCrlOptions {
  return {
    ca: { certificate: rsaCa, key: { pem: rsaKey } },
    thisUpdate: THIS_UPDATE,
    nextUpdate: NEXT_UPDATE,
    number: '0a',
    entries: [],
    ...changes,
  };
}

interface ReadEntry {
  serial: string;
  date: Node;
  extensions: { oid: string; critical: boolean; value: Buffer }[];
}

interface Read {
  der: Buffer;
  version: Buffer | undefined;
  signature: Node;
  issuer: Node;
  thisUpdate: Node;
  nextUpdate: Node;
  /** whether the CRL has a list of revoked certificates at all */
  listed: boolean;
  entries: ReadEntry[];
  extensions: { oid: string; critical: boolean; value: Buffer }[];
}

function readExtensions(list: Node): { oid: string; critical: boolean; value: Buffer }[] {
  return list.children.map((extension) => {
    const critical = extension.children.length === 3 && child(extension, 1).content[0] === 0xff;
    return { oid: oid(child(extension, 0)), critical, value: child(extension, extension.children.length - 1).content };
  });
}

/** The CRL's fields, read from its DER without OpenSSL */
function read(pem: string): Read {
  assert.match(pem, /^-----BEGIN X509 CRL-----\n/);
  const der = pemBody(pem);
  const tbs = child(parse(der), 0);
  const queue = [...tbs.children];
  const version = queue[0]?.tag === 0x02 ? queue.shift()?.content : undefined;
  const [signature, issuer, thisUpdate, nextUpdate] = queue.splice(0, 4) as [Node, Node, Node, Node];
  const revoked = queue[0]?.tag === 0x30 ? queue.shift() : undefined;
  const list = queue[0]?.tag === 0xa0 ? child(queue[0], 0) : undefined;
  return {
    der,
    version,
    signature,
    issuer,
    thisUpdate,
    nextUpdate,
    listed: revoked !== undefined,
    entries: (revoked?.children ?? []).map((entry) => ({
      serial: child(entry, 0).content.toString('hex'),
      date: child(entry, 1),
      extensions: entry.children[2] === undefined ? [] : readExtensions(child(entry, 2)),
    })),
    extensions: list === undefined ? [] : readExtensions(list),
  };
}

async function create(changes: Record<string, unknown> = {}): Promise<Read & { pem: string }> {
  const { crl } = await openssl.crl.create(options(changes));
  return { ...read(crl), pem: crl };
}

/** OpenSSL's own check of the CRL's signature against the CA certificate */
async function verifies(crl: string, ca: string): Promise<void> {
  const name = `verify-${++count}`;
  await writeFile(join(scratch, `${name}.crl`), crl);
  await writeFile(join(scratch, `${name}.pem`), ca);
  const { stderr } = await exec(
    'openssl',
    ['crl', '-in', `${name}.crl`, '-CAfile', `${name}.pem`, '-noout', '-verify'],
    { cwd: scratch },
  );
  assert.match(stderr, /verify OK/);
}

async function rejectsWith(promise: Promise<unknown>, code: ErrorCode, message: RegExp | string): Promise<Cert3Error> {
  let caught: unknown;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof Cert3Error, String(caught));
  assert.equal(caught.code, code);
  assert.equal(caught.step, 'create CRL');
  if (typeof message === 'string') assert.equal(caught.message, `create CRL: ${message}`);
  else assert.match(caught.message, message);
  return caught;
}

const refuses = (changes: Record<string, unknown>, message: RegExp | string) =>
  rejectsWith(openssl.crl.create(options(changes)), 'INVALID_OPTION', message);

const entry = (serialNumber: string, changes: Partial<CrlEntry> = {}): CrlEntry => ({
  serialNumber,
  revocationDate: '2026-12-01T12:00:00Z',
  ...changes,
});

const CRL_NUMBER = '2.5.29.20';
const AKI = '2.5.29.35';
const IDP = '2.5.29.28';

describe('crl.create', () => {
  test('issues a version 2 CRL with the times, issuer, number and entries given, sorted by serial number', async () => {
    const crl = await create({
      number: '000A',
      entries: [entry('0B', { reason: 'superseded' }), entry('00FF01'), entry('01', { reason: 'keyCompromise' })],
    });
    await verifies(crl.pem, rsaCa);
    assert.deepEqual(crl.version, Buffer.from([1]));
    assert.equal(oid(child(crl.signature, 0)), '1.2.840.113549.1.1.11');
    const ca = parse(Buffer.from(new X509Certificate(rsaCa).raw));
    assert.deepEqual(crl.issuer.bytes, child(ca, 0, 5).bytes);
    assert.equal(crl.thisUpdate.tag, 0x17);
    assert.equal(crl.thisUpdate.content.toString(), '261224180000Z');
    assert.equal(crl.nextUpdate.content.toString(), '270124180000Z');
    assert.deepEqual(
      crl.entries.map(({ serial }) => serial),
      ['01', '0b', '00ff01'],
    );
    assert.equal(crl.entries[0]?.date.content.toString(), '261201120000Z');
    assert.deepEqual(crl.entries[2]?.extensions, []);
    // the CRL number is the only extension, and never critical
    assert.deepEqual(crl.extensions, [{ oid: CRL_NUMBER, critical: false, value: Buffer.from('02010a', 'hex') }]);
  });

  test('issues an empty CRL without a list of revoked certificates (RFC 5280 5.1.2.6)', async () => {
    const crl = await create();
    assert.equal(crl.listed, false);
    await verifies(crl.pem, rsaCa);
  });

  test('writes each reason OpenSSL can write with its RFC 5280 code', async () => {
    const reasons = [
      'unspecified',
      'keyCompromise',
      'cACompromise',
      'affiliationChanged',
      'superseded',
      'cessationOfOperation',
      'certificateHold',
    ] as const;
    const crl = await create({ entries: reasons.map((reason, i) => entry(`0${i + 1}`, { reason })) });
    assert.deepEqual(
      crl.entries.map(({ extensions }) => extensions),
      [0, 1, 2, 3, 4, 5, 6].map((code) => [
        { oid: '2.5.29.21', critical: false, value: Buffer.from([0x0a, 0x01, code]) },
      ]),
    );
  });

  test('writes removeFromCRL in a delta CRL, with the base CRL number critical', async () => {
    const crl = await create({
      number: '0c',
      entries: [entry('05', { reason: 'removeFromCRL' })],
      extensions: [{ name: 'deltaCRLIndicator', baseCrlNumber: '0A' }],
    });
    assert.deepEqual(crl.entries[0]?.extensions[0]?.value, Buffer.from('0a0108', 'hex'));
    assert.deepEqual(crl.extensions, [
      { oid: '2.5.29.27', critical: true, value: Buffer.from('02010a', 'hex') },
      { oid: CRL_NUMBER, critical: false, value: Buffer.from('02010c', 'hex') },
    ]);
    await verifies(crl.pem, rsaCa);
  });

  test('writes a base CRL number whose first byte is 0x80 or more with a zero octet in front', async () => {
    const crl = await create({ number: '0100', extensions: [{ name: 'deltaCRLIndicator', baseCrlNumber: 'ff' }] });
    assert.deepEqual(crl.extensions[0]?.value, Buffer.from('020200ff', 'hex'));
  });

  test('writes an invalidity date as GeneralizedTime with keyCompromise and cACompromise', async () => {
    const crl = await create({
      entries: [
        entry('01', { reason: 'keyCompromise', invalidityDate: '2026-11-30T08:00:00Z' }),
        entry('02', { reason: 'cACompromise', invalidityDate: '2051-01-01T00:00:00Z' }),
      ],
    });
    const time = (value: string) => Buffer.concat([Buffer.from([0x18, value.length]), Buffer.from(value)]);
    assert.deepEqual(crl.entries[0]?.extensions, [
      { oid: '2.5.29.21', critical: false, value: Buffer.from('0a0101', 'hex') },
      { oid: '2.5.29.24', critical: false, value: time('20261130080000Z') },
    ]);
    assert.deepEqual(crl.entries[1]?.extensions[1]?.value, time('20510101000000Z'));
  });

  test('writes thisUpdate and nextUpdate from 2050 as GeneralizedTime (RFC 5280 5.1.2.4)', async () => {
    const crl = await create({ thisUpdate: '2049-12-31T23:59:59Z', nextUpdate: '2050-01-01T00:00:00Z' });
    assert.equal(crl.thisUpdate.tag, 0x17);
    assert.equal(crl.thisUpdate.content.toString(), '491231235959Z');
    assert.equal(crl.nextUpdate.tag, 0x18);
    assert.equal(crl.nextUpdate.content.toString(), '20500101000000Z');
  });

  test('takes CRL numbers from 00 to 20 bytes and serial numbers up to 20 bytes', async () => {
    assert.deepEqual((await create({ number: '00' })).extensions[0]?.value, Buffer.from('020100', 'hex'));
    const largest = `7f${'ff'.repeat(19)}`;
    assert.deepEqual((await create({ number: largest })).extensions[0]?.value, Buffer.from(`0214${largest}`, 'hex'));
    const serial = `ff${'01'.repeat(18)}`;
    const crl = await create({ entries: [entry(`00${serial}`)] });
    assert.equal(crl.entries[0]?.serial, `00${serial}`);
  });

  test("copies the CA's subjectKeyIdentifier into authorityKeyIdentifier, or writes the one given", async () => {
    const caExtensions = child(parse(Buffer.from(new X509Certificate(rsaCa).raw)), 0, 7, 0).children;
    const ski = caExtensions.find((extension) => oid(child(extension, 0)) === '2.5.29.14');
    assert.ok(ski !== undefined);
    const caIdentifier = inner(child(ski, 1)).content.toString('hex');
    const copied = await create({ extensions: [{ name: 'authorityKeyIdentifier' }] });
    assert.deepEqual(copied.extensions[0], {
      oid: AKI,
      critical: false,
      value: Buffer.from(`30168014${caIdentifier}`, 'hex'),
    });
    const given = await create({ extensions: [{ name: 'authorityKeyIdentifier', keyIdentifier: 'a1b2c3' }] });
    assert.deepEqual(given.extensions[0]?.value, Buffer.from('30058003a1b2c3', 'hex'));
    await verifies(given.pem, rsaCa);
  });

  test('issues the extensions in the order given, with the CRL number after them', async () => {
    const crl = await create({
      extensions: [
        { oid: '1.3.6.1.4.1.311.21.1', critical: false, der: '020100' },
        { name: 'freshestCRL', points: [{ fullName: [uri('http://pki.example.com/delta.crl')] }] },
        { name: 'authorityKeyIdentifier', keyIdentifier: '01' },
      ],
    });
    assert.deepEqual(
      crl.extensions.map((extension) => [extension.oid, extension.critical]),
      [
        ['1.3.6.1.4.1.311.21.1', false],
        ['2.5.29.46', false],
        [AKI, false],
        [CRL_NUMBER, false],
      ],
    );
    assert.deepEqual(crl.extensions[0]?.value, Buffer.from('020100', 'hex'));
    const delta = Buffer.from('http://pki.example.com/delta.crl');
    assert.deepEqual(
      crl.extensions[1]?.value,
      Buffer.concat([Buffer.from([0x30, 0x28, 0x30, 0x26, 0xa0, 0x24, 0xa0, 0x22, 0x86, 0x20]), delta]),
    );
  });

  describe('issuingDistributionPoint', () => {
    const idp = async (extension: Partial<Extract<CrlExtension, { name: 'issuingDistributionPoint' }>>) => {
      const crl = await create({ extensions: [{ name: 'issuingDistributionPoint', ...extension }] });
      const found = crl.extensions[0];
      assert.equal(found?.oid, IDP);
      assert.equal(found.critical, true);
      return found.value.toString('hex');
    };
    const url = Buffer.from('http://pki.example.com/1.crl').toString('hex');

    test('writes a fullName and each flag exactly, a false flag left out as DER asks', async () => {
      assert.equal(await idp({ fullName: [uri('http://pki.example.com/1.crl')] }), `3022a020a01e861c${url}`);
      assert.equal(await idp({ onlyContainsUserCerts: true }), '30038101ff');
      assert.equal(await idp({ onlyContainsCACerts: true }), '30038201ff');
      assert.equal(await idp({ onlyContainsAttributeCerts: true }), '30038501ff');
      assert.equal(await idp({ indirectCRL: true }), '30038401ff');
      assert.equal(
        await idp({
          fullName: [uri('http://pki.example.com/1.crl')],
          onlyContainsUserCerts: false,
          indirectCRL: false,
        }),
        `3022a020a01e861c${url}`,
      );
    });

    test('writes onlySomeReasons as a BIT STRING without trailing zero bits', async () => {
      assert.equal(await idp({ onlySomeReasons: ['keyCompromise'] }), '300483020640');
      assert.equal(await idp({ onlySomeReasons: ['cACompromise', 'keyCompromise'] }), '300483020560');
      assert.equal(await idp({ onlySomeReasons: ['privilegeWithdrawn', 'aACompromise'] }), '30058303070180');
      assert.equal(await idp({ onlySomeReasons: ['superseded'] }), '300483020308');
    });

    test('writes every field together in RFC 5280 order', async () => {
      assert.equal(
        await idp({
          indirectCRL: true,
          onlySomeReasons: ['keyCompromise', 'cACompromise'],
          onlyContainsUserCerts: true,
          fullName: [uri('http://pki.example.com/1.crl')],
        }),
        `302ca020a01e861c${url}8101ff830205608401ff`,
      );
    });

    test('writes a nameRelativeToCRLIssuer, sorted as a SET OF, with the string types of a subject', async () => {
      const ou = Buffer.from('Partition 1').toString('hex');
      assert.equal(
        await idp({ nameRelativeToCRLIssuer: [{ type: 'organizationalUnitName', value: 'Partition 1' }] }),
        `3018a016a1143012060355040b0c0b${ou}`,
      );
      assert.equal(
        await idp({
          nameRelativeToCRLIssuer: [
            { type: 'organizationalUnitName', value: 'P1' },
            { type: 'commonName', value: 'x', encoding: 'printable' },
          ],
        }),
        '3019a017a115300806035504031301783009060355040b0c025031',
      );
    });

    test('writes directory names in fullName with the encoding asked for', async () => {
      const value = await idp({
        fullName: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'P1', encoding: 'printable' }]] }],
      });
      const name = child(parse(Buffer.from(value, 'hex')), 0, 0, 0, 0);
      assert.deepEqual(names(name), [[['2.5.4.3', TAG.PRINTABLE, 'P1']]]);
    });

    test("writes the emails 'copy' and 'move' as they are, here and in freshestCRL", async () => {
      const email = (value: string) => ({ type: 'email' as const, value });
      const crl = await create({
        extensions: [
          { name: 'issuingDistributionPoint', fullName: [email('copy'), email('move')] },
          { name: 'freshestCRL', points: [{ fullName: [email('copy')] }] },
        ],
      });
      // 8104 636f7079 is copy and 8104 6d6f7665 is move
      assert.equal(crl.extensions[0]?.value.toString('hex'), '3010a00ea00c8104636f707981046d6f7665');
      assert.equal(crl.extensions[1]?.value.toString('hex'), '300c300aa008a0068104636f7079');
    });

    test('refuses text OpenSSL would read as ASCII in a relative or directory name', async () => {
      await refuses(
        {
          extensions: [
            {
              name: 'issuingDistributionPoint',
              nameRelativeToCRLIssuer: [{ type: 'organizationalUnitName', value: 'Ü' }],
            },
          ],
        },
        "extensions[0].nameRelativeToCRLIssuer[0].value must be ASCII: OpenSSL reads a relative name as ASCII, so other characters aren't supported there yet",
      );
      await refuses(
        {
          extensions: [
            {
              name: 'issuingDistributionPoint',
              fullName: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'Ü' }]] }],
            },
          ],
        },
        /extensions\[0\]\.fullName\[0\]\.value\[0\]\[0\]\.value must be ASCII/,
      );
    });
  });

  describe('signatures', () => {
    for (const [name, algorithm, signature, expected] of [
      ['RSA-PSS', { algorithm: 'RSA', bits: 2048 }, { padding: 'pss', hash: 'sha384' }, '1.2.840.113549.1.1.10'],
      ['RSA with sha512', { algorithm: 'RSA', bits: 2048 }, { hash: 'sha512' }, '1.2.840.113549.1.1.13'],
      ['RSA PKCS #1 asked for', { algorithm: 'RSA', bits: 2048 }, { padding: 'pkcs1' }, '1.2.840.113549.1.1.11'],
      ['ECDSA P-384', { algorithm: 'EC', curve: 'P-384' }, {}, '1.2.840.10045.4.3.2'],
      ['ECDSA P-384 with sha384', { algorithm: 'EC', curve: 'P-384' }, { hash: 'sha384' }, '1.2.840.10045.4.3.3'],
      ['Ed25519', { algorithm: 'ED25519' }, {}, '1.3.101.112'],
      ['Ed448', { algorithm: 'ED448' }, {}, '1.3.101.113'],
      ['ML-DSA-65', { algorithm: 'ML-DSA-65' }, {}, '2.16.840.1.101.3.4.3.18'],
    ] as const) {
      test(`signs with ${name}`, async () => {
        // key.generate makes no Ed448 key, but one made elsewhere signs
        const key =
          algorithm.algorithm === 'ED448'
            ? generateKeyPairSync('ed448').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
            : (await openssl.key.generate(algorithm)).privateKey;
        const ca = await selfSigned(key);
        const crl = await create({ ca: { certificate: ca, key: { pem: key } }, signature, entries: [entry('01')] });
        assert.equal(oid(child(crl.signature, 0)), expected);
        assert.deepEqual(crl.signature.bytes, child(parse(crl.der), 1).bytes);
        if (name === 'RSA-PSS') {
          // sha384, MGF1 with sha384, a salt as long as the hash (48 bytes)
          assert.equal(
            child(crl.signature, 1).bytes.toString('hex'),
            '3034a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130',
          );
        }
        await verifies(crl.pem, ca);
      });
    }

    test('signs with a key given encrypted', async () => {
      const key = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
      const ca = await selfSigned(key);
      const encrypted = createPrivateKey(key)
        .export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'secret pass' })
        .toString();
      const crl = await create({ ca: { certificate: ca, key: { pem: encrypted, passphrase: 'secret pass' } } });
      await verifies(crl.pem, ca);
    });
  });

  test('refuses what openssl ca cannot write, with texts of its own', async () => {
    for (const reason of ['privilegeWithdrawn', 'aACompromise'] as const) {
      await refuses(
        { entries: [entry('01', { reason })] },
        `entries[0].reason ${reason} isn't supported: openssl ca can't write it; give another reason, or leave it out`,
      );
    }
    for (const reason of [undefined, 'superseded', 'certificateHold'] as const) {
      await refuses(
        { entries: [entry('01', { invalidityDate: '2026-11-01T00:00:00Z', ...(reason ? { reason } : {}) })] },
        'entries[0].invalidityDate needs reason keyCompromise or cACompromise: OpenSSL writes an invalidity date only with those; leave it out, or give one of them',
      );
    }
    for (const revocationDate of ['2050-01-01T00:00:00Z', '1949-12-31T23:59:59Z']) {
      await refuses(
        { entries: [entry('01'), entry('02', { revocationDate })] },
        "entries[1].revocationDate is outside 1950 to 2049, which OpenSSL can't write (its database takes UTCTime only); give a date from 1950 to 2049",
      );
    }
    await refuses(
      {
        entries: [entry('01', { certificateIssuer: [{ type: 'dirName', value: cn('Other CA') }] })],
        extensions: [{ name: 'issuingDistributionPoint', indirectCRL: true }],
      },
      "entries[0].certificateIssuer isn't supported: openssl ca can't write it, so indirect CRLs can't name other issuers yet; leave it out",
    );
  });

  test('names a refused entry by its place in the entries given, not in the sorted order', async () => {
    const other = { type: 'dirName' as const, value: cn('Other CA') };
    await refuses(
      { entries: [entry('ff', { reason: 'privilegeWithdrawn' }), entry('01')] },
      "entries[0].reason privilegeWithdrawn isn't supported: openssl ca can't write it; give another reason, or leave it out",
    );
    await refuses(
      { entries: [entry('ff', { revocationDate: '2050-01-01T00:00:00Z' }), entry('01')] },
      "entries[0].revocationDate is outside 1950 to 2049, which OpenSSL can't write (its database takes UTCTime only); give a date from 1950 to 2049",
    );
    await refuses(
      { entries: [entry('ff', { invalidityDate: '2026-11-01T00:00:00Z' }), entry('01')] },
      'entries[0].invalidityDate needs reason keyCompromise or cACompromise: OpenSSL writes an invalidity date only with those; leave it out, or give one of them',
    );
    await refuses(
      {
        entries: [entry('ff', { certificateIssuer: [other] }), entry('01')],
        extensions: [{ name: 'issuingDistributionPoint', indirectCRL: true }],
      },
      "entries[0].certificateIssuer isn't supported: openssl ca can't write it, so indirect CRLs can't name other issuers yet; leave it out",
    );
  });

  test("refuses with node-pki-schema's texts, as Cert3Errors", async () => {
    await refuses({ nextUpdate: THIS_UPDATE }, 'nextUpdate must be later than thisUpdate; give a later nextUpdate');
    await refuses({ number: undefined }, /^create CRL: number must be hex in whole bytes/);
    await refuses(
      { entries: [entry('01'), entry('0001')] },
      /entries\[1\]\.serialNumber is the serial number of entries\[0\] again/,
    );
    await refuses({ entries: [entry('01', { reason: 'removeFromCRL' })] }, /removeFromCRL belongs only in a delta CRL/);
    await refuses({ crldays: 30 }, /options has no option "crldays"/);
    await refuses({ ca: { certificate: 'x', key: { pem: rsaKey } } }, /ca\.certificate must be one certificate/);
    await refuses({ ca: { certificate: rsaCa, key: { pem: 'x' } } }, /ca\.key\.pem must be a private key/);
    await refuses({ signature: { hash: 'md5' } }, /signature\.hash must be/);
    await refuses({ extensions: [{ name: 'issuingDistributionPoint' }] }, /must say what the CRL covers/);
  });

  test("names a CA key that isn't the CA certificate's, and a CA without a subjectKeyIdentifier to copy", async () => {
    const other = (await openssl.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey;
    await rejectsWith(
      openssl.crl.create(options({ ca: { certificate: rsaCa, key: { pem: other } } })),
      'OPENSSL_FAILED',
      "ca.key isn't the private key of ca.certificate",
    );
    const bare = await selfSigned(rsaKey, 'Bare CA', false);
    await rejectsWith(
      openssl.crl.create(
        options({ ca: { certificate: bare, key: { pem: rsaKey } }, extensions: [{ name: 'authorityKeyIdentifier' }] }),
      ),
      'OPENSSL_FAILED',
      'ca.certificate has no subjectKeyIdentifier to copy into authorityKeyIdentifier; give its keyIdentifier, or leave the extension out',
    );
  });

  describe('an encrypted CA certificate', () => {
    /** The certificate in a PEM block encrypted with the passphrase, by OpenSSL's EVP_BytesToKey (MD5, one round) */
    function encryptedPem(certificate: string, passphrase: string): string {
      const iv = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
      const key = createHash('md5').update(passphrase).update(iv.subarray(0, 8)).digest();
      const cipher = createCipheriv('aes-128-cbc', key, iv);
      const data = Buffer.concat([cipher.update(pemBody(certificate)), cipher.final()]).toString('base64');
      const header = `Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${iv.toString('hex').toUpperCase()}`;
      const lines = data.replace(/.{64}(?!$)/g, '$&\n');
      return `-----BEGIN CERTIFICATE-----\n${header}\n\n${lines}\n-----END CERTIFICATE-----\n`;
    }

    test('openssl ca tries the empty passphrase, and makes a CRL where that opens it', async () => {
      const direct = (passphrase: string) =>
        openssl.run('make a CRL directly', {
          args: [
            ...['ca', '-config', 'crl.cnf', '-gencrl', '-cert', 'ca.pem', '-keyfile', 'key.pem'],
            // openssl ca wipes the key's passphrase once it has the key, then opens the certificate with what is left
            ...['-passin', "pass:the key's", '-crldays', '1', '-out', 'crl.pem'],
          ],
          files: {
            'ca.pem': { content: encryptedPem(rsaCa, passphrase) },
            'key.pem': { content: rsaKey, secret: 'key' },
            'crl.cnf': { content: '[ca]\ndefault_ca = crl\n[crl]\ndatabase = index.txt\ndefault_md = default\n' },
            'index.txt': { content: '' },
          },
          outputs: ['crl.pem'],
        });
      assert.match((await direct('')).outputs['crl.pem']?.toString() ?? '', /^-----BEGIN X509 CRL-----/);
      await assert.rejects(direct('secret'));
    });

    test('is refused with the text certificate.sign gives, whatever its passphrase and the extensions', async () => {
      const csr = (await openssl.csr.create({ key: { pem: rsaKey }, subject: cn('leaf') })).csr;
      for (const passphrase of ['', 'secret']) {
        const ca = { certificate: encryptedPem(rsaCa, passphrase), key: { pem: rsaKey } };
        const signed = await openssl.certificate.sign({ csr, ca, subject: cn('leaf'), validity: CA_VALIDITY }).then(
          () => assert.fail('expected a refusal'),
          (error: unknown) => error as Cert3Error,
        );
        assert.equal(signed.code, 'INVALID_OPTION');
        const text = signed.message.slice('sign certificate: '.length);
        assert.match(text, /^ca\.certificate isn't a certificate OpenSSL reads without a passphrase/);
        for (const extensions of [
          [],
          [{ name: 'authorityKeyIdentifier' }],
          [{ name: 'authorityKeyIdentifier', keyIdentifier: '0a0b' }],
        ]) {
          await refuses({ ca, extensions }, text);
        }
      }
    });

    test('is refused where certificate.sign refuses it: after the content, before the signature options and the key', async () => {
      const certificate = encryptedPem(rsaCa, '');
      const ca = { certificate, key: { pem: rsaKey } };
      await refuses({ ca, number: 'x' }, /number must be hex/);
      const unreadable = /ca\.certificate isn't a certificate OpenSSL reads without a passphrase/;
      await refuses({ ca, signature: { hash: 'md5' } }, unreadable);
      const encryptedKey = createPrivateKey(rsaKey)
        .export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'right' })
        .toString();
      await refuses({ ca: { certificate, key: { pem: encryptedKey, passphrase: 'wrong' } } }, unreadable);
    });
  });

  test('writes baseCrlNumber as the minimal INTEGER, whatever leading zeros it is given with', async () => {
    for (const [base, number, expected] of [
      ['0005', '0a', '020105'],
      ['0000', '0a', '020100'],
      ['000080', '0100', '02020080'],
      [`${'00'.repeat(128)}01`, '02', '020101'],
    ] as const) {
      const crl = await create({ number, extensions: [{ name: 'deltaCRLIndicator', baseCrlNumber: base }] });
      assert.deepEqual(
        crl.extensions[0],
        { oid: '2.5.29.27', critical: true, value: Buffer.from(expected, 'hex') },
        base,
      );
    }
  });

  test('writes a CRL number whose first byte is 0x80 or more with a zero octet in front', async () => {
    assert.deepEqual((await create({ number: '80' })).extensions[0]?.value, Buffer.from('02020080', 'hex'));
    const high = 'ff'.repeat(19);
    assert.deepEqual((await create({ number: high })).extensions[0]?.value, Buffer.from(`021400${high}`, 'hex'));
  });

  test('writes times before 1950 as GeneralizedTime, and revocation dates from 1950 and after thisUpdate', async () => {
    const crl = await create({
      thisUpdate: '1949-12-31T23:59:59Z',
      nextUpdate: '1950-01-01T00:00:00Z',
      entries: [entry('01', { revocationDate: '1950-01-01T00:00:00Z' })],
    });
    assert.equal(crl.thisUpdate.tag, 0x18);
    assert.equal(crl.thisUpdate.content.toString(), '19491231235959Z');
    assert.equal(crl.nextUpdate.tag, 0x17);
    assert.equal(crl.entries[0]?.date.content.toString(), '500101000000Z');
    const later = await create({ entries: [entry('01', { revocationDate: '2026-12-24T18:00:01Z' })] });
    assert.equal(later.entries[0]?.date.content.toString(), '261224180001Z');
  });

  test('writes freshestCRL with several points and directory names in the encoding asked for', async () => {
    const crl = await create({
      extensions: [
        {
          name: 'freshestCRL',
          points: [
            { fullName: [uri('http://pki.example.com/delta.crl')] },
            { fullName: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'D1', encoding: 'printable' }]] }] },
          ],
        },
      ],
    });
    const points = parse(crl.extensions[0]?.value ?? Buffer.alloc(0));
    assert.equal(points.children.length, 2);
    assert.deepEqual(names(child(points, 1, 0, 0, 0, 0)), [[['2.5.4.3', TAG.PRINTABLE, 'D1']]]);
    await refuses(
      {
        extensions: [
          {
            name: 'freshestCRL',
            points: [{ fullName: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'Ü' }]] }] }],
          },
        ],
      },
      /extensions\[0\]\.points\[0\]\.fullName\[0\]\.value\[0\]\[0\]\.value must be ASCII/,
    );
  });

  test('names the attribute of a relative name whose encoding conflicts with another', async () => {
    await refuses(
      {
        extensions: [
          {
            name: 'issuingDistributionPoint',
            nameRelativeToCRLIssuer: [
              { type: 'commonName', value: 'A', encoding: 'printable' },
              { type: 'commonName', value: 'B', encoding: 'utf8' },
            ],
          },
        ],
      },
      'extensions[0].nameRelativeToCRLIssuer[1] would be written as utf8, but another commonName asks for printable; OpenSSL writes every commonName the same way, so give them all the same encoding',
    );
  });

  test('runs the shared checks before the ones only OpenSSL needs', async () => {
    await refuses(
      { entries: [entry('01', { reason: 'privilegeWithdrawn' })], signature: { hash: 'md5' } },
      /signature\.hash must be/,
    );
  });

  test('can be stopped', async () => {
    await rejectsWith(openssl.crl.create(options({ signal: AbortSignal.abort() })), 'ABORTED', /stopped by the caller/);
  });

  test("doesn't change the caller's options", async () => {
    const given = options({
      entries: [entry('0001', { reason: 'keyCompromise' })],
      extensions: [{ name: 'issuingDistributionPoint', onlySomeReasons: ['superseded', 'keyCompromise'] }],
    });
    const copy = structuredClone(given);
    await openssl.crl.create(given);
    assert.deepEqual(given, copy);
  });

  test('returns a recipe that replays to the same CRL, without the key', async () => {
    const { crl, recipe } = await openssl.crl.create(
      options({
        entries: [entry('01', { reason: 'keyCompromise', invalidityDate: '2026-11-30T00:00:00Z' }), entry('02')],
        extensions: [
          { name: 'authorityKeyIdentifier' },
          {
            name: 'issuingDistributionPoint',
            fullName: [uri('http://pki.example.com/1.crl')],
            onlyContainsUserCerts: true,
          },
        ],
      }),
    );
    const told = JSON.stringify(recipe);
    assert.ok(!told.includes(rsaKey.split('\n')[1]!));
    assert.deepEqual(recipe.files['key.pem'], { secret: 'private key' });
    assert.deepEqual(recipe.steps[0]?.env.CERT3_KEY_PASSPHRASE, { secret: 'one-time key passphrase' });
    // RSA PKCS #1 v1.5 signatures repeat, so the replayed CRL is the same bytes
    const { folder } = await replay(scratch, recipe, { 'private key': rsaKey, 'one-time key passphrase': 'any' });
    const replayed = (await readFile(join(folder, 'crl.pem'), 'utf8')).replace(/\r\n/g, '\n');
    assert.equal(replayed, crl);
  });

  test('issues a CRL of 10,000 entries in seconds', async () => {
    const entries = Array.from({ length: 10000 }, (_, i) =>
      entry((i + 1).toString(16).padStart(8, '0'), i % 3 === 0 ? { reason: 'superseded' } : {}),
    );
    const started = performance.now();
    const crl = await create({ entries, extensions: [{ name: 'authorityKeyIdentifier' }] });
    const took = performance.now() - started;
    assert.equal(crl.entries.length, 10000);
    assert.equal(
      crl.entries[9999]?.serial,
      (10000)
        .toString(16)
        .padStart(8, '0')
        .replace(/^(00)+/, ''),
    );
    assert.ok(took < 10000, `took ${Math.round(took)} ms`);
    await verifies(crl.pem, rsaCa);
  });
});

/**
 * CRLs pinned byte for byte, for node-pki-signer2 to match: Ed25519 signatures repeat, and the CA is made from the
 * fixture key with fixed options. A change here is a change in what cert3 issues.
 */
describe('golden CRLs', () => {
  const DELTA_URL = 'http://pki.example.com/delta.crl';
  const golden = async (file: string, extensions: CrlExtension[], entries: CrlEntry[], number = '2a') => {
    const key = await readFile(join(import.meta.dirname, '..', 'test', 'fixtures', 'ed25519.pem'), 'utf8');
    const ca = await selfSigned(key, 'Golden CA');
    const { crl } = await openssl.crl.create(
      options({
        ca: { certificate: ca, key: { pem: key } },
        number,
        entries,
        extensions,
      }),
    );
    // a Windows checkout may have turned the fixture's line endings into CRLF
    const pinned = (await readFile(join(import.meta.dirname, '..', 'test', 'fixtures', file), 'utf8')).replace(
      /\r\n/g,
      '\n',
    );
    assert.equal(crl, pinned);
    await verifies(crl, ca);
  };

  test('a CRL with an authorityKeyIdentifier', async () => {
    await golden(
      'crl.pem',
      [{ name: 'authorityKeyIdentifier' }],
      [
        entry('7d', { reason: 'keyCompromise', invalidityDate: '2026-11-30T08:00:00Z' }),
        entry('01'),
        entry('00ff00ff', { reason: 'certificateHold', revocationDate: '2026-12-20T00:00:00Z' }),
        entry('1234', { reason: 'unspecified' }),
      ],
    );
  });

  test('a partition CRL with an issuingDistributionPoint', async () => {
    await golden(
      'crl-partition.pem',
      [
        { name: 'authorityKeyIdentifier' },
        {
          name: 'issuingDistributionPoint',
          fullName: [uri('http://pki.example.com/partition-1.crl')],
          onlyContainsUserCerts: true,
          onlySomeReasons: ['keyCompromise', 'superseded'],
        },
      ],
      // every entry within the partition's reasons
      [
        entry('7d', { reason: 'keyCompromise', invalidityDate: '2026-11-30T08:00:00Z' }),
        entry('01', { reason: 'superseded' }),
        entry('00ff00ff', { reason: 'keyCompromise', revocationDate: '2026-12-20T00:00:00Z' }),
        entry('1234', { reason: 'superseded' }),
      ],
    );
  });

  test('a base CRL with a freshestCRL, and its delta CRL', async () => {
    await golden(
      'crl-delta-base.pem',
      [{ name: 'authorityKeyIdentifier' }, { name: 'freshestCRL', points: [{ fullName: [uri(DELTA_URL)] }] }],
      [
        entry('7d', { reason: 'keyCompromise', invalidityDate: '2026-11-30T08:00:00Z' }),
        entry('00ff00ff', { reason: 'certificateHold', revocationDate: '2026-12-20T00:00:00Z' }),
      ],
    );
    // the held certificate is released, and another is revoked since the base
    await golden(
      'crl-delta.pem',
      [{ name: 'authorityKeyIdentifier' }, { name: 'deltaCRLIndicator', baseCrlNumber: '2a' }],
      [
        entry('00ff00ff', { reason: 'removeFromCRL', revocationDate: '2026-12-22T00:00:00Z' }),
        entry('5678', { reason: 'superseded', revocationDate: '2026-12-23T00:00:00Z' }),
      ],
      '2b',
    );
  });

  test('a partition CRL named relative to its issuer', async () => {
    await golden(
      'crl-relative.pem',
      [
        { name: 'authorityKeyIdentifier' },
        {
          name: 'issuingDistributionPoint',
          nameRelativeToCRLIssuer: [{ type: 'organizationalUnitName', value: 'Partition 2' }],
          onlyContainsCACerts: true,
        },
      ],
      [entry('02', { reason: 'cACompromise', invalidityDate: '2026-11-30T08:00:00Z' }), entry('03')],
    );
  });
});
