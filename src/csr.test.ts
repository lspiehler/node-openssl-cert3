import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { child, inner, names, oid, parse, pemBody, TAG, type Node } from '../test/der.ts';
import { replay } from '../test/replay.ts';
import { csrs } from './csr.ts';
import { Cert3Error } from './errors.ts';
import { createOpenSSL, type OpenSSL } from './openssl.ts';
import type { Recipe } from './recipe.ts';
import { orderSubject, type CreateCsrOptions, type Extension, type GeneralName, type Subject } from 'node-pki-schema';

let scratch: string;
let openssl: OpenSSL;
let key: string;

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-csr-test-'));
  openssl = await createOpenSSL({ tmpdir: scratch });
  key = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

const CN = '2.5.4.3';
const C = '2.5.4.6';
const O = '2.5.4.10';
const OU = '2.5.4.11';
const DC = '0.9.2342.19200300.100.1.25';
const EXTENSION_REQUEST = '1.2.840.113549.1.9.14';
const CHALLENGE_PASSWORD = '1.2.840.113549.1.9.7';
const UNSTRUCTURED_NAME = '1.2.840.113549.1.9.2';

async function create(
  options: Partial<CreateCsrOptions>,
): Promise<{ info: Node; csr: string; options: CreateCsrOptions }> {
  const full: CreateCsrOptions = { key: { pem: key }, subject: [[{ type: 'commonName', value: 'x' }]], ...options };
  const { csr } = await openssl.csr.create(full);
  // OpenSSL itself checks the signature
  await openssl.run('verify CSR', {
    args: ['req', '-in', 'request.pem', '-verify', '-noout'],
    files: { 'request.pem': { content: csr } },
  });
  return { info: child(parse(pemBody(csr)), 0), csr, options: full };
}

/** The subject as [[oid, tag, text]] per RDN */
function subjectOf(info: Node): [string, number, string][][] {
  return names(child(info, 1));
}

/** Each attribute's values by OID */
function attributesOf(info: Node): Map<string, Node[]> {
  const attributes = info.children.find((node) => node.tag === 0xa0);
  return new Map(
    (attributes?.children ?? []).map((attribute) => [oid(child(attribute, 0)), child(attribute, 1).children]),
  );
}

interface ReadExtension {
  oid: string;
  critical: boolean;
  value: Node;
}

function extensionsOf(info: Node): ReadExtension[] {
  const request = attributesOf(info).get(EXTENSION_REQUEST)?.[0];
  return (request?.children ?? []).map((extension) => ({
    oid: oid(child(extension, 0)),
    critical: extension.children.length === 3 && child(extension, 1).content[0] === 0xff,
    value: inner(child(extension, extension.children.length - 1)),
  }));
}

async function rejectsWith(options: Partial<CreateCsrOptions>, message: RegExp): Promise<void> {
  const error = await openssl.csr.create({ key: { pem: key }, subject: [], ...options }).then(
    () => assert.fail('expected INVALID_OPTION'),
    (caught: unknown) => caught,
  );
  assert.ok(error instanceof Cert3Error, String(error));
  assert.equal(error.code, 'INVALID_OPTION', error.message);
  assert.match(error.message, message);
}

describe('csr.create: subject', () => {
  const mixed: Subject = [
    [{ type: 'commonName', value: 'host01.example.com' }],
    [{ type: 'organizationalUnitName', value: 'B' }],
    [{ type: 'countryName', value: 'US' }],
    [{ type: 'organizationalUnitName', value: 'A' }],
    [{ type: '1.2.3.4.5', value: 'custom' }],
    [{ type: 'domainComponent', value: 'com' }],
  ];

  test("'recommended' issues the CA/Browser Forum order, keeping repeats and object identifiers in their order", async () => {
    const { info } = await create({ subject: mixed });
    assert.deepEqual(
      subjectOf(info).map((rdn) => rdn.map(([type, , value]) => `${type}=${value}`)),
      [[`${DC}=com`], [`${C}=US`], [`${OU}=B`], [`${OU}=A`], [`${CN}=host01.example.com`], ['1.2.3.4.5=custom']],
    );
  });

  test("'asGiven' issues the subject exactly as given", async () => {
    const { info } = await create({ subject: mixed, ordering: 'asGiven' });
    assert.deepEqual(
      subjectOf(info).map((rdn) => rdn.map(([, , value]) => value)),
      [['host01.example.com'], ['B'], ['US'], ['A'], ['custom'], ['com']],
    );
  });

  test('a multi-valued RDN is one SET, sorted by DER', async () => {
    const { info } = await create({
      subject: [
        [
          { type: 'organizationalUnitName', value: 'ou' },
          { type: 'organizationName', value: 'o' },
        ],
      ],
    });
    assert.deepEqual(subjectOf(info), [
      [
        [O, TAG.UTF8, 'o'],
        [OU, TAG.UTF8, 'ou'],
      ],
    ]);
  });

  test('values come out exactly: spaces at the ends, quotes, $, \\, # and UTF-8', async () => {
    const values = [' lead and trail ', 'quote " \' $HOME \\ # hash', 'Ünïcødé 日本'];
    const { info } = await create({ subject: values.map((value) => [{ type: 'organizationName', value }]) });
    assert.deepEqual(
      subjectOf(info).map((rdn) => rdn[0]?.[2]),
      values,
    );
  });

  test("'default' encoding: PrintableString for countryName, IA5String for domainComponent and emailAddress, UTF8String for the rest", async () => {
    const { info } = await create({
      subject: [
        [{ type: 'countryName', value: 'US' }],
        [{ type: 'domainComponent', value: 'com' }],
        [{ type: 'commonName', value: 'plain' }],
        [{ type: 'emailAddress', value: 'a@example.com' }],
      ],
      ordering: 'asGiven',
    });
    assert.deepEqual(
      subjectOf(info).map((rdn) => rdn[0]?.[1]),
      [TAG.PRINTABLE, TAG.IA5, TAG.UTF8, TAG.IA5],
    );
  });

  test("'printableWherePossible' uses PrintableString where the value allows it, UTF8String otherwise", async () => {
    const { info } = await create({
      subject: [
        [{ type: 'commonName', value: 'plain name' }],
        [{ type: 'commonName', value: '*.example.com' }],
        [{ type: 'commonName', value: 'Ünï' }],
        [{ type: 'emailAddress', value: 'a@example.com' }],
      ],
      stringEncoding: 'printableWherePossible',
    });
    assert.deepEqual(
      subjectOf(info).map((rdn) => rdn[0]?.[1]),
      [TAG.PRINTABLE, TAG.UTF8, TAG.UTF8, TAG.IA5],
    );
  });

  test('an empty list is an empty subject', async () => {
    const { info } = await create({ subject: [] });
    assert.equal(child(info, 1).content.length, 0);
  });

  test('refuses what it cannot issue exactly', async () => {
    await rejectsWith(
      { subject: [[{ type: 'cn', value: 'x' }]] },
      /subject\[0\]\[0\]\.type "cn" isn't a known subject type/,
    );
    await rejectsWith(
      { subject: [[{ type: 'commonName', value: '' }]] },
      /subject\[0\]\[0\]\.value must be a non-empty string/,
    );
    await rejectsWith({ subject: [[{ type: 'commonName', value: 'a\nb' }]] }, /control character/);
    await rejectsWith({ subject: [[]] }, /subject\[0\] must be a non-empty list/);
  });
});

describe('csr.create: extensions', () => {
  test("'recommended' issues the identifiers and constraints first, subjectAltName last, custom extensions after", async () => {
    const { info } = await create({
      extensions: [
        { oid: '1.2.3.4', critical: false, der: '0500' },
        { name: 'subjectAltName', names: [{ type: 'dns', value: 'a.example.com' }] },
        { name: 'extendedKeyUsage', usages: ['serverAuth'] },
        { name: 'keyUsage', usages: ['digitalSignature'] },
        { name: 'basicConstraints', ca: false },
      ],
    });
    assert.deepEqual(
      extensionsOf(info).map((extension) => extension.oid),
      ['2.5.29.19', '2.5.29.15', '2.5.29.37', '2.5.29.17', '1.2.3.4'],
    );
  });

  test("'asGiven' issues them as listed", async () => {
    const extensions: Extension[] = [
      { oid: '1.2.3.4', critical: true, der: '0500' },
      { name: 'subjectAltName', names: [{ type: 'dns', value: 'a.example.com' }] },
      { name: 'keyUsage', usages: ['digitalSignature'] },
    ];
    const { info } = await create({ extensions, ordering: 'asGiven' });
    assert.deepEqual(
      extensionsOf(info).map(({ oid: id, critical }) => [id, critical]),
      [
        ['1.2.3.4', true],
        ['2.5.29.17', false],
        ['2.5.29.15', true],
      ],
    );
  });

  test('critical defaults: subjectAltName on an empty subject, basicConstraints for a CA, keyUsage always', async () => {
    const extensions: Extension[] = [
      { name: 'basicConstraints', ca: true, pathLength: 0 },
      { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
      { name: 'extendedKeyUsage', usages: ['clientAuth'] },
      { name: 'subjectAltName', names: [{ type: 'dns', value: 'a.example.com' }] },
    ];
    const named = await create({ extensions });
    assert.deepEqual(
      extensionsOf(named.info).map((extension) => extension.critical),
      [true, true, false, false],
    );
    const empty = await create({ extensions, subject: [] });
    assert.deepEqual(
      extensionsOf(empty.info).map((extension) => extension.critical),
      [true, true, false, true],
    );
    const overridden = await create({
      extensions: [
        { name: 'keyUsage', critical: false, usages: ['digitalSignature'] },
        { name: 'subjectAltName', critical: true, names: [{ type: 'dns', value: 'a.example.com' }] },
      ],
    });
    assert.deepEqual(
      extensionsOf(overridden.info).map((extension) => extension.critical),
      [false, true],
    );
  });

  test('writes the values asked for', async () => {
    const { info } = await create({
      extensions: [
        { name: 'basicConstraints', ca: true, pathLength: 2 },
        { name: 'keyUsage', usages: ['digitalSignature', 'keyEncipherment'] },
        { name: 'extendedKeyUsage', usages: ['serverAuth', '1.3.6.1.4.1.311.20.2.2'] },
        { oid: '1.2.3.4', critical: false, der: '0c0568656c6c6f' },
      ],
    });
    const [basic, usage, extended, custom] = extensionsOf(info);
    assert.deepEqual(basic?.value.bytes.toString('hex'), '30060101ff020102');
    // digitalSignature (bit 0) and keyEncipherment (bit 2): 1010 0000, 5 unused bits
    assert.deepEqual(usage?.value.bytes.toString('hex'), '030205a0');
    assert.deepEqual(extended?.value.children.map(oid), ['1.3.6.1.5.5.7.3.1', '1.3.6.1.4.1.311.20.2.2']);
    assert.deepEqual(custom?.value.bytes.toString('hex'), '0c0568656c6c6f');
  });

  test('refuses an extension twice, and DER that is not one element', async () => {
    await rejectsWith(
      {
        extensions: [
          { name: 'keyUsage', usages: ['digitalSignature'] },
          { name: 'keyUsage', usages: ['cRLSign'] },
        ],
      },
      /extensions\[1\] is extension 2\.5\.29\.15 again/,
    );
    await rejectsWith({ extensions: [{ oid: '1.2.3', critical: false, der: '05000500' }] }, /one DER element/);
    await rejectsWith({ extensions: [{ oid: '1.2.3', critical: false, der: '0501' }] }, /one DER element/);
    await rejectsWith(
      { extensions: [{ name: 'basicConstraints', ca: false, pathLength: 1 }] },
      /pathLength needs ca: true/,
    );
    await rejectsWith(
      { extensions: [{ name: 'keyUsage', usages: ['signing' as 'digitalSignature'] }] },
      /"signing" isn't allowed/,
    );
    await rejectsWith(
      { extensions: [{ name: 'policyMappings' } as unknown as Extension] },
      /isn't an extension this version writes/,
    );
  });
});

describe('csr.create: subjectAltName', () => {
  test('issues every name type in the order given', async () => {
    const all: GeneralName[] = [
      { type: 'otherName', oid: '1.3.6.1.4.1.311.20.2.3', value: { utf8: 'HOST01$@exämple.com' } },
      { type: 'dns', value: 'host01.example.com' },
      { type: 'ip', value: '192.0.2.1' },
      { type: 'ip', value: '2001:db8::1' },
      { type: 'email', value: 'a@example.com' },
      { type: 'uri', value: 'https://example.com/a,b' },
      { type: 'registeredId', value: '1.2.3.4' },
      {
        type: 'dirName',
        value: [[{ type: 'commonName', value: 'dir' }], [{ type: 'organizationName', value: 'o' }]],
      },
      { type: 'otherName', oid: '1.2.3.1', value: { ia5: 'ia5' } },
      { type: 'otherName', oid: '1.2.3.2', value: { printable: 'Printable' } },
      { type: 'otherName', oid: '1.2.3.3', value: { bmp: 'bmp ü' } },
      { type: 'otherName', oid: '1.2.3.4', value: { octetString: '0102ff' } },
      { type: 'otherName', oid: '1.2.3.5', value: { utcTime: '261207120000Z' } },
      { type: 'otherName', oid: '1.2.3.6', value: { generalizedTime: '20261207120000Z' } },
      {
        type: 'otherName',
        oid: '1.3.6.1.5.5.7.8.3',
        value: { permanentIdentifier: { identifierValue: 'id-1', assigner: '1.2.3.4.5' } },
      },
    ];
    const { info } = await create({ extensions: [{ name: 'subjectAltName', names: all }] });
    const san = extensionsOf(info)[0]?.value;
    assert.ok(san !== undefined);
    const read = san.children.map((name) => {
      const tag = name.tag;
      if (tag === 0xa0) {
        const value = child(name, 1, 0);
        return `other ${oid(child(name, 0))} ${value.tag.toString(16)} ${value.content.toString('hex')}`;
      }
      if (tag === 0xa4)
        return `dir ${JSON.stringify(names(child(name, 0)).map((rdn) => rdn.map(([, , text]) => text)))}`;
      if (tag === 0x88) return `rid ${oid({ ...name, tag: 0x06 })}`;
      return `${tag.toString(16)} ${tag === 0x87 ? name.content.toString('hex') : name.content.toString('utf8')}`;
    });
    const hex = (text: string) => Buffer.from(text).toString('hex');
    assert.deepEqual(read, [
      `other 1.3.6.1.4.1.311.20.2.3 c ${hex('HOST01$@exämple.com')}`,
      '82 host01.example.com',
      '87 c0000201',
      '87 20010db8000000000000000000000001',
      '81 a@example.com',
      '86 https://example.com/a,b',
      'rid 1.2.3.4',
      'dir [["dir"],["o"]]',
      `other 1.2.3.1 16 ${hex('ia5')}`,
      `other 1.2.3.2 13 ${hex('Printable')}`,
      `other 1.2.3.3 1e ${Buffer.from('bmp ü', 'utf16le').swap16().toString('hex')}`,
      'other 1.2.3.4 4 0102ff',
      `other 1.2.3.5 17 ${hex('261207120000Z')}`,
      `other 1.2.3.6 18 ${hex('20261207120000Z')}`,
      // SEQUENCE { UTF8String 'id-1', OBJECT IDENTIFIER 1.2.3.4.5 }
      'other 1.3.6.1.5.5.7.8.3 30 0c0469642d3106042a030405',
    ]);
  });

  test('refuses names OpenSSL would write wrongly', async () => {
    const san = (list: GeneralName[]): Partial<CreateCsrOptions> => ({
      extensions: [{ name: 'subjectAltName', names: list }],
    });
    await rejectsWith(
      san([{ type: 'dns', value: 'exämple.com' }]),
      /must be ASCII: write an internationalized domain name/,
    );
    await rejectsWith(
      san([{ type: 'dirName', value: [[{ type: 'commonName', value: 'Ünï' }]] }]),
      /names\[0\]\.value\[0\]\[0\]\.value must be ASCII/,
    );
    await rejectsWith(san([{ type: 'ip', value: '300.1.1.1' }]), /IPv4 or IPv6/);
    await rejectsWith(san([{ type: 'otherName', oid: '1.2.3', value: { printable: 'a@b' } }]), /PrintableString/);
    await rejectsWith(san([]), /non-empty list of names/);
  });
});

describe('csr.create: attributes, hash and recipe', () => {
  test('carries the challenge password without writing it into the recipe', async () => {
    const challengePassword = 'chal $lenge "x" \\ y';
    const { info } = await create({ attributes: { challengePassword, unstructuredName: 'unit 7' } });
    const attributes = attributesOf(info);
    assert.equal(attributes.get(CHALLENGE_PASSWORD)?.[0]?.content.toString('utf8'), challengePassword);
    assert.equal(attributes.get(UNSTRUCTURED_NAME)?.[0]?.content.toString('utf8'), 'unit 7');
    const { recipe } = await openssl.csr.create({
      key: { pem: key },
      subject: [[{ type: 'commonName', value: 'x' }]],
      attributes: { challengePassword },
    });
    const json = JSON.stringify(recipe);
    assert.ok(!json.includes('chal $lenge'));
    assert.ok(!json.includes('BEGIN PRIVATE KEY'));
    assert.deepEqual(recipe.files['key.pem'], { secret: 'private key' });
    assert.deepEqual(recipe.steps[0]?.env.CERT3_CHALLENGE_PASSWORD, { secret: 'challenge password' });
  });

  // on Windows OpenSSL would read the variable in the ANSI code page: é failed, and 😀 was issued as ?
  test("carries a challenge password that isn't ASCII as its UTF-8 bytes, on every platform", async () => {
    for (const challengePassword of [
      'é',
      '漢',
      '😀',
      '😀'.repeat(255),
      'é "quoted" \'single\'',
      '漢 $dollar ${ENV::PATH} $ENV::PATH',
      '😀 back\\slash \\n \\',
      '  é between spaces  ',
      'é # ; = [x] %PATH%',
    ]) {
      const { info, options } = await create({ attributes: { challengePassword } });
      const value = attributesOf(info).get(CHALLENGE_PASSWORD)?.[0];
      assert.equal(value?.tag, TAG.UTF8, challengePassword);
      assert.equal(value.content.toString('hex'), Buffer.from(challengePassword).toString('hex'), challengePassword);
      const { recipe } = await openssl.csr.create(options);
      const { env } = recipe.steps[0]!;
      assert.equal(env.OPENSSL_WIN32_UTF8, '1');
      assert.deepEqual(env.CERT3_CHALLENGE_PASSWORD, { secret: 'challenge password' });
      const values = [...Object.values(recipe.files), ...Object.values(env)].map((each) => JSON.stringify(each));
      assert.ok(!values.some((each) => each.includes(JSON.stringify(challengePassword).slice(1, -1))));
    }
    // OpenSSL reads ASCII the same in every code page
    const { options } = await create({ attributes: { challengePassword: 'plain' } });
    assert.equal((await openssl.csr.create(options)).recipe.steps[0]?.env.OPENSSL_WIN32_UTF8, undefined);
  });

  // [the encoding, a password only it or a wider type holds, its tag, its content]
  const ENCODED = [
    ['utf8', 'é😀', 0x0c, Buffer.from('é😀')],
    ['printable', 'Plain 12', 0x13, Buffer.from('Plain 12')],
    ['ia5', 'a_b@c $x "q" \\', 0x16, Buffer.from('a_b@c $x "q" \\')],
    ['teletex', 'é\u00ff', 0x14, Buffer.from('e9ff', 'hex')],
    ['bmp', 'é漢', 0x1e, Buffer.from('00e96f22', 'hex')],
    ['universal', 'é😀', 0x1c, Buffer.from('000000e90001f600', 'hex')],
    ['numeric', '12 34', 0x12, Buffer.from('12 34')],
  ] as const;

  test('writes the challenge password in the string type asked for, and reads it back so', async () => {
    for (const [challengePasswordEncoding, challengePassword, tag, content] of ENCODED) {
      for (const stringEncoding of ['default', 'printableWherePossible'] as const) {
        const attributes = { challengePassword, challengePasswordEncoding };
        const { info, csr } = await create({
          attributes: { ...attributes, unstructuredName: 'unit 7' },
          stringEncoding,
        });
        const value = attributesOf(info).get(CHALLENGE_PASSWORD)?.[0];
        assert.equal(value?.tag, tag, challengePasswordEncoding);
        assert.equal(value.content.toString('hex'), content.toString('hex'), challengePasswordEncoding);
        // the other attribute keeps the type stringEncoding gives it
        const own = stringEncoding === 'default' ? TAG.UTF8 : TAG.PRINTABLE;
        assert.equal(attributesOf(info).get(UNSTRUCTURED_NAME)?.[0]?.tag, own);
        const parsed = (await openssl.csr.parse(csr)).csr.attributes;
        assert.deepEqual(parsed, { ...attributes, unstructuredName: 'unit 7', other: [] });
      }
    }
    // the longest one, in the type that takes the most octets for it
    const challengePassword = 'x'.repeat(16384);
    const { csr } = await create({ attributes: { challengePassword, challengePasswordEncoding: 'universal' } });
    const { attributes } = (await openssl.csr.parse(csr)).csr;
    assert.ok(attributes.challengePassword === challengePassword);
    assert.equal(attributes.challengePasswordEncoding, 'universal');
  });

  test('refuses a string type that cannot hold the challenge password, or that a name of its type is not in', async () => {
    const subject: Subject = [[{ type: 'commonName', value: 'x' }]];
    await rejectsWith(
      { subject, attributes: { challengePassword: 'a_b', challengePasswordEncoding: 'printable' } },
      /attributes\.challengePassword has characters its encoding printable can't hold; use challengePasswordEncoding utf8/,
    );
    await rejectsWith(
      { subject, attributes: { challengePasswordEncoding: 'utf8' } },
      /challengePasswordEncoding applies to challengePassword/,
    );
    for (const encoding of [undefined, 'utf8', 'printable'] as const) {
      const named: Subject = [[{ type: CHALLENGE_PASSWORD, value: 'x', ...(encoding && { encoding }) }]];
      await rejectsWith(
        { subject: named, attributes: { challengePassword: 'x', challengePasswordEncoding: 'ia5' } },
        new RegExp(
          `subject\\[0\\]\\[0\\] would be written as ${encoding ?? 'utf8'}, but another .* asks for ia5; .* so leave attributes\\.challengePasswordEncoding out, and encoding out of every .* in the subject and the extensions$`,
        ),
      );
    }
    // a name in the same type is no conflict
    const same: Subject = [[{ type: CHALLENGE_PASSWORD, value: 'x', encoding: 'ia5' }]];
    const { info } = await create({
      subject: same,
      attributes: { challengePassword: 'x', challengePasswordEncoding: 'ia5' },
    });
    assert.equal(attributesOf(info).get(CHALLENGE_PASSWORD)?.[0]?.tag, 0x16);
  });

  test('refuses attributes on an empty subject', async () => {
    await rejectsWith(
      { subject: [], attributes: { challengePassword: 'x' } },
      /empty subject can't carry attributes yet/,
    );
  });

  test('signs with the hash asked for, and reads an encrypted key', async () => {
    const passphrase = 'key pass';
    const pair = await openssl.key.generate({ algorithm: 'EC', curve: 'P-384', passphrase });
    const { csr } = await openssl.csr.create({
      key: { pem: pair.privateKey, passphrase },
      subject: [[{ type: 'commonName', value: 'x' }]],
      signature: { hash: 'sha384' },
    });
    assert.equal(oid(child(parse(pemBody(csr)), 1, 0)), '1.2.840.10045.4.3.3');
  });

  test('signs with Ed25519 and ML-DSA keys', async () => {
    for (const algorithm of ['ED25519', 'ML-DSA-65'] as const) {
      const pair = await openssl.key.generate({ algorithm });
      const { csr } = await openssl.csr.create({
        key: { pem: pair.privateKey },
        subject: [[{ type: 'commonName', value: 'x' }]],
      });
      assert.equal(
        oid(child(parse(pemBody(csr)), 1, 0)),
        algorithm === 'ED25519' ? '1.3.101.112' : '2.16.840.1.101.3.4.3.18',
      );
    }
  });

  test('signs with SLH-DSA keys, plain and encrypted, and refuses a hash for them', async () => {
    const slh = await openssl.run('make SLH-DSA key', {
      args: ['genpkey', '-algorithm', 'SLH-DSA-SHA2-128f', '-out', 'key.pem'],
      outputs: ['key.pem'],
    });
    // a hash is refused, since it signs with its own
    await rejectsWith(
      {
        key: { pem: slh.outputs['key.pem']?.toString() ?? '' },
        subject: [[{ type: 'commonName', value: 'x' }]],
        signature: { hash: 'sha256' },
      },
      /this is a slh-dsa-sha2-128f key/,
    );
    // and it signs, given plain or encrypted (node-pki-schema's SIGNING_KEY_OIDS)
    const pem = slh.outputs['key.pem']?.toString() ?? '';
    const encrypted = createPrivateKey(pem).export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'pass',
    }) as string;
    for (const key of [{ pem }, { pem: encrypted, passphrase: 'pass' }]) {
      const { csr } = await openssl.csr.create({ key, subject: [[{ type: 'commonName', value: 'slh' }]] });
      // signed with SLH-DSA-SHA2-128f itself (id-slh-dsa-sha2-128f), as FIPS 205 keys sign
      assert.equal(oid(child(parse(pemBody(csr)), 1, 0)), '2.16.840.1.101.3.4.3.21');
    }
  });

  test('refuses a misspelt option instead of ignoring it', async () => {
    await rejectsWith({ extentions: [] } as Partial<CreateCsrOptions>, /no option "extentions"/);
    await rejectsWith({ ordering: 'sorted' as 'asGiven' }, /ordering must be recommended or asGiven/);
    await rejectsWith({ signature: { hash: 'md5' as 'sha256' } }, /signature.hash must be sha256 or sha384 or sha512/);
  });
});

describe('csr.create: edge cases', () => {
  const san = (list: GeneralName[]): Partial<CreateCsrOptions> => ({
    extensions: [{ name: 'subjectAltName', names: list }],
  });

  test("refuses the email values OpenSSL reads as keywords ('copy', 'move')", async () => {
    for (const value of ['copy', 'move']) {
      await rejectsWith(san([{ type: 'email', value }]), /is an OpenSSL keyword, not an address/);
    }
  });

  test('refuses unknown fields at every level instead of dropping them', async () => {
    await rejectsWith(
      { extensions: [{ name: 'basicConstraints', ca: true, pathLen: 0 } as unknown as Extension] },
      /extensions\[0\] has no option "pathLen"/,
    );
    await rejectsWith(
      {
        subject: [[{ type: 'commonName', value: 'x', mask: 'ia5' } as unknown as { type: string; value: string }]],
      },
      /subject\[0\]\[0\] has no option "mask"/,
    );
    await rejectsWith(
      san([{ type: 'dns', value: 'a.example.com', critical: true } as unknown as GeneralName]),
      /names\[0\] has no option "critical"/,
    );
    await rejectsWith(
      san([{ type: 'dns', value: 'a.example.com', oid: '1.2.3' } as unknown as GeneralName]),
      /only otherName names take one/,
    );
    await rejectsWith(
      san([
        {
          type: 'otherName',
          oid: '1.3.6.1.5.5.7.8.3',
          value: { permanentIdentifier: { identifierValue: 'a', assigned: '1.2.3' } },
        } as unknown as GeneralName,
      ]),
      /permanentIdentifier has no option "assigned"/,
    );
    await rejectsWith({ extensions: null } as unknown as Partial<CreateCsrOptions>, /extensions must be a list/);
    await rejectsWith(
      { attributes: null } as unknown as Partial<CreateCsrOptions>,
      /attributes must be a plain object/,
    );
  });

  test('refuses a hash for keys that sign without one', async () => {
    for (const algorithm of ['ED25519', 'ML-DSA-65'] as const) {
      const pair = await openssl.key.generate({ algorithm });
      await rejectsWith(
        {
          key: { pem: pair.privateKey },
          subject: [[{ type: 'commonName', value: 'x' }]],
          signature: { hash: 'sha384' },
        },
        /signature.hash applies only to RSA and EC keys, and this is a (ed25519|ml-dsa-65) key/,
      );
    }
  });

  test('applies the limits of a type given as its object identifier', async () => {
    await rejectsWith({ subject: [[{ type: '2.5.4.3', value: 'a'.repeat(65) }]] }, /commonName allows at most 64/);
    await rejectsWith({ subject: [[{ type: '2.5.4.6', value: 'USA' }]] }, /exactly 2 characters for countryName/);
  });

  test('refuses extended key usage names that are only object properties', async () => {
    await rejectsWith({ extensions: [{ name: 'extendedKeyUsage', usages: ['toString'] }] }, /"toString" isn't allowed/);
  });

  test('accepts generalizedTime years before 100', async () => {
    const { info } = await create({
      extensions: [
        {
          name: 'subjectAltName',
          names: [{ type: 'otherName', oid: '1.2.3', value: { generalizedTime: '00500101000000Z' } }],
        },
      ],
    });
    assert.equal(child(extensionsOf(info)[0]?.value ?? info, 0, 1, 0).content.toString(), '00500101000000Z');
  });

  test('refuses text that would be written as other characters', async () => {
    await rejectsWith({ subject: [[{ type: 'commonName', value: 'a\ud800b' }]] }, /lone surrogate/);
    await rejectsWith(
      san([{ type: 'otherName', oid: '1.2.3', value: { bmp: 'a😀b' } }]),
      /beyond U\+FFFF, which a BMPString can't hold/,
    );
  });

  test("refuses values beyond OpenSSL's limits, naming the option", async () => {
    await rejectsWith(
      { subject: [[{ type: 'commonName', value: 'a'.repeat(65) }]] },
      /subject\[0\]\[0\]\.value is 65 characters; commonName allows at most 64/,
    );
    await rejectsWith({ subject: [[{ type: 'countryName', value: 'USA' }]] }, /exactly 2 characters for countryName/);
    await rejectsWith({ subject: [[{ type: 'serialNumber', value: 'a*b' }]] }, /PrintableString for serialNumber/);
    await rejectsWith(
      { subject: [[{ type: 'emailAddress', value: 'ü@example.com' }]] },
      /must be ASCII: emailAddress is an IA5String/,
    );
    await rejectsWith(san([{ type: 'ip', value: 'fe80::1%eth0' }]), /IPv4 or IPv6/);
    await rejectsWith(san([{ type: 'registeredId', value: '1.50.3' }]), /object identifier/);
    await rejectsWith(san([{ type: 'otherName', oid: '1.2.3', value: { utcTime: '269999999999Z' } }]), /real UTC time/);
    await rejectsWith(
      { extensions: [{ name: 'basicConstraints', ca: true, pathLength: 1e21 }] },
      /pathLength must be a whole number/,
    );
    await rejectsWith({ extensions: [{ oid: '1.2.3', critical: false, der: '04810100' }] }, /minimal tag and length/);
    await rejectsWith(
      { extensions: [{ name: 'extendedKeyUsage', usages: ['serverAuth', '1.3.6.1.5.5.7.3.1'] }] },
      /"1\.3\.6\.1\.5\.5\.7\.3\.1" is listed twice/,
    );
    await rejectsWith(
      { subject: [[{ type: 'commonName', value: 'x' }]], attributes: { challengePassword: 'x'.repeat(16385) } },
      /longer than 16384 bytes as UTF-8/,
    );
  });

  test('accepts the largest values OpenSSL takes', async () => {
    const { info } = await create({
      subject: [[{ type: 'commonName', value: 'ü'.repeat(64) }], [{ type: 'countryName', value: 'DE' }]],
      ordering: 'asGiven',
    });
    assert.equal(subjectOf(info)[0]?.[0]?.[2], 'ü'.repeat(64));
  });

  test('values with escaped characters come out exactly at every length around a 512-byte read', async () => {
    for (let length = 500; length <= 520; length++) {
      const value = `${'a'.repeat(length)}"\\$ENV::PATH`;
      const { info } = await create({ subject: [[{ type: 'organizationIdentifier', value }]] });
      assert.equal(subjectOf(info)[0]?.[0]?.[2], value);
    }
  });

  test('attributes follow stringEncoding', async () => {
    const options: Partial<CreateCsrOptions> = {
      attributes: { challengePassword: 'plain', unstructuredName: 'unit 7' },
    };
    const types = async (stringEncoding: 'default' | 'printableWherePossible') => {
      const attributes = attributesOf((await create({ ...options, stringEncoding })).info);
      return [CHALLENGE_PASSWORD, UNSTRUCTURED_NAME].map((id) => attributes.get(id)?.[0]?.tag);
    };
    assert.deepEqual(await types('default'), [TAG.UTF8, TAG.UTF8]);
    assert.deepEqual(await types('printableWherePossible'), [TAG.PRINTABLE, TAG.PRINTABLE]);
  });

  test('keep their own string type beside a name of their type with an encoding, or are refused', async () => {
    const beside = (type: string, encoding: 'utf8' | 'printable' | 'ia5'): Subject => [
      [{ type, value: 'x', encoding }],
    ];
    for (const [attribute, type, id, value] of [
      ['challengePassword', CHALLENGE_PASSWORD, CHALLENGE_PASSWORD, 'the password'],
      ['unstructuredName', 'unstructuredName', UNSTRUCTURED_NAME, 'unit 7'],
      ['unstructuredName', UNSTRUCTURED_NAME, UNSTRUCTURED_NAME, 'unit 7'],
    ] as const) {
      const attributes = { [attribute]: value };
      // a type's name, however the subject gives it; challengePassword isn't a subject type, so it has none
      const shown = attribute === 'challengePassword' ? CHALLENGE_PASSWORD : 'unstructuredName';
      // [the encoding asked for, stringEncoding, the string type the attribute has without it]
      for (const [encoding, stringEncoding, own] of [
        ['ia5', 'default', 'utf8'],
        ['printable', 'default', 'utf8'],
        ['utf8', 'default', 'utf8'],
        ['ia5', 'printableWherePossible', 'printable'],
        ['utf8', 'printableWherePossible', 'printable'],
        ['printable', 'printableWherePossible', 'printable'],
      ] as const) {
        const subject = beside(type, encoding);
        if (encoding === own) {
          const { info } = await create({ subject, attributes, stringEncoding });
          assert.equal(attributesOf(info).get(id)?.[0]?.tag, own === 'utf8' ? TAG.UTF8 : TAG.PRINTABLE);
          assert.deepEqual(subjectOf(info), [[[id, own === 'utf8' ? TAG.UTF8 : TAG.PRINTABLE, 'x']]]);
          continue;
        }
        const message = `create CSR: attributes.${attribute} would be written as ${own}, but another ${shown} asks for ${encoding}; OpenSSL writes every ${shown} the same way, so leave encoding out of every ${shown} in the subject and the extensions`;
        const refusal = { code: 'INVALID_OPTION', message };
        await assert.rejects(create({ subject, attributes, stringEncoding }), refusal);
        // a directory name's attribute has the same entry in OpenSSL's string table
        const names: GeneralName[] = [{ type: 'dirName', value: subject }];
        await assert.rejects(
          create({ extensions: [{ name: 'subjectAltName', names }], attributes, stringEncoding }),
          refusal,
        );
      }
    }
    // without an encoding of its own the subject's follows stringEncoding too, value by value
    const { info } = await create({
      subject: [[{ type: CHALLENGE_PASSWORD, value: 'a_b' }]],
      attributes: { challengePassword: 'ab' },
      stringEncoding: 'printableWherePossible',
    });
    assert.deepEqual(subjectOf(info), [[[CHALLENGE_PASSWORD, TAG.UTF8, 'a_b']]]);
    assert.equal(attributesOf(info).get(CHALLENGE_PASSWORD)?.[0]?.tag, TAG.PRINTABLE);
  });

  // without an override OpenSSL picks the type itself, so a name in its own type leaves the attribute's alone
  test("a name's encoding that is its value's own string type leaves the attributes' types to stringEncoding", async () => {
    for (const [type, id, attribute] of [
      [CHALLENGE_PASSWORD, CHALLENGE_PASSWORD, 'challengePassword'],
      ['unstructuredName', UNSTRUCTURED_NAME, 'unstructuredName'],
      [UNSTRUCTURED_NAME, UNSTRUCTURED_NAME, 'unstructuredName'],
    ] as const) {
      for (const [stringEncoding, value, encoding, text, own] of [
        ['printableWherePossible', 'a_b', 'utf8', 'pw', TAG.PRINTABLE],
        ['printableWherePossible', 'a_b', 'utf8', 'p_w', TAG.UTF8],
        ['printableWherePossible', 'x', 'printable', 'pw', TAG.PRINTABLE],
        ['printableWherePossible', 'x', 'printable', 'p_w', TAG.UTF8],
        ['printableWherePossible', 'x', 'printable', 'é', TAG.UTF8],
        ['default', 'x', 'utf8', 'pw', TAG.UTF8],
        ['default', 'a_b', 'utf8', 'é', TAG.UTF8],
      ] as const) {
        const name: Subject = [[{ type, value, encoding }], [{ type, value: 'x' }]];
        const expected = [
          [[id, encoding === 'utf8' ? TAG.UTF8 : TAG.PRINTABLE, value]],
          [[id, stringEncoding === 'default' ? TAG.UTF8 : TAG.PRINTABLE, 'x']],
        ];
        const { info } = await create({
          subject: name,
          extensions: [{ name: 'subjectAltName', names: [{ type: 'dirName', value: name }] }],
          attributes: { [attribute]: text },
          stringEncoding,
        });
        const [subjectAltName] = extensionsOf(info);
        assert.ok(subjectAltName);
        assert.deepEqual(subjectOf(info), expected);
        assert.deepEqual(names(child(child(subjectAltName.value, 0), 0)), expected);
        assert.equal(attributesOf(info).get(id)?.[0]?.tag, own);
      }
    }
  });

  test('the fix a refusal of their string type gives works at once, however many names ask', async () => {
    const attributes = { challengePassword: 'pw' };
    const named = (encodings: ('utf8' | 'ia5' | 'printable' | undefined)[]): Partial<CreateCsrOptions> => {
      const [subject, dirName] = encodings.map((encoding): Subject => [
        [{ type: CHALLENGE_PASSWORD, value: 'x', ...(encoding === undefined ? {} : { encoding }) }],
      ]);
      const names: GeneralName[] = [{ type: 'dirName', value: dirName ?? [] }];
      return { subject: subject ?? [], extensions: [{ name: 'subjectAltName', names }], attributes };
    };
    // the attribute is refused before two names that differ, whose own fix would only lead to this refusal
    for (const encodings of [
      ['ia5', 'ia5'],
      ['ia5', 'printable'],
      ['ia5', undefined],
      [undefined, 'printable'],
    ] as const) {
      await rejectsWith(
        named([...encodings]),
        /attributes\.challengePassword would be written as utf8, .* so leave encoding out of every 1\.2\.840\.113549\.1\.9\.7 in the subject and the extensions$/,
      );
    }
    await create(named([undefined, undefined]));
  });

  test('a wrong attribute is refused as itself before its string type', async () => {
    const name: Subject = [[{ type: CHALLENGE_PASSWORD, value: 'x', encoding: 'ia5' }]];
    for (const [attributes, message] of [
      [{ challengePassword: '' }, /attributes\.challengePassword must be a non-empty string/],
      [{ challengePassword: 'x'.repeat(16385) }, /attributes\.challengePassword is longer than 16384 bytes/],
      [{ challengePassword: 'x', unstructuredName: '' }, /attributes\.unstructuredName must be/],
    ] as const) {
      await rejectsWith({ subject: name, attributes }, message);
      // the values come before the empty subject, which only OpenSSL's config refuses
      await rejectsWith({ subject: [], attributes }, message);
    }
    await rejectsWith(
      {
        subject: [],
        extensions: [{ name: 'subjectAltName', critical: true, names: [{ type: 'dirName', value: name }] }],
        attributes: { challengePassword: 'x' },
      },
      /empty subject can't carry attributes yet/,
    );
  });

  test('a challenge password refused for its string type is not in the error', async () => {
    const challengePassword = 'do not show this';
    const error = await openssl.csr
      .create({
        key: { pem: key },
        subject: [[{ type: CHALLENGE_PASSWORD, value: 'x', encoding: 'ia5' }]],
        attributes: { challengePassword },
      })
      .then(
        () => assert.fail('expected a refusal'),
        (caught: unknown) => caught as Cert3Error,
      );
    assert.ok(!`${error.stack}${JSON.stringify(error)}`.includes(challengePassword));
  });

  test('refuses options that are not plain data', async () => {
    await rejectsWith(
      {
        subject: [
          [
            {
              type: 'commonName',
              get value() {
                return 'x';
              },
              toJSON: () => ({}),
            },
          ],
        ],
      } as unknown as Partial<CreateCsrOptions>,
      /plain data/,
    );
  });

  test('orders an RDN of any length without overflowing the call stack', () => {
    const rdn = Array.from({ length: 200_000 }, () => ({ type: 'commonName', value: 'a' }));
    const ordered = orderSubject([rdn, [{ type: 'organizationName', value: 'o' }]], 'recommended');
    // compared by identity: a failing deep comparison would print 200,000 attributes
    assert.ok(ordered.length === 2 && ordered[1] === rdn);
  });

  test('names a refused extension by its place in the list given, not the order it is issued in', async () => {
    await rejectsWith(
      {
        subject: [[{ type: 'commonName', value: 'x' }]],
        extensions: [
          { name: 'subjectAltName', names: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'Ü' }]] }] },
          { name: 'basicConstraints', ca: false },
        ],
      },
      /^create CSR: extensions\[0\]\.names\[0\]\.value\[0\]\[0\]\.value must be ASCII/,
    );
  });

  test('checks every other option before reading the key for the hash check', async () => {
    const pair = await openssl.key.generate({ algorithm: 'ED25519' });
    await rejectsWith(
      {
        key: { pem: pair.privateKey },
        subject: [[{ type: 'commonName', value: 'x' }]],
        signature: { hash: 'sha256' },
        attributes: { challengePassword: 'x'.repeat(16385) },
      },
      /longer than 16384 bytes/,
    );
  });

  test('takes a large custom extension, and refuses tags that are not DER', async () => {
    const custom = (der: string): Partial<CreateCsrOptions> => ({
      extensions: [{ oid: '1.2.3.4', critical: false, der }],
    });
    // 8 MB of hex overflowed the stack of the check; refused here for its length, so OpenSSL isn't run on it
    await rejectsWith(custom(`0483500000${'00'.repeat(4_000_000)}`), /more than the 65536 one raw element may hold/);
    await create(custom('1f1f00'));
    await create(custom('1f87ffffff7f00'));
    // a leading zero, a number below 31, and more than 31 bits
    for (const der of ['1f801f00', '1f0000', '1f1e00', '1f888080800000', '1f', '1f87']) {
      await rejectsWith(custom(der), /minimal tag and length/);
    }
  });

  test('checks object identifiers and octet strings of any length without overflowing the stack', async () => {
    // refused at the last character, after the whole value is read
    const oid = `1${'.2'.repeat(4_000_000)}.x`;
    const subject = [[{ type: 'commonName', value: 'x' }]];
    await rejectsWith({ subject: [[{ type: oid, value: 'x' }]] }, /isn't a known subject type/);
    await rejectsWith({ subject, extensions: [{ oid, critical: false, der: '0500' }] }, /extensions\[0\]\.oid/);
    const octetString = `${'00'.repeat(4_000_000)}0`;
    await rejectsWith(san([{ type: 'otherName', oid: '1.2.3', value: { octetString } }]), /even number of digits/);
  });

  test('a key that fails to open fails as the CSR step', async () => {
    const { privateKey } = await openssl.key.generate({ algorithm: 'EC', curve: 'P-256', passphrase: 'right' });
    const options = { subject: [[{ type: 'commonName', value: 'x' }]], signature: { hash: 'sha256' as const } };
    await assert.rejects(openssl.csr.create({ ...options, key: { pem: privateKey, passphrase: 'wrong' } }), {
      code: 'INVALID_OPTION',
      step: 'create CSR',
    });
  });

  test('refuses attributes that are an object of another kind', async () => {
    for (const attributes of [new Date(), new Map([['challengePassword', 'x']])]) {
      await rejectsWith({ attributes } as unknown as Partial<CreateCsrOptions>, /attributes must be a plain object/);
    }
  });

  test('takes a challenge password of up to 16384 bytes as UTF-8, as it is', async () => {
    for (const challengePassword of ['x'.repeat(16384), '😀'.repeat(4096), '$\\"#'.repeat(4096)]) {
      const { info } = await create({ attributes: { challengePassword } });
      const value = attributesOf(info).get(CHALLENGE_PASSWORD)?.[0];
      assert.ok(value?.content.equals(Buffer.from(challengePassword)));
    }
    await rejectsWith(
      { subject: [[{ type: 'commonName', value: 'x' }]], attributes: { challengePassword: `${'😀'.repeat(4096)}x` } },
      /longer than 16384 bytes/,
    );
  });

  test("a warning becomes an error that carries OpenSSL's stderr", async () => {
    // node:crypto reads the key, so OpenSSL runs once, for the CSR, and warns
    const run = () =>
      Promise.resolve({ stdout: Buffer.alloc(0), outputs: {}, warnings: ['one', 'two'], recipe: {} as Recipe });
    await assert.rejects(
      csrs(
        run,
        () => Promise.resolve(new Map()),
        () => Promise.resolve(new Map()),
      ).create({
        key: { pem: key },
        subject: [[{ type: 'commonName', value: 'x' }]],
      }),
      {
        code: 'OPENSSL_FAILED',
        stderr: 'one\ntwo',
      },
    );
  });

  test('its recipe replays to the same CSR', async () => {
    const passphrase = 'replay pass';
    // Ed25519 signatures are deterministic, so the whole CSR can be compared
    const pair = await openssl.key.generate({ algorithm: 'ED25519', passphrase });
    const { csr, recipe } = await openssl.csr.create({
      key: { pem: pair.privateKey, passphrase },
      subject: [[{ type: 'commonName', value: 'replay $x "q"' }]],
      extensions: [{ name: 'subjectAltName', names: [{ type: 'dns', value: 'a.example.com' }] }],
      attributes: { challengePassword: 'a challenge' },
    });
    const { folder } = await replay(scratch, recipe, {
      'private key': pair.privateKey,
      // OpenSSL got a key cert3 wrote; a person replays it with their own key and passphrase
      'one-time key passphrase': passphrase,
      'challenge password': 'a challenge',
    });
    assert.equal((await readFile(join(folder, 'request.pem'), 'utf8')).replace(/\r\n/g, '\n'), csr);
  });
});
