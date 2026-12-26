import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { child, inner, names, oid, parse, pemBody, TAG, type Node } from '../test/der.ts';
import { replay } from '../test/replay.ts';
import { Cert3Error, openSSLRefused, type ErrorCode } from './errors.ts';
import { certificates, explain } from './certificate.ts';
import { createOpenSSL, type Command, type OpenSSL } from './openssl.ts';
import { objectNames } from './strings.ts';
import {
  SUBJECT_OIDS,
  SUBJECT_TYPES,
  type Attribute,
  type Extension,
  type SelfSignOptions,
  type SignOptions,
  type SignatureOptions,
  type Subject,
  type TextAttribute,
} from 'node-pki-schema';

let scratch: string;
let openssl: OpenSSL;
let caKey: string;
let caCertificate: string;
let leafKey: string;
let csr: string;

const VALIDITY = { notBefore: '2026-12-17T18:00:00Z', notAfter: '2027-12-17T18:00:00Z' };
const CA_VALIDITY = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2036-01-01T00:00:00Z' };
const CHALLENGE = 'the challenge password';

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-certificate-test-'));
  openssl = await createOpenSSL({ tmpdir: scratch });
  caKey = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  leafKey = (await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
  caCertificate = (
    await openssl.certificate.selfSign({
      key: { pem: caKey },
      subject: cn('Test CA'),
      validity: CA_VALIDITY,
      extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
    })
  ).certificate;
  ({ csr } = await openssl.csr.create({
    key: { pem: leafKey },
    subject: cn('from the CSR'),
    extensions: [{ name: 'subjectAltName', names: [{ type: 'dns', value: 'csr.example.com' }] }],
    attributes: { challengePassword: CHALLENGE },
  }));
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

function pem(bytes: Buffer): string {
  const lines = bytes.toString('base64').replace(/.{64}(?!$)/g, '$&\n');
  return `-----BEGIN CERTIFICATE REQUEST-----\n${lines}\n-----END CERTIFICATE REQUEST-----\n`;
}

function cn(value: string): Subject {
  return [[{ type: 'commonName', value }]];
}

function options(changes: Partial<SignOptions> = {}): SignOptions {
  return {
    csr,
    ca: { certificate: caCertificate, key: { pem: caKey } },
    subject: cn('host01.example.com'),
    validity: VALIDITY,
    ...changes,
  };
}

interface Read {
  pem: string;
  serial: string;
  issuer: [string, number, string][][];
  notBefore: Node;
  notAfter: Node;
  subject: [string, number, string][][];
  extensions: { oid: string; critical: boolean; value: Buffer }[];
}

function read(pem: string): Read {
  const tbs = child(parse(pemBody(pem)), 0);
  const list = tbs.children.find((node) => node.tag === 0xa3);
  return {
    pem,
    serial: child(tbs, 1).content.toString('hex'),
    issuer: names(child(tbs, 3)),
    notBefore: child(tbs, 4, 0),
    notAfter: child(tbs, 4, 1),
    subject: names(child(tbs, 5)),
    extensions: (list === undefined ? [] : child(list, 0).children).map((extension) => ({
      oid: oid(child(extension, 0)),
      critical: extension.children.length === 3 && child(extension, 1).content[0] === 0xff,
      value: child(extension, extension.children.length - 1).content,
    })),
  };
}

async function sign(changes: Partial<SignOptions> = {}): Promise<Read> {
  const { certificate } = await openssl.certificate.sign(options(changes));
  const x509 = new X509Certificate(certificate);
  const ca = new X509Certificate(changes.ca?.certificate ?? caCertificate);
  assert.ok(x509.verify(ca.publicKey), 'signed by the CA');
  return read(certificate);
}

/** Signs with one extension and returns it as OpenSSL wrote it */
async function extension(given: Extension): Promise<{ oid: string; critical: boolean; value: Buffer }> {
  const { extensions } = await sign({ extensions: [given] });
  assert.equal(extensions.length, 1, 'only what was listed');
  return extensions[0]!;
}

async function rejectsWith(promise: Promise<unknown>, code: ErrorCode, message: RegExp): Promise<Cert3Error> {
  const error = await promise.then(
    () => assert.fail(`expected ${code}`),
    (caught: unknown) => caught,
  );
  assert.ok(error instanceof Cert3Error, String(error));
  assert.equal(error.code, code, error.message);
  assert.match(error.message, message);
  return error;
}

const refuses = (changes: Record<string, unknown>, message: RegExp) =>
  rejectsWith(openssl.certificate.sign(options(changes)), 'INVALID_OPTION', message);

const CN = '2.5.4.3';
const OU = '2.5.4.11';
const seq = (...parts: string[]) => tlv('30', ...parts);
const tlv = (tag: string, ...parts: string[]) => {
  const body = parts.join('');
  const length = body.length / 2;
  const size = length < 128 ? '' : length < 256 ? '81' : '82';
  return `${tag}${size}${length.toString(16).padStart(length < 256 ? 2 : 4, '0')}${body}`;
};
const ascii = (text: string) => Buffer.from(text).toString('hex');

describe('certificate.sign', () => {
  test("takes only the CSR's public key; subject, validity and extensions are the caller's", async () => {
    const { subject, issuer, notBefore, notAfter, extensions, pem } = await sign();
    assert.deepEqual(subject, [[[CN, TAG.UTF8, 'host01.example.com']]]);
    assert.deepEqual(issuer, [[[CN, TAG.UTF8, 'Test CA']]]);
    assert.equal(notBefore.content.toString(), '261217180000Z');
    assert.equal(notAfter.content.toString(), '271217180000Z');
    assert.deepEqual(extensions, [], 'no key identifiers unless listed');
    const { publicKey } = await openssl.key.publicKey({ key: { pem: leafKey } });
    assert.equal(new X509Certificate(pem).publicKey.export({ type: 'spki', format: 'pem' }), publicKey);
  });

  test('issues an empty subject, and then a critical subjectAltName', async () => {
    const { subject, extensions } = await sign({
      subject: [],
      extensions: [{ name: 'subjectAltName', names: [{ type: 'dns', value: 'a.example.com' }] }],
    });
    assert.deepEqual(subject, []);
    assert.deepEqual(
      extensions.map(({ oid: id, critical }) => [id, critical]),
      [['2.5.29.17', true]],
    );
  });

  test('issues every subject exactly: order, repeats, several attributes in one RDN, special characters', async () => {
    const value = ` /O=x+CN=y\\ "q" $HOME $ENV::PATH #,;=<> Ünï 漢 😀 `;
    const subject: Subject = [
      [{ type: 'commonName', value }],
      [{ type: 'organizationalUnitName', value: 'two' }],
      [{ type: 'organizationalUnitName', value: 'one' }],
      [
        { type: 'organizationName', value: 'a/b' },
        { type: 'title', value: 'c+d' },
      ],
      [{ type: 'countryName', value: 'US' }],
      [{ type: '2.5.4.97', value: 'VATDE-1' }],
    ];
    const given = await sign({ subject, ordering: 'asGiven' });
    assert.deepEqual(given.subject, [
      [[CN, TAG.UTF8, value]],
      [[OU, TAG.UTF8, 'two']],
      [[OU, TAG.UTF8, 'one']],
      [
        ['2.5.4.10', TAG.UTF8, 'a/b'],
        ['2.5.4.12', TAG.UTF8, 'c+d'],
      ],
      [['2.5.4.6', TAG.PRINTABLE, 'US']],
      [['2.5.4.97', TAG.UTF8, 'VATDE-1']],
    ]);
    const recommended = await sign({ subject });
    assert.deepEqual(
      recommended.subject.map((rdn) => rdn[0]![0]),
      ['2.5.4.6', '2.5.4.10', OU, OU, CN, '2.5.4.97'],
    );
  });

  test('sorts the attributes within one RDN as DER requires, even with asGiven', async () => {
    const subject: Subject = [
      [
        { type: 'title', value: 'zzz' },
        { type: 'commonName', value: 'aaa' },
      ],
      [
        { type: 'commonName', value: 'zzz' },
        { type: 'commonName', value: 'aaa' },
      ],
    ];
    const { subject: issued } = await sign({ subject, ordering: 'asGiven' });
    assert.deepEqual(issued, [
      [
        [CN, TAG.UTF8, 'aaa'],
        ['2.5.4.12', TAG.UTF8, 'zzz'],
      ],
      [
        [CN, TAG.UTF8, 'aaa'],
        [CN, TAG.UTF8, 'zzz'],
      ],
    ]);
  });

  test('writes the same subject a CSR gets, for every ASCII character in every position', async () => {
    const characters = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i));
    const values = characters.flatMap((character) => [character, `${character}a`, `a${character}`]);
    // one RDN each, in one certificate and one CSR
    const subject: Subject = values.map((value) => [{ type: 'title', value }]);
    const { subject: issued } = await sign({ subject });
    const request = await openssl.csr.create({ key: { pem: leafKey }, subject });
    assert.deepEqual(issued, names(child(parse(pemBody(request.csr)), 0, 1)));
    assert.deepEqual(
      issued.map((rdn) => rdn[0]![2]),
      values,
    );
  });

  test('issues a type OpenSSL does not know, which it would skip', async () => {
    const { subject } = await sign({
      subject: [[{ type: '1.2.3.4.5', value: 'custom' }], [{ type: '1.2.3.4.6', value: 'é' }]],
    });
    assert.deepEqual(subject, [[['1.2.3.4.5', TAG.UTF8, 'custom']], [['1.2.3.4.6', TAG.UTF8, 'é']]]);
  });

  test("a subject that isn't ASCII has OpenSSL read its arguments as UTF-8 on Windows", async () => {
    // on other systems it changes nothing, so only the variable shows it; the Windows job checks the bytes
    for (const [value, expected] of [
      ['é', '1'],
      ['plain', undefined],
    ] as const) {
      const { recipe } = await openssl.certificate.sign(options({ subject: cn(value) }));
      assert.equal(recipe.steps[0]!.env.OPENSSL_WIN32_UTF8, expected, value);
    }
  });

  test("refuses a CSR whose signature doesn't match, with a code of its own", async () => {
    const bytes = pemBody(csr);
    bytes[bytes.length - 3]! ^= 1;
    const error = await rejectsWith(
      openssl.certificate.sign(options({ csr: pem(bytes) })),
      'CSR_SIGNATURE_INVALID',
      /signature doesn't match its public key/,
    );
    assert.ok(error.stderr?.includes('verify failure') && error.recipe);
  });

  test("says so too when the CSR's signature can't be read, or text around it names the failure", async () => {
    const bytes = pemBody(csr);
    // the ECDSA signature's own SEQUENCE header
    const broken = Buffer.from(bytes);
    const signature = child(parse(bytes), 2).content.subarray(1);
    broken[bytes.length - signature.length] = 0x31;
    await rejectsWith(openssl.certificate.sign(options({ csr: pem(broken) })), 'CSR_SIGNATURE_INVALID', /new CSR/);
    const changed = Buffer.from(bytes);
    changed[bytes.length - 3]! ^= 1;
    const noted = `Certificate request self-signature verify failure\n${pem(changed)}`;
    await rejectsWith(openssl.certificate.sign(options({ csr: noted })), 'CSR_SIGNATURE_INVALID', /new CSR/);
  });

  test("a value in OpenSSL's error text doesn't choose the code", async () => {
    for (const value of ['Certificate request self-signature verify failure', 'unable to get issuer keyid']) {
      // OpenSSL allows 12 digits for this type (INN) and repeats a longer value in its error
      const error = await rejectsWith(
        openssl.certificate.sign(options({ subject: [[{ type: '1.2.643.3.131.1.1', value }]] })),
        'OPENSSL_FAILED',
        /exited with code 1/,
      );
      assert.ok(error.stderr?.includes(value));
    }
  });

  /** certificate.sign with the commands it runs kept, each still run by OpenSSL */
  function recordingSigner(): { sign: OpenSSL['certificate']['sign']; commands: Command[] } {
    const commands: Command[] = [];
    const run = (step: string, command: Command) => {
      commands.push(command);
      return openssl.run(step, command);
    };
    const signer = certificates(run, objectNames(run));
    return { sign: (options) => signer.sign(options), commands };
  }

  test('gives OpenSSL the CSR it reads, the same on every system: not bytes a text-mode read changes', async () => {
    // OpenSSL on Windows reads the CSR from standard input as text, where 0x1a ends the input and CR LF becomes LF
    const lines = pemBody(csr)
      .toString('base64')
      .replace(/.{64}(?!$)/g, '$&\n');
    const clean = `-----BEGIN CERTIFICATE REQUEST-----\n${lines}\n-----END CERTIFICATE REQUEST-----\n`;
    for (const given of [csr.replace(/\n(?!$)/g, '\x1a\n'), csr.replace(/\n/g, '\r\n'), `text\r\n${csr}`]) {
      const { sign, commands } = recordingSigner();
      const { certificate } = await sign(options({ csr: given }));
      assert.ok(new X509Certificate(certificate).checkIssued(new X509Certificate(caCertificate)));
      const signing = commands.find((command) => command.args[0] === 'req');
      assert.equal(signing?.stdin?.content, clean, JSON.stringify(given));
    }
  });

  test('refuses a CSR block OpenSSL reads no CSR from, before OpenSSL runs, rather than give it the text', async () => {
    const header = 'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF';
    const refused = [
      // OpenSSL would ask for a passphrase
      csr.replace('-----\n', `-----\n${header}\n\n`),
      // a header OpenSSL refuses without asking: the PEM read fails, and no DER CSR follows the text
      csr.replace('-----\n', '-----\nProc-Type: 4,ENCRYPTED\n\n'),
      csr.replace('-----\n', '-----\nX-Note: hi\n\n'),
      // a BEGIN line cut at 254 bytes, its CR LF split: on Linux the line feed left over is an empty line, so the data
      // lines must be 64 characters, and OpenSSL refuses; on Windows, given this text, it would read the CSR
      `-----BEGIN CERTIFICATE REQUEST-----${' '.repeat(218)}\r\n${pemBody(csr).toString('base64')}\n-----END CERTIFICATE REQUEST-----\n`,
    ];
    for (const given of refused) {
      const { sign, commands } = recordingSigner();
      await rejectsWith(
        sign(options({ csr: given })),
        'UNREADABLE_INPUT',
        /^sign certificate: csr: OpenSSL can't read the input as a CSR: pass the CSR in PEM form/,
      );
      // OpenSSL isn't run for the CSR: no command at all, or only the object names the content needed
      assert.ok(
        commands.every((command) => command.args[0] !== 'req'),
        JSON.stringify(commands.map(({ args }) => args[0])),
      );
    }
  });

  test('takes one PEM block with text around it, and refuses others: a key would end up in the recipe', async () => {
    const noted = (text: string) => `Bag Attributes\n  a: b\n${text}more text\n`;
    const { certificate, recipe } = await openssl.certificate.sign(
      options({ csr: noted(csr), ca: { certificate: noted(caCertificate), key: { pem: caKey } } }),
    );
    assert.ok(new X509Certificate(certificate).checkIssued(new X509Certificate(caCertificate)));
    assert.equal(recipe.files['ca.pem'], caCertificate);
    for (const text of [caKey + caCertificate, caCertificate + caCertificate, caCertificate.slice(0, -10)]) {
      await refuses({ ca: { certificate: text, key: { pem: caKey } } }, /ca\.certificate must be one certificate/);
    }
    await refuses({ csr: csr + csr }, /csr must be one CSR/);
    await refuses({ csr: caCertificate }, /csr must be one CSR/);
  });

  test("names a CA key that isn't the certificate's, and a CA without a key identifier", async () => {
    await rejectsWith(
      openssl.certificate.sign(options({ ca: { certificate: caCertificate, key: { pem: leafKey } } })),
      'OPENSSL_FAILED',
      /ca\.key isn't the private key of ca\.certificate/,
    );
    const { certificate } = await openssl.certificate.selfSign({
      key: { pem: caKey },
      subject: cn('No identifier'),
      validity: CA_VALIDITY,
    });
    const ca = { certificate, key: { pem: caKey } };
    await rejectsWith(
      openssl.certificate.sign(options({ ca, extensions: [{ name: 'authorityKeyIdentifier' }] })),
      'OPENSSL_FAILED',
      /no subjectKeyIdentifier/,
    );
    await sign({ ca, extensions: [{ name: 'authorityKeyIdentifier', keyIdentifier: 'a1b2' }] });
  });

  test('takes an encrypted CA key, every CA key type, and a hash where the key signs with one', async () => {
    const passphrase = 'the CA key passphrase';
    const OIDS: Record<string, string> = {
      RSA: '1.2.840.113549.1.1.12',
      EC: '1.2.840.10045.4.3.3',
      ED25519: '1.3.101.112',
      'ML-DSA-65': '2.16.840.1.101.3.4.3.18',
    };
    for (const type of [
      { algorithm: 'RSA', bits: 2048 },
      { algorithm: 'EC', curve: 'P-384' },
      { algorithm: 'ED25519' },
      { algorithm: 'ML-DSA-65' },
    ] as const) {
      const key = { pem: (await openssl.key.generate({ ...type, passphrase })).privateKey, passphrase };
      const takesHash = type.algorithm === 'RSA' || type.algorithm === 'EC';
      const hash = takesHash ? ({ signature: { hash: 'sha384' } } as const) : {};
      const { certificate } = await openssl.certificate.selfSign({
        key,
        subject: cn(type.algorithm),
        validity: CA_VALIDITY,
        extensions: [{ name: 'basicConstraints', ca: true }],
        ...hash,
      });
      const signed = await openssl.certificate.sign(options({ ca: { certificate, key }, ...hash }));
      assert.equal(oid(child(parse(pemBody(signed.certificate)), 1, 0)), OIDS[type.algorithm]);
      assert.ok(!JSON.stringify(signed.recipe).includes(passphrase));
      await openssl.run('verify', {
        args: ['verify', '-partial_chain', '-no_check_time', '-trusted', 'ca.pem', 'leaf.pem'],
        files: { 'ca.pem': { content: certificate }, 'leaf.pem': { content: signed.certificate } },
      });
      if (takesHash) continue;
      await rejectsWith(
        openssl.certificate.sign(options({ ca: { certificate, key }, signature: { hash: 'sha256' } })),
        'INVALID_OPTION',
        /signs without a separate hash/,
      );
    }
  });

  test('its recipe holds no secrets and replays to the same certificate', async () => {
    const ed = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    const { certificate: root } = await openssl.certificate.selfSign({
      key: { pem: ed },
      subject: cn('Ed25519 CA'),
      validity: CA_VALIDITY,
      extensions: [{ name: 'subjectKeyIdentifier' }],
    });
    const { certificate, recipe } = await openssl.certificate.sign(
      options({
        ca: { certificate: root, key: { pem: ed } },
        subject: [[{ type: '1.2.3.4.5', value: 'Ü' }], [{ type: 'commonName', value: 'x', encoding: 'printable' }]],
        extensions: [{ name: 'subjectKeyIdentifier' }, { name: 'authorityKeyIdentifier' }],
      }),
    );
    // the config byte for byte: one start-up section, declaring the identifier OpenSSL doesn't know and the string
    // type asked for, then the rest
    assert.equal(
      recipe.files['certificate.cnf'],
      [
        '[default]',
        'openssl_conf = startup',
        '',
        '[startup]',
        'oid_section = identifiers',
        'stbl_section = strings',
        '',
        '[identifiers]',
        'cert3_attribute_1 = 1.2.3.4.5',
        '',
        '[strings]',
        'CN = mask:PRINTABLESTRING,flags:nomask',
        '',
        '[req]',
        'prompt = no',
        'utf8 = yes',
        'distinguished_name = subject',
        'string_mask = utf8only',
        'x509_extensions = extensions',
        '',
        '[subject]',
        '',
        '[extensions]',
        'subjectKeyIdentifier = hash',
        'authorityKeyIdentifier = keyid:always',
        '',
      ].join('\n'),
    );
    const told = JSON.stringify(recipe);
    for (const secret of [CHALLENGE, ed.split('\n')[1]!, csr.split('\n')[1]!]) assert.ok(!told.includes(secret));
    // the key is replayed unencrypted, and OpenSSL ignores the passphrase for it, so any one-time passphrase does
    const { folder } = await replay(scratch, recipe, { 'private key': ed, 'one-time key passphrase': 'any', CSR: csr });
    const replayed = (await readFile(join(folder, 'certificate.pem'), 'utf8')).replace(/\r\n/g, '\n');
    assert.equal(replayed, certificate);
  });

  test('can be stopped, and refuses options it does not know or that are missing', async () => {
    await rejectsWith(
      openssl.certificate.sign(options({ signal: AbortSignal.abort() })),
      'ABORTED',
      /stopped by the caller/,
    );
    await refuses({ days: 30 }, /options has no option "days"/);
    await refuses({ csr: 'x' }, /csr must be one CSR in PEM form/);
    await refuses(
      { ca: { certificate: 'x', key: { pem: caKey } } },
      /ca\.certificate must be one certificate in PEM form/,
    );
    await refuses({ ca: { certificate: caCertificate, key: { pem: 'x' } } }, /ca\.key\.pem must be a private key/);
    await refuses({ ca: undefined }, /ca must be a plain object/);
    await refuses({ subject: undefined }, /subject must be a list of RDNs/);
    await refuses(
      { subject: cn('x').concat(Array(400).fill([{ type: 'title', value: 'x'.repeat(60) }])) },
      /at most 24000/,
    );
  });
});

describe('certificate: validity and serial number', () => {
  test('switches to GeneralizedTime in 2050, and takes any real time', async () => {
    const { notBefore, notAfter } = await sign({
      validity: { notBefore: '2049-12-31T23:59:59Z', notAfter: '2050-01-01T00:00:00Z' },
    });
    assert.deepEqual([notBefore.tag, notBefore.content.toString()], [0x17, '491231235959Z']);
    assert.deepEqual([notAfter.tag, notAfter.content.toString()], [0x18, '20500101000000Z']);
    const open = await sign({ validity: { ...VALIDITY, notAfter: '9999-12-31T23:59:59Z' } });
    assert.equal(open.notAfter.content.toString(), '99991231235959Z');
  });

  test('outliving the CA is allowed', async () => {
    const { notAfter } = await sign({ validity: { ...VALIDITY, notAfter: '2040-01-01T00:00:00Z' } });
    assert.equal(notAfter.content.toString(), '400101000000Z');
  });

  test('refuses other time formats, times that do not exist and an end that is not after the start', async () => {
    for (const notAfter of [
      '2027-12-17',
      '2027-12-17T18:00:00',
      '2027-12-17T18:00:00.000Z',
      '2027-12-17T18:00:00+01:00',
      '2027-02-30T00:00:00Z',
      '2027-12-17T24:00:00Z',
      new Date(),
      undefined,
    ]) {
      await refuses({ validity: { ...VALIDITY, notAfter } }, /validity\.notAfter must be a real UTC time/);
    }
    await refuses({ validity: { ...VALIDITY, notAfter: VALIDITY.notBefore } }, /must be later than/);
    await refuses({ validity: undefined }, /validity must be a plain object/);
  });

  test('issues the serial number given, and otherwise 20 random bytes', async () => {
    for (const [given, issued] of [
      ['01', '01'],
      ['0000a1ff', '00a1ff'],
      ['7F', '7f'],
      ['7f'.repeat(20), '7f'.repeat(20)],
      [`00${'7f'.repeat(20)}`, '7f'.repeat(20)],
    ]) {
      assert.equal((await sign({ serialNumber: given! })).serial, issued);
    }
    const random = [(await sign()).serial, (await sign()).serial];
    assert.ok(random.every((serial) => /^[4-7][0-9a-f]{39}$/.test(serial)));
    assert.notEqual(random[0], random[1]);
  });

  test('refuses a serial number that is zero, negative, too long or not hex', async () => {
    for (const serialNumber of ['', '00', '0000', '1', 'xy', '0x01', '-01', 'ff'.repeat(20), '01'.repeat(21), 1]) {
      await refuses({ serialNumber }, /serialNumber must be hex/);
    }
  });
});

describe('certificate: extensions', () => {
  test('key identifiers: computed, given, and only where listed', async () => {
    const ski = await extension({ name: 'subjectKeyIdentifier' });
    assert.match(ski.value.toString('hex'), /^0414[0-9a-f]{40}$/);
    const caSki = read(caCertificate).extensions.find(({ oid: id }) => id === '2.5.29.14')!;
    const aki = await extension({ name: 'authorityKeyIdentifier' });
    assert.equal(aki.value.toString('hex'), seq(`80${caSki.value.toString('hex').slice(2)}`));
    const given = { name: 'subjectKeyIdentifier', keyIdentifier: '0102ff' } as const;
    assert.equal((await extension(given)).value.toString('hex'), '04030102ff');
    const long = 'ab'.repeat(64);
    const given2 = { name: 'authorityKeyIdentifier', keyIdentifier: long } as const;
    assert.equal((await extension(given2)).value.toString('hex'), seq(tlv('80', long)));
    for (const keyIdentifier of ['', '1', 'zz', 'ab'.repeat(65), 5]) {
      await refuses({ extensions: [{ name: 'subjectKeyIdentifier', keyIdentifier }] }, /keyIdentifier must be 1 to 64/);
    }
  });

  test('a CSR can request a subject key identifier, not an authority one', async () => {
    const request = (extensions: Extension[]) =>
      openssl.csr.create({ key: { pem: leafKey }, subject: cn('x'), extensions });
    const { csr: made } = await request([
      { name: 'subjectKeyIdentifier' },
      { name: 'tlsFeature', features: ['status_request'] },
      { name: 'certificatePolicies', policies: [{ oid: '1.2.3.4' }] },
    ]);
    assert.ok(pemBody(made).includes(Buffer.from('551d0e', 'hex')));
    for (const authority of [
      { name: 'authorityKeyIdentifier' },
      { oid: '2.5.29.35', critical: false, der: '3000' },
    ] as Extension[]) {
      await rejectsWith(request([authority]), 'INVALID_OPTION', /leave it out of the CSR/);
    }
  });

  test('certificate policies: qualifiers in the order given, every string type', async () => {
    const { value, critical } = await extension({
      name: 'certificatePolicies',
      critical: true,
      policies: [
        { oid: '2.5.29.32.0' },
        {
          oid: '1.2.3.4',
          qualifiers: [
            { userNotice: { explicitText: 'BMP:Grüße $x "y"', organization: 'Org, Inc.', noticeNumbers: [1, 200] } },
            { cps: 'https://cps.example.com/a,b?c=$d#e' },
            { userNotice: { explicitText: 'UTF8:plain', encoding: 'visible' } },
            { userNotice: { organization: 'Only' } },
          ],
        },
      ],
    });
    const notice = (...parts: string[]) => seq('06082b06010505070202', seq(...parts));
    const cps = 'https://cps.example.com/a,b?c=$d#e';
    assert.equal(critical, true);
    assert.equal(
      value.toString('hex'),
      seq(
        seq('0604551d2000'),
        seq(
          '06032a0304',
          seq(
            notice(seq(tlv('16', ascii('Org, Inc.')), seq('020101', '020200c8')), tlv('0c', ascii('BMP:Grüße $x "y"'))),
            seq('06082b06010505070201', tlv('16', ascii(cps))),
            notice(tlv('1a', ascii('UTF8:plain'))),
            notice(seq(tlv('16', ascii('Only')), '3000')),
          ),
        ),
      ),
    );
  });

  test('an option given as undefined counts as left out, whichever way it is looked for', async () => {
    const userNotice = { explicitText: 'notice' };
    const policies = (qualifier: Record<string, unknown>): Extension =>
      ({ name: 'certificatePolicies', policies: [{ oid: '1.2.3.4', qualifiers: [qualifier] }] }) as Extension;
    assert.deepEqual(
      await extension(policies({ cps: undefined, userNotice })),
      await extension(policies({ userNotice })),
    );
    const usages: Extension = { name: 'keyUsage', usages: ['digitalSignature'] };
    assert.deepEqual(await extension({ ...usages, der: undefined } as unknown as Extension), await extension(usages));
  });

  test('refuses policies OpenSSL would drop, change or write wrongly', async () => {
    const policies = (list: unknown) => ({ extensions: [{ name: 'certificatePolicies', policies: list }] });
    const notice = (userNotice: unknown) => policies([{ oid: '1.2.3.4', qualifiers: [{ userNotice }] }]);
    await refuses(policies([]), /policies must be a non-empty list/);
    await refuses(policies([{ oid: 'anyPolicy' }]), /policies\[0\]\.oid must be an object identifier/);
    await refuses(policies([{ oid: '1.2.3' }, { oid: '1.2.3' }]), /policies\[1\]\.oid 1\.2\.3 is listed twice/);
    await refuses(policies([{ oid: '1.2.3', qualifiers: [] }]), /qualifiers must be a non-empty list/);
    await refuses(policies([{ oid: '1.2.3', qualifiers: [{}] }]), /either cps or userNotice/);
    await refuses(policies([{ oid: '1.2.3', qualifiers: [{ cps: 'a', userNotice: {} }] }]), /either cps or/);
    await refuses(policies([{ oid: '1.2.3', qualifiers: [{ cps: 'é' }] }]), /cps must be ASCII/);
    await refuses(notice({}), /an explicitText, an organization, or both/);
    await refuses(notice({ explicitText: 'x'.repeat(201) }), /is 201 characters/);
    await refuses(notice({ explicitText: 'é', encoding: 'visible' }), /explicitText must be ASCII/);
    await refuses(notice({ organization: 'O', encoding: 'visible' }), /encoding applies to explicitText/);
    await refuses(notice({ organization: 'é' }), /organization must be ASCII/);
    await refuses(notice({ explicitText: 'x', noticeNumbers: [1] }), /noticeNumbers needs an organization/);
    for (const noticeNumbers of [[], [1.5], [-1], ['1'], '1']) {
      await refuses(notice({ organization: 'O', noticeNumbers }), /noticeNumbers must be a non-empty list/);
    }
  });

  test('CRL distribution points: several points, reasons and a CRL issuer', async () => {
    const { value } = await extension({
      name: 'crlDistributionPoints',
      points: [
        {
          fullName: [
            { type: 'uri', value: 'http://crl.example.com/1,2.crl?a=$b' },
            { type: 'dirName', value: cn('CRL') },
          ],
          reasons: ['keyCompromise', 'cACompromise'],
        },
        { crlIssuer: [{ type: 'dirName', value: cn('Issuer') }] },
      ],
    });
    const name = (text: string) => seq(tlv('31', seq('0603550403', tlv('0c', ascii(text)))));
    assert.equal(
      value.toString('hex'),
      seq(
        seq(
          tlv('a0', tlv('a0', tlv('86', ascii('http://crl.example.com/1,2.crl?a=$b')), tlv('a4', name('CRL')))),
          '81020560',
        ),
        seq(tlv('a2', tlv('a4', name('Issuer')))),
      ),
    );
    const points = (list: unknown) => ({ extensions: [{ name: 'crlDistributionPoints', points: list }] });
    await refuses(points([]), /points must be a non-empty list/);
    await refuses(points([{}]), /points\[0\] must have a fullName, a crlIssuer, or both/);
    await refuses(points([{ reasons: ['superseded'] }]), /must have a fullName/);
    await refuses(points([{ fullName: [] }]), /fullName must be a non-empty list/);
    const fullName = [{ type: 'uri', value: 'http://a' }];
    for (const reasons of [[], ['unused'], ['superseded', 'superseded'], 'superseded']) {
      await refuses(points([{ fullName, reasons }]), /reasons must be a non-empty list of different reasons/);
    }
  });

  test('authority information access: methods by name and identifier, any location', async () => {
    const { value } = await extension({
      name: 'authorityInfoAccess',
      access: [
        { method: 'ocsp', location: { type: 'uri', value: 'http://o.example.com/a,b;c' } },
        { method: 'caIssuers', location: { type: 'dirName', value: cn('CA') } },
        { method: '1.2.3.4', location: { type: 'otherName', oid: '1.2.3', value: { utf8: 'é' } } },
      ],
    });
    assert.equal(
      value.toString('hex'),
      seq(
        seq('06082b06010505073001', tlv('86', ascii('http://o.example.com/a,b;c'))),
        seq('06082b06010505073002', tlv('a4', seq(tlv('31', seq('0603550403', tlv('0c', ascii('CA'))))))),
        seq('06032a0304', tlv('a0', '06022a03', tlv('a0', tlv('0c', ascii('é'))))),
      ),
    );
    const access = (list: unknown) => ({ extensions: [{ name: 'authorityInfoAccess', access: list }] });
    await refuses(access([]), /access must be a non-empty list/);
    await refuses(access([{ method: 'OCSP', location: { type: 'uri', value: 'a' } }]), /method "OCSP" isn't allowed/);
    await refuses(access([{ method: 'ocsp' }]), /access\[0\]\.location must be a plain object/);
  });

  test('TLS features, by name and number', async () => {
    const features = (list: unknown) => ({ extensions: [{ name: 'tlsFeature', features: list }] });
    const { value } = await extension({ name: 'tlsFeature', features: ['status_request', 17, 65535] });
    assert.equal(value.toString('hex'), seq('020105', '020111', '020300ffff'));
    for (const list of [[], ['x'], [65536], [-1], ['status_request', 5], 'status_request']) {
      await refuses(features(list), /features must be a non-empty list of different features/);
    }
  });

  test('come in the recommended order, or as given, with custom ones last', async () => {
    const extensions: Extension[] = [
      { oid: '1.2.3.4', critical: false, der: '0500' },
      { name: 'tlsFeature', features: ['status_request'] },
      { name: 'keyUsage', usages: ['digitalSignature'] },
      { name: 'subjectKeyIdentifier' },
      { name: 'authorityKeyIdentifier' },
    ];
    const order = async (ordering: 'recommended' | 'asGiven') =>
      (await sign({ extensions, ordering })).extensions.map(({ oid: id }) => id);
    const given = ['1.2.3.4', '1.3.6.1.5.5.7.1.24', '2.5.29.15', '2.5.29.14', '2.5.29.35'];
    assert.deepEqual(await order('asGiven'), given);
    assert.deepEqual(await order('recommended'), [...given.slice(3), given[2], given[1], '1.2.3.4']);
    // OpenSSL swaps these two, whatever the config says
    const swapped: Extension[] = [{ name: 'authorityKeyIdentifier' }, { name: 'subjectKeyIdentifier' }];
    await refuses({ extensions: swapped, ordering: 'asGiven' }, /list it after subjectKeyIdentifier/);
    await sign({ extensions: swapped });
  });

  test('a key identifier on its own keeps its place', async () => {
    for (const name of ['authorityKeyIdentifier', 'subjectKeyIdentifier'] as const) {
      const id = name === 'authorityKeyIdentifier' ? '2.5.29.35' : '2.5.29.14';
      const usage: Extension = { name: 'keyUsage', usages: ['digitalSignature'] };
      const custom: Extension = { oid: '1.2.3.4', critical: false, der: '0500' };
      const issued = async (extensions: Extension[], ordering: 'recommended' | 'asGiven') =>
        (await sign({ extensions, ordering })).extensions.map(({ oid: issuedId }) => issuedId);
      assert.deepEqual(await issued([{ name }, usage, custom], 'asGiven'), [id, '2.5.29.15', '1.2.3.4']);
      assert.deepEqual(await issued([usage, { name }, custom], 'asGiven'), ['2.5.29.15', id, '1.2.3.4']);
      assert.deepEqual(await issued([custom, usage, { name }], 'asGiven'), ['1.2.3.4', '2.5.29.15', id]);
      assert.deepEqual(await issued([custom, usage, { name }], 'recommended'), [id, '2.5.29.15', '1.2.3.4']);
    }
  });

  test('a list with a hole is refused, wherever it is', async () => {
    const hole = <T>(item: T): T[] => Object.assign([] as T[], { 1: item });
    await refuses({ subject: hole([{ type: 'title', value: 'x' }]) }, /subject is a list with a missing item/);
    await refuses({ extensions: hole({ name: 'subjectKeyIdentifier' }) }, /extensions is a list with a missing item/);
    await refuses(
      { extensions: [{ name: 'subjectAltName', names: hole({ type: 'dns', value: 'a' }) }] },
      /extensions\[0\]\.names is a list with a missing item/,
    );
    // another property on the list doesn't hide the hole (ADR 0005: the missing item is refused, not skipped)
    await refuses(
      { subject: Object.assign(hole([{ type: 'title', value: 'x' }]), { extra: 1 }) },
      /subject is a list with a missing item/,
    );
  });
});

describe('string type per attribute', () => {
  const attribute = (type: string, value: string, encoding?: TextAttribute['encoding']): Attribute[] => [
    encoding === undefined ? { type, value } : { type, value, encoding },
  ];

  test('in certificates and CSRs, for known, dotted and unknown types', async () => {
    const subject: Subject = [
      attribute('organizationName', 'Ünï'),
      attribute('2.5.4.11', 'unit', 'printable'),
      attribute('commonName', 'a_b@c', 'ia5'),
      attribute('1.2.3.4.5', 'x', 'printable'),
      attribute('countryName', 'US', 'printable'),
    ];
    const expected = [
      [['2.5.4.10', TAG.UTF8, 'Ünï']],
      [[OU, TAG.PRINTABLE, 'unit']],
      [[CN, TAG.IA5, 'a_b@c']],
      [['1.2.3.4.5', TAG.PRINTABLE, 'x']],
      [['2.5.4.6', TAG.PRINTABLE, 'US']],
    ];
    assert.deepEqual((await sign({ subject, ordering: 'asGiven' })).subject, expected);
    const request = await openssl.csr.create({ key: { pem: leafKey }, subject, ordering: 'asGiven' });
    assert.deepEqual(names(child(parse(pemBody(request.csr)), 0, 1)), expected);
    const self = await openssl.certificate.selfSign({
      key: { pem: leafKey },
      subject,
      ordering: 'asGiven',
      validity: VALIDITY,
    });
    assert.deepEqual(read(self.certificate).subject, expected);
  });

  test('every named type has the object identifier OpenSSL gives it', async () => {
    const { stdout } = await openssl.run('objects', { args: ['list', '-objects'] });
    const lines = stdout.toString().split(/\r?\n/);
    for (const type of SUBJECT_TYPES) {
      const line = lines.find(
        (text) => text.endsWith(`, ${SUBJECT_OIDS[type]}`) || text.endsWith(`= ${SUBJECT_OIDS[type]}`),
      );
      assert.ok(line?.split(/ = |, /).includes(type), `${type}: ${String(line)}`);
    }
  });

  test("overrides 'printableWherePossible', which still picks one per value", async () => {
    const { subject } = await sign({
      subject: [attribute('commonName', 'plain', 'utf8'), attribute('title', 'a_b'), attribute('title', 'ab')],
      stringEncoding: 'printableWherePossible',
    });
    assert.deepEqual(subject, [
      [[CN, TAG.UTF8, 'plain']],
      [['2.5.4.12', TAG.UTF8, 'a_b']],
      [['2.5.4.12', TAG.PRINTABLE, 'ab']],
    ]);
  });

  test('refuses one type written two ways, wherever the other is', async () => {
    const printable = attribute('commonName', 'a', 'printable');
    const message = /would be written as utf8, but another .* asks for printable/;
    await refuses({ subject: [printable, attribute('commonName', 'b')] }, message);
    await refuses({ subject: [printable, attribute('2.5.4.3', 'b', 'utf8')] }, message);
    const dirName = { type: 'dirName', value: cn('x') };
    for (const extension of [
      { name: 'subjectAltName', names: [dirName] },
      { name: 'authorityInfoAccess', access: [{ method: 'ocsp', location: dirName }] },
      { name: 'crlDistributionPoints', points: [{ fullName: [dirName] }] },
      { name: 'crlDistributionPoints', points: [{ crlIssuer: [dirName] }] },
    ]) {
      await refuses(
        { subject: [printable], extensions: [extension] },
        /extensions\[0\].*value\[0\]\[0\] would be written/,
      );
    }
    await rejectsWith(
      openssl.csr.create({
        key: { pem: leafKey },
        subject: [attribute('unstructuredName', 'a', 'printable')],
        attributes: { unstructuredName: 'b' },
      }),
      'INVALID_OPTION',
      /attributes\.unstructuredName would be written as utf8/,
    );
    await sign({ subject: [printable, attribute('2.5.4.3', 'b', 'printable')] });
  });

  test('decides the string type of every type outside SUBJECT_TYPES, whatever OpenSSL would pick', async () => {
    // OpenSSL's own: PrintableString for a country's three letters, NumericString for INN, UTF8String for dnsName
    for (const [type, value, encoding, tag] of [
      ['2.5.4.98', 'USA', 'utf8', TAG.UTF8],
      ['1.2.643.3.131.1.1', '123456789012', 'utf8', TAG.UTF8],
      ['1.2.643.3.131.1.1', '123456789012', 'ia5', TAG.IA5],
      ['2.5.4.100', 'ab', 'printable', TAG.PRINTABLE],
      ['1.2.840.113549.1.9.20', 'name', 'utf8', TAG.UTF8],
    ] as const) {
      const subject = [attribute(type, value, encoding)];
      const { subject: issued } = await sign({ subject, stringEncoding: 'printableWherePossible' });
      assert.deepEqual(issued, [[[type, tag, value]]]);
    }
    // the one such type whose own string type is known: an encoding that is the value's own leaves the others alone
    const challenge = '1.2.840.113549.1.9.7';
    const { subject: issued } = await sign({
      subject: [
        attribute(challenge, 'a_b', 'utf8'),
        attribute(challenge, 'ab', 'printable'),
        attribute(challenge, 'x'),
      ],
      stringEncoding: 'printableWherePossible',
    });
    assert.deepEqual(issued, [
      [[challenge, TAG.UTF8, 'a_b']],
      [[challenge, TAG.PRINTABLE, 'ab']],
      [[challenge, TAG.PRINTABLE, 'x']],
    ]);
    await refuses(
      { subject: [attribute('1.2.3.4', 'a', 'utf8'), attribute('1.2.3.4', 'b')] },
      /would be written as OpenSSL's default for the type/,
    );
  });

  test("refuses a string type the attribute never takes, or that can't hold the value", async () => {
    await refuses({ subject: [attribute('countryName', 'US', 'utf8')] }, /must be printable, the only string type/);
    await refuses({ subject: [attribute('emailAddress', 'a@b', 'utf8')] }, /must be ia5, the only string type/);
    await refuses({ subject: [attribute('commonName', 'a_b', 'printable')] }, /a PrintableString can't hold/);
    await refuses({ subject: [attribute('commonName', 'é', 'ia5')] }, /must be ASCII/);
    await refuses({ subject: [[{ type: 'commonName', value: 'a', encoding: 'bmp' }]] }, /encoding must be utf8 or/);
  });

  test("checks LDAP's mail, which OpenSSL limits to 256 characters", async () => {
    const mail = '0.9.2342.19200300.100.1.3';
    const { subject } = await sign({ subject: [attribute(mail, 'a'.repeat(256))] });
    assert.deepEqual(subject, [[[mail, TAG.IA5, 'a'.repeat(256)]]]);
    await refuses({ subject: [attribute(mail, 'a'.repeat(257))] }, /is 257 characters; mail allows at most 256/);
  });
});

describe('certificate.selfSign', () => {
  const root = (changes: Partial<SelfSignOptions> = {}) =>
    openssl.certificate.selfSign({ key: { pem: caKey }, subject: cn('Root'), validity: CA_VALIDITY, ...changes });

  test('issues a root whose issuer is its subject, with exactly the extensions listed', async () => {
    const { certificate } = await root({
      extensions: [
        { name: 'basicConstraints', ca: true, pathLength: 1 },
        { name: 'subjectKeyIdentifier' },
        { name: 'authorityKeyIdentifier' },
      ],
    });
    const x509 = new X509Certificate(certificate);
    assert.ok(x509.ca && x509.verify(x509.publicKey));
    const { subject, issuer, extensions } = read(certificate);
    assert.deepEqual(subject, issuer);
    assert.deepEqual(
      extensions.map(({ oid: id }) => id),
      ['2.5.29.14', '2.5.29.35', '2.5.29.19'],
    );
    assert.equal(inner({ content: extensions[0]!.value } as Node).tag, 0x04);
    assert.deepEqual(read((await root()).certificate).extensions, []);
    const alone = async (extension: Extension) =>
      read((await root({ extensions: [extension] })).certificate).extensions;
    assert.equal((await alone({ name: 'subjectKeyIdentifier' })).length, 1);
    assert.equal((await alone({ name: 'authorityKeyIdentifier', keyIdentifier: 'a1' })).length, 1);
    await rejectsWith(alone({ name: 'authorityKeyIdentifier' }), 'INVALID_OPTION', /list subjectKeyIdentifier too/);
    const [, given] = read(
      (
        await root({
          extensions: [{ name: 'subjectKeyIdentifier', keyIdentifier: 'a1b2' }, { name: 'authorityKeyIdentifier' }],
        })
      ).certificate,
    ).extensions;
    assert.equal(given?.value.toString('hex'), seq('8002a1b2'));
  });

  test('takes an empty subject, and its recipe replays', async () => {
    const ed = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    const { certificate, recipe } = await root({ key: { pem: ed }, subject: [] });
    assert.deepEqual(read(certificate).subject, []);
    const { folder } = await replay(scratch, recipe, { 'private key': ed, 'one-time key passphrase': 'any' });
    assert.equal((await readFile(join(folder, 'certificate.pem'), 'utf8')).replace(/\r\n/g, '\n'), certificate);
  });

  test('refuses a CSR or a CA: it signs its own key', async () => {
    await rejectsWith(root({ csr } as Partial<SelfSignOptions>), 'INVALID_OPTION', /has no option "csr"/);
  });
});

describe('certificate: CA constraints', () => {
  const CA: Extension = { name: 'basicConstraints', ca: true };
  const constrained = async (extension: Extension) => {
    const { extensions } = await sign({ extensions: [CA, extension] });
    assert.equal(extensions.length, 2, 'only what was listed');
    return extensions[1]!;
  };
  const set = (...parts: string[]) => tlv('31', ...parts);
  const organization = (value: string) => seq(set(seq('060355040a', tlv('0c', ascii(value)))));

  test('nameConstraints: every type, permitted then excluded in the order given, critical by default', async () => {
    const {
      oid: id,
      critical,
      value,
    } = await constrained({
      name: 'nameConstraints',
      permitted: [
        { type: 'dns', value: 'example.com' },
        { type: 'ip', value: '10.0.0.0/8' },
        { type: 'ip', value: '2001:db8::/32' },
        { type: 'email', value: '.example.com' },
        { type: 'email', value: 'boss@example.com' },
        { type: 'uri', value: 'example.org' },
        { type: 'dirName', value: [[{ type: 'organizationName', value: 'Example' }]] },
      ],
      excluded: [
        { type: 'dns', value: 'bad.example.com' },
        { type: 'ip', value: '0.0.0.0/0' },
        { type: 'ip', value: '::/0' },
      ],
    });
    assert.equal(id, '2.5.29.30');
    assert.equal(critical, true);
    const subtree = (name: string) => seq(name);
    assert.equal(
      value.toString('hex'),
      seq(
        tlv(
          'a0',
          subtree(tlv('82', ascii('example.com'))),
          subtree(tlv('87', '0a000000ff000000')),
          subtree(tlv('87', `20010db8${'0'.repeat(24)}ffffffff${'0'.repeat(24)}`)),
          subtree(tlv('81', ascii('.example.com'))),
          subtree(tlv('81', ascii('boss@example.com'))),
          subtree(tlv('86', ascii('example.org'))),
          subtree(tlv('a4', organization('Example'))),
        ),
        tlv(
          'a1',
          subtree(tlv('82', ascii('bad.example.com'))),
          subtree(tlv('87', '0000000000000000')),
          subtree(tlv('87', '0'.repeat(64))),
        ),
      ),
    );
  });

  test('nameConstraints: excluded alone, non-critical when asked, directory names by the subject rules', async () => {
    const excluded = await constrained({
      name: 'nameConstraints',
      critical: false,
      excluded: [{ type: 'dirName', value: [[{ type: 'countryName', value: 'US' }]] }],
    });
    assert.equal(excluded.critical, false);
    assert.equal(
      excluded.value.toString('hex'),
      seq(tlv('a1', seq(tlv('a4', seq(set(seq('0603550406', tlv('13', ascii('US'))))))))),
    );
    await refuses(
      {
        extensions: [
          CA,
          { name: 'nameConstraints', permitted: [{ type: 'dirName', value: [[{ type: 'commonName', value: 'é' }]] }] },
        ],
      },
      /extensions\[1\]\.permitted\[0\]\.value\[0\]\[0\]\.value must be ASCII: OpenSSL reads directory names as ASCII/,
    );
  });

  test('policyConstraints and inhibitAnyPolicy, critical by default', async () => {
    const both = await constrained({ name: 'policyConstraints', requireExplicitPolicy: 0, inhibitPolicyMapping: 1 });
    assert.deepEqual(
      [both.oid, both.critical, both.value.toString('hex')],
      ['2.5.29.36', true, seq('800100', '810101')],
    );
    const one = await constrained({ name: 'policyConstraints', critical: false, inhibitPolicyMapping: 255 });
    assert.deepEqual([one.critical, one.value.toString('hex')], [false, seq('810200ff')]);
    const any = await constrained({ name: 'inhibitAnyPolicy', skipCerts: 2 });
    assert.deepEqual([any.oid, any.critical, any.value.toString('hex')], ['2.5.29.54', true, '020102']);
  });

  test('come in the recommended order, and go into CSRs too', async () => {
    const extensions: Extension[] = [
      { name: 'nameConstraints', permitted: [{ type: 'dns', value: 'example.com' }] },
      { name: 'inhibitAnyPolicy', skipCerts: 0 },
      { name: 'policyConstraints', requireExplicitPolicy: 0 },
      CA,
    ];
    const { extensions: issued } = await sign({ extensions });
    assert.deepEqual(
      issued.map((extension) => extension.oid),
      ['2.5.29.19', '2.5.29.36', '2.5.29.54', '2.5.29.30'],
    );
    const request = await openssl.csr.create({ key: { pem: leafKey }, subject: cn('Sub CA'), extensions });
    const requested = child(parse(pemBody(request.csr)), 0, 3, 0, 1, 0).children.map((extension) =>
      oid(child(extension, 0)),
    );
    assert.deepEqual(requested, ['2.5.29.19', '2.5.29.36', '2.5.29.54', '2.5.29.30']);
  });

  test('refuses them outside a CA certificate', async () => {
    for (const extension of [
      { name: 'nameConstraints', permitted: [{ type: 'dns', value: 'example.com' }] },
      { name: 'policyConstraints', requireExplicitPolicy: 0 },
      { name: 'inhibitAnyPolicy', skipCerts: 0 },
    ] as Extension[]) {
      const name = (extension as { name: string }).name;
      const message = new RegExp(
        `extensions\\[0\\] is ${name}, which only a CA certificate can have \\(RFC 5280\\); add \\{ name: 'basicConstraints', ca: true \\}, or leave ${name} out`,
      );
      await refuses({ extensions: [extension] }, message);
      await refuses({ extensions: [extension, { name: 'basicConstraints', ca: false }] }, message);
      await rejectsWith(
        openssl.csr.create({ key: { pem: leafKey }, subject: cn('x'), extensions: [extension] }),
        'INVALID_OPTION',
        message,
      );
    }
  });

  test('refuses name constraints that are empty, not RFC 5280 syntax, or that verifiers reject', async () => {
    const refusesConstraint = (constraint: unknown, message: RegExp, list = 'permitted') =>
      refuses({ extensions: [CA, { name: 'nameConstraints', [list]: [constraint] }] }, message);
    await refuses(
      { extensions: [CA, { name: 'nameConstraints' }] },
      /extensions\[1\] needs permitted, excluded or both/,
    );
    await refuses(
      { extensions: [CA, { name: 'nameConstraints', excluded: [] }] },
      /extensions\[1\]\.excluded must be a non-empty list/,
    );
    await refusesConstraint(
      { type: 'dns', value: '' },
      /a constraint on no DNS names at all isn't supported yet/,
      'excluded',
    );
    await refusesConstraint(
      { type: 'dns', value: '.example.com' },
      /starts with a dot, which isn't DNS constraint syntax \(RFC 5280 4\.2\.1\.10\); write "example\.com"/,
    );
    for (const value of ['*.example.com', 'example.com.', 'exa mple.com', '-a.example.com', 'bücher.example', 'a..b']) {
      await refusesConstraint({ type: 'dns', value }, /must be a host name of whole labels/);
    }
    for (const value of ['@example.com', 'a b@example.com', 'user@', 'user@.example.com']) {
      await refusesConstraint({ type: 'email', value }, /must be a (mailbox|host name)/);
    }
    // local parts OpenSSL writes but Go can't parse
    for (const local of ['a"b', 'a;b', 'a,b', 'a(b', 'a..b', '.a', 'a.', 'copy:a', 'a\\b']) {
      await refusesConstraint(
        { type: 'email', value: `${local}@example.com` },
        /a mailbox's local part is letters, digits and .* with single dots between them, as Go reads it/,
      );
    }
    for (const value of ["o'brien+tag@example.com", 'a.b.c@example.com', 'x#y$z@example.com']) {
      await sign({ extensions: [CA, { name: 'nameConstraints', permitted: [{ type: 'email', value }] }] });
    }
    for (const [type, value, range] of [
      ['dns', '10.0.0.1', '10.0.0.1/32'],
      ['uri', '10.0.0.1', '10.0.0.1/32'],
      ['email', 'a@10.0.0.1', '10.0.0.1/32'],
      ['email', '.10.0.0.1', '10.0.0.1/32'],
      ['dns', '.10.0.0.1', '10.0.0.1/32'],
    ] as const) {
      await refusesConstraint(
        { type, value },
        new RegExp(
          `is an IP address, which a host constraint never matches; constrain it as \\{ type: 'ip', value: '${range.replace(/\./g, '\\.')}' \\}`,
        ),
      );
    }
    await refusesConstraint({ type: 'dns', value: '.' }, /must be a host name of whole labels/);
    // only an excluded empty name means "no DNS names"; a permitted one is just not a name
    await refusesConstraint({ type: 'dns', value: '' }, /permitted\[0\]\.value must be a host name of whole labels/);
    await refusesConstraint(
      { type: 'ip', value: '::ffff:10.0.0.0/104' },
      /::ffff:10\.0\.0\.0\/104 is an IPv4 range written as IPv6, which never matches an IPv4 address; write 10\.0\.0\.0\/8/,
    );
    // the older ways of writing an IPv4 address in IPv6 (RFC 4291 2.5.5.1, RFC 6052)
    for (const value of ['::10.0.0.0/104', '::ffff:0:10.0.0.0/104']) {
      await refusesConstraint(
        { type: 'ip', value },
        new RegExp(
          `${value.replace(/\./g, '\\.')} is an IPv4 range written as IPv6, which never matches an IPv4 address; write 10\\.0\\.0\\.0/8`,
        ),
        'excluded',
      );
    }
    for (const value of ['https://example.com', 'example.com:443', 'example.com/path']) {
      await refusesConstraint({ type: 'uri', value }, /without a scheme, port or path/);
    }
    for (const value of ['10.0.0.0', '10.0.0.0/33', '2001:db8::/129', '10.0.0.0/08', 'fe80::%eth0/64', 'x/8']) {
      await refusesConstraint({ type: 'ip', value }, /must be an IP range in CIDR form, such as 10\.0\.0\.0\/8/);
    }
    await refusesConstraint(
      { type: 'ip', value: '10.1.0.0/8' },
      /10\.1\.0\.0\/8 has bits set beyond its \/8 prefix; write the range's first address, 10\.0\.0\.0\/8/,
    );
    await refusesConstraint(
      { type: 'ip', value: '2001:db8::1/32' },
      /write the range's first address, 2001:db8:0:0:0:0:0:0\/32/,
    );
    for (const type of ['otherName', 'registeredId']) {
      await refusesConstraint(
        { type, value: '1.2.3' },
        new RegExp(
          `type ${type} can't be constrained: OpenSSL and Go reject the certificates under a CA with such a constraint`,
        ),
      );
    }
    await refusesConstraint({ type: 'dns', value: 'example.com', minimum: 0 }, /has no option "minimum"/);
  });

  test('refuses policy numbers OpenSSL would take but verifiers read wrongly', async () => {
    await refuses(
      { extensions: [CA, { name: 'policyConstraints' }] },
      /needs requireExplicitPolicy, inhibitPolicyMapping or both/,
    );
    for (const value of [-1, 256, 1.5, '1', 2 ** 80]) {
      await refuses(
        { extensions: [CA, { name: 'policyConstraints', requireExplicitPolicy: value }] },
        /requireExplicitPolicy must be a whole number from 0 to 255/,
      );
      await refuses(
        { extensions: [CA, { name: 'inhibitAnyPolicy', skipCerts: value }] },
        /skipCerts must be a whole number from 0 to 255/,
      );
    }
  });
});

describe('certificate: RSA-PSS signatures', () => {
  let rsaKey: string;
  let rsaCa: string;
  const sha = { sha256: '01', sha384: '02', sha512: '03' } as const;
  // the encodings the CA/Browser Forum allows (Baseline Requirements 7.1.3.2.1): MGF1 with the same hash, and a salt
  // as long as the hash
  const pss = (hash: keyof typeof sha) => {
    const algorithm = seq(`06096086480165030402${sha[hash]}`, '0500');
    const salt = { sha256: '20', sha384: '30', sha512: '40' }[hash];
    return seq(
      '06092a864886f70d01010a',
      seq(tlv('a0', algorithm), tlv('a1', seq('06092a864886f70d010108', algorithm)), tlv('a2', `0201${salt}`)),
    );
  };
  const algorithms = (pem: string) => {
    const top = parse(pemBody(pem));
    return [child(top, 0, 2).bytes.toString('hex'), child(top, 1).bytes.toString('hex')];
  };

  before(async () => {
    rsaKey = (await openssl.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey;
    rsaCa = (
      await openssl.certificate.selfSign({
        key: { pem: rsaKey },
        subject: cn('RSA CA'),
        validity: CA_VALIDITY,
        extensions: [CA_BASIC, { name: 'subjectKeyIdentifier' }],
        signature: { padding: 'pss', hash: 'sha512' },
      })
    ).certificate;
  });
  const CA_BASIC: Extension = { name: 'basicConstraints', ca: true };

  test('signs certificates and CSRs with exactly the allowed PSS encodings, for each hash', async () => {
    assert.deepEqual(algorithms(rsaCa), [pss('sha512'), pss('sha512')]);
    for (const hash of ['sha256', 'sha384', 'sha512'] as const) {
      const { certificate } = await openssl.certificate.sign(
        options({ ca: { certificate: rsaCa, key: { pem: rsaKey } }, signature: { padding: 'pss', hash } }),
      );
      assert.deepEqual(algorithms(certificate), [pss(hash), pss(hash)]);
      assert.ok(new X509Certificate(certificate).verify(new X509Certificate(rsaCa).publicKey));
      const request = await openssl.csr.create({
        key: { pem: rsaKey },
        subject: cn('x'),
        signature: { padding: 'pss', hash },
      });
      assert.equal(child(parse(pemBody(request.csr)), 1).bytes.toString('hex'), pss(hash));
    }
    const { certificate } = await openssl.certificate.sign(
      options({ ca: { certificate: rsaCa, key: { pem: rsaKey } }, signature: { padding: 'pss' } }),
    );
    assert.deepEqual(algorithms(certificate), [pss('sha256'), pss('sha256')], 'sha256 when no hash is given');
  });

  test('pkcs1 is the default, and can be asked for', async () => {
    const sha256WithRSA = seq('06092a864886f70d01010b', '0500');
    for (const signature of [{}, { padding: 'pkcs1' as const }]) {
      const { certificate, recipe } = await openssl.certificate.sign(
        options({ ca: { certificate: rsaCa, key: { pem: rsaKey } }, signature }),
      );
      assert.deepEqual(algorithms(certificate), [sha256WithRSA, sha256WithRSA]);
      if ('padding' in signature) assert.ok(recipe.steps[0]!.argv.includes('rsa_padding_mode:pkcs1'));
    }
  });

  test('its recipe carries the PSS options and replays', async () => {
    const { recipe } = await openssl.certificate.sign(
      options({ ca: { certificate: rsaCa, key: { pem: rsaKey } }, signature: { padding: 'pss', hash: 'sha384' } }),
    );
    const argv = recipe.steps[0]!.argv;
    for (const option of ['-sha384', 'rsa_padding_mode:pss', 'rsa_pss_saltlen:digest', 'rsa_mgf1_md:sha384']) {
      assert.ok(argv.includes(option), option);
    }
    const { folder } = await replay(scratch, recipe, {
      'private key': rsaKey,
      'one-time key passphrase': 'any',
      CSR: csr,
    });
    const replayed = await readFile(join(folder, 'certificate.pem'), 'utf8');
    assert.deepEqual(algorithms(replayed), [pss('sha384'), pss('sha384')]);
  });

  test('refuses padding for keys that are not RSA, and a bad padding', async () => {
    const ed = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    for (const [key, type] of [
      [caKey, 'ec'],
      [ed, 'ed25519'],
    ] as const) {
      await rejectsWith(
        openssl.certificate.sign(
          options({ ca: { certificate: caCertificate, key: { pem: key } }, signature: { padding: 'pss' } }),
        ),
        'INVALID_OPTION',
        new RegExp(
          `signature\\.padding applies only to RSA keys, and this is a ${type} key; leave signature\\.padding out`,
        ),
      );
    }
    await refuses({ signature: { padding: 'oaep' } }, /signature\.padding must be pkcs1 or pss/);
    await refuses({ signature: { saltLength: 32 } }, /signature has no option "saltLength"/);
  });

  test('a key restricted to PSS signs PSS, with its own hash', async () => {
    const restricted = await openssl.run('restricted key', {
      args: [
        ...['genpkey', '-algorithm', 'RSA-PSS', '-pkeyopt', 'rsa_keygen_bits:2048'],
        ...['-pkeyopt', 'rsa_pss_keygen_md:sha384', '-pkeyopt', 'rsa_pss_keygen_mgf1_md:sha384'],
        ...['-pkeyopt', 'rsa_pss_keygen_saltlen:48'],
      ],
    });
    const key = { pem: restricted.stdout.toString() };
    const selfSigned = (signature: SignatureOptions) =>
      openssl.certificate.selfSign({ key, subject: cn('PSS'), validity: CA_VALIDITY, signature });
    for (const signature of [{}, { padding: 'pss' }, { hash: 'sha384' }] as SignatureOptions[]) {
      const { certificate } = await selfSigned(signature);
      assert.deepEqual(algorithms(certificate), [pss('sha384'), pss('sha384')], JSON.stringify(signature));
    }
    // as a CA signing certificates, and in its own CSR
    const restrictedCa = (
      await openssl.certificate.selfSign({
        key,
        subject: cn('PSS CA'),
        validity: CA_VALIDITY,
        extensions: [CA_BASIC, { name: 'subjectKeyIdentifier' }],
      })
    ).certificate;
    for (const signature of [{}, { padding: 'pss' }, { hash: 'sha384' }] as SignatureOptions[]) {
      const { certificate } = await openssl.certificate.sign(
        options({ ca: { certificate: restrictedCa, key }, signature }),
      );
      assert.deepEqual(algorithms(certificate), [pss('sha384'), pss('sha384')], JSON.stringify(signature));
      const request = await openssl.csr.create({ key, subject: cn('x'), signature });
      assert.equal(
        child(parse(pemBody(request.csr)), 1).bytes.toString('hex'),
        pss('sha384'),
        JSON.stringify(signature),
      );
    }
    await rejectsWith(
      selfSigned({ padding: 'pkcs1' }),
      'INVALID_OPTION',
      /signature\.padding 'pkcs1' can't be used with this RSA key, which is restricted to PSS signatures; leave signature\.padding out, or use 'pss'/,
    );
    await rejectsWith(
      selfSigned({ hash: 'sha256' }),
      'INVALID_OPTION',
      /this RSA-PSS key is restricted to sha384; use signature\.hash 'sha384', or leave it out/,
    );
  });

  test('refuses a key restricted to PSS parameters the CA/Browser Forum does not allow, even when nothing is asked', async () => {
    const generate = (...options: string[]) =>
      openssl.run('restricted key', {
        args: [
          'genpkey',
          '-algorithm',
          'RSA-PSS',
          '-pkeyopt',
          'rsa_keygen_bits:2048',
          ...options.flatMap((o) => ['-pkeyopt', o]),
        ],
      });
    for (const [options, described] of [
      [
        ['rsa_pss_keygen_md:sha256', 'rsa_pss_keygen_mgf1_md:sha512', 'rsa_pss_keygen_saltlen:32'],
        'sha256 with MGF1 sha512 and a 32-byte salt',
      ],
      [
        ['rsa_pss_keygen_md:sha256', 'rsa_pss_keygen_mgf1_md:sha256', 'rsa_pss_keygen_saltlen:20'],
        'sha256 with MGF1 sha256 and a 20-byte salt',
      ],
      [
        ['rsa_pss_keygen_md:sha1', 'rsa_pss_keygen_mgf1_md:sha1', 'rsa_pss_keygen_saltlen:20'],
        'sha1 with MGF1 sha1 and a 20-byte salt',
      ],
    ] as const) {
      const key = { pem: (await generate(...options)).stdout.toString() };
      for (const signature of [{}, { padding: 'pss' }] as SignatureOptions[]) {
        await rejectsWith(
          openssl.certificate.selfSign({ key, subject: cn('PSS'), validity: CA_VALIDITY, signature }),
          'INVALID_OPTION',
          new RegExp(
            `this RSA-PSS key is restricted to ${described}, which isn't an encoding the CA/Browser Forum allows`,
          ),
        );
      }
    }
    // a PSS key without restrictions signs with the allowed encoding
    const open = { pem: (await generate()).stdout.toString() };
    const { certificate } = await openssl.certificate.selfSign({
      key: open,
      subject: cn('PSS'),
      validity: CA_VALIDITY,
    });
    assert.deepEqual(algorithms(certificate), [pss('sha256'), pss('sha256')]);
  });

  test('refuses PSS with a hash too long for the key', async () => {
    const small = (
      await openssl.run('small key', { args: ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:1024'] })
    ).stdout.toString();
    await rejectsWith(
      openssl.certificate.selfSign({
        key: { pem: small },
        subject: cn('small'),
        validity: CA_VALIDITY,
        signature: { padding: 'pss', hash: 'sha512' },
      }),
      'INVALID_OPTION',
      /signature\.hash sha512 is too long for PSS with this 1024-bit RSA key; use a shorter signature\.hash, or a key of 2048 bits or more/,
    );
    await openssl.certificate.selfSign({
      key: { pem: small },
      subject: cn('small'),
      validity: CA_VALIDITY,
      signature: { padding: 'pss', hash: 'sha384' },
    });
    // a key restricted to PSS without parameters signs with sha256 unless asked otherwise
    const tiny = (
      await openssl.run('tiny key', { args: ['genpkey', '-algorithm', 'RSA-PSS', '-pkeyopt', 'rsa_keygen_bits:512'] })
    ).stdout.toString();
    await rejectsWith(
      openssl.certificate.selfSign({ key: { pem: tiny }, subject: cn('tiny'), validity: CA_VALIDITY }),
      'INVALID_OPTION',
      /this 512-bit RSA key is too small for PSS with sha256; use a key of 2048 bits or more/,
    );
  });
});

describe('explain', () => {
  test('names the cause where OpenSSL refuses, and leaves a crash as it is, whatever OpenSSL wrote before it', () => {
    const stderr = 'CA certificate and CA private key do not match\n';
    const refusal = openSSLRefused('sign certificate', 'OpenSSL exited with 1', { stderr });
    const explained = explain('sign certificate', refusal);
    assert.ok(explained instanceof Cert3Error && explained.message.includes("ca.key isn't the private key"));
    const crash = new Cert3Error('OPENSSL_FAILED', 'sign certificate', 'OpenSSL was stopped by SIGSEGV (it crashed)', {
      stderr,
    });
    assert.equal(explain('sign certificate', crash), crash);
  });
});
