import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { access, constants, copyFile, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, delimiter, join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { child, oid, parse, pemBody } from '../test/der.ts';
import { replay } from '../test/replay.ts';
import { P256_ORDER, p256Key, PRINTABLE_CRL_EXTENSIONS, printableName, unusableKeys } from '../test/unusable-keys.ts';
import { Cert3Error } from './errors.ts';
// keyInput is internal: it refuses with node-pki-schema's Refusal, which every operation turns into a Cert3Error
import { checkKeyReference, Refusal, type KeyAlgorithm } from 'node-pki-schema';
import { generatePassphrase, keyInput, MAX_STDIN_PASSPHRASE_BYTES } from './key.ts';

/**
 * An EC P-256 key encrypted with `right`, fixed so that `wrong` always fails the same way: a wrong passphrase leaves
 * valid CBC padding about one time in 300 with a key made fresh, and then fails with another code
 */
const FIXTURE = {
  pem: `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBC6+O1p18RuqxpuXCf3
zXECAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQFpT8Tm7T+yHdIIZ+
A5n6mwSBkIUtwNEjj4SVhDzBUO3EAXVgUqO2ED+hNo5pTJeog1vlbZiDTUTRfZHl
c4Zz6UZ7GKsyCfL5yEvEATU7hw4UeFafKpA3fe5kpU2GG+xffYxrzwdjPfpd6LfB
kRy9Le19OerD6b4gjoQ0/71ATXMgbV0Q9KZFAwrmaARit/3yW1SJgAwUOEi8lZj0
vD0FVmU4yQ==
-----END ENCRYPTED PRIVATE KEY-----
`,
  right: 'the right passphrase',
  wrong: 'the wrong passphrase',
};

/** keyInput as every operation calls it: the key checked first, then opened */
const input = (step: string, path: string, key: unknown) =>
  keyInput(step, path, checkKeyReference(step, path, key), undefined);
import { createOpenSSL, type OpenSSL } from './openssl.ts';

let scratch: string;
let openssl: OpenSSL;

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-key-test-'));
  openssl = await createOpenSSL({ tmpdir: scratch });
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

async function rejectsWith(promise: Promise<unknown>, code: string, message?: RegExp): Promise<Cert3Error> {
  const error = await promise.then(
    () => assert.fail(`expected ${code}`),
    (caught: unknown) => caught,
  );
  assert.ok(error instanceof Cert3Error, String(error));
  assert.equal(error.code, code, error.message);
  if (message !== undefined) assert.match(error.message, message);
  return error;
}

/** The first file of this name in a folder on PATH that can be run */
async function onPath(name: string): Promise<string> {
  for (const folder of (process.env.PATH ?? '').split(delimiter).filter((entry) => entry !== '')) {
    const candidate = join(folder, name);
    try {
      await access(candidate, constants.X_OK);
      return candidate;
    } catch {
      // not here
    }
  }
  return assert.fail(`${name} isn't on PATH`);
}

/** The algorithm OID (and EC curve) of a SubjectPublicKeyInfo */
function publicKeyAlgorithm(pem: string): string[] {
  const algorithm = child(parse(pemBody(pem)), 0);
  return algorithm.children.filter((node) => node.tag === 0x06).map(oid);
}

const cases: [KeyAlgorithm, string[]][] = [
  [{ algorithm: 'RSA', bits: 2048 }, ['1.2.840.113549.1.1.1']],
  [{ algorithm: 'EC', curve: 'P-256' }, ['1.2.840.10045.2.1', '1.2.840.10045.3.1.7']],
  [{ algorithm: 'EC', curve: 'P-384' }, ['1.2.840.10045.2.1', '1.3.132.0.34']],
  [{ algorithm: 'EC', curve: 'P-521' }, ['1.2.840.10045.2.1', '1.3.132.0.35']],
  [{ algorithm: 'ED25519' }, ['1.3.101.112']],
  [{ algorithm: 'ML-DSA-44' }, ['2.16.840.1.101.3.4.3.17']],
  [{ algorithm: 'ML-DSA-65' }, ['2.16.840.1.101.3.4.3.18']],
  [{ algorithm: 'ML-DSA-87' }, ['2.16.840.1.101.3.4.3.19']],
];

describe('key.generate', () => {
  for (const [algorithm, oids] of cases) {
    test(`makes ${JSON.stringify(algorithm)}`, async () => {
      const pair = await openssl.key.generate(algorithm);
      assert.match(pair.privateKey, /^-----BEGIN PRIVATE KEY-----\n/);
      assert.deepEqual(publicKeyAlgorithm(pair.publicKey), oids);
      const { publicKey } = await openssl.key.publicKey({ key: { pem: pair.privateKey } });
      assert.equal(publicKey, pair.publicKey);
    });
  }

  test('makes RSA keys of the size asked for', async () => {
    const pair = await openssl.key.generate({ algorithm: 'RSA', bits: 3072 });
    // SubjectPublicKeyInfo > BIT STRING > RSAPublicKey > modulus (a leading 0 octet keeps it positive)
    const spki = parse(pemBody(pair.publicKey));
    const modulus = child(parse(child(spki, 1).content.subarray(1)), 0);
    assert.equal(modulus.content.length, 3072 / 8 + 1);
  });

  test('encrypts the private key with a passphrase, which stays out of the recipe', async () => {
    const passphrase = 'pass phrase $HOME "quoted"';
    const pair = await openssl.key.generate({ algorithm: 'EC', curve: 'P-256', passphrase });
    assert.match(pair.privateKey, /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
    assert.ok(!JSON.stringify(pair.recipe).includes(passphrase));
    assert.deepEqual(pair.recipe.steps[0]?.env.CERT3_KEY_PASSPHRASE, { secret: 'key passphrase' });
    const { publicKey } = await openssl.key.publicKey({ key: { pem: pair.privateKey, passphrase } });
    assert.equal(publicKey, pair.publicKey);
  });

  test("a passphrase that isn't ASCII encrypts the key with its UTF-8 bytes, on every platform", async () => {
    const passphrase = 'pass é ☃';
    const pair = await openssl.key.generate({ algorithm: 'ED25519', passphrase });
    const key = createPrivateKey({ key: pair.privateKey, passphrase: Buffer.from(passphrase, 'utf8') });
    assert.equal(createPublicKey(key).export({ type: 'spki', format: 'pem' }), pair.publicKey);
    // OpenSSL on Windows reads it from stdin, which can't take a line break
    if (process.platform === 'win32') {
      assert.deepEqual(pair.recipe.steps[0]?.stdin, { secret: 'key passphrase' });
      await rejectsWith(
        openssl.key.generate({ algorithm: 'ED25519', passphrase: 'pass é\nnext' }),
        'INVALID_OPTION',
        /^generate key: passphrase has a line break or other control character, which OpenSSL on Windows can't read/,
      );
    } else {
      assert.deepEqual(pair.recipe.steps[0]?.env.CERT3_KEY_PASSPHRASE, { secret: 'key passphrase' });
      const lines = 'pass é\nnext';
      const made = await openssl.key.generate({ algorithm: 'ED25519', passphrase: lines });
      const opened = createPrivateKey({ key: made.privateKey, passphrase: Buffer.from(lines, 'utf8') });
      assert.equal(createPublicKey(opened).export({ type: 'spki', format: 'pem' }), made.publicKey);
    }
  });

  describe('how genpkey gets the passphrase, on each platform', () => {
    const win = (value: string) => generatePassphrase('generate key', value, 'win32');
    /** genpkey run as generatePassphrase says, and the key it makes opened by node:crypto with the UTF-8 bytes */
    async function made(value: string, platform: NodeJS.Platform): Promise<void> {
      const { encrypt, env, stdin } = generatePassphrase('generate key', value, platform);
      const result = await openssl.run('generate', {
        args: ['genpkey', '-algorithm', 'ED25519', ...encrypt],
        env,
        ...(stdin === undefined ? {} : { stdin }),
      });
      createPrivateKey({ key: result.stdout.toString('utf8'), passphrase: Buffer.from(value, 'utf8') });
    }

    test('Windows: a passphrase that is not ASCII goes on stdin, and all of its bytes encrypt the key', async () => {
      const longest = 'é'.repeat(511) + 'x';
      assert.equal(Buffer.byteLength(longest), MAX_STDIN_PASSPHRASE_BYTES);
      assert.deepEqual(win(longest), {
        encrypt: ['-aes-256-cbc', '-pass', 'stdin'],
        env: {},
        stdin: { content: longest, secret: 'key passphrase' },
      });
      await made(longest, 'win32');
      await made('pass é ☃', 'win32');
      // ASCII stays in the variable, which the code page can't change
      assert.deepEqual(win('x'.repeat(1024)).encrypt, ['-aes-256-cbc', '-pass', 'env:CERT3_KEY_PASSPHRASE']);
      assert.deepEqual(generatePassphrase('generate key', longest, 'linux').stdin, undefined);
      // in a variable, OpenSSL on Windows would take the ANSI code page's bytes: the reason for stdin there
      if (process.platform !== 'win32') await made(longest, 'linux');
    });

    test("Windows: refuses what OpenSSL reading one line of 1023 bytes can't take whole", () => {
      const refused = (value: string, message: string) => {
        assert.throws(
          () => win(value),
          (error: unknown) => error instanceof Refusal && error.message === `generate key: ${message}`,
        );
      };
      // 1024 is the most node-pki-schema allows: one more byte than this path can take
      refused(
        'é'.repeat(512),
        "passphrase is 1024 bytes as UTF-8, and OpenSSL on Windows reads at most 1023 of a passphrase that isn't ASCII; use a shorter one",
      );
      for (const control of ['\n', '\r', '\t', '\x1a', '\x7f']) {
        refused(
          `pass é${control}next`,
          "passphrase has a line break or other control character, which OpenSSL on Windows can't read in a passphrase that isn't ASCII; use one without them",
        );
      }
      // the same passphrases go in the variable elsewhere
      assert.doesNotThrow(() => generatePassphrase('generate key', 'é'.repeat(512), 'linux'));
      assert.doesNotThrow(() => generatePassphrase('generate key', 'pass é\nnext', 'linux'));
    });
  });

  // that OpenSSL never runs for it is seen by the stand-in in key-openssl-input.test.ts
  test('says when the passphrase is wrong, without repeating it', async () => {
    const error = await rejectsWith(
      openssl.key.publicKey({ key: { pem: FIXTURE.pem, passphrase: FIXTURE.wrong } }),
      'INVALID_OPTION',
    );
    assert.equal(error.step, 'read public key');
    assert.equal(
      error.message,
      "read public key: key.pem couldn't be read with key.passphrase (ERR_OSSL_BAD_DECRYPT); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
    );
    assert.equal(error.cause, undefined);
  });

  test('refuses options it does not support, naming them', async () => {
    await rejectsWith(openssl.key.generate({ algorithm: 'RSA', bits: 1024 }), 'INVALID_OPTION', /2048 to 16384/);
    await rejectsWith(
      openssl.key.generate({ algorithm: 'EC', curve: 'secp256k1' } as unknown as KeyAlgorithm),
      'INVALID_OPTION',
      /P-256, P-384, P-521/,
    );
    await rejectsWith(
      openssl.key.generate({ algorithm: 'DSA' } as unknown as KeyAlgorithm),
      'INVALID_OPTION',
      /"DSA" isn't supported/,
    );
    await rejectsWith(
      openssl.key.generate({ algorithm: 'ED25519', bits: 256 } as unknown as KeyAlgorithm),
      'INVALID_OPTION',
      /bits doesn't apply to ED25519/,
    );
    await rejectsWith(
      openssl.key.generate({ algorithm: 'ED25519', passwrd: 'x' } as unknown as KeyAlgorithm),
      'INVALID_OPTION',
      /no option "passwrd"/,
    );
    await rejectsWith(openssl.key.generate({ algorithm: 'ED25519', passphrase: '' }), 'INVALID_OPTION', /non-empty/);
    await rejectsWith(openssl.key.publicKey({ key: { pem: 'not a key' } }), 'INVALID_OPTION', /PEM/);
  });
});

describe('key: edge cases', () => {
  test('refuses a passphrase longer than OpenSSL reads, and accepts the longest it does', async () => {
    await rejectsWith(
      openssl.key.generate({ algorithm: 'ED25519', passphrase: 'x'.repeat(1025) }),
      'INVALID_OPTION',
      /longer than 1024 bytes/,
    );
    const passphrase = 'x'.repeat(1024);
    const pair = await openssl.key.generate({ algorithm: 'ED25519', passphrase });
    const { publicKey } = await openssl.key.publicKey({ key: { pem: pair.privateKey, passphrase } });
    assert.equal(publicKey, pair.publicKey);
  });

  test('refuses a passphrase for a key that is not encrypted, and a missing one for a key that is', async () => {
    const plain = await openssl.key.generate({ algorithm: 'ED25519' });
    await rejectsWith(
      openssl.key.publicKey({ key: { pem: plain.privateKey, passphrase: 'x' } }),
      'INVALID_OPTION',
      /isn't encrypted; leave key\.passphrase out/,
    );
    const encrypted = await openssl.key.generate({ algorithm: 'ED25519', passphrase: 'secret' });
    await rejectsWith(
      openssl.key.publicKey({ key: { pem: encrypted.privateKey } }),
      'INVALID_OPTION',
      /is encrypted; give its passphrase/,
    );
  });

  test('reads legacy encrypted keys whatever the spacing of their Proc-Type header, and only that header', async () => {
    const passphrase = 'legacy pass';
    const pair = await openssl.key.generate({ algorithm: 'RSA', bits: 2048 });
    const legacy = await openssl.run('encrypt legacy key', {
      args: ['pkey', '-in', 'key.pem', '-traditional', '-aes256', '-passout', 'env:P', '-out', 'legacy.pem'],
      files: { 'key.pem': { content: pair.privateKey } },
      env: { P: passphrase },
      outputs: ['legacy.pem'],
    });
    const pem = legacy.outputs['legacy.pem']?.toString() ?? '';
    assert.match(pem, /^Proc-Type: 4,ENCRYPTED$/m);
    for (const header of ['Proc-Type:4,ENCRYPTED', 'Proc-Type:  4, ENCRYPTED']) {
      const spaced = pem.replace('Proc-Type: 4,ENCRYPTED', header);
      const { publicKey } = await openssl.key.publicKey({ key: { pem: spaced, passphrase } });
      assert.equal(publicKey, pair.publicKey);
    }
    // the header text before an unencrypted key doesn't make it encrypted
    await rejectsWith(
      openssl.key.publicKey({ key: { pem: `Proc-Type: 4,ENCRYPTED\n${pair.privateKey}`, passphrase } }),
      'INVALID_OPTION',
      /isn't encrypted/,
    );
  });

  test("refuses a key node:crypto can't read with its code only, never its message or cause", async () => {
    // DER, but not a private key
    const broken = '-----BEGIN PRIVATE KEY-----\nMAwCAQAwBQYDK2VwBAA=\n-----END PRIVATE KEY-----\n';
    const error = await rejectsWith(openssl.key.publicKey({ key: { pem: broken } }), 'INVALID_OPTION');
    assert.equal(
      error.message,
      "read public key: key.pem couldn't be read as a private key (ERR_OSSL_UNSUPPORTED); give one private key in PEM form",
    );
    assert.equal(error.cause, undefined);
  });

  test("refuses with node:crypto's code when the host's OpenSSL won't write the key again for OpenSSL", async (context) => {
    // the host's OpenSSL configuration can refuse the encrypted write node-pki-schema's plain one passed: stood in
    // for here by an export that refuses a cipher, with a message that must never be shown, and a code only when it
    // is one node:crypto writes
    const plain = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    const prototype = Object.getPrototypeOf(createPrivateKey(plain)) as { export: (options: object) => unknown };
    const original = prototype.export;
    const text = (code: string) =>
      `read public key: node:crypto opened key.pem but couldn't write its key again for OpenSSL (${code}); give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key as OpenSSL writes it`;
    for (const [code, shown] of [
      ['ERR_OSSL_EVP_UNSUPPORTED', 'ERR_OSSL_EVP_UNSUPPORTED'],
      ['x\ny', 'error'],
      ['ERR_OSSL_EVP_UNSUPPORTED\n', 'error'],
      [undefined, 'error'],
    ] as const) {
      const mocked = context.mock.method(prototype, 'export', function (this: unknown, options: { cipher?: string }) {
        if (options.cipher !== undefined) throw Object.assign(new Error('MIGHT QUOTE THE KEY'), { code });
        return original.call(this, options);
      });
      const error = await rejectsWith(openssl.key.publicKey({ key: { pem: plain } }), 'INVALID_OPTION');
      mocked.mock.restore();
      assert.equal(error.message, text(shown));
      assert.equal(error.cause, undefined);
    }
    // the public key, the other call the host's OpenSSL could refuse: node:crypto's createPublicKey replaced for the
    // call (syncBuiltinESMExports carries the replacement to the import in key.ts) by one that throws
    const crypto = createRequire(import.meta.url)('node:crypto') as { createPublicKey: unknown };
    const createPublic = crypto.createPublicKey;
    crypto.createPublicKey = () => {
      throw Object.assign(new Error('MIGHT QUOTE THE KEY'), { code: 'ERR_OSSL_DECODER_UNSUPPORTED' });
    };
    syncBuiltinESMExports();
    try {
      const error = await rejectsWith(openssl.key.publicKey({ key: { pem: plain } }), 'INVALID_OPTION');
      assert.equal(error.message, text('ERR_OSSL_DECODER_UNSUPPORTED'));
      assert.equal(error.cause, undefined);
    } finally {
      crypto.createPublicKey = createPublic;
      syncBuiltinESMExports();
    }
  });

  test('reads a malformed key in time that grows with its length only', async () => {
    const started = performance.now();
    // under the 64 KiB a key's PEM can be, so it is read line by line to its end
    await rejectsWith(
      openssl.key.publicKey({ key: { pem: `-----BEGIN PRIVATE KEY-----\n${':'.repeat(65_000)}` } }),
      'INVALID_OPTION',
      /has no END line/,
    );
    await rejectsWith(
      openssl.key.publicKey({
        key: { pem: `-----BEGIN PRIVATE KEY-----\n${' '.repeat(65_000)}x\n-----END PRIVATE KEY-----\n` },
      }),
      'INVALID_OPTION',
    );
    // the old pattern took about 40 s
    assert.ok(performance.now() - started < 5000);
  });

  test('finds the BEGIN line as OpenSSL does: text before it that mentions one, and only spaces and tabs after it', async () => {
    const passphrase = 'secret';
    const encrypted = await openssl.key.generate({ algorithm: 'ED25519', passphrase });
    // node-pki-schema reads only the lines OpenSSL writes, but for spaces, tabs and CRs at their end (its ADR 0004)
    const withControl = encrypted.privateKey.replace('KEY-----\n', 'KEY-----\x01\n');
    await rejectsWith(
      openssl.key.publicKey({ key: { pem: withControl, passphrase } }),
      'INVALID_OPTION',
      /its BEGIN or END line has more than the label between the dashes/,
    );
    const spaced = encrypted.privateKey.replace('KEY-----\n', 'KEY----- \t\n');
    assert.equal((await openssl.key.publicKey({ key: { pem: spaced, passphrase } })).publicKey, encrypted.publicKey);
    const marked = `\uFEFF${encrypted.privateKey}`;
    assert.equal((await openssl.key.publicKey({ key: { pem: marked, passphrase } })).publicKey, encrypted.publicKey);
    const plain = await openssl.key.generate({ algorithm: 'ED25519' });
    const noted = `# replaces -----BEGIN ENCRYPTED PRIVATE KEY-----\n${plain.privateKey}`;
    assert.equal((await openssl.key.publicKey({ key: { pem: noted } })).publicKey, plain.publicKey);
  });

  test('publicKey gives OpenSSL the key on stdin, never in a file', async () => {
    const { privateKey } = await openssl.key.generate({ algorithm: 'ED25519' });
    const { recipe } = await openssl.key.publicKey({ key: { pem: privateKey } });
    assert.deepEqual(recipe.steps[0]?.stdin, { secret: 'private key' });
    assert.deepEqual(Object.keys(recipe.files), ['default.cnf']);
  });

  test('refuses options whose getter throws, with the typed error', async () => {
    const options = {
      get algorithm(): never {
        throw new Error('boom');
      },
    };
    await rejectsWith(openssl.key.generate(options), 'INVALID_OPTION', /plain data/);
  });

  test('its recipes replay', async () => {
    const passphrase = 'replay pass';
    const made = await openssl.key.generate({ algorithm: 'ED25519', passphrase });
    const { stdout, folder } = await replay(scratch, made.recipe, { 'key passphrase': passphrase });
    const replayed = stdout.toString('utf8').replace(/\r\n/g, '\n');
    const { publicKey, recipe } = await openssl.key.publicKey({ key: { pem: replayed, passphrase } });
    const lf = async (path: string) => (await readFile(path, 'utf8')).replace(/\r\n/g, '\n');
    assert.equal(await lf(join(folder, 'public.pem')), publicKey);
    // OpenSSL got a key cert3 wrote, so the recipe asks for a one-time passphrase: a person replays it with their own
    const again = await replay(scratch, recipe, { 'private key': replayed, 'one-time key passphrase': passphrase });
    assert.equal(await lf(join(again.folder, 'public.pem')), publicKey);
  });
});

describe('key files', () => {
  test('generate returns the private key on stdout, never as a file', async () => {
    const pair = await openssl.key.generate({ algorithm: 'ED25519' });
    const argv = pair.recipe.steps[0]?.argv ?? [];
    assert.ok(!argv.includes('-out'), JSON.stringify(argv));
    assert.match(pair.privateKey, /^-----BEGIN PRIVATE KEY-----\n/);
  });

  test('writes a key given unencrypted only after encrypting it with a one-time passphrase', async () => {
    for (const algorithm of [
      { algorithm: 'ED25519' },
      { algorithm: 'EC', curve: 'P-256' },
      { algorithm: 'RSA', bits: 2048 },
      { algorithm: 'ML-DSA-65' },
    ] as KeyAlgorithm[]) {
      const { privateKey, publicKey } = await openssl.key.generate(algorithm);
      const first = input('test', 'key', { pem: privateKey });
      const second = input('test', 'key', { pem: privateKey });
      const written = String(first.files['key.pem'].content);
      assert.match(written, /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/, algorithm.algorithm);
      assert.notEqual(written, String(second.files['key.pem'].content), 'a new passphrase each time');
      assert.deepEqual(first.passin, ['-passin', 'env:CERT3_KEY_PASSPHRASE']);
      const oneTime = first.env.CERT3_KEY_PASSPHRASE;
      assert.ok(oneTime !== undefined);
      assert.equal(oneTime.secret, 'one-time key passphrase');
      assert.notEqual(oneTime.value, second.env.CERT3_KEY_PASSPHRASE?.value);
      // 32 random bytes as base64url: ASCII, so no code page changes it
      assert.match(oneTime.value, /^[A-Za-z0-9_-]{43}$/);
      // PBES2 with AES-256-CBC, as OpenSSL writes by default
      const scheme = child(parse(pemBody(written)), 0, 1, 1, 0);
      assert.equal(oid(scheme), '2.16.840.1.101.3.4.1.42');
      // OpenSSL opens it with the one-time passphrase, and it is the same key
      const read = await openssl.key.publicKey({ key: { pem: written, passphrase: oneTime.value } });
      assert.equal(read.publicKey, publicKey, algorithm.algorithm);
    }
  });

  test("writes a key encrypted by the caller again, never the caller's text or passphrase", async () => {
    const { privateKey, publicKey } = await openssl.key.generate({
      algorithm: 'ED25519',
      passphrase: 'own passphrase',
    });
    const given = input('test', 'key', { pem: privateKey, passphrase: 'own passphrase' });
    const written = String(given.files['key.pem'].content);
    assert.match(written, /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
    assert.notEqual(written, privateKey);
    const oneTime = given.env.CERT3_KEY_PASSPHRASE;
    assert.equal(oneTime?.secret, 'one-time key passphrase');
    assert.notEqual(oneTime.value, 'own passphrase');
    const read = await openssl.key.publicKey({ key: { pem: written, passphrase: oneTime.value } });
    assert.equal(read.publicKey, publicKey);
  });

  test('refuses a key it cannot read before anything is written', () => {
    const broken = '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n';
    assert.throws(
      () => input('sign', 'ca.key', { pem: broken }),
      (error: unknown) =>
        error instanceof Refusal &&
        error.message ===
          "sign: ca.key.pem's private key isn't PEM as OpenSSL writes it: its bytes aren't one whole DER value; re-export it with openssl pkcs8 -topk8 -v2 aes-256-cbc, or with -nocrypt for a key without a passphrase" &&
        !error.message.includes('bm90IGEga2V5'),
    );
  });

  test('refuses a PEM with more than one private key, so none is written unencrypted alongside', async () => {
    const plain = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    const encrypted = (await openssl.key.generate({ algorithm: 'ED25519', passphrase: 'pass phrase' })).privateKey;
    const legacy = await openssl.run('legacy key', {
      args: ['pkey', '-traditional', '-aes256', '-passout', 'env:P'],
      stdin: { content: (await openssl.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey, secret: 'key' },
      env: { P: { value: 'pass phrase', secret: 'key passphrase' } },
    });
    for (const [pem, passphrase] of [
      [encrypted + plain, 'pass phrase'],
      [legacy.stdout.toString() + plain, 'pass phrase'],
      [plain + plain, undefined],
    ] as const) {
      const key = passphrase === undefined ? { pem } : { pem, passphrase };
      assert.throws(
        () => input('sign', 'ca.key', key),
        (error: unknown) =>
          error instanceof Refusal && error.message === 'sign: ca.key.pem holds 2 private keys; give exactly one',
      );
    }
  });

  test("writes none of the caller's text, nor what follows the key", async () => {
    const plain = (await openssl.key.generate({ algorithm: 'ED25519' })).privateKey;
    const encrypted = (await openssl.key.generate({ algorithm: 'ED25519', passphrase: 'pass phrase' })).privateKey;
    const plainBody = plain.split('\n')[1] ?? '';
    // A BEGIN line that doesn't start the line isn't counted as a second key, but must not be written either
    for (const hidden of [` ${plain}`, `\t${plain}`, `# ${plain}`, 'trailing text\n']) {
      const { files, passin, env } = input('sign', 'ca.key', { pem: encrypted + hidden, passphrase: 'pass phrase' });
      const written = String(files['key.pem'].content);
      // one block cert3 wrote, and nothing around it
      assert.match(
        written,
        /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+\n-----END ENCRYPTED PRIVATE KEY-----\n$/,
      );
      assert.ok(!written.includes(encrypted.split('\n')[1] ?? ''));
      assert.ok(!written.includes(plainBody));
      await openssl.run('read key', { args: ['pkey', '-in', 'key.pem', '-noout', ...passin], files, env });
    }
  });

  test('refuses an encrypted key with no END line', () => {
    const encrypted = '-----BEGIN ENCRYPTED PRIVATE KEY-----\nbm90IGEga2V5\n';
    assert.throws(
      () => input('sign', 'ca.key', { pem: encrypted, passphrase: 'pass phrase' }),
      (error: unknown) =>
        error instanceof Refusal &&
        error.message === 'sign: ca.key.pem has no END line for its private key; give the whole key',
    );
  });

  test('a key it cannot read is the same INVALID_OPTION for publicKey', async () => {
    const broken = '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n';
    await rejectsWith(openssl.key.publicKey({ key: { pem: broken } }), 'INVALID_OPTION', /one whole DER value/);
  });
});

describe('opening a caller key, in every operation', () => {
  const VALIDITY = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' };
  const cn = (value: string) => [[{ type: 'commonName' as const, value }]];
  let encrypted: string;
  let certificate: string;
  let csr: string;

  before(async () => {
    encrypted = FIXTURE.pem;
    const key = { pem: encrypted, passphrase: FIXTURE.right };
    certificate = (
      await openssl.certificate.selfSign({
        key,
        subject: cn('CA'),
        validity: VALIDITY,
        extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
      })
    ).certificate;
    csr = (await openssl.csr.create({ key, subject: cn('leaf') })).csr;
  });

  /** Each operation with this key and these other options (on `on`, default the shared OpenSSL), the step it refuses
   * under, and the key's path. Each needs the object names OpenSSL knows, so each would run a command before the key
   * if it read them first */
  function operations(key: object, other: Record<string, unknown> = {}, signal?: AbortSignal, on?: OpenSSL) {
    const runner = on ?? openssl;
    const extra = { ...other, ...(signal === undefined ? {} : { signal }) };
    return [
      [
        'read public key',
        'key',
        () => runner.key.publicKey({ key, ...(signal === undefined ? {} : { signal }) } as never),
      ],
      [
        'self-sign certificate',
        'key',
        () => runner.certificate.selfSign({ key, subject: printableName('CA'), validity: VALIDITY, ...extra } as never),
      ],
      ['create CSR', 'key', () => runner.csr.create({ key, subject: printableName('leaf'), ...extra } as never)],
      [
        'sign certificate',
        'ca.key',
        () =>
          runner.certificate.sign({
            csr,
            ca: { certificate, key },
            subject: printableName('leaf'),
            validity: VALIDITY,
            ...extra,
          } as never),
      ],
      [
        'create CRL',
        'ca.key',
        () =>
          runner.crl.create({
            ca: { certificate, key },
            thisUpdate: '2026-06-01T00:00:00Z',
            nextUpdate: '2026-06-08T00:00:00Z',
            number: '01',
            entries: [],
            extensions: PRINTABLE_CRL_EXTENSIONS,
            ...extra,
          } as never),
      ],
    ] as const;
  }

  test('a wrong passphrase is the same refusal everywhere, with only the error code and no cause', async () => {
    for (const [step, path, call] of operations({ pem: encrypted, passphrase: FIXTURE.wrong })) {
      const error = await rejectsWith(call(), 'INVALID_OPTION');
      assert.equal(
        error.message,
        `${step}: ${path}.pem couldn't be read with ${path}.passphrase (ERR_OSSL_BAD_DECRYPT); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key`,
      );
      assert.equal(error.step, step);
      assert.equal(error.cause, undefined);
    }
  });

  test("a key that can't be used is refused before OpenSSL runs, in every operation, on every platform", async () => {
    // an OpenSSL whose binary is gone once it has started: any command an operation tried would fail as
    // OPENSSL_NOT_FOUND, so a refusal proves none ran (the stand-in in key-openssl-input.test.ts sees the same, but
    // needs bash)
    const binary = await onPath(process.platform === 'win32' ? 'openssl.exe' : 'openssl');
    const folder = await mkdtemp(join(scratch, 'gone-'));
    const copy = join(folder, basename(binary));
    await copyFile(binary, copy);
    const gone = await createOpenSSL({ tmpdir: scratch, bin: copy });
    await rm(copy);
    for (const [key, refused] of unusableKeys('pass', encrypted.replace(/\r\n/g, '\n'))) {
      for (const [step, path, call] of operations(key, {}, undefined, gone)) {
        const error = await rejectsWith(call(), 'INVALID_OPTION');
        assert.ok(
          error.message.startsWith(`${step}: ${path}`) ||
            error.message.startsWith(`${step}: node:crypto opened ${path}.pem`),
          error.message,
        );
        assert.ok(error.message.includes(refused), `${step}: ${error.message}`);
      }
    }
    // and the stand-in works: with a key that can be used, the first command fails as missing
    await rejectsWith(gone.key.publicKey({ key: { pem: encrypted, passphrase: FIXTURE.right } }), 'OPENSSL_NOT_FOUND');
  });

  test('an EC private key written with leading zeros is read as its value, and OpenSSL signs with it', async () => {
    // n - 1, the largest P-256 private key, written in 34 bytes: OpenSSL reads leading zeros, so the schema does
    const largest = Buffer.from(P256_ORDER);
    largest[31] = largest[31]! - 1;
    const expected = createPublicKey(createPrivateKey(p256Key(largest))).export({ type: 'spki', format: 'pem' });
    const key = { pem: p256Key(Buffer.concat([Buffer.alloc(2), largest])) };
    assert.equal((await openssl.key.publicKey({ key })).publicKey, expected);
    const { certificate: signed } = await openssl.certificate.selfSign({
      key,
      subject: cn('padded'),
      validity: VALIDITY,
    });
    assert.ok(new X509Certificate(signed).verify(createPublicKey(expected)));
  });

  test('the key is opened after every other option is checked', async () => {
    const wrong = { pem: encrypted, passphrase: FIXTURE.wrong };
    // an option that is refused, in every operation but publicKey, which has no other
    for (const [step, , call] of operations(wrong, { extensions: 'not a list' }).slice(1)) {
      const error = await rejectsWith(call(), 'INVALID_OPTION');
      assert.ok(!error.message.includes("couldn't be read with"), `${step}: ${error.message}`);
      assert.match(error.message, /extensions/, step);
    }
  });

  test('a call already stopped opens no key', async () => {
    const controller = new AbortController();
    controller.abort();
    for (const [step, , call] of operations({ pem: encrypted, passphrase: FIXTURE.wrong }, {}, controller.signal)) {
      const error = await rejectsWith(call(), 'ABORTED');
      assert.equal(error.step, step);
      assert.equal(error.cause, controller.signal.reason);
    }
  });
});
