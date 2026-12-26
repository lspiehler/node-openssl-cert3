// What OpenSSL is given for a caller's key, seen by a stand-in for openssl that keeps everything each command gets
// (its arguments, its whole environment, stdin and every file in its working folder) before it runs the real one.
// OpenSSL never gets the caller's PEM or passphrase: node:crypto opens the key, and cert3 writes it again with a
// one-time passphrase (ADR 0002).
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { promisify } from 'node:util';
import {
  INFINITY_EC_KEY,
  P256_ORDER,
  p256Der,
  PRINTABLE_CRL_EXTENSIONS,
  printableName,
  unusableKeys,
} from '../test/unusable-keys.ts';
import { Cert3Error } from './errors.ts';
import { createOpenSSL, type OpenSSL } from './openssl.ts';

const PASSPHRASE = 'the caller passphrase';
const VALIDITY = { notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' };
const cn = (value: string) => [[{ type: 'commonName' as const, value }]];

let scratch: string;
let opensslPath: string;
let real: OpenSSL;

/** An OpenSSL whose binary is a stand-in that records each command in a folder of its own under `records` */
async function standIn(): Promise<{ openssl: OpenSSL; given: () => Promise<string[]> }> {
  const dir = await mkdtemp(join(scratch, 'stand-in-'));
  const records = join(dir, 'records');
  await mkdir(records);
  const bin = join(dir, 'openssl');
  await writeFile(
    bin,
    [
      '#!/bin/bash',
      `record=$(mktemp -d ${JSON.stringify(join(records, 'XXXXXXXX'))})`,
      'printf "%s\\n" "$@" > "$record/argv"',
      'env > "$record/env"',
      'cat > "$record/stdin"',
      'mkdir "$record/files" && cp -R . "$record/files/"',
      `exec ${JSON.stringify(opensslPath)} "$@" < "$record/stdin"`,
      '',
    ].join('\n'),
  );
  await chmod(bin, 0o755);
  const openssl = await createOpenSSL({ tmpdir: scratch, bin });
  // the version check at start is a command too
  await rm(records, { recursive: true });
  await mkdir(records);
  return { openssl, given: () => given(records) };
}

/** Everything each recorded command was given, as text, one entry per command */
async function given(records: string): Promise<string[]> {
  const commands = (await readdir(records)).sort();
  return Promise.all(
    commands.map(async (command) => {
      const files = await readdir(join(records, command), { recursive: true, withFileTypes: true });
      // in the order of their paths, not readdir's, which differs by file system: argv first, then env, files, stdin
      const paths = files
        .filter((file) => file.isFile())
        .map((file) => join(file.parentPath, file.name))
        .sort();
      const parts = await Promise.all(paths.map((path) => readFile(path, 'utf8')));
      return parts.join('\n');
    }),
  );
}

/** OpenSSL's traditional encryption, as `openssl pkey -traditional -aes256` writes it, around any plaintext */
function traditional(label: string, plain: Buffer, passphrase: string): string {
  const iv = randomBytes(16);
  const salt = iv.subarray(0, 8);
  const first = createHash('md5').update(passphrase).update(salt).digest();
  const second = createHash('md5').update(first).update(passphrase).update(salt).digest();
  const cipher = createCipheriv('aes-256-cbc', Buffer.concat([first, second]), iv);
  const body = Buffer.concat([cipher.update(plain), cipher.final()])
    .toString('base64')
    .replace(/.{64}(?!$)/g, '$&\n');
  const dek = `DEK-Info: AES-256-CBC,${iv.toString('hex').toUpperCase()}`;
  return `-----BEGIN ${label}-----\nProc-Type: 4,ENCRYPTED\n${dek}\n\n${body}\n-----END ${label}-----\n`;
}

describe(
  "what OpenSSL gets for a caller's key",
  { skip: process.platform === 'win32' && 'the stand-in is a bash script' },
  () => {
    before(async () => {
      scratch = await mkdtemp(join(tmpdir(), 'cert3-given-'));
      opensslPath = (await promisify(execFile)('bash', ['-c', 'command -v openssl'])).stdout.trim();
      real = await createOpenSSL({ tmpdir: scratch });
    });
    after(async () => {
      await rm(scratch, { recursive: true, force: true });
    });

    test("gets neither the caller's PEM nor the passphrase, in any operation", async () => {
      const rsa = (await real.key.generate({ algorithm: 'RSA', bits: 2048 })).privateKey;
      const legacy = await real.run('traditional key', {
        args: ['pkey', '-traditional', '-aes256', '-passout', 'env:P'],
        stdin: { content: rsa, secret: 'private key' },
        env: { P: { value: PASSPHRASE, secret: 'key passphrase' } },
      });
      const keys = [
        {
          pem: (await real.key.generate({ algorithm: 'EC', curve: 'P-256', passphrase: PASSPHRASE })).privateKey,
          passphrase: PASSPHRASE,
        },
        { pem: legacy.stdout.toString('utf8').replace(/\r\n/g, '\n'), passphrase: PASSPHRASE },
        // a key given unencrypted reaches OpenSSL encrypted too, on stdin as in a file
        { pem: (await real.key.generate({ algorithm: 'ED25519' })).privateKey },
      ];
      for (const key of keys) {
        const { openssl, given } = await standIn();
        const { publicKey } = await openssl.key.publicKey({ key });
        assert.equal(publicKey, (await real.key.publicKey({ key })).publicKey);
        const { certificate } = await openssl.certificate.selfSign({
          key,
          subject: cn('CA'),
          validity: VALIDITY,
          extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
        });
        const { csr } = await openssl.csr.create({ key, subject: cn('leaf') });
        await openssl.certificate.sign({ csr, ca: { certificate, key }, subject: cn('leaf'), validity: VALIDITY });
        await openssl.crl.create({
          ca: { certificate, key },
          thisUpdate: '2026-06-01T00:00:00Z',
          nextUpdate: '2026-06-08T00:00:00Z',
          number: '01',
          entries: [],
        });
        const commands = await given();
        const lines = key.pem.split('\n').filter((line) => line.length > 0 && !line.startsWith('-----'));
        for (const command of commands) {
          assert.ok(!command.includes(PASSPHRASE), 'the passphrase reached openssl');
          for (const line of lines) assert.ok(!command.includes(line), "a line of the caller's PEM reached openssl");
          assert.ok(
            !command.includes('BEGIN PRIVATE KEY') && !command.includes('Proc-Type'),
            'a key reached openssl unencrypted or as the caller wrote it',
          );
        }
        // one command per operation got a key, exactly one, the one cert3 wrote; the others (a one-time
        // `openssl list -objects`) got none
        const blocks = commands.map((command) => command.split('-----BEGIN ENCRYPTED PRIVATE KEY-----').length - 1);
        assert.equal(blocks.filter((count) => count === 1).length, 5, JSON.stringify(blocks));
        assert.ok(
          blocks.every((count) => count <= 1),
          JSON.stringify(blocks),
        );
      }
    });

    test('a wrong passphrase, or a traditional key around an EncryptedPrivateKeyInfo, is refused and OpenSSL never runs', async () => {
      const { openssl, given } = await standIn();
      const right = (await real.key.generate({ algorithm: 'ED25519', passphrase: PASSPHRASE })).privateKey;
      await assert.rejects(openssl.key.publicKey({ key: { pem: right, passphrase: 'not it' } }), {
        code: 'INVALID_OPTION',
      });
      // an EncryptedPrivateKeyInfo whose KDF asks for 60 million iterations: seconds of work for whatever decrypts it
      const nested = costlyEncryptedPrivateKeyInfo();
      for (const label of ['RSA PRIVATE KEY', 'EC PRIVATE KEY']) {
        const pem = traditional(label, nested, PASSPHRASE);
        const error = await openssl.key.publicKey({ key: { pem, passphrase: PASSPHRASE } }).then(
          () => assert.fail('it was read'),
          (caught: unknown) => caught,
        );
        assert.ok(error instanceof Cert3Error, String(error));
        assert.equal(error.code, 'INVALID_OPTION');
        assert.equal(
          error.message,
          "read public key: key.pem couldn't be read with key.passphrase (ERR_OSSL_UNSUPPORTED); check the passphrase, and give an RSA, EC, Ed25519, Ed448, ML-DSA or SLH-DSA key",
        );
      }
      assert.deepEqual(await given(), []);
    });

    test("a key that can't be used is refused before OpenSSL runs, in every operation (node-pki-schema ADR 0004)", async () => {
      const authority = (await real.key.generate({ algorithm: 'EC', curve: 'P-256' })).privateKey;
      const { certificate } = await real.certificate.selfSign({
        key: { pem: authority },
        subject: cn('CA'),
        validity: VALIDITY,
        extensions: [{ name: 'basicConstraints', ca: true }, { name: 'subjectKeyIdentifier' }],
      });
      const { csr } = await real.csr.create({ key: { pem: authority }, subject: cn('leaf') });
      const encrypted = await real.key.generate({ algorithm: 'ED25519', passphrase: PASSPHRASE });
      const cases: [object, string][] = [
        ...unusableKeys(PASSPHRASE, encrypted.privateKey),
        // the crafted key traditionally encrypted, which node:crypto can't write either
        [
          { pem: traditional('EC PRIVATE KEY', INFINITY_EC_KEY, PASSPHRASE), passphrase: PASSPHRASE },
          "but can't write its key (ERR_OSSL_EC_INVALID_FORM), so it can't be used here",
        ],
        // a P-256 key whose private key is its curve's order, traditionally encrypted: checked once decrypted
        [
          { pem: traditional('EC PRIVATE KEY', p256Der(P256_ORDER), PASSPHRASE), passphrase: PASSPHRASE },
          "holds an EC private key that isn't from 1 to one less than P-256's order",
        ],
      ];
      for (const [key, refused] of cases) {
        // a stand-in of its own each time, so the one-time `openssl list -objects` every operation here needs would be seen
        const { openssl, given } = await standIn();
        const operations = [
          ['read public key', 'key', () => openssl.key.publicKey({ key } as never)],
          [
            'self-sign certificate',
            'key',
            () => openssl.certificate.selfSign({ key, subject: printableName('CA'), validity: VALIDITY } as never),
          ],
          ['create CSR', 'key', () => openssl.csr.create({ key, subject: printableName('leaf') } as never)],
          [
            'sign certificate',
            'ca.key',
            () =>
              openssl.certificate.sign({
                csr,
                ca: { certificate, key },
                subject: printableName('leaf'),
                validity: VALIDITY,
              } as never),
          ],
          [
            'create CRL',
            'ca.key',
            () =>
              openssl.crl.create({
                ca: { certificate, key },
                thisUpdate: '2026-06-01T00:00:00Z',
                nextUpdate: '2026-06-08T00:00:00Z',
                number: '01',
                entries: [],
                extensions: PRINTABLE_CRL_EXTENSIONS,
              } as never),
          ],
        ] as const;
        for (const [step, path, call] of operations) {
          const error = await call().then(
            () => assert.fail(`${step} read it`),
            (caught: unknown) => caught,
          );
          assert.ok(error instanceof Cert3Error, String(error));
          assert.equal(error.code, 'INVALID_OPTION', error.message);
          assert.ok(
            error.message.startsWith(`${step}: ${path}`) ||
              error.message.startsWith(`${step}: node:crypto opened ${path}.pem`),
            error.message,
          );
          assert.ok(error.message.includes(refused), `${step}: ${error.message}`);
        }
        // OpenSSL ran for nothing: not even the list of object names certificate.sign reads, which comes after the key
        assert.deepEqual(await given(), []);
      }
    });
  },
);

/** A DER value: a tag and its content, with the length in the shortest form */
function tlv(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  const length = body.length;
  const header = length < 0x80 ? [length] : length < 0x100 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...header]), body]);
}

/** PBES2 with PBKDF2 (HMAC-SHA256, 60,000,000 iterations) and AES-256-CBC, around bytes nothing gets to decrypt */
function costlyEncryptedPrivateKeyInfo(): Buffer {
  const oid = (hex: string) => Buffer.from(hex, 'hex');
  const PBES2 = oid('06092a864886f70d01050d');
  const PBKDF2 = oid('06092a864886f70d01050c');
  const HMAC_SHA256 = oid('06082a864886f70d0209');
  const AES256_CBC = oid('060960864801650304012a');
  const iterations = Buffer.from('020403938700', 'hex');
  const prf = tlv(0x30, HMAC_SHA256, Buffer.from('0500', 'hex'));
  const kdf = tlv(0x30, PBKDF2, tlv(0x30, tlv(0x04, randomBytes(16)), iterations, prf));
  const cipher = tlv(0x30, AES256_CBC, tlv(0x04, randomBytes(16)));
  const algorithm = tlv(0x30, PBES2, tlv(0x30, kdf, cipher));
  return tlv(0x30, algorithm, tlv(0x04, randomBytes(64)));
}
