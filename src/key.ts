import { createPublicKey, randomBytes, type AsymmetricKeyDetails, type KeyObject } from 'node:crypto';
import {
  checkKeyReference,
  isAscii,
  openCheckedKey,
  type CheckedKey,
  chooseSignature,
  type GenerateKeyOptions,
  type Hash,
  type KeyAlgorithm,
  type PublicKeyOptions,
  Refusal,
  type SignatureOptions,
} from 'node-pki-schema';
import {
  checkFields,
  checkKeyAlgorithm,
  checkPassphrase,
  checkSignal,
  errorCode,
  snapshot,
  SUPPORTED_KEYS,
} from 'node-pki-schema/internal';
import { Cert3Error, withCert3Errors } from './errors.ts';
import type { Command, RunResult } from './openssl.ts';
import type { Input, Recipe, SecretValue } from './recipe.ts';

export interface KeyPair {
  /** PKCS#8 PEM, encrypted when a passphrase was given */
  privateKey: string;
  /** SubjectPublicKeyInfo PEM */
  publicKey: string;
  recipe: Recipe;
}

export interface Keys {
  generate(options: GenerateKeyOptions): Promise<KeyPair>;
  /** The public key of a private key */
  publicKey(options: PublicKeyOptions): Promise<{ publicKey: string; recipe: Recipe }>;
}

type Run = (step: string, command: Command) => Promise<RunResult>;

const PASSPHRASE = 'CERT3_KEY_PASSPHRASE';

export function keys(run: Run): Keys {
  return {
    generate: withCert3Errors(async (given: GenerateKeyOptions) => {
      const step = 'generate key';
      const options = snapshot(step, given);
      // the private key comes back on stdout, so it is never written to a file; the public key isn't a secret
      const args = ['genpkey', ...algorithmArgs(checkKeyAlgorithm(step, options)), '-outpubkey', 'public.pem'];
      const { encrypt, env, stdin } =
        options.passphrase === undefined
          ? { encrypt: [], env: {}, stdin: undefined }
          : generatePassphrase(step, options.passphrase, process.platform);
      // genpkey writes progress to stderr while it looks for RSA primes, so its warnings are expected
      const result = await run(step, {
        args: [...args, ...encrypt],
        env,
        stdin,
        outputs: ['public.pem'],
        signal: options.signal,
      });
      return {
        privateKey: lf(result.stdout),
        publicKey: text(result, 'public.pem'),
        recipe: result.recipe,
      };
    }),

    publicKey: withCert3Errors(async (given: PublicKeyOptions) => {
      const step = 'read public key';
      const options = snapshot(step, given);
      checkFields(step, 'options', options, ['key', 'signal']);
      return readPublicKey(run, step, options.key, options.signal);
    }),
  };
}

/** The most bytes OpenSSL reads from stdin for a passphrase: one line into a 1024-byte buffer, with its NUL */
export const MAX_STDIN_PASSPHRASE_BYTES = 1023;

/**
 * How genpkey gets the passphrase that encrypts a new key, on `platform`. OpenSSL on Windows reads a variable in the
 * ANSI code page, but stdin as bytes, so there a passphrase that isn't ASCII goes on stdin and keeps the UTF-8 bytes
 * every other reader uses. OpenSSL reads one line of text there, into a buffer of 1024 bytes with its NUL.
 */
export function generatePassphrase(
  step: string,
  value: unknown,
  platform: NodeJS.Platform,
): { encrypt: string[]; env: Record<string, SecretValue>; stdin: Input | undefined } {
  const secret = passphrase(step, 'passphrase', value);
  if (platform !== 'win32' || isAscii(secret.value)) {
    return { encrypt: ['-aes-256-cbc', '-pass', `env:${PASSPHRASE}`], env: { [PASSPHRASE]: secret }, stdin: undefined };
  }
  if (hasControlCharacter(secret.value)) {
    throw new Refusal(
      step,
      "passphrase has a line break or other control character, which OpenSSL on Windows can't read in a passphrase that isn't ASCII; use one without them",
    );
  }
  const bytes = Buffer.byteLength(secret.value);
  if (bytes > MAX_STDIN_PASSPHRASE_BYTES) {
    throw new Refusal(
      step,
      `passphrase is ${bytes} bytes as UTF-8, and OpenSSL on Windows reads at most ${MAX_STDIN_PASSPHRASE_BYTES} of a passphrase that isn't ASCII; use a shorter one`,
    );
  }
  return {
    encrypt: ['-aes-256-cbc', '-pass', 'stdin'],
    env: {},
    stdin: { content: secret.value, secret: secret.secret },
  };
}

/** The public key of a private key. The key never reaches the disk. */
async function readPublicKey(
  run: Run,
  step: string,
  key: unknown,
  signal: AbortSignal | undefined,
): Promise<{ publicKey: string; recipe: Recipe }> {
  const { input, passin, env } = opensslKey(step, 'key', checkKeyReference(step, 'key', key), signal);
  const result = await run(step, {
    args: ['pkey', ...passin, '-pubout', '-out', 'public.pem'],
    stdin: input,
    env,
    outputs: ['public.pem'],
    signal,
  });
  return { publicKey: text(result, 'public.pem'), recipe: result.recipe };
}

/** Whether `value` holds a C0 control character or DEL, which OpenSSL reading a line of text stops at or changes */
function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function algorithmArgs(key: KeyAlgorithm): string[] {
  switch (key.algorithm) {
    case 'RSA':
      return ['-algorithm', 'RSA', '-pkeyopt', `rsa_keygen_bits:${String(key.bits)}`];
    case 'EC':
      return ['-algorithm', 'EC', '-pkeyopt', `ec_paramgen_curve:${key.curve}`];
    default:
      return ['-algorithm', key.algorithm];
  }
}

function passphrase(step: string, path: string, value: unknown): SecretValue {
  checkPassphrase(step, path, value);
  return { value, secret: 'key passphrase' };
}

/**
 * The key as OpenSSL gets it, with the -passin arguments and the variable its passphrase goes in, and its public key.
 * OpenSSL never gets the caller's PEM or passphrase: the opened key is written again, in memory, encrypted with a
 * one-time passphrase that reaches OpenSSL only in an environment variable (ADR 0002). It is plain ASCII, so
 * OpenSSL reads it the same on every platform.
 */
interface OpenSSLKey {
  input: Input;
  passin: string[];
  env: Record<string, SecretValue>;
  publicKey: KeyObject;
}

function opensslKey(step: string, path: string, checked: CheckedKey, signal: AbortSignal | undefined): OpenSSLKey {
  // opening an encrypted key runs its KDF, so a call already stopped doesn't
  checkSignal(step, signal);
  if (signal?.aborted === true) {
    throw new Cert3Error('ABORTED', step, 'stopped by the caller', { cause: signal.reason });
  }
  // node:crypto opens it from the bytes node-pki-schema checked and costed, and refuses a key that can't sign here or
  // that it can't write as PKCS#8, so OpenSSL never decrypts a key the caller encrypted (node-pki-schema ADR 0004)
  const privateKey = openCheckedKey(step, path, checked);
  // node:crypto runs under the host's OpenSSL configuration, which can still refuse this write (an encrypted one, not
  // the plain one the schema made) or the public key: either is a refusal with its code, never node's message
  const oneTime = randomBytes(32).toString('base64url');
  let pem: string;
  let publicKey: KeyObject;
  try {
    pem = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: oneTime }).toString();
    publicKey = createPublicKey(privateKey);
  } catch (cause) {
    throw new Refusal(
      step,
      `node:crypto opened ${path}.pem but couldn't write its key again for OpenSSL (${errorCode(cause)}); ${SUPPORTED_KEYS} as OpenSSL writes it`,
    );
  }
  return {
    input: { content: pem, secret: 'private key' },
    passin: ['-passin', `env:${PASSPHRASE}`],
    env: { [PASSPHRASE]: { value: oneTime, secret: 'one-time key passphrase' } },
    publicKey,
  };
}

/**
 * The private key's file (key.pem) for a command that can't read the key from stdin, with the -passin arguments,
 * the passphrase's variable, and the public key that decides how it signs (signatureArgs). `checked` is what
 * checkKeyReference gave, before the other options were checked: opening an encrypted key runs its KDF, so it comes
 * after them.
 */
export function keyInput(
  step: string,
  path: string,
  checked: CheckedKey,
  signal: AbortSignal | undefined,
): { files: { 'key.pem': Input }; passin: string[]; env: Record<string, SecretValue>; publicKey: KeyObject } {
  const { input, passin, env, publicKey } = opensslKey(step, path, checked, signal);
  return { files: { 'key.pem': input }, passin, env, publicKey };
}

/** A text output (PEM), with LF line endings on every platform: OpenSSL on Windows writes CRLF */
export function text(result: RunResult, name: string): string {
  const output = result.outputs[name];
  if (output === undefined) throw new Error(`${name} wasn't read back`);
  return lf(output);
}

function lf(output: Buffer): string {
  return output.toString('utf8').replace(/\r\n/g, '\n');
}

/**
 * The arguments that sign as asked, refusing what the key can't do instead of letting OpenSSL ignore or fail on it.
 * `publicKey` is the one keyInput gives, read by node:crypto, since a key restricted to PSS decides its own encoding.
 * `digest` writes the hash's arguments: `-sha384` for req, `-md sha384` for ca.
 */
export function signatureArgs(
  step: string,
  publicKey: KeyObject,
  signature: SignatureOptions,
  digest: (hash: Hash) => string[] = (hash) => [`-${hash}`],
): string[] {
  const type = publicKey.asymmetricKeyType;
  const details: AsymmetricKeyDetails = publicKey.asymmetricKeyDetails ?? {};
  const choice = chooseSignature(step, signature, { type, details });
  // OpenSSL gets a hash or padding only where the caller asked: its default is the same (sha256, PKCS #1 v1.5)
  if (choice.scheme === 'pkcs1') {
    return [
      ...(choice.hashGiven ? digest(choice.hash) : []),
      ...(choice.paddingGiven ? ['-sigopt', 'rsa_padding_mode:pkcs1'] : []),
    ];
  }
  if (choice.scheme === 'ecdsa') return choice.hashGiven ? digest(choice.hash) : [];
  if (choice.scheme === 'pure') return [];
  const pss = ['-sigopt', 'rsa_pss_saltlen:digest', '-sigopt', `rsa_mgf1_md:${choice.hash}`];
  switch (choice.key) {
    case 'rsa':
      return [...digest(choice.hash), '-sigopt', 'rsa_padding_mode:pss', ...pss];
    case 'restricted':
      return [...digest(choice.hash), ...pss];
    case 'restrictedWithParameters':
      return digest(choice.hash);
  }
}
