import {
  checkKeyReference,
  checkValidity,
  findExtension,
  type Extension,
  type SelfSignOptions,
  type SignOptions,
  type SignatureOptions,
  type Subject,
} from 'node-pki-schema';
import {
  CONTENT_OPTIONS,
  checkContent,
  checkFields,
  checkSerialNumber,
  checkSignatureOptions,
  onePem,
  snapshot,
} from 'node-pki-schema/internal';
import { Cert3Error, isRefusal, withCert3Errors } from './errors.ts';
import { decodesAsOctetString, readableCaKeyIdentifier } from './issuer-key-identifier.ts';
import { keyInput, signatureArgs, text } from './key.ts';
import type { Command, RunResult } from './openssl.ts';
import { parseCertificate, refusedCsr, type ParseOptions, type ParsedCertificateResult } from './parse.ts';
import { readRequestPem, requestPem } from './pem.ts';
import type { Recipe } from './recipe.ts';
import { contentConfig, refuseWarnings, utf8Environment } from './request.ts';
import type { ObjectNames } from './strings.ts';
import { subjectArgument, textName } from './subject.ts';

export interface SignedCertificate {
  /** PEM */
  certificate: string;
  recipe: Recipe;
}

export interface Certificates {
  /** A certificate for the CSR's public key, signed by a CA */
  sign(options: SignOptions): Promise<SignedCertificate>;
  /** A certificate signed with its own key, such as a root CA's */
  selfSign(options: SelfSignOptions): Promise<SignedCertificate>;
  /** Reads a certificate (a string, or bytes holding PEM or DER) as `openssl x509` reads it, into a ParsedCertificate */
  parse(input: string | Uint8Array, options?: ParseOptions): Promise<ParsedCertificateResult>;
}

type Run = (step: string, command: Command) => Promise<RunResult>;

/** What -verify prints for a CSR signature that is wrong, and for one it can't read */
const CSR_NOT_VERIFIED = [
  'Certificate request self-signature verify failure',
  'Warning: error while verifying CSR self-signature',
];

// Windows allows 32767 characters for the whole command line, and the subject travels on it
const MAX_SUBJECT_ARGUMENT = 24000;

export function certificates(run: Run, objects: ObjectNames): Certificates {
  return {
    sign: withCert3Errors(async (given: SignOptions) => {
      const step = 'sign certificate';
      const fields = checkFields(step, 'options', snapshot(step, given), ['csr', 'ca', ...CONTENT_OPTIONS]);
      const csr = csrInput(step, onePem(step, 'csr', fields.csr, /^(NEW )?CERTIFICATE REQUEST$/, 'CSR'));
      const ca = checkFields(step, 'ca', fields.ca, ['certificate', 'key']);
      const certificate = onePem(step, 'ca.certificate', ca.certificate, /^CERTIFICATE$/, 'certificate');
      const key = checkKeyReference(step, 'ca.key', ca.key);
      const content = checkContent(step, fields, 'certificate');
      checkCaKeyIdentifier(step, certificate);
      const details = checkDetails(step, fields);
      // the caller's order first, so a refusal names a value where the caller put it
      textName(step, 'subject', fields.subject as Subject, 'subject');
      const subject = subjectArgument(textName(step, 'subject', content.subject, 'subject'));
      if (subject.length > MAX_SUBJECT_ARGUMENT) {
        throw new Cert3Error(
          'INVALID_OPTION',
          step,
          `subject is ${subject.length} characters long in all; at most ${MAX_SUBJECT_ARGUMENT} fit on OpenSSL's command line`,
        );
      }
      const signal = fields.signal as AbortSignal | undefined;
      const pending = contentConfig(step, fields.subject as Subject, content, 'certificate', objects, {
        subjectArgument: true,
      });
      // after every other option is checked: opening an encrypted key runs its KDF
      const { files, passin, env, publicKey } = keyInput(step, 'ca.key', key, signal);
      // and before OpenSSL runs for anything, the identifiers it knows included
      const config = await pending.text();
      const signing = signatureArgs(step, publicKey, details.signature);
      const result = await run(step, {
        args: [
          ...['req', '-x509', '-config', 'certificate.cnf', '-in', '-', '-verify', '-copy_extensions', 'none'],
          ...['-CA', 'ca.pem', '-CAkey', 'key.pem', ...passin, '-utf8', '-subj', subject],
          ...details.args,
          ...signing,
        ],
        // a secret: a CSR can hold a challenge password
        stdin: { content: csr, secret: 'CSR' },
        files: {
          ...files,
          'ca.pem': { content: certificate },
          'certificate.cnf': { content: config },
        },
        env: { ...env, ...utf8Environment(subject) },
        outputs: ['certificate.pem'],
        signal,
      }).catch((error: unknown) => {
        throw explain(step, error);
      });
      refuseWarnings(step, result);
      return { certificate: text(result, 'certificate.pem'), recipe: result.recipe };
    }),

    selfSign: withCert3Errors(async (given: SelfSignOptions) => {
      const step = 'self-sign certificate';
      const fields = checkFields(step, 'options', snapshot(step, given), ['key', ...CONTENT_OPTIONS]);
      const key = checkKeyReference(step, 'key', fields.key);
      const content = checkContent(step, fields, 'certificate');
      checkSelfAuthority(step, content.extensions);
      const details = checkDetails(step, fields);
      const signal = fields.signal as AbortSignal | undefined;
      const pending = contentConfig(step, fields.subject as Subject, content, 'certificate', objects);
      const { files, passin, env, publicKey } = keyInput(step, 'key', key, signal);
      const config = await pending.text();
      const signing = signatureArgs(step, publicKey, details.signature);
      const result = await run(step, {
        args: [
          ...['req', '-x509', '-new', '-config', 'certificate.cnf', '-key', 'key.pem', ...passin],
          // an empty subject section is refused ('No objects specified'); -subj / gives the empty name instead
          ...(content.subject.length === 0 ? ['-subj', '/'] : []),
          ...details.args,
          ...signing,
        ],
        files: { ...files, 'certificate.cnf': { content: config } },
        env,
        outputs: ['certificate.pem'],
        signal,
      });
      refuseWarnings(step, result);
      return { certificate: text(result, 'certificate.pem'), recipe: result.recipe };
    }),

    parse: withCert3Errors((input: string | Uint8Array, options?: ParseOptions) =>
      parseCertificate(run, input, options),
    ),
  };
}

/** Without a subjectKeyIdentifier to copy, some OpenSSL versions compute the authority's and others fail */
function checkSelfAuthority(step: string, extensions: Extension[]): void {
  const authority = findExtension(extensions, 'authorityKeyIdentifier')?.extension;
  if (authority === undefined || 'der' in authority) return;
  if ('keyIdentifier' in authority && authority.keyIdentifier !== undefined) return;
  const subject = findExtension(extensions, 'subjectKeyIdentifier')?.extension;
  if (subject === undefined) {
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      'authorityKeyIdentifier repeats the subjectKeyIdentifier in a self-signed certificate; list subjectKeyIdentifier too, or give a keyIdentifier',
    );
  }
  // OpenSSL reads a subjectKeyIdentifier given as der back as an OCTET STRING to copy it, by the rule it copies a CA
  // certificate's by: one it can't decode, OpenSSL 3.5.5 dies on (issuer-key-identifier.ts)
  if ('der' in subject && !decodesAsOctetString(Buffer.from(subject.der, 'hex'))) {
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      "authorityKeyIdentifier repeats the subjectKeyIdentifier in a self-signed certificate, and the subjectKeyIdentifier given as der isn't an OCTET STRING OpenSSL can copy; give authorityKeyIdentifier a keyIdentifier, or as der",
    );
  }
}

/**
 * ca.certificate refused when its subjectKeyIdentifier isn't an OCTET STRING: OpenSSL 3.5.5 dies on a signal signing
 * with it (req -x509 -CA reads it whatever the extensions say, an authorityKeyIdentifier given as der included). One
 * that can't be read as OpenSSL reads it is refused too, as whether OpenSSL dies on it can't be told
 */
function checkCaKeyIdentifier(step: string, caCertificate: string): void {
  if (readableCaKeyIdentifier(step, caCertificate) === 'copyable') return;
  throw new Cert3Error(
    'INVALID_OPTION',
    step,
    "ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, and OpenSSL crashes signing with such a CA certificate; issue the CA certificate again with a subjectKeyIdentifier that is an OCTET STRING",
  );
}

/**
 * The CSR as `req -in -` is given it: the bytes of the CSR block OpenSSL reads, as PEM, which it reads the same on
 * every system (pem.ts). Option csr is a CSR in PEM form, so where OpenSSL's PEM read reads no CSR block it is refused
 * before OpenSSL runs, and OpenSSL's DER read of the text after it isn't tried: given the text, OpenSSL on Windows
 * would read it in text mode, otherwise than on Linux. An encrypted block is refused too, as parseCsr refuses it:
 * OpenSSL would ask for a passphrase, and wait for one on Windows
 */
function csrInput(step: string, pem: string): string {
  // a block with an encryption header is refused whether OpenSSL takes the header or not, so the binary's ciphers
  // aren't asked for, and nothing runs before the options are checked
  const found = readRequestPem(Buffer.from(pem, 'utf8'));
  if (found.found !== 'block') throw refusedCsr(step, 'csr');
  return requestPem(found.der);
}

/** The serial number and validity as arguments, and the signature options */
function checkDetails(step: string, fields: Record<string, unknown>): { args: string[]; signature: SignatureOptions } {
  const { notBefore, notAfter } = checkValidity(step, fields.validity);
  const signature = checkSignatureOptions(step, fields.signature);
  const args = ['-not_before', notBefore, '-not_after', notAfter];
  args.push('-set_serial', `0x${checkSerialNumber(step, fields.serialNumber)}`);
  return { args: [...args, '-out', 'certificate.pem'], signature };
}

/** Names the cause of the failures a caller can act on; OpenSSL's exit code alone doesn't */
export function explain(step: string, error: unknown): unknown {
  // only OpenSSL refusing: a crash is thrown as it is
  if (!isRefusal(error) || error.stderr === undefined) return error;
  // only OpenSSL's own lines: a value from the subject can be part of an error's text
  const lines = error.stderr.split(/\r?\n/);
  const details = { stderr: error.stderr, recipe: error.recipe, cause: error };
  if (lines.some((line) => CSR_NOT_VERIFIED.includes(line))) {
    return new Cert3Error(
      'CSR_SIGNATURE_INVALID',
      step,
      "the CSR's signature doesn't match its public key: it was changed after it was signed, or signed with another key. Create a new CSR",
      details,
    );
  }
  if (lines.some((line) => /^(Issuer )?CA certificate and (CA private )?key do not match$/.test(line))) {
    return new Cert3Error('OPENSSL_FAILED', step, "ca.key isn't the private key of ca.certificate", details);
  }
  if (lines.some((line) => /^[0-9A-F]+:error:[0-9A-F]+:[^:]*:[^:]*:unable to get issuer keyid:/.test(line))) {
    return new Cert3Error(
      'OPENSSL_FAILED',
      step,
      'ca.certificate has no subjectKeyIdentifier to copy into authorityKeyIdentifier; give its keyIdentifier, or leave the extension out',
      details,
    );
  }
  return error;
}
