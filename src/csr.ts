import {
  CSR_ATTRIBUTE_OIDS,
  checkKeyReference,
  type CreateCsrOptions,
  type ParsedEncoding,
  type Subject,
} from 'node-pki-schema';
import {
  CSR_ATTRIBUTE_OPTIONS,
  CSR_OPTIONS,
  checkChallengePassword,
  checkChallengePasswordEncoding,
  checkContent,
  checkFields,
  checkSignatureOptions,
  checkText,
  snapshot,
} from 'node-pki-schema/internal';
import { Cert3Error, withCert3Errors } from './errors.ts';
import { quote, type Config } from './config.ts';
import { keyInput, signatureArgs, text } from './key.ts';
import type { Command, RunResult } from './openssl.ts';
import { parseCsr, type ParseOptions, type ParsedCsrResult } from './parse.ts';
import type { Recipe, SecretValue } from './recipe.ts';
import { contentConfig, refuseWarnings, utf8Environment } from './request.ts';
import type { CsrAttribute, ObjectNames } from './strings.ts';
import type { Ciphers } from './ciphers.ts';

export interface Csrs {
  create(options: CreateCsrOptions): Promise<{ csr: string; recipe: Recipe }>;
  /** Reads a CSR as `openssl req` reads it, into node-pki-schema's ParsedCsr. A CSR and its result are secrets */
  parse(input: string | Uint8Array, options?: ParseOptions): Promise<ParsedCsrResult>;
}

type Run = (step: string, command: Command) => Promise<RunResult>;

const CHALLENGE = 'CERT3_CHALLENGE_PASSWORD';

export function csrs(run: Run, objects: ObjectNames, ciphers: Ciphers): Csrs {
  return {
    create: withCert3Errors(async (given: CreateCsrOptions) => {
      const step = 'create CSR';
      const fields = checkFields(step, 'options', snapshot(step, given), CSR_OPTIONS);
      const key = checkKeyReference(step, 'key', fields.key);
      const content = checkContent(step, fields, 'request');
      const { subject } = content;
      const signature = checkSignatureOptions(step, fields.signature);
      const attributes = checkAttributes(step, fields.attributes, subject);
      const challenge = attributes.challengePassword;

      const pending = contentConfig(step, fields.subject as Subject, content, 'request', objects, {
        csrAttributes: csrAttributes(attributes),
      });
      writeAttributes(pending.config, attributes);

      // after every other option is checked: opening an encrypted key runs its KDF
      const { files, passin, env, publicKey } = keyInput(step, 'key', key, fields.signal as AbortSignal | undefined);
      // before OpenSSL runs for anything, the identifiers it knows included
      const config = await pending.text();
      const signing = signatureArgs(step, publicKey, signature);
      const secrets: Record<string, string | SecretValue> = { ...env, ...utf8Environment(challenge ?? '') };
      if (challenge !== undefined) secrets[CHALLENGE] = { value: challenge, secret: 'challenge password' };

      const args = ['req', '-new', '-config', 'request.cnf', '-key', 'key.pem', ...passin, '-out', 'request.pem'];
      // an empty subject section is refused ('No objects specified'); -subj / gives the empty name instead
      if (subject.length === 0) args.push('-subj', '/');
      args.push(...signing);
      const result = await run(step, {
        args,
        files: { ...files, 'request.cnf': { content: config } },
        env: secrets,
        outputs: ['request.pem'],
        signal: fields.signal as AbortSignal | undefined,
      });
      refuseWarnings(step, result);
      return { csr: text(result, 'request.pem'), recipe: result.recipe };
    }),

    parse: withCert3Errors((input: string | Uint8Array, options?: ParseOptions) =>
      parseCsr(run, ciphers, input, options),
    ),
  };
}

type Attributes = NonNullable<CreateCsrOptions['attributes']>;

/** The attributes, each checked by itself before what only OpenSSL's config can't write is refused */
function checkAttributes(step: string, given: unknown, subject: Subject): Attributes {
  const { challengePassword, challengePasswordEncoding, unstructuredName } = checkFields(
    step,
    'attributes',
    given === undefined ? {} : given,
    CSR_ATTRIBUTE_OPTIONS,
  );
  if (challengePassword !== undefined) checkChallengePassword(step, challengePassword);
  checkChallengePasswordEncoding(step, challengePassword, challengePasswordEncoding);
  if (unstructuredName !== undefined) checkText(step, 'attributes.unstructuredName', unstructuredName);
  if (subject.length === 0 && (challengePassword !== undefined || unstructuredName !== undefined)) {
    // with -subj, OpenSSL's req reads no attributes from the config
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      "a CSR with an empty subject can't carry attributes yet; give the subject at least one RDN, or leave attributes out",
    );
  }
  return {
    ...(challengePassword === undefined ? {} : { challengePassword }),
    ...(challengePasswordEncoding === undefined ? {} : { challengePasswordEncoding }),
    ...(unstructuredName === undefined ? {} : { unstructuredName }),
  };
}

/** The attributes given, for the check of their string types */
function csrAttributes({ challengePassword, challengePasswordEncoding, unstructuredName }: Attributes): CsrAttribute[] {
  const given: [path: string, type: string, value: string | undefined, encoding?: ParsedEncoding][] = [
    [
      'attributes.challengePassword',
      CSR_ATTRIBUTE_OIDS.challengePassword,
      challengePassword,
      challengePasswordEncoding,
    ],
    ['attributes.unstructuredName', 'unstructuredName', unstructuredName],
  ];
  return given.flatMap(([path, type, value, encoding]) =>
    value === undefined ? [] : [{ path, type, value, encoding }],
  );
}

/** Writes the attributes section; the config reads the challenge password from the environment */
function writeAttributes(config: Config, { challengePassword, unstructuredName }: Attributes): void {
  if (challengePassword === undefined && unstructuredName === undefined) return;
  config.section('req').push('attributes = attributes');
  const lines = config.section('attributes');
  if (challengePassword !== undefined) lines.push(`challengePassword = $ENV::${CHALLENGE}`);
  if (unstructuredName !== undefined) lines.push(`unstructuredName = ${quote(unstructuredName)}`);
}
