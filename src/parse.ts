/**
 * The OpenSSL reader (ADR 0008): `openssl x509` or `openssl req` decides what is read and what is refused and writes
 * the DER OpenSSL holds to standard output, `openssl asn1parse` confirms every element the reader walks (confirm.ts),
 * and node-pki-schema's shared helpers make every text. The result is node-pki-schema's ParsedCertificate or
 * ParsedCsr. Nothing is written to a file: the input and every DER go through standard input and output.
 */
import { createPublicKey } from 'node:crypto';
import {
  CSR_ATTRIBUTE_OIDS,
  PARSE_STEPS,
  type ParsedCertificate,
  type ParsedCsr,
  type ParsedCsrAttributes,
  type ParsedEncoding,
  type ParsedExtension,
  type ParsedPublicKey,
  type ParsedSignatureAlgorithm,
  type ParsedSubject,
  type ParsedValidity,
} from 'node-pki-schema';
import {
  STRING_TAGS,
  checkChallengePassword,
  checkFields,
  checkSignal,
  checkText,
  publicKeyAlgorithmFrom,
  readStringValue,
  readTime,
  readVersion,
  serialText,
  signatureAlgorithmFrom,
  snapshot,
} from 'node-pki-schema/internal';
import { confirm, REQUEST_GROUP, type Region } from './confirm.ts';
import type { Ciphers } from './ciphers.ts';
import { requestPemOf, requestPem, type RequestPem } from './pem.ts';
import { Cert3Error, isRefusal } from './errors.ts';
import type { Command, RunResult } from './openssl.ts';
import type { Recipe } from './recipe.ts';
import {
  extensionElements,
  objectIdentifier,
  readExtension,
  readName,
  type ExtensionElement,
  type ReadExtension,
} from './reader.ts';
import { rsaModulusBits } from './rsa-modulus.ts';
import { isContext, isList, isUniversal, items, readNode, stringContent, Unwalkable, type Node } from './tree.ts';

type Run = (step: string, command: Command) => Promise<RunResult>;

export interface ParseOptions {
  signal?: AbortSignal;
}

export interface ParsedCertificateResult {
  certificate: ParsedCertificate;
  /**
   * the openssl x509 command that read the input, which decides what is read; the input is a placeholder in it, since
   * text given as a certificate can hold other PEM blocks, a private key among them
   */
  recipe: Recipe;
}

export interface ParsedCsrResult {
  /** A SECRET: its challenge password and attributes can hold the SCEP challenge; never log it whole */
  csr: ParsedCsr;
  /** the openssl req command that read the input; the CSR is a placeholder in it */
  recipe: Recipe;
}

const hex = (bytes: Buffer): string => bytes.toString('hex');

/** A reader's own failure where OpenSSL refuses the input: the code and step both readers share, never the input */
function unreadable(step: string, message: string, cause?: unknown): Cert3Error {
  const details = cause instanceof Cert3Error ? { stderr: cause.stderr, recipe: cause.recipe, cause } : { cause };
  return new Cert3Error('UNREADABLE_INPUT', step, message, details);
}

/** What a reader reads, for its texts: its name and its PEM label */
interface Kind {
  name: string;
  pemLabel: string;
  /** whether OpenSSL reads it as DER from standard input too (openssl x509 does, openssl req doesn't) */
  der: boolean;
}

const CERTIFICATE: Kind = { name: 'certificate', pemLabel: 'CERTIFICATE', der: true };
const CSR: Kind = { name: 'CSR', pemLabel: 'CERTIFICATE REQUEST', der: false };

/** How to give the input, for a refusal's fix */
const giveIt = (kind: Kind): string =>
  `pass the ${kind.name} in PEM form (-----BEGIN ${kind.pemLabel}-----)${kind.der ? ' or as DER' : ''}`;

/**
 * The input as the bytes OpenSSL reads on standard input (a string as UTF-8, bytes as they are, PEM or DER alike, as
 * node-pki-signer2 takes them), and options read once (snapshot) holding at most a signal
 */
function checkInput(
  step: string,
  input: unknown,
  options: unknown,
  kind: Kind,
): { bytes: Buffer; signal?: AbortSignal } {
  const bytes =
    typeof input === 'string'
      ? Buffer.from(input, 'utf8')
      : input instanceof Uint8Array
        ? Buffer.from(input)
        : undefined;
  if (bytes === undefined) {
    throw new Cert3Error('INVALID_OPTION', step, 'input must be a string (PEM) or a Uint8Array (PEM or DER)');
  }
  if (bytes.length === 0) throw new Cert3Error('INVALID_OPTION', step, `input is empty: ${giveIt(kind)}`);
  const copy = snapshot(step, (options === undefined ? {} : options) as ParseOptions);
  checkFields(step, 'options', copy, ['signal']);
  checkSignal(step, copy.signal);
  return copy.signal === undefined ? { bytes } : { bytes, signal: copy.signal };
}

/** The text of OpenSSL refusing the input */
const refusal = (kind: Kind): string => `OpenSSL can't read the input as a ${kind.name}: ${giveIt(kind)}`;

/** OpenSSL refusing the input, as UNREADABLE_INPUT */
const refusedByOpenSSL = (step: string, kind: Kind, cause?: unknown): Cert3Error =>
  unreadable(step, refusal(kind), cause);

/** OpenSSL refusing a CSR another step was given as option `path`, as parseCsr refuses it */
export const refusedCsr = (step: string, path: string): Cert3Error => unreadable(step, `${path}: ${refusal(CSR)}`);

/** Runs the reading command; OpenSSL refusing the input is UNREADABLE_INPUT, anything else (a crash) keeps its code */
async function read(run: Run, step: string, command: Command, kind: Kind): Promise<RunResult> {
  try {
    return await run(step, command);
  } catch (error) {
    if (isRefusal(error)) throw refusedByOpenSSL(step, kind, error);
    throw error;
  }
}

/**
 * Reads the fields with `read`; an element OpenSSL read as structure that the reader can't walk is a gap in the
 * reader, reported as OpenSSL refusing it rather than thrown as it is
 */
function walking<T>(step: string, read: () => T): T {
  try {
    return read();
  } catch (error) {
    if (error instanceof Unwalkable)
      throw unreadable(step, `the reader can't walk what OpenSSL read: ${error.message}`, error);
    throw error;
  }
}

function signatureAlgorithm(node: Node | undefined): ParsedSignatureAlgorithm | undefined {
  const [type, parameters, ...rest] = isUniversal(node, 16, true) ? node.children : [];
  const oid = objectIdentifier(type);
  if (oid === undefined || rest.length > 0) return undefined;
  return signatureAlgorithmFrom(oid, parameters === undefined ? undefined : hex(parameters.bytes));
}

/**
 * The public key: its type named by publicKeyAlgorithmFrom, the SubjectPublicKeyInfo as sent. An RSA or RSA-PSS key's
 * size is the modulus length Node's OpenSSL loads; a key it can't load has no size, so it is 'other'.
 */
function publicKey(node: Node | undefined): ParsedPublicKey | undefined {
  const [algorithm, bitString] = isUniversal(node, 16, true) ? node.children : [];
  const [type, parameters] = isUniversal(algorithm, 16, true) ? algorithm.children : [];
  const oid = objectIdentifier(type);
  if (node === undefined || oid === undefined) return undefined;
  const details: { curve?: string; bits?: number; parameters?: string } = {};
  if (parameters !== undefined) details.parameters = hex(parameters.bytes);
  const curve = objectIdentifier(parameters);
  if (curve !== undefined) details.curve = curve;
  try {
    const key = createPublicKey({ key: node.bytes, format: 'der', type: 'spki' });
    const isRsa = key.asymmetricKeyType === 'rsa' || key.asymmetricKeyType === 'rsa-pss';
    const bits = isRsa && bitString !== undefined ? rsaModulusBits(key, bitString.bytes) : 0;
    // a modulus of zero has no size: the key is 'other', as node-pki-schema ADR 0003 decision 8 says
    if (bits > 0) details.bits = bits;
  } catch {
    // a key Node's OpenSSL can't load: no size, and an RSA key is then 'other'
  }
  return { ...publicKeyAlgorithmFrom(oid, details), der: hex(node.bytes) };
}

/** A version INTEGER as readVersion reads it: version, or versionDer when it isn't a safe integer */
function version(step: string, node: Node | undefined): { version?: number; versionDer?: string } {
  if (!isUniversal(node, 2)) throw unreadable(step, 'the version is not an INTEGER');
  try {
    const read = readVersion(hex(node.content));
    return read === undefined ? { versionDer: hex(node.content) } : { version: read };
  } catch (cause) {
    throw unreadable(step, 'the version is an INTEGER OpenSSL refuses', cause);
  }
}

function name(step: string, node: Node | undefined, what: string): ParsedSubject {
  const read = readName(node);
  if (read === undefined) throw unreadable(step, `the ${what} holds a value OpenSSL refuses`);
  return read;
}

function validity(step: string, node: Node | undefined): ParsedValidity {
  const [notBefore, notAfter, ...rest] = isUniversal(node, 16, true) ? node.children : [];
  if (notBefore === undefined || notAfter === undefined || rest.length > 0) {
    throw unreadable(step, 'the validity is not two times');
  }
  const result: ParsedValidity = {};
  for (const [field, time] of [
    ['notBefore', notBefore],
    ['notAfter', notAfter],
  ] as const) {
    let read;
    try {
      read = readTime(time.tagClass === 0 ? time.tag : -1, hex(stringContent(time)));
    } catch (cause) {
      throw unreadable(step, `${field} is a time OpenSSL refuses`, cause);
    }
    if (read.time !== undefined) result[field] = read.time;
    // not written as signing writes it: the whole field as sent
    if (!read.canonical || !time.minimal || time.constructed) result[`${field}Der`] = hex(time.bytes);
  }
  return result;
}

/** The DER OpenSSL wrote, read as one element */
function root(step: string, der: Buffer): Node {
  const node = readNode(der, 0);
  if (node?.bytes.length !== der.length) throw unreadable(step, "OpenSSL's DER isn't one element");
  return node;
}

/** The extensions read, and the regions asn1parse must confirm for the typed ones (group i + 1 for extension i) */
function readExtensions(elements: ExtensionElement[]): { read: ReadExtension[]; regions: Region[] } {
  const read = elements.map(({ oid, critical, content }) => readExtension(oid, critical, content));
  const regions: Region[] = [];
  read.forEach(({ typed }, i) => {
    if (typed === undefined) return;
    const { source } = typed.value;
    regions.push({ source, start: 0, end: source.length, roots: [typed.value], group: i + 1 });
  });
  return { read, regions };
}

/** Each extension as the parse gives it: typed only where asn1parse confirmed its value, else raw as sent */
function confirmedExtensions(read: ReadExtension[], confirmed: Map<number, boolean>): ParsedExtension[] {
  return read.map(({ raw, typed }, i) =>
    typed !== undefined && confirmed.get(i + 1) === true ? typed.extension : raw,
  );
}

/** Throws where asn1parse doesn't read the input's elements as the reader walked them */
function checkConfirmed(step: string, confirmed: Map<number, boolean>, recipe: Recipe, what: string): void {
  if (confirmed.get(0) !== true) {
    throw new Cert3Error(
      'OPENSSL_FAILED',
      step,
      `openssl asn1parse reads the ${what} otherwise than the reader's walk`,
      {
        recipe,
      },
    );
  }
}

/**
 * Reads a certificate as `openssl x509` reads it from standard input: the first certificate it finds, PEM or DER. A
 * string is its UTF-8 bytes; bytes go as they are. The input is a placeholder in the recipe: it can hold a private
 * key's PEM block too.
 */
export async function parseCertificate(
  run: Run,
  input: string | Uint8Array,
  options?: ParseOptions,
): Promise<ParsedCertificateResult> {
  const step = PARSE_STEPS.certificate;
  const { bytes, signal } = checkInput(step, input, options, CERTIFICATE);
  const result = await read(
    run,
    step,
    {
      // an empty passphrase for any encrypted block x509 meets: it never asks for one (on a terminal it would wait,
      // without one it reads the rest of the input as one), so such a block is not read and the next one is, the same
      // on every system
      args: ['x509', '-passin', 'pass:', '-outform', 'DER'],
      stdin: { content: bytes, secret: 'certificate' },
      signal,
    },
    CERTIFICATE,
  );
  const certificateDer = result.stdout;
  const certificateNode = root(step, certificateDer);
  const fields = walking(step, () => {
    const tbs = certificateNode.children[0];
    if (!isUniversal(tbs, 16, true)) throw unreadable(step, 'the certificate has no signed part');
    const parts = [...tbs.children];
    const versionField = isContext(parts[0], 0, true) ? parts.shift() : undefined;
    const [serial, signature, issuer, times, subject, key] = parts.splice(0, 6);
    const issuerUniqueId = parts[0]?.tagClass === 2 && parts[0].tag === 1 ? parts.shift() : undefined;
    const subjectUniqueId = parts[0]?.tagClass === 2 && parts[0].tag === 2 ? parts.shift() : undefined;
    const extensionList = isContext(parts[0], 3, true) ? parts.shift() : undefined;
    if (parts.length > 0 || key === undefined) throw unreadable(step, 'the signed part has other fields');
    const extensions = extensionList === undefined ? [] : extensionElements(extensionList.children[0]);
    if (extensions === undefined) throw unreadable(step, 'the extensions are not a list OpenSSL reads');
    if (!isUniversal(serial, 2)) throw unreadable(step, 'the serial number is not an INTEGER');
    let serialNumber: string;
    try {
      serialNumber = serialText(hex(serial.content));
    } catch (cause) {
      throw unreadable(step, 'the serial number is an INTEGER OpenSSL refuses', cause);
    }
    const algorithm = signatureAlgorithm(signature);
    const parsedKey = publicKey(key);
    if (algorithm === undefined || parsedKey === undefined) {
      throw unreadable(step, 'the signature algorithm or public key is not one OpenSSL reads');
    }
    return {
      subject: name(step, subject, 'subject'),
      validity: validity(step, times),
      ...(versionField === undefined ? { version: 1 } : version(step, versionField.children[0])),
      serialNumber,
      signatureAlgorithm: algorithm,
      issuer: name(step, issuer, 'issuer'),
      publicKey: parsedKey,
      issuerUniqueId,
      subjectUniqueId,
      ...readExtensions(extensions),
    };
  });
  const { read: extensions, regions, issuerUniqueId, subjectUniqueId, ...values } = fields;
  const main: Region = {
    source: certificateDer,
    start: 0,
    end: certificateDer.length,
    roots: [certificateNode],
    group: 0,
  };
  const confirmed = await confirm(run, step, [main, ...regions], undefined, signal);
  checkConfirmed(step, confirmed, result.recipe, 'certificate');
  const certificate: ParsedCertificate = {
    ...values,
    extensions: confirmedExtensions(extensions, confirmed),
    ordering: 'asGiven',
  };
  if (issuerUniqueId !== undefined) certificate.issuerUniqueId = hex(issuerUniqueId.bytes);
  if (subjectUniqueId !== undefined) certificate.subjectUniqueId = hex(subjectUniqueId.bytes);
  return { certificate, recipe: result.recipe };
}
interface Attribute {
  oid: string;
  values: Node[];
}

const STRING_ENCODINGS = new Map(
  (Object.entries(STRING_TAGS) as [ParsedEncoding, number][]).map(([encoding, tag]) => [tag, encoding]),
);

/** The attribute's value as text, when it is the only copy with one value of a string type, and its check takes it */
function textAttribute(
  attributes: Attribute[],
  oid: string,
  check: (value: string) => void,
): { value: string; encoding: ParsedEncoding } | undefined {
  const copies = attributes.filter((attribute) => attribute.oid === oid);
  const value = copies.length === 1 && copies[0]?.values.length === 1 ? copies[0].values[0] : undefined;
  const encoding = value?.tagClass === 0 && !value.constructed ? STRING_ENCODINGS.get(value.tag) : undefined;
  if (value === undefined || encoding === undefined) return undefined;
  try {
    const text = readStringValue(encoding, hex(value.content));
    check(text);
    return { value: text, encoding };
  } catch {
    return undefined;
  }
}

/**
 * The extension request OpenSSL 3.5 reads (X509_REQ_get_extensions): the first PKCS #9 one, or Microsoft's when
 * there is none or it holds no extension. One with no value, a value that isn't a SEQUENCE or extensions that can't be
 * read gives no extensions, and Microsoft's isn't looked at.
 */
function extensionRequest(attributes: Attribute[]): {
  used?: Attribute;
  from?: 'pkcs9' | 'microsoft';
  elements: ExtensionElement[];
} {
  for (const [from, oid] of [
    ['pkcs9', CSR_ATTRIBUTE_OIDS.extensionRequest],
    ['microsoft', CSR_ATTRIBUTE_OIDS.microsoftExtensionRequest],
  ] as const) {
    const attribute = attributes.find((each) => each.oid === oid);
    if (attribute === undefined) continue;
    const elements = extensionElements(attribute.values[0]);
    if (elements === undefined) return { elements: [] };
    if (elements.length > 0) return { used: attribute, from, elements };
  }
  return { elements: [] };
}

/**
 * The CSR's signatureAlgorithm as it was sent. `openssl req` writes the request info as sent but writes the algorithm
 * again in DER, so it is taken from the bytes OpenSSL read (`sentDer`), when their request info is the one OpenSSL
 * read (`info`). Undefined otherwise (then OpenSSL's DER is all there is).
 */
function sentSignatureAlgorithm(sentDer: Buffer, info: Buffer): Node | undefined {
  const sent = readNode(sentDer, 0);
  try {
    const [sentInfo, algorithm] = sent?.constructed === true ? sent.children : [];
    return sentInfo?.bytes.equals(info) === true ? algorithm : undefined;
  } catch (error) {
    if (error instanceof Unwalkable) return undefined;
    throw error;
  }
}

/**
 * Runs openssl req on the CSR it would read from the input on standard input (load_csr_autofmt): the CSR block's bytes
 * as PEM, and where it doesn't read them as a CSR, or there is no such block, the DER read that follows, of the input
 * from where the PEM read stopped. Each is given the bytes it reads and no more, so the result is the same on every
 * system (pem.ts). Gives the result and the bytes it was read from.
 */
export async function readCsr(
  run: Run,
  step: string,
  found: Exclude<RequestPem, { found: 'encrypted' }>,
  signal: AbortSignal | undefined,
): Promise<{ result: RunResult; sentDer: Buffer }> {
  if (found.found === 'block') {
    const pem = { content: requestPem(found.der), secret: 'CSR' };
    try {
      const result = await run(step, { args: ['req', '-inform', 'PEM', '-outform', 'DER'], stdin: pem, signal });
      return { result, sentDer: found.der };
    } catch (error) {
      if (!isRefusal(error)) throw error;
      // with nothing after the block, the DER read reads nothing: OpenSSL's refusal of the block is the answer
      if (found.rest.length === 0) throw refusedByOpenSSL(step, CSR, error);
    }
  }
  const der = { content: found.rest, secret: 'CSR' };
  const result = await read(run, step, { args: ['req', '-inform', 'DER', '-outform', 'DER'], stdin: der, signal }, CSR);
  return { result, sentDer: found.rest };
}

/**
 * Reads a CSR as `openssl req` reads it from standard input: the first CERTIFICATE REQUEST block, or where OpenSSL's
 * PEM read fails, a DER CSR right after where it stopped. A string is its UTF-8 bytes; bytes go as they are. A DER CSR
 * alone is refused, as openssl req refuses it: looking for a BEGIN line, the PEM read reads it to the end. A CSR is a
 * secret
 */
export async function parseCsr(
  run: Run,
  ciphers: Ciphers,
  input: string | Uint8Array,
  options?: ParseOptions,
): Promise<ParsedCsrResult> {
  const step = PARSE_STEPS.csr;
  const { bytes, signal } = checkInput(step, input, options, CSR);
  // a call already stopped asks for nothing, not even the binary's ciphers
  if (signal?.aborted === true)
    throw new Cert3Error('ABORTED', step, 'stopped by the caller', { cause: signal.reason });
  const found = await requestPemOf(bytes, ciphers);
  // for an encrypted block openssl req asks for a passphrase, which it can't take any other way: on a terminal it
  // waits, without one it reads the rest of the input as the passphrase, on Windows it waits on a hidden console. So
  // it is refused before OpenSSL runs, the same on every system
  if (found.found === 'encrypted') {
    throw refusedByOpenSSL(step, CSR);
  }
  const { result, sentDer } = await readCsr(run, step, found, signal);
  const requestDer = result.stdout;
  const requestNode = root(step, requestDer);
  const fields = walking(step, () => {
    const [info, writtenAlgorithm] = requestNode.children;
    const [versionField, subject, key, list, ...rest] = isUniversal(info, 16, true) ? info.children : [];
    // the attributes are [0] IMPLICIT SET OF, a list in either form
    if (
      info === undefined ||
      key === undefined ||
      rest.length > 0 ||
      (list !== undefined && (list.tagClass !== 2 || list.tag !== 0))
    ) {
      throw unreadable(step, 'the request is not one OpenSSL reads');
    }
    const attributes: Attribute[] = [];
    for (const attribute of list === undefined ? [] : items(list)) {
      const [type, set, ...extra] = isUniversal(attribute, 16, true) ? attribute.children : [];
      const oid = objectIdentifier(type);
      if (oid === undefined || !isList(set, 17) || extra.length > 0) {
        throw unreadable(step, 'an attribute is not one OpenSSL reads');
      }
      attributes.push({ oid, values: items(set) });
    }
    const sent = sentSignatureAlgorithm(sentDer, info.bytes);
    return {
      versionField,
      subject,
      key,
      attributes,
      request: extensionRequest(attributes),
      algorithmNode: sent ?? writtenAlgorithm,
      sent,
    };
  });
  const { attributes, algorithmNode, sent } = fields;
  let { request } = fields;
  const extensions = readExtensions(request.elements);
  const algorithm = walking(step, () => signatureAlgorithm(algorithmNode));
  const parsedKey = walking(step, () => publicKey(fields.key));
  const subject = walking(step, () => name(step, fields.subject, 'subject'));
  // attribute values are opaque to openssl req, so asn1parse sees them so in the request; the extension request, which
  // OpenSSL reads only when it is asked for the extensions, is confirmed on its own: where asn1parse can't read it,
  // neither can that OpenSSL (they share ASN1_get_object, with its bugs on each version), and there are no extensions
  const regions: Region[] = [
    {
      source: requestDer,
      start: 0,
      end: requestDer.length,
      roots: [requestNode],
      group: 0,
      apart: new Set(attributes.flatMap(({ values }) => values)),
    },
  ];
  const requestValue = request.used?.values[0];
  if (requestValue !== undefined) {
    const { source, offset, bytes } = requestValue;
    regions.push({ source, start: offset, end: offset + bytes.length, roots: [requestValue], group: REQUEST_GROUP });
  }
  if (sent !== undefined) {
    regions.push({
      source: sent.source,
      start: sent.offset,
      end: sent.offset + sent.bytes.length,
      roots: [sent],
      group: 0,
    });
  }
  const confirmed = await confirm(run, step, [...regions, ...extensions.regions], 'CSR', signal);
  checkConfirmed(step, confirmed, result.recipe, 'CSR');
  if (requestValue !== undefined && confirmed.get(REQUEST_GROUP) !== true) request = { elements: [] };

  const challengePassword = textAttribute(attributes, CSR_ATTRIBUTE_OIDS.challengePassword, (value) => {
    checkChallengePassword(step, value);
  });
  const unstructuredName = textAttribute(attributes, CSR_ATTRIBUTE_OIDS.unstructuredName, (value) => {
    checkText(step, 'attributes.unstructuredName', value);
  });
  const parsedAttributes: ParsedCsrAttributes = {
    ...(challengePassword === undefined
      ? {}
      : { challengePassword: challengePassword.value, challengePasswordEncoding: challengePassword.encoding }),
    ...(unstructuredName === undefined ? {} : { unstructuredName: unstructuredName.value }),
    other: attributes
      .filter(
        (attribute) =>
          !(attribute.oid === CSR_ATTRIBUTE_OIDS.challengePassword && challengePassword !== undefined) &&
          !(attribute.oid === CSR_ATTRIBUTE_OIDS.unstructuredName && unstructuredName !== undefined) &&
          !(attribute === request.used && attribute.values.length === 1),
      )
      .map(({ oid, values }) => ({ oid, values: values.map((value) => hex(value.bytes)) })),
  };
  if (algorithm === undefined || parsedKey === undefined) {
    throw unreadable(step, 'the signature algorithm or public key is not one OpenSSL reads');
  }
  const csr: ParsedCsr = {
    subject,
    requestedExtensions: request.used === undefined ? [] : confirmedExtensions(extensions.read, confirmed),
    ...(request.from === undefined ? {} : { requestedExtensionsFrom: request.from }),
    attributes: parsedAttributes,
    ordering: 'asGiven',
    ...version(step, fields.versionField),
    publicKey: parsedKey,
    signatureAlgorithm: algorithm,
  };
  return { csr, recipe: result.recipe };
}
