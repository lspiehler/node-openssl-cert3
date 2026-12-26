/**
 * Certificates and CSRs built byte by byte for the reader's tests, signed with a throwaway P-256 key: what a CA would
 * never issue, so the reader can be held to what OpenSSL reads. Not part of the package.
 */
import { generateKeyPairSync, sign } from 'node:crypto';

const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
export const SPKI = publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
/** The throwaway key's PEM, for a test that signs with a certificate built here as its CA */
export const PRIVATE_KEY = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
export const ECDSA_SHA256 = '300a06082a8648ce3d040302';

/** A whole element from its identifier and content, in hex */
export function tlv(identifier: string, ...parts: string[]): string {
  const content = parts.join('');
  const length = content.length / 2;
  if (length < 0x80) return `${identifier}${length.toString(16).padStart(2, '0')}${content}`;
  let digits = length.toString(16);
  if (digits.length % 2 === 1) digits = `0${digits}`;
  return `${identifier}${(0x80 + digits.length / 2).toString(16)}${digits}${content}`;
}

export const ascii = (text: string): string => Buffer.from(text, 'latin1').toString('hex');
export const utf8 = (text: string): string => Buffer.from(text, 'utf8').toString('hex');

/** A Name of one RDN per value: [type OID element, value element] */
export function name(...attributes: [string, string][]): string {
  return tlv('30', ...attributes.map(([type, value]) => tlv('31', tlv('30', type, value))));
}

export const CN = '0603550403';
export const cn = (value: string): string => name([CN, tlv('0c', utf8(value))]);

/** An extension element: identifier element, critical, extnValue content */
export function extension(oid: string, content: string, critical = false): string {
  return tlv('30', oid, critical ? '0101ff' : '', tlv('04', content));
}

export interface CertificateParts {
  version?: string;
  serial?: string;
  signature?: string;
  issuer?: string;
  notBefore?: string;
  notAfter?: string;
  subject?: string;
  spki?: string;
  /** elements after the public key, such as unique identifiers */
  after?: string;
  extensions?: string[];
}

/** A certificate's DER from its parts, signed */
export function certificate(parts: CertificateParts = {}): Buffer {
  const subject = parts.subject ?? cn('x');
  const tbs = tlv(
    '30',
    parts.version ?? 'a003020102',
    parts.serial ?? '020101',
    parts.signature ?? ECDSA_SHA256,
    parts.issuer ?? subject,
    tlv(
      '30',
      parts.notBefore ?? tlv('17', ascii('260101000000Z')),
      parts.notAfter ?? tlv('17', ascii('360101000000Z')),
    ),
    subject,
    parts.spki ?? SPKI,
    parts.after ?? '',
    parts.extensions === undefined ? '' : tlv('a3', tlv('30', ...parts.extensions)),
  );
  return signed(tbs);
}

/** The signed part with an ECDSA signature, and `algorithm` as the outer signatureAlgorithm element */
export function signed(tbs: string, algorithm = ECDSA_SHA256): Buffer {
  const signature = sign('sha256', Buffer.from(tbs, 'hex'), privateKey).toString('hex');
  return Buffer.from(tlv('30', tbs, algorithm, tlv('03', '00', signature)), 'hex');
}

export const attribute = (oid: string, ...values: string[]): string => tlv('30', oid, tlv('31', ...values));

/** A CSR's PEM from its attributes (and subject), signed; `list` is the attributes' tag, a0 or primitive 80 */
export function csr(attributes: string[], subject = cn('x'), list = 'a0'): string {
  const info = tlv('30', '020100', subject, SPKI, tlv(list, ...attributes));
  return pem(signed(info), 'CERTIFICATE REQUEST');
}

export function pem(der: Buffer, label: string): string {
  const lines = der.toString('base64').replace(/.{64}(?!$)/g, '$&\n');
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
}

export const OID = {
  extensionRequest: '06092a864886f70d01090e',
  microsoftExtensionRequest: '060a2b0601040182370201' + '0e',
  challengePassword: '06092a864886f70d010907',
  unstructuredName: '06092a864886f70d010902',
  subjectAltName: '0603551d11',
  keyUsage: '0603551d0f',
  basicConstraints: '0603551d13',
} as const;
