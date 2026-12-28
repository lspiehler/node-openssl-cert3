/**
 * DER as signing writes each typed form (node-pki-schema ADR 0003 decision 5's table), so the reader can tell whether
 * a part's typed form gives back the bytes the certificate holds. Hex in, hex out. Each function throws a RangeError for
 * a value it can't write, which the reader takes as "not typed".
 */
import {
  CRL_REASONS,
  EXTENDED_KEY_USAGE_OIDS,
  KEY_USAGES,
  OTHER_NAME_OIDS,
  SUBJECT_OIDS,
  TLS_FEATURES,
  stringValueDer,
  type CertificatePolicy,
  type CrlReason,
  type ParsedAttribute,
  type ParsedDistributionPoint,
  type ParsedExtension,
  type ParsedGeneralName,
  type ParsedNameConstraint,
  type ParsedSubject,
  type UserNotice,
} from 'node-pki-schema';
import { ACCESS_METHOD_OIDS, POLICY_QUALIFIER_OIDS, checkIpRange } from 'node-pki-schema/internal';
import { writeTimestamps } from './timestamps.ts';

/** A whole element: identifier octet(s) in hex, then the length, then the content */
export function tlv(identifier: string, content = ''): string {
  const length = content.length / 2;
  if (length < 0x80) return `${identifier}${hexByte(length)}${content}`;
  let octets = length.toString(16);
  if (octets.length % 2 === 1) octets = `0${octets}`;
  return `${identifier}${hexByte(0x80 + octets.length / 2)}${octets}${content}`;
}

function hexByte(value: number): string {
  return value.toString(16).padStart(2, '0');
}

/** An INTEGER's content, minimal, two's complement */
export function integerContent(value: number | bigint): string {
  let number = BigInt(value);
  if (number >= 0n) {
    let digits = number.toString(16);
    if (digits.length % 2 === 1) digits = `0${digits}`;
    return parseInt(digits.slice(0, 2), 16) >= 0x80 ? `00${digits}` : digits;
  }
  let octets = 1;
  while (number < -(1n << BigInt(octets * 8 - 1))) octets++;
  number += 1n << BigInt(octets * 8);
  return number.toString(16).padStart(octets * 2, '0');
}

export const integer = (value: number | bigint): string => tlv('02', integerContent(value));

/** An OBJECT IDENTIFIER element from its dotted form */
export function objectIdentifier(dotted: string): string {
  const arcs = dotted.split('.').map((arc) => BigInt(arc));
  const [first = 0n, second = 0n, ...rest] = arcs;
  return tlv('06', [first * 40n + second, ...rest].map(arcOctets).join(''));
}

/** A sub-identifier in base 128, from its bits in one go, so a long arc costs time in proportion to its length */
function arcOctets(arc: bigint): string {
  const bits = arc.toString(2);
  const groups: string[] = [];
  for (let end = bits.length; end > 0; end -= 7) {
    const group = parseInt(bits.slice(Math.max(0, end - 7), end), 2);
    groups.push(hexByte(groups.length === 0 ? group : group | 0x80));
  }
  return groups.reverse().join('');
}

/** A BIT STRING of the bits set, without trailing zero bits, its unused-bits count as small as it can be */
export function bitString(bits: number[]): string {
  if (bits.length === 0) return tlv('03', '00');
  const length = bits.reduce((highest, bit) => Math.max(highest, bit), 0) + 1;
  const octets = Buffer.alloc(Math.ceil(length / 8));
  for (const bit of bits) octets[bit >> 3] = (octets[bit >> 3] ?? 0) | (0x80 >> (bit & 7));
  return tlv('03', `${hexByte(octets.length * 8 - length)}${octets.toString('hex')}`);
}

const ascii = (text: string): string => Buffer.from(text, 'latin1').toString('hex');
const utf8String = (text: string): string => tlv('0c', Buffer.from(text, 'utf8').toString('hex'));
const bmpString = (text: string): string => tlv('1e', Buffer.from(text, 'utf16le').swap16().toString('hex'));
// parts as an array, never spread: a list can hold more elements than a call takes arguments
const sequence = (parts: string[]): string => tlv('30', parts.join(''));

const STEP = 'parse';

/** An attribute's value element: text in its string type, or der as given */
function attributeValue(attribute: ParsedAttribute, path: string): string {
  if ('der' in attribute) return attribute.der;
  return stringValueDer(STEP, path, attribute.encoding, attribute.value);
}

const NAMED = SUBJECT_OIDS as Record<string, string>;

/** A Name: each RDN a SET, its attributes in DER order */
export function name(subject: ParsedSubject): string {
  return sequence(
    subject.map((rdn, i) => {
      const attributes = rdn.map((attribute, j) =>
        sequence([
          objectIdentifier(NAMED[attribute.type] ?? attribute.type),
          attributeValue(attribute, `[${i}][${j}]`),
        ]),
      );
      return tlv('31', sortSetOf(attributes).join(''));
    }),
  );
}

/** A SET OF's elements in DER order (X.690 11.6): as octet strings, the shorter one padded with zero octets */
export function sortSetOf(elements: string[]): string[] {
  return [...elements].sort((a, b) => {
    const length = Math.max(a.length, b.length);
    const left = a.padEnd(length, '0');
    const right = b.padEnd(length, '0');
    return left < right ? -1 : left > right ? 1 : 0;
  });
}

// an IPv4-mapped address as node-pki-schema's ipText writes it, which checkIpRange refuses as a /128 range
const MAPPED = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i;

function ipOctets(value: string): string {
  const mapped = MAPPED.exec(value)?.[1];
  if (mapped !== undefined) return `00000000000000000000ffff${ipOctets(mapped)}`;
  // checkIpRange reads an address or a range; a single address is the whole range of its own length
  const address = value.includes('/') ? value : `${value}/${value.includes(':') ? 128 : 32}`;
  const range = checkIpRange(STEP, 'ip', address);
  const width = range.family === 4 ? 8 : 32;
  const octets = range.addressBits.toString(16).padStart(width, '0');
  return value.includes('/') ? `${octets}${range.maskBits.toString(16).padStart(width, '0')}` : octets;
}

/** A GeneralName */
export function generalName(given: ParsedGeneralName): string {
  switch (given.type) {
    case 'raw':
      return given.der;
    case 'email':
      return tlv('81', ascii(given.value));
    case 'dns':
      return tlv('82', ascii(given.value));
    case 'uri':
      return tlv('86', ascii(given.value));
    case 'ip':
      return tlv('87', ipOctets(given.value));
    case 'registeredId':
      return `88${objectIdentifier(given.value).slice(2)}`;
    case 'dirName':
      return tlv('a4', name(given.value));
    case 'otherName':
      return tlv('a0', `${objectIdentifier(given.oid)}${tlv('a0', otherNameValue(given.value))}`);
  }
}

function otherNameValue(value: Extract<ParsedGeneralName, { type: 'otherName' }>['value']): string {
  if ('der' in value) return value.der;
  if ('utf8' in value) return utf8String(value.utf8);
  if ('ia5' in value) return tlv('16', ascii(value.ia5));
  if ('printable' in value) return tlv('13', ascii(value.printable));
  if ('bmp' in value) return bmpString(value.bmp);
  if ('octetString' in value) return tlv('04', value.octetString);
  if ('utcTime' in value) return tlv('17', ascii(value.utcTime));
  if ('generalizedTime' in value) return tlv('18', ascii(value.generalizedTime));
  const { identifierValue, assigner } = value.permanentIdentifier;
  return sequence([
    identifierValue === undefined ? '' : utf8String(identifierValue),
    assigner === undefined ? '' : objectIdentifier(assigner),
  ]);
}

const generalNames = (names: ParsedGeneralName[]): string => names.map(generalName).join('');

const EXPLICIT_TEXT = {
  utf8: utf8String,
  visible: (text: string) => tlv('1a', ascii(text)),
  bmp: bmpString,
};

function userNotice(notice: UserNotice): string {
  const parts: string[] = [];
  if (notice.organization !== undefined) {
    parts.push(sequence([tlv('16', ascii(notice.organization)), sequence((notice.noticeNumbers ?? []).map(integer))]));
  }
  if (notice.explicitText !== undefined) parts.push(EXPLICIT_TEXT[notice.encoding ?? 'utf8'](notice.explicitText));
  return sequence(parts);
}

function policies(list: CertificatePolicy[]): string {
  return sequence(
    list.map(({ oid, qualifiers }) =>
      sequence([
        objectIdentifier(oid),
        qualifiers === undefined
          ? ''
          : sequence(
              qualifiers.map((qualifier) =>
                'cps' in qualifier
                  ? sequence([objectIdentifier(POLICY_QUALIFIER_OIDS.cps), tlv('16', ascii(qualifier.cps))])
                  : sequence([objectIdentifier(POLICY_QUALIFIER_OIDS.userNotice), userNotice(qualifier.userNotice)]),
              ),
            ),
      ]),
    ),
  );
}

const reasonBits = (reasons: CrlReason[]): number[] => reasons.map((reason) => CRL_REASONS.indexOf(reason) + 1);

function point({ fullName, reasons, crlIssuer }: ParsedDistributionPoint): string {
  return sequence([
    fullName === undefined ? '' : tlv('a0', tlv('a0', generalNames(fullName))),
    reasons === undefined ? '' : `81${bitString(reasonBits(reasons)).slice(2)}`,
    crlIssuer === undefined ? '' : tlv('a2', generalNames(crlIssuer)),
  ]);
}

function constraint(given: ParsedNameConstraint): string {
  return sequence([given.type === 'ip' ? tlv('87', ipOctets(given.value)) : generalName(given)]);
}

/** An extension's extnValue content as signing writes the typed form; a raw one is its der */
export function extensionValue(extension: ParsedExtension): string {
  if (!('name' in extension)) return extension.der;
  switch (extension.name) {
    case 'subjectAltName':
      return sequence([generalNames(extension.names)]);
    case 'keyUsage':
      return bitString(extension.usages.map((usage) => KEY_USAGES.indexOf(usage)));
    case 'extendedKeyUsage':
      return sequence(
        extension.usages.map((usage) =>
          objectIdentifier((EXTENDED_KEY_USAGE_OIDS as Record<string, string>)[usage] ?? usage),
        ),
      );
    case 'basicConstraints':
      return sequence([
        extension.ca ? '0101ff' : '',
        extension.pathLength === undefined ? '' : integer(extension.pathLength),
      ]);
    case 'subjectKeyIdentifier':
      return tlv('04', extension.keyIdentifier);
    case 'authorityKeyIdentifier':
      return sequence([tlv('80', extension.keyIdentifier)]);
    case 'certificatePolicies':
    case 'microsoftApplicationPolicies':
      return policies(extension.policies);
    case 'crlDistributionPoints':
      return sequence(extension.points.map(point));
    case 'authorityInfoAccess':
      return sequence(
        extension.access.map(({ method, location }) =>
          sequence([
            objectIdentifier((ACCESS_METHOD_OIDS as Record<string, string>)[method] ?? method),
            generalName(location),
          ]),
        ),
      );
    case 'tlsFeature':
      return sequence(
        extension.features.map((feature) => integer(typeof feature === 'number' ? feature : TLS_FEATURES[feature])),
      );
    case 'nameConstraints':
      return sequence([
        extension.permitted === undefined ? '' : tlv('a0', extension.permitted.map(constraint).join('')),
        extension.excluded === undefined ? '' : tlv('a1', extension.excluded.map(constraint).join('')),
      ]);
    case 'policyConstraints':
      return sequence([
        extension.requireExplicitPolicy === undefined ? '' : `80${integer(extension.requireExplicitPolicy).slice(2)}`,
        extension.inhibitPolicyMapping === undefined ? '' : `81${integer(extension.inhibitPolicyMapping).slice(2)}`,
      ]);
    case 'inhibitAnyPolicy':
      return integer(extension.skipCerts);
    case 'microsoftTemplateInformation':
      return sequence([
        objectIdentifier(extension.template),
        extension.majorVersion === undefined ? '' : integer(extension.majorVersion),
        extension.minorVersion === undefined ? '' : integer(extension.minorVersion),
      ]);
    case 'microsoftTemplateName':
      return extension.encoding === 'utf8' ? utf8String(extension.templateName) : bmpString(extension.templateName);
    case 'microsoftSid':
      return sequence([
        generalName({
          type: 'otherName',
          oid: OTHER_NAME_OIDS.microsoftSid,
          value: { octetString: ascii(extension.sid) },
        }),
      ]);
    case 'ocspNoCheck':
      return tlv('05');
    case 'signedCertificateTimestamps':
      return tlv('04', writeTimestamps(extension.timestamps));
  }
}
