/**
 * Turns the elements OpenSSL read (tree.ts, confirmed by asn1parse) into node-pki-schema's parse-result parts, typed
 * or raw exactly as its ADR 0003 decision 5 says: a part is typed when it passes its own check and writing it again
 * (encode.ts) gives the bytes as sent; otherwise the smallest part around it that has a raw form holds the bytes.
 */
import {
  CRL_REASONS,
  EXTENDED_KEY_USAGE_OIDS,
  EXTENSION_OIDS,
  KEY_USAGES,
  OTHER_NAME_OIDS,
  SUBJECT_OIDS,
  TLS_FEATURES,
  checkExtension,
  type CertificatePolicy,
  type CrlReason,
  type ExtensionName,
  type OtherNameValue,
  type ParsedAccessDescription,
  type ParsedDistributionPoint,
  type ParsedExtension,
  type ParsedGeneralName,
  type ParsedNameConstraint,
  type ParsedSubject,
  type PolicyQualifier,
  type UserNotice,
} from 'node-pki-schema';
import {
  ACCESS_METHOD_OIDS,
  POLICY_QUALIFIER_OIDS,
  ipRangeText,
  ipText,
  isKeyIdentifier,
  nameValueForm,
  readStringValue,
  signingExtension,
  withRawStandIns,
} from 'node-pki-schema/internal';
import { extensionValue, generalName } from './encode.ts';
import { readTimestamps } from './timestamps.ts';
import { isContext, isList, isUniversal, items, readNode, stringContent, take, Unwalkable, type Node } from './tree.ts';

const hex = (bytes: Buffer): string => bytes.toString('hex');

/**
 * An OBJECT IDENTIFIER's dotted form, or undefined where OpenSSL refuses its content (c2i_ASN1_OBJECT: empty, the last
 * octet continuing, a sub-identifier starting with 0x80)
 */
export function objectIdentifier(node: Node | undefined): string | undefined {
  return isUniversal(node, 6) ? objectIdentifierText(node.content) : undefined;
}

/** An OBJECT IDENTIFIER's content in its dotted form, or undefined where OpenSSL refuses it */
function objectIdentifierText(content: Buffer): string | undefined {
  if (content.length === 0 || ((content.at(-1) ?? 0) & 0x80) !== 0) return undefined;
  const arcs: (number | bigint)[] = [];
  let start = 0;
  for (let at = 0; at < content.length; at++) {
    const octet = content[at] ?? 0;
    if (at === start && octet === 0x80) return undefined;
    if ((octet & 0x80) === 0) {
      arcs.push(arcValue(content.subarray(start, at + 1)));
      start = at + 1;
    }
  }
  const [first = 0, ...rest] = arcs;
  const big = BigInt(first);
  const head = big < 40n ? [0n, big] : big < 80n ? [1n, big - 40n] : [2n, big - 80n];
  return [...head, ...rest].join('.');
}

/**
 * One sub-identifier's value from its base-128 octets: a number while it is safe, else read in one go from its bits,
 * so a long arc costs time in proportion to its length
 */
function arcValue(octets: Buffer): number | bigint {
  if (octets.length <= 7) return octets.reduce((value, octet) => value * 128 + (octet & 0x7f), 0);
  let bits = '';
  for (const octet of octets) bits += (octet & 0x7f).toString(2).padStart(7, '0');
  return BigInt(`0b${bits}`);
}

/** An INTEGER's value, or undefined when it isn't one in DER or beyond a safe integer */
export function integerValue(node: Node | undefined, tagClass = 0, tag = 2): number | undefined {
  if (node?.tagClass !== tagClass || node.tag !== tag || node.constructed) return undefined;
  const { content } = node;
  if (content.length === 0 || content.length > 7) return undefined;
  let value = BigInt(`0x${hex(content)}`);
  if ((content[0] ?? 0) >= 0x80) value -= 1n << BigInt(content.length * 8);
  return Number(value);
}

// no typed form names a bit past 15 (keyUsage has 9, reasons 9), so a longer BIT STRING is never expanded
const MAX_BIT_OCTETS = 2;

/** The bits set in a BIT STRING's content, or undefined when it isn't one or is longer than any typed form */
export function bitsOf(node: Node): number[] | undefined {
  if (node.constructed || node.content.length > MAX_BIT_OCTETS + 1) return undefined;
  const unused = node.content[0];
  const octets = node.content.subarray(1);
  if (unused === undefined || unused > 7 || (octets.length === 0 && unused !== 0)) return undefined;
  const bits: number[] = [];
  octets.forEach((octet, i) => {
    for (let bit = 0; bit < 8; bit++) if (octet & (0x80 >> bit)) bits.push(i * 8 + bit);
  });
  return bits;
}

/** A primitive string's text as readStringValue reads it, or undefined */
function text(node: Node | undefined, tag: number, encoding: 'ia5' | 'utf8' | 'printable' | 'bmp'): string | undefined {
  if (!isUniversal(node, tag)) return undefined;
  try {
    return readStringValue(encoding, hex(node.content));
  } catch {
    return undefined;
  }
}

const SUBJECT_NAMES = new Map(Object.entries(SUBJECT_OIDS).map(([type, oid]) => [oid, type]));

/**
 * A Name as read: each value as nameValueForm gives it from its TLV as sent, never looked into (OpenSSL keeps a value
 * opaque). The Name and its RDNs are lists, which OpenSSL reads in either form. Undefined when a value is one OpenSSL
 * refuses, or the elements aren't a Name.
 */
export function readName(node: Node | undefined): ParsedSubject | undefined {
  if (!isList(node, 16)) return undefined;
  const subject: ParsedSubject = [];
  for (const set of items(node)) {
    if (!isList(set, 17)) return undefined;
    const rdn: ParsedSubject[number] = [];
    for (const attribute of items(set)) {
      if (!isUniversal(attribute, 16, true)) return undefined;
      const [type, value, ...rest] = attribute.children;
      const oid = objectIdentifier(type);
      if (oid === undefined || value === undefined || rest.length > 0) return undefined;
      const form = nameValueForm(hex(value.bytes));
      if (form === undefined) return undefined;
      const named = SUBJECT_NAMES.get(oid) ?? oid;
      rdn.push('der' in form ? { type: named, der: form.der } : { type: named, ...form });
    }
    subject.push(rdn);
  }
  return subject;
}

/** The check a general name gets where it is: a subjectAltName's own refuses the emails copy and move, which others take */
type NameCheck = 'subjectAltName' | 'generalName';

/**
 * An extension that holds the name alone, so checkExtension checks it as it is checked where it is (node-pki-schema
 * ADR 0003 decisions 5 and 24): as a subjectAltName, or by checkGeneralName, which is all an authorityInfoAccess asks
 * of its location
 */
function holding(name: ParsedGeneralName, check: NameCheck): Typed {
  return check === 'subjectAltName'
    ? { name: 'subjectAltName', critical: false, names: [name] }
    : { name: 'authorityInfoAccess', critical: false, access: [{ method: 'ocsp', location: name }] };
}

/** Whether the typed name passes its check and writes back to the bytes as sent */
function isTypedName(name: ParsedGeneralName, bytes: string, check: NameCheck): boolean {
  try {
    checkExtension('parse', 'name', signingExtension(withRawStandIns(holding(name, check)), 'name'));
    return generalName(name) === bytes;
  } catch {
    return false;
  }
}

/** The typed forms of an otherName's value from its element, in the order they are tried */
function otherNameValues(oid: string, value: Node): OtherNameValue[] {
  const forms: OtherNameValue[] = [];
  const latin1 = isUniversal(value, value.tag) ? value.content.toString('latin1') : undefined;
  const add = (form: OtherNameValue | undefined) => {
    if (form !== undefined) forms.push(form);
  };
  if (value.tagClass === 0 && !value.constructed) {
    const string = (tag: number, encoding: 'ia5' | 'utf8' | 'printable' | 'bmp') => text(value, tag, encoding);
    switch (value.tag) {
      case 0x0c:
        add(mapDefined(string(0x0c, 'utf8'), (utf8) => ({ utf8 })));
        break;
      case 0x16:
        add(mapDefined(string(0x16, 'ia5'), (ia5) => ({ ia5 })));
        break;
      case 0x13:
        add(mapDefined(string(0x13, 'printable'), (printable) => ({ printable })));
        break;
      case 0x1e:
        add(mapDefined(string(0x1e, 'bmp'), (bmp) => ({ bmp })));
        break;
      case 0x04:
        add({ octetString: hex(value.content) });
        break;
      case 0x17:
        add(mapDefined(latin1, (utcTime) => ({ utcTime })));
        break;
      case 0x18:
        add(mapDefined(latin1, (generalizedTime) => ({ generalizedTime })));
        break;
    }
  }
  const permanent = oid === OTHER_NAME_OIDS.permanentIdentifier && isUniversal(value, 16, true);
  const children = permanent ? walk(value) : undefined;
  if (children !== undefined) {
    const [first, second, ...rest] = children;
    const identifierValue = text(first, 0x0c, 'utf8');
    const assigner = objectIdentifier(identifierValue === undefined ? first : second);
    const count = (identifierValue === undefined ? 0 : 1) + (assigner === undefined ? 0 : 1);
    if (count === children.length && rest.length === 0) {
      add({
        permanentIdentifier: {
          ...(identifierValue === undefined ? {} : { identifierValue }),
          ...(assigner === undefined ? {} : { assigner }),
        },
      });
    }
  }
  forms.push({ der: hex(value.bytes) });
  return forms;
}

/** A value's elements, or undefined where OpenSSL, which keeps the value opaque, would never read them as elements */
function walk(node: Node): Node[] | undefined {
  try {
    return node.children;
  } catch (error) {
    if (error instanceof Unwalkable) return undefined;
    throw error;
  }
}

function mapDefined<T, R>(value: T | undefined, map: (value: T) => R): R | undefined {
  return value === undefined ? undefined : map(value);
}

/** The typed forms a GeneralName element could have, before its check */
function nameCandidates(node: Node): ParsedGeneralName[] {
  if (node.tagClass !== 2) return [];
  const ascii = node.content.toString('latin1');
  switch (`${node.tag}${node.constructed ? 'c' : 'p'}`) {
    case '0c': {
      const [type, wrapper, ...rest] = node.children;
      const oid = objectIdentifier(type);
      const value = wrapper?.children[0];
      if (oid === undefined || !isContext(wrapper, 0, true) || wrapper.children.length !== 1 || value === undefined) {
        return [];
      }
      if (rest.length > 0) return [];
      return otherNameValues(oid, value).map((form) => ({ type: 'otherName', oid, value: form }));
    }
    case '1p':
      return [{ type: 'email', value: ascii }];
    case '2p':
      return [{ type: 'dns', value: ascii }];
    case '6p':
      return [{ type: 'uri', value: ascii }];
    case '7p':
      try {
        return [{ type: 'ip', value: ipText(hex(node.content)) }];
      } catch {
        return [];
      }
    case '8p': {
      const oid = objectIdentifierText(node.content);
      return oid === undefined ? [] : [{ type: 'registeredId', value: oid }];
    }
    case '4c': {
      const subject = node.children.length === 1 ? readName(node.children[0]) : undefined;
      return subject === undefined ? [] : [{ type: 'dirName', value: subject }];
    }
    default:
      return [];
  }
}

/** A GeneralName as read: the first typed form that checks and writes back, else raw */
export function readGeneralName(node: Node, check: NameCheck): ParsedGeneralName {
  const bytes = hex(node.bytes);
  let candidates: ParsedGeneralName[];
  try {
    candidates = nameCandidates(node);
  } catch (error) {
    // a name whose content isn't elements is the smallest raw part, as sent
    if (!(error instanceof Unwalkable)) throw error;
    candidates = [];
  }
  return candidates.find((candidate) => isTypedName(candidate, bytes, check)) ?? { type: 'raw', der: bytes };
}

/** A GeneralNames list, in either form */
const readGeneralNames = (node: Node, check: NameCheck): ParsedGeneralName[] =>
  items(node).map((name) => readGeneralName(name, check));

const ACCESS_METHODS = new Map(Object.entries(ACCESS_METHOD_OIDS).map(([method, oid]) => [oid, method]));
const EXTENDED_KEY_USAGES = new Map<string, string>(
  Object.entries(EXTENDED_KEY_USAGE_OIDS).map(([usage, oid]) => [oid, usage]),
);
const FEATURES = new Map<number, keyof typeof TLS_FEATURES>(
  Object.entries(TLS_FEATURES).map(([feature, number]) => [number, feature as keyof typeof TLS_FEATURES]),
);

type Typed = Exclude<ParsedExtension, { oid: string }>;

/** Reads the elements of a SEQUENCE OF in either form, or undefined when one of them can't be read */
function each<T>(node: Node | undefined, read: (child: Node) => T | undefined): T[] | undefined {
  return isList(node, 16) ? all(items(node), read) : undefined;
}

function all<T>(nodes: Node[], read: (child: Node) => T | undefined): T[] | undefined {
  const results: T[] = [];
  for (const node of nodes) {
    const result = read(node);
    if (result === undefined) return undefined;
    results.push(result);
  }
  return results;
}

function readQualifier(node: Node): PolicyQualifier | undefined {
  if (!isUniversal(node, 16, true)) return undefined;
  const [type, value, ...rest] = node.children;
  const oid = objectIdentifier(type);
  if (rest.length > 0 || value === undefined) return undefined;
  if (oid === POLICY_QUALIFIER_OIDS.cps) return mapDefined(text(value, 0x16, 'ia5'), (cps) => ({ cps }));
  if (oid !== POLICY_QUALIFIER_OIDS.userNotice || !isUniversal(value, 16, true)) return undefined;
  const notice: UserNotice = {};
  const parts = [...value.children];
  if (isUniversal(parts[0], 16, true)) {
    const [organization, numbers, ...extra] = parts.shift()?.children ?? [];
    const name = text(organization, 0x16, 'ia5');
    const noticeNumbers = each(numbers, (number) => integerValue(number));
    if (name === undefined || noticeNumbers === undefined || extra.length > 0) return undefined;
    notice.organization = name;
    if (noticeNumbers.length > 0) notice.noticeNumbers = noticeNumbers;
  }
  if (parts.length > 0) {
    const explicit = parts.shift();
    const utf8 = text(explicit, 0x0c, 'utf8');
    const bmp = text(explicit, 0x1e, 'bmp');
    const visible = isUniversal(explicit, 0x1a) ? explicit.content.toString('latin1') : undefined;
    if (utf8 !== undefined) Object.assign(notice, { explicitText: utf8, encoding: 'utf8' });
    else if (bmp !== undefined) Object.assign(notice, { explicitText: bmp, encoding: 'bmp' });
    else if (visible !== undefined) Object.assign(notice, { explicitText: visible, encoding: 'visible' });
    else return undefined;
  }
  return parts.length === 0 ? { userNotice: notice } : undefined;
}

function readPolicy(node: Node): CertificatePolicy | undefined {
  if (!isUniversal(node, 16, true)) return undefined;
  const [type, qualifiers, ...rest] = node.children;
  const oid = objectIdentifier(type);
  if (oid === undefined || rest.length > 0) return undefined;
  if (qualifiers === undefined) return { oid };
  const read = each(qualifiers, readQualifier);
  return read === undefined ? undefined : { oid, qualifiers: read };
}

function reasonsOf(node: Node): CrlReason[] | undefined {
  const bits = bitsOf(node);
  if (bits === undefined || bits.some((bit) => bit === 0 || bit > CRL_REASONS.length)) return undefined;
  return bits.map((bit) => CRL_REASONS[bit - 1]).filter((reason) => reason !== undefined);
}

function readPoint(node: Node): ParsedDistributionPoint | undefined {
  if (!isUniversal(node, 16, true)) return undefined;
  const point: ParsedDistributionPoint = {};
  const parts = [...node.children];
  if (isContext(parts[0], 0, true)) {
    const name = parts.shift()?.children ?? [];
    // a relative name has no typed form
    const [fullName] = name;
    if (name.length !== 1 || fullName?.tagClass !== 2 || fullName.tag !== 0) return undefined;
    point.fullName = readGeneralNames(fullName, 'generalName');
  }
  const reasonFlags = take(parts, (part) => isContext(part, 1, false));
  if (reasonFlags !== undefined) {
    const reasons = reasonsOf(reasonFlags);
    if (reasons === undefined) return undefined;
    point.reasons = reasons;
  }
  const crlIssuer = take(parts, (part) => part?.tagClass === 2 && part.tag === 2);
  if (crlIssuer !== undefined) point.crlIssuer = readGeneralNames(crlIssuer, 'generalName');
  return parts.length === 0 ? point : undefined;
}

function readAccess(node: Node): ParsedAccessDescription | undefined {
  if (!isUniversal(node, 16, true)) return undefined;
  const [type, location, ...rest] = node.children;
  const oid = objectIdentifier(type);
  if (oid === undefined || location === undefined || rest.length > 0) return undefined;
  return { method: ACCESS_METHODS.get(oid) ?? oid, location: readGeneralName(location, 'generalName') };
}

function readConstraint(node: Node): ParsedNameConstraint | undefined {
  // a minimum or maximum has no typed form
  const [base, ...rest] = isUniversal(node, 16, true) ? node.children : [];
  if (base === undefined || rest.length > 0) return undefined;
  if (isContext(base, 7, false)) {
    try {
      return { type: 'ip', value: ipRangeText(hex(base.content)) };
    } catch {
      return undefined;
    }
  }
  const name = nameCandidates(base)[0];
  if (name === undefined || !['dns', 'email', 'uri', 'dirName'].includes(name.type)) return undefined;
  return name as ParsedNameConstraint;
}

/** The typed form of a named extension's value, before its check, or undefined where it has none */
function typedForm(name: ExtensionName, critical: boolean, value: Node): Typed | undefined {
  switch (name) {
    case 'subjectAltName':
      return isList(value, 16) ? { name, critical, names: readGeneralNames(value, 'subjectAltName') } : undefined;
    case 'keyUsage': {
      const bits = isUniversal(value, 3) ? bitsOf(value) : undefined;
      if (bits === undefined || bits.some((bit) => bit >= KEY_USAGES.length)) return undefined;
      return { name, critical, usages: bits.map((bit) => KEY_USAGES[bit]).filter((usage) => usage !== undefined) };
    }
    case 'extendedKeyUsage': {
      const usages = each(value, (child) =>
        mapDefined(objectIdentifier(child), (oid) => EXTENDED_KEY_USAGES.get(oid) ?? oid),
      );
      return usages === undefined ? undefined : { name, critical, usages };
    }
    case 'basicConstraints': {
      if (!isUniversal(value, 16, true)) return undefined;
      const parts = [...value.children];
      // OpenSSL reads any non-zero cA as true
      const ca = take(parts, (part) => isUniversal(part, 1))?.content.some((octet) => octet !== 0) ?? false;
      if (parts.length === 0) return { name, critical, ca };
      const pathLength = integerValue(parts.shift());
      return pathLength === undefined || parts.length > 0 ? undefined : { name, critical, ca, pathLength };
    }
    case 'subjectKeyIdentifier':
      return isUniversal(value, 4) ? { name, critical, keyIdentifier: hex(value.content) } : undefined;
    case 'authorityKeyIdentifier': {
      const [identifier, ...rest] = isUniversal(value, 16, true) ? value.children : [];
      if (!isContext(identifier, 0, false) || rest.length > 0) return undefined;
      const keyIdentifier = hex(identifier.content);
      return isKeyIdentifier(keyIdentifier) ? { name, critical, keyIdentifier } : undefined;
    }
    case 'certificatePolicies':
    case 'microsoftApplicationPolicies': {
      const policies = each(value, readPolicy);
      return policies === undefined ? undefined : { name, critical, policies };
    }
    case 'crlDistributionPoints': {
      const points = each(value, readPoint);
      return points === undefined ? undefined : { name, critical, points };
    }
    case 'authorityInfoAccess': {
      const access = each(value, readAccess);
      return access === undefined ? undefined : { name, critical, access };
    }
    case 'tlsFeature': {
      const features = each(value, (child) =>
        mapDefined(integerValue(child), (number) => FEATURES.get(number) ?? number),
      );
      return features === undefined ? undefined : { name, critical, features };
    }
    case 'nameConstraints': {
      if (!isUniversal(value, 16, true)) return undefined;
      const parts = [...value.children];
      const result: Typed = { name, critical };
      for (const [field, tag] of [
        ['permitted', 0],
        ['excluded', 1],
      ] as const) {
        // GeneralSubtrees, a list in either form
        const list = take(parts, (part) => part?.tagClass === 2 && part.tag === tag);
        if (list === undefined) continue;
        const read = all(items(list), readConstraint);
        if (read === undefined) return undefined;
        result[field] = read;
      }
      return parts.length === 0 ? result : undefined;
    }
    case 'policyConstraints': {
      if (!isUniversal(value, 16, true)) return undefined;
      const parts = [...value.children];
      const result: Typed = { name, critical };
      for (const [field, tag] of [
        ['requireExplicitPolicy', 0],
        ['inhibitPolicyMapping', 1],
      ] as const) {
        const element = take(parts, (part) => part?.tagClass === 2 && part.tag === tag);
        if (element === undefined) continue;
        const number = integerValue(element, 2, tag);
        if (number === undefined) return undefined;
        result[field] = number;
      }
      return parts.length === 0 ? result : undefined;
    }
    case 'inhibitAnyPolicy':
      return mapDefined(integerValue(value), (skipCerts) => ({ name, critical, skipCerts }));
    case 'microsoftTemplateInformation': {
      if (!isUniversal(value, 16, true)) return undefined;
      const [type, major, minor, ...rest] = value.children;
      const template = objectIdentifier(type);
      const majorVersion = integerValue(major);
      const minorVersion = integerValue(minor);
      if (template === undefined || rest.length > 0) return undefined;
      // writing it again leaves out a version that couldn't be read, so such a value comes out raw
      return {
        name,
        critical,
        template,
        ...(majorVersion === undefined ? {} : { majorVersion }),
        ...(minorVersion === undefined ? {} : { minorVersion }),
      };
    }
    case 'microsoftTemplateName': {
      const bmp = text(value, 0x1e, 'bmp');
      if (bmp !== undefined) return { name, critical, templateName: bmp, encoding: 'bmp' };
      return mapDefined(text(value, 0x0c, 'utf8'), (templateName) => ({
        name,
        critical,
        templateName,
        encoding: 'utf8',
      }));
    }
    case 'microsoftSid': {
      // a GeneralNames of one otherName, whose value is an OCTET STRING of the SID's text
      const [first, ...rest] = isUniversal(value, 16, true) ? value.children : [];
      if (first === undefined || rest.length > 0) return undefined;
      const [found] = nameCandidates(first);
      if (found?.type !== 'otherName' || found.oid !== OTHER_NAME_OIDS.microsoftSid) return undefined;
      if (!('octetString' in found.value)) return undefined;
      return { name, critical, sid: Buffer.from(found.value.octetString, 'hex').toString('latin1') };
    }
    case 'ocspNoCheck':
      return isUniversal(value, 5) ? { name, critical } : undefined;
    case 'signedCertificateTimestamps':
      return isUniversal(value, 4) ? { name, critical, timestamps: readTimestamps(hex(value.content)) } : undefined;
  }
}

const EXTENSION_NAMES = new Map(Object.entries(EXTENSION_OIDS).map(([name, oid]) => [oid, name as ExtensionName]));

type RawExtension = Extract<ParsedExtension, { oid: string }>;

/** An extension read: raw, and typed with the value element it was read from where it has a typed form */
export interface ReadExtension {
  raw: RawExtension;
  /** stands only once asn1parse confirms `value` (confirm.ts) */
  typed?: { extension: Typed; value: Node };
}

/** One extension from its identifier, critical flag and extnValue content as OpenSSL holds it */
export function readExtension(oid: string, critical: boolean, content: Buffer): ReadExtension {
  const raw = { oid, critical, der: hex(content) };
  const name = EXTENSION_NAMES.get(oid);
  // OpenSSL decodes an extension only when asked, so end-of-contents octets in it are a part like any other: the
  // smallest part that holds them is raw (node-pki-schema ADR 0003 decision 5)
  const value = name === undefined ? undefined : readNode(content, 0, content.length, true);
  if (name === undefined || value?.bytes.length !== content.length) return { raw };
  try {
    const typed = typedForm(name, critical, value);
    if (typed === undefined) return { raw };
    checkExtension('parse', 'extension', signingExtension(withRawStandIns(typed), 'extension'));
    return extensionValue(typed) === raw.der ? { raw, typed: { extension: typed, value } } : { raw };
  } catch {
    // a part that isn't elements (Unwalkable), fails its check (Refusal), or can't be read or written (RangeError)
    return { raw };
  }
}

export interface ExtensionElement {
  oid: string;
  critical: boolean;
  content: Buffer;
}

/** Extensions as X509_EXTENSIONS reads them (a list in either form), or undefined where it can't */
export function extensionElements(node: Node | undefined): ExtensionElement[] | undefined {
  if (!isList(node, 16)) return undefined;
  const elements: ExtensionElement[] = [];
  try {
    for (const extension of items(node)) {
      const parts = isUniversal(extension, 16, true) ? [...extension.children] : [];
      const oid = objectIdentifier(parts.shift());
      // OpenSSL reads any non-zero BOOLEAN as true, and one of another length not at all
      const flag = isUniversal(parts[0], 1) ? parts.shift() : undefined;
      const value = parts.shift();
      if (oid === undefined || (flag !== undefined && flag.content.length !== 1) || parts.length > 0) return undefined;
      if (value?.tagClass !== 0 || value.tag !== 4) return undefined;
      elements.push({
        oid,
        critical: flag?.content.some((octet) => octet !== 0) ?? false,
        content: stringContent(value),
      });
    }
  } catch (error) {
    if (error instanceof Unwalkable) return undefined;
    throw error;
  }
  return elements;
}
