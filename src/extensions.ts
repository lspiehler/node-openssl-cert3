import {
  EXTENSION_OIDS,
  extensionName,
  findExtension,
  type CertificatePolicy,
  type Extension,
  type ExtensionName,
  type ExtensionTarget,
  type GeneralName,
  type Ordering,
  type Subject,
} from 'node-pki-schema';
import { defaultCritical, orderExtensions as order, type OrderedExtension } from 'node-pki-schema/internal';
import { extensionValue } from './encode.ts';
import { Cert3Error } from './errors.ts';
import type { Config } from './config.ts';
import { writeAccess, writePoints } from './locations.ts';
import { writeNameConstraints } from './constraints.ts';
import { writeGeneralNames } from './names.ts';
import { writePolicies } from './policies.ts';

/**
 * The extensions in the order they are issued. With 'asGiven', an authorityKeyIdentifier listed before the
 * subjectKeyIdentifier is refused: OpenSSL always issues it after.
 */
export function orderExtensions(
  step: string,
  path: string,
  extensions: Extension[],
  ordering: Ordering,
): OrderedExtension[] {
  if (ordering === 'asGiven') {
    const place = (name: ExtensionName) => findExtension(extensions, name)?.index ?? -1;
    const authority = place('authorityKeyIdentifier');
    if (authority !== -1 && place('subjectKeyIdentifier') > authority) {
      throw new Cert3Error(
        'INVALID_OPTION',
        step,
        `${path}[${authority}] is authorityKeyIdentifier, which OpenSSL always issues after subjectKeyIdentifier; list it after subjectKeyIdentifier`,
      );
    }
  }
  return order(extensions, ordering);
}

/** Writes the extensions into a section, in order; the subject decides subjectAltName's default critical flag */
export function writeExtensions(
  step: string,
  path: string,
  config: Config,
  section: string,
  extensions: OrderedExtension[],
  subject: Subject,
  target: ExtensionTarget,
): void {
  const lines = config.section(section);
  extensions.forEach(({ extension, index }) => {
    if (!('name' in extension)) {
      if (target === 'certificate') refuseDroppedKeyIdentifier(step, `${path}[${index}]`, extension);
      lines.push(customExtension(extension));
      return;
    }
    const critical = (extension.critical ?? defaultCritical(extension, subject)) ? 'critical,' : '';
    switch (extension.name) {
      case 'subjectAltName':
        lines.push(
          `subjectAltName = ${critical}@${writeGeneralNames(step, `${path}[${index}].names`, config, extension.names, 'extension')}`,
        );
        return;
      case 'keyUsage':
      case 'extendedKeyUsage':
        lines.push(`${extension.name} = ${critical}${extension.usages.join(',')}`);
        return;
      case 'basicConstraints':
        lines.push(
          `basicConstraints = ${critical}CA:${extension.ca ? 'TRUE' : 'FALSE'}${extension.pathLength === undefined ? '' : `,pathlen:${extension.pathLength}`}`,
        );
        return;
      case 'subjectKeyIdentifier':
        lines.push(`subjectKeyIdentifier = ${critical}${extension.keyIdentifier ?? 'hash'}`);
        return;
      case 'authorityKeyIdentifier':
        lines.push(`authorityKeyIdentifier = ${critical}${authorityKeyIdentifier(extension.keyIdentifier)}`);
        return;
      case 'certificatePolicies':
        lines.push(
          `certificatePolicies = ${critical}${hasBmpNotice(extension.policies) ? derValue(extensionValue({ ...extension, critical: false })) : writePolicies(config, extension.policies)}`,
        );
        return;
      case 'crlDistributionPoints':
        lines.push(
          `crlDistributionPoints = ${critical}${writePoints(step, `${path}[${index}].points`, config, extension.points, 'extension')}`,
        );
        return;
      case 'authorityInfoAccess':
        lines.push(
          `authorityInfoAccess = ${critical}${writeAccess(step, `${path}[${index}].access`, config, extension.access)}`,
        );
        return;
      case 'tlsFeature':
        lines.push(`tlsfeature = ${critical}${extension.features.join(',')}`);
        return;
      case 'nameConstraints':
        lines.push(
          `nameConstraints = ${critical}@${writeNameConstraints(step, `${path}[${index}]`, config, extension)}`,
        );
        return;
      case 'policyConstraints': {
        const values = (['requireExplicitPolicy', 'inhibitPolicyMapping'] as const).flatMap((field) =>
          extension[field] === undefined ? [] : [`${field}:${extension[field]}`],
        );
        lines.push(`policyConstraints = ${critical}${values.join(',')}`);
        return;
      }
      case 'inhibitAnyPolicy':
        lines.push(`inhibitAnyPolicy = ${critical}${extension.skipCerts}`);
        return;
      // OpenSSL's config has no syntax of its own for these but noCheck, so all are written as der (ADR 0009)
      case 'microsoftTemplateName':
      case 'microsoftTemplateInformation':
      case 'microsoftApplicationPolicies':
      case 'microsoftSid':
      case 'ocspNoCheck':
      case 'signedCertificateTimestamps':
        lines.push(`${EXTENSION_OIDS[extension.name]} = ${critical}${derValue(namedValue(extension))}`);
        return;
    }
  });
  if (target === 'certificate') {
    // OpenSSL adds both key identifiers to a certificate that doesn't list them; 'none' stops it. It also swaps the
    // two lines when the authority's comes first, so their places keep the listed one where it is
    const given = extensions.map(({ extension }) => extension);
    const lists = (name: ExtensionName) => findExtension(given, name) !== undefined;
    if (!lists('subjectKeyIdentifier')) lines.unshift('subjectKeyIdentifier = none');
    if (!lists('authorityKeyIdentifier')) lines.push('authorityKeyIdentifier = none');
  }
}

/**
 * OpenSSL takes a key identifier extension of 2 bytes or less in a certificate for 'none' and leaves it out
 * (do_X509_sign), so one given as der that short is refused rather than lost
 */
function refuseDroppedKeyIdentifier(
  step: string,
  path: string,
  extension: { oid: string; critical: boolean; der: string },
): void {
  const name = extensionName(extension);
  if ((name !== 'subjectKeyIdentifier' && name !== 'authorityKeyIdentifier') || extension.der.length > 4) return;
  throw new Cert3Error(
    'INVALID_OPTION',
    step,
    `${path}.der is ${name} in ${extension.der.length / 2} bytes, which OpenSSL leaves out of a certificate (2 bytes or less reads as 'none'); give a keyIdentifier, or leave the extension out`,
  );
}

/** The config line of an extension given as { oid, critical, der } */
export function customExtension({ oid, critical, der }: { oid: string; critical: boolean; der: string }): string {
  return `${oid} = ${critical ? 'critical,' : ''}${derValue(der)}`;
}

type WrittenAsDer = Extract<
  Extension,
  {
    name:
      | 'microsoftTemplateName'
      | 'microsoftTemplateInformation'
      | 'microsoftApplicationPolicies'
      | 'microsoftSid'
      | 'ocspNoCheck'
      | 'signedCertificateTimestamps';
  }
>;

/** The value of an extension OpenSSL has no config syntax for, written as the reader writes it to check a typed form */
const namedValue = (extension: WrittenAsDer): string =>
  extension.name === 'microsoftTemplateName'
    ? extensionValue({ ...extension, critical: false, encoding: extension.encoding ?? 'bmp' })
    : extensionValue({ ...extension, critical: false });

/**
 * Whether a policy notice is a BMPString. OpenSSL's config takes 'BMP:' before a notice's text and then puts the
 * text's UTF-8 octets in the BMPString as they are, so policies with one are written as der
 */
const hasBmpNotice = (policies: readonly CertificatePolicy[]): boolean =>
  policies.some(({ qualifiers = [] }) =>
    qualifiers.some((qualifier) => 'userNotice' in qualifier && qualifier.userNotice.encoding === 'bmp'),
  );

/** Hex as the value of a config line: OpenSSL writes the bytes as they are */
export function derValue(hex: string): string {
  return `DER:${hex.match(/../g)?.join(':') ?? ''}`;
}

/** 'keyid:always' fails for a CA certificate without an identifier, where 'keyid' would silently leave it out */
export function authorityKeyIdentifier(keyIdentifier: string | undefined): string {
  if (keyIdentifier === undefined) return 'keyid:always';
  // OpenSSL has no option for a given identifier: SEQUENCE { [0] keyIdentifier }
  const length = keyIdentifier.length / 2;
  const octet = (value: number) => value.toString(16).padStart(2, '0');
  const der = `30${octet(length + 2)}80${octet(length)}${keyIdentifier}`;
  return derValue(der);
}

/** Every directory name in the extensions, with its path: OpenSSL writes their strings by the subject's rules */
export function directoryNames(path: string, extensions: Extension[]): { path: string; name: Subject }[] {
  const found: { path: string; name: Subject }[] = [];
  const add = (at: string, name: GeneralName) => {
    if (name.type === 'dirName') found.push({ path: `${at}.value`, name: name.value });
  };
  const addAll = (at: string, names: GeneralName[] = []) => {
    names.forEach((name, i) => {
      add(`${at}[${i}]`, name);
    });
  };
  extensions.forEach((extension, i) => {
    if (!('name' in extension)) return;
    const at = `${path}[${i}]`;
    if (extension.name === 'subjectAltName') addAll(`${at}.names`, extension.names);
    if (extension.name === 'authorityInfoAccess') {
      extension.access.forEach(({ location }, j) => {
        add(`${at}.access[${j}].location`, location);
      });
    }
    if (extension.name === 'nameConstraints') {
      for (const list of ['permitted', 'excluded'] as const) {
        extension[list]?.forEach((constraint, j) => {
          if (constraint.type === 'dirName') found.push({ path: `${at}.${list}[${j}].value`, name: constraint.value });
        });
      }
    }
    if (extension.name === 'crlDistributionPoints') {
      extension.points.forEach(({ fullName, crlIssuer }, j) => {
        addAll(`${at}.points[${j}].fullName`, fullName);
        addAll(`${at}.points[${j}].crlIssuer`, crlIssuer);
      });
    }
  });
  return found;
}
