import type { GeneralName, OtherNameValue } from 'node-pki-schema';
import { Cert3Error } from './errors.ts';
import { quote, type Config } from './config.ts';
import { generateString } from './generate.ts';
import { writeDirectoryName, type NamePlace } from './subject.ts';

/** A general name OpenSSL's config can write: every form but one given as der */
type ConfigName = Exclude<GeneralName, { type: 'raw' }>;

// the general name types and the name OpenSSL's config gives each
const CONFIG_NAME = {
  dns: 'DNS',
  ip: 'IP',
  email: 'email',
  uri: 'URI',
  registeredId: 'RID',
  dirName: 'dirName',
  otherName: 'otherName',
} as const;

/** Writes the names, in the order given, into a new section and returns its name */
export function writeGeneralNames(
  step: string,
  path: string,
  config: Config,
  names: GeneralName[],
  place: NamePlace,
): string {
  const section = config.unique('names');
  const lines = config.section(section);
  names.forEach((name, index) => {
    const { type, value } = generalName(step, `${path}[${index}]`, config, name, place);
    lines.push(`${type}.${index} = ${value}`);
  });
  return section;
}

/**
 * What OpenSSL's config calls the name's type ('URI' for a uri name, and so on), and its value in a config file; a
 * directory name, a permanent identifier or an otherName given as der gets sections of its own
 */
export function generalName(
  step: string,
  path: string,
  config: Config,
  name: GeneralName,
  place: NamePlace,
): { type: string; value: string } {
  const writable = configName(step, path, name, place);
  return { type: CONFIG_NAME[writable.type], value: generalNameValue(step, path, config, writable, place) };
}

// the general name choices (by context tag) that have no typed form: [3] x400Address and [5] ediPartyName
const UNTYPED_NAMES: Record<string, string> = { a3: 'an x400Address', a5: 'an ediPartyName' };

/**
 * The name, refused when it is given as der: OpenSSL's config writes a general name only from its typed form. The
 * fix is the typed form where the choice has one, and the whole extension as der where the extension can be given so
 */
function configName(step: string, path: string, name: GeneralName, place: NamePlace): ConfigName {
  if (name.type !== 'raw') return name;
  const untyped = UNTYPED_NAMES[name.der.slice(0, 2).toLowerCase()];
  const whole = 'give the whole extension as { oid, critical, der }';
  const message =
    untyped === undefined
      ? `${path} is a general name given as der, which OpenSSL's config can't write; give it in its typed form${place === 'crlExtension' ? '' : `, or ${whole}`}`
      : place === 'crlExtension'
        ? `${path} is ${untyped} given as der, which can't be issued in a CRL: OpenSSL's config has no form for it, and this CRL extension can't be given as der; leave the name out`
        : `${path} is ${untyped} given as der, which OpenSSL's config has no form for; ${whole}`;
  throw new Cert3Error('INVALID_OPTION', step, message);
}

function generalNameValue(step: string, path: string, config: Config, name: ConfigName, place: NamePlace): string {
  switch (name.type) {
    case 'dirName':
      return writeDirectoryName(step, `${path}.value`, config, name.value, place);
    case 'otherName':
      return otherName(step, `${path}.value`, config, name.oid, name.value, place);
    default:
      return quote(name.value);
  }
}

/** 'oid;TYPE:value' for OpenSSL's ASN1_generate_nconf; strings are read as UTF-8 */
function otherName(
  step: string,
  path: string,
  config: Config,
  oid: string,
  value: OtherNameValue,
  place: NamePlace,
): string {
  if ('der' in value) {
    const generated = generateString(config, value.der);
    if (typeof generated !== 'string') {
      throw new Cert3Error(
        'INVALID_OPTION',
        step,
        place === 'crlExtension'
          ? `${path}.der can't be issued in a CRL: OpenSSL's config can't write it exactly (${generated.why}), and this CRL extension can't be given as der; leave the name out`
          : `${path}.der can't be written exactly by OpenSSL's config: ${generated.why}; give the whole extension as { oid, critical, der }`,
      );
    }
    return quote(`${oid};${generated}`);
  }
  if ('permanentIdentifier' in value) {
    const section = config.unique('permanentIdentifier');
    const lines = config.section(section);
    const { identifierValue, assigner } = value.permanentIdentifier;
    if (identifierValue !== undefined) lines.push(`identifierValue = ${quote(`FORMAT:UTF8,UTF8:${identifierValue}`)}`);
    if (assigner !== undefined) lines.push(`assigner = OID:${assigner}`);
    return `${oid};SEQUENCE:${section}`;
  }
  const [kind, content] = Object.entries(value)[0] as [keyof typeof GENERATE, string];
  return quote(`${oid};${GENERATE[kind]}${content}`);
}

// how ASN1_generate_nconf writes each scalar kind; FORMAT:UTF8 reads the text as UTF-8, not Latin-1
const GENERATE = {
  utf8: 'FORMAT:UTF8,UTF8:',
  ia5: 'IA5:',
  printable: 'PRINTABLESTRING:',
  bmp: 'FORMAT:UTF8,BMPSTRING:',
  octetString: 'FORMAT:HEX,OCTETSTRING:',
  utcTime: 'UTCTIME:',
  generalizedTime: 'GENERALIZEDTIME:',
} as const;
