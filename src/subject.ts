import type { Attribute, StringEncoding, Subject, TextAttribute } from 'node-pki-schema';
import { checkAscii } from 'node-pki-schema/internal';
import { Cert3Error } from './errors.ts';
import { quote, type Config } from './config.ts';

/** OpenSSL's string_mask for each encoding (0x2002 = PrintableString or UTF8String, the first that fits) */
export const STRING_MASK: Record<StringEncoding, string> = {
  default: 'utf8only',
  printableWherePossible: 'MASK:0x2002',
};

/** A name whose values are all given as text, the only form OpenSSL writes a name's values from */
export type TextName = TextAttribute[][];

/**
 * Where a name is, which decides the fix a refusal of a part given as der offers: a certificate's or CSR's extension
 * can be given whole as der, a CRL's issuingDistributionPoint and freshestCRL can't (node-pki-schema takes them only
 * by name), and a subject has no other form
 */
export type NamePlace = 'subject' | 'extension' | 'crlExtension';

/**
 * The name with every value as text. OpenSSL makes a name's values from text (the config file, -subj), so a value
 * given as der is refused: in a subject there is no other way, inside an extension the whole extension can be der.
 */
export function textName(step: string, path: string, name: Subject, place: NamePlace): TextName {
  return name.map((rdn, i) => textRdn(step, `${path}[${i}]`, rdn, place));
}

/** One RDN with every value as text, as textName gives it */
export function textRdn(step: string, path: string, rdn: Attribute[], place: NamePlace): TextAttribute[] {
  return rdn.map((attribute, j) => {
    if ('value' in attribute) return attribute;
    const fix =
      place === 'extension'
        ? 'give it as { type, value }, or give the whole extension as { oid, critical, der }'
        : 'give it as { type, value }';
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      `${path}[${j}] is given as der, which OpenSSL can't write in a name: it makes a name's values from text; ${fix}`,
    );
  });
}

/**
 * Writes the subject into a config section in order. Each entry gets an index prefix ('3.organizationName'), which
 * OpenSSL skips: it lets a type repeat and keeps a dotted object identifier whole. '+' after the prefix adds the
 * attribute to the RDN before it.
 */
export function writeSubject(lines: string[], subject: TextName): void {
  let index = 0;
  for (const rdn of subject) {
    rdn.forEach(({ type, value }, j) => {
      lines.push(`${index++}.${j > 0 ? '+' : ''}${type} = ${quote(value)}`);
    });
  }
}

/**
 * Writes a directory name (inside subjectAltName) into its own section and returns the section's name. OpenSSL
 * reads these values as ASCII, so other text is refused until the DER fallback can write it.
 */
export function writeDirectoryName(
  step: string,
  path: string,
  config: Config,
  given: Subject,
  place: NamePlace,
): string {
  const name = textName(step, path, given, place);
  name.forEach((rdn, i) => {
    rdn.forEach(({ value }, j) => {
      checkAscii(
        step,
        `${path}[${i}][${j}].value`,
        value,
        "OpenSSL reads directory names as ASCII, so other characters aren't supported there yet",
      );
    });
  });
  const section = config.unique('dir');
  writeSubject(config.section(section), name);
  return section;
}

/**
 * The subject for -subj: /type=value for each RDN, +type=value for the rest of a multi-valued one. '\\', '/' and '+'
 * are escaped, so every value is read back exactly (with -utf8).
 */
export function subjectArgument(subject: TextName): string {
  if (subject.length === 0) return '/';
  return subject
    .map((rdn) => `/${rdn.map(({ type, value }) => `${type}=${value.replace(/[\\/+]/g, '\\$&')}`).join('+')}`)
    .join('');
}
