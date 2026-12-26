import { isHex } from 'node-pki-schema/internal';
import type { Config } from './config.ts';
import { readHeader, readNodes, type Header } from './tree.ts';

/** One element as its header says: class, constructed bit, tag number, and its content octets */
type Element = Pick<Header, 'tagClass' | 'constructed' | 'tag'> & { content: Buffer };

// the letter ASN1_generate_nconf gives each class in IMPLICIT: universal, application, context, private
const CLASS_LETTER = ['U', 'A', 'C', 'P'] as const;

// cert3's own cap, well within the 50 nested SEQUENCEs where ASN1_generate_nconf stops (ASN1_GEN_SEQ_MAX_DEPTH)
const MAX_DEPTH = 32;

/**
 * The value of an ASN1_generate_nconf string (as OpenSSL's config takes it after 'oid;' in an otherName) that writes
 * `der` byte for byte, with a config section for each constructed element, or why OpenSSL can't write it exactly.
 *
 * Every primitive element is written as an OCTET STRING with its own tag put on it (IMPLICIT keeps the constructed
 * bit), and every constructed one as a SEQUENCE of its elements with its own tag put on it, so a SET keeps its order.
 */
export function generateString(config: Config, der: string): string | { why: string } {
  const bytes = Buffer.from(der, 'hex');
  const header = isHex(der) ? readHeader(bytes, 0) : undefined;
  if (header?.length === undefined || !isDerHeader(header) || header.headerLength + header.length !== bytes.length) {
    return { why: "it isn't one DER element" };
  }
  const element = { ...header, content: bytes.subarray(header.headerLength) };
  const why = whyNotWritable(element, 0);
  return why === undefined ? write(config, element) : { why };
}

/**
 * Why OpenSSL wouldn't write the element exactly, or undefined. ASN1_generate_nconf reads what it made back as an
 * ASN1_TYPE before it is written into the certificate, so a universal type is decoded and encoded again by its own
 * rules: anything those rules change or refuse is refused here.
 */
function whyNotWritable(element: Element, depth: number): string | undefined {
  if (depth > MAX_DEPTH) return `it is nested more than ${MAX_DEPTH} deep`;
  const universal = element.tagClass === 0;
  if (element.constructed) {
    // read back, a constructed string is joined into one primitive string, and the other types are refused
    if (universal && element.tag !== 16 && element.tag !== 17) {
      return 'it has a constructed universal element other than SEQUENCE or SET';
    }
    const children = readNodes(element.content);
    if (!children?.every(isDerHeader)) return "a constructed element's content isn't a series of DER elements";
    for (const child of children) {
      const why = whyNotWritable(child, depth + 1);
      if (why !== undefined) return why;
    }
    return undefined;
  }
  if (!universal) return undefined;
  return UNIVERSAL_RULES[element.tag]?.(element.content);
}

/** An INTEGER's content as OpenSSL reads it: at least one octet, and no needless leading one */
function minimalInteger(content: Buffer): boolean {
  const [first, second] = content;
  if (first === undefined) return false;
  if (second === undefined) return true;
  return !((first === 0 && second < 0x80) || (first === 0xff && second >= 0x80));
}

// The universal types whose content OpenSSL checks or changes as it reads an ASN1_TYPE (asn1_ex_c2i), and what it
// keeps exactly. The rest it keeps as it is.
const UNIVERSAL_RULES: Record<number, (content: Buffer) => string | undefined> = {
  1: (content) => (content.length === 1 ? undefined : 'it has a BOOLEAN that is not one octet'),
  2: (content) =>
    minimalInteger(content) ? undefined : 'it has an INTEGER that is empty or has a needless leading octet',
  3: (content) => {
    const unused = content[0];
    const last = content.at(-1) ?? 0;
    if (unused === undefined || unused > 7) {
      return 'it has a BIT STRING whose unused-bits count is out of range';
    }
    if (content.length === 1 && unused !== 0) return 'it has a BIT STRING that is empty but says it has unused bits';
    // OpenSSL clears the unused bits
    return (last & ((1 << unused) - 1)) === 0 ? undefined : 'it has a BIT STRING whose unused bits are not zero';
  },
  5: (content) => (content.length === 0 ? undefined : 'it has a NULL with content'),
  6: (content) => {
    const valid =
      content.length > 0 &&
      ((content.at(-1) ?? 0) & 0x80) === 0 &&
      content.every((octet, i) => octet !== 0x80 || (i > 0 && ((content[i - 1] ?? 0) & 0x80) !== 0));
    return valid ? undefined : 'it has an OBJECT IDENTIFIER that is not one in DER';
  },
  10: (content) =>
    minimalInteger(content) ? undefined : 'it has an ENUMERATED that is empty or has a needless leading octet',
  // a primitive SEQUENCE or SET is read back as a constructed one
  16: () => 'it has a primitive SEQUENCE',
  17: () => 'it has a primitive SET',
  23: (content) => (content.length >= 13 ? undefined : 'it has a UTCTime shorter than 13 characters'),
  24: (content) => (content.length >= 15 ? undefined : 'it has a GeneralizedTime shorter than 15 characters'),
  28: (content) => (content.length % 4 === 0 ? undefined : 'it has a UniversalString that is not 4 octets a character'),
  30: (content) => (content.length % 2 === 0 ? undefined : 'it has a BMPString that is not 2 octets a character'),
};

function write(config: Config, element: Element): string {
  const tagging = `IMPLICIT:${element.tag}${CLASS_LETTER[element.tagClass] ?? 'U'},`;
  if (!element.constructed) {
    // FORMAT:HEX takes no empty value; an empty ASCII value is the empty content
    const value =
      element.content.length === 0 ? 'OCTETSTRING:' : `FORMAT:HEX,OCTETSTRING:${element.content.toString('hex')}`;
    return `${tagging}${value}`;
  }
  const section = config.unique('der');
  const lines = config.section(section);
  (readNodes(element.content) ?? []).forEach((child, index) => {
    lines.push(`${index} = ${write(config, child)}`);
  });
  const sequence = element.tagClass === 0 && element.tag === 16;
  return `${sequence ? '' : tagging}SEQUENCE:${section}`;
}

/** A header as DER writes it, of a tag a value can have: universal tag 0 is BER's end-of-contents */
function isDerHeader(header: Header): boolean {
  return header.minimal && !(header.tagClass === 0 && header.tag === 0);
}
