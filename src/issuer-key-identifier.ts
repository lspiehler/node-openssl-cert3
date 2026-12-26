import { Cert3Error } from './errors.ts';
import { readPemFile } from './pem.ts';
import { extensionElements } from './reader.ts';
import { isContext, items, readNode, stringContent, Unwalkable, type Node } from './tree.ts';

const SUBJECT_KEY_IDENTIFIER = '2.5.29.14';

/** The number of identifier octets of the element at `offset`: one, or more in the high tag number form */
function identifierLength(bytes: Buffer, offset: number): number {
  if (((bytes[offset] ?? 0) & 0x1f) !== 0x1f) return 1;
  let at = offset + 1;
  while (((bytes[at] ?? 0) & 0x80) !== 0) at++;
  return at + 1 - offset;
}

/**
 * Whether OpenSSL 3.5.0 to 3.5.8 refuses the element's header where readHeader takes it: a zero length in the long
 * form (048100, 04820000) whose length octets are the last bytes OpenSSL may read, as asn1_get_length asks for one
 * byte more than the length octets. `limit` is where those bytes end: the content's end of the definite element the
 * element is in, else the indefinite one's limit (its end-of-contents octets come after)
 */
function isCutZeroLength(node: Node, limit: number): boolean {
  // the long form has length octets after the first: the header is longer than the identifier and one octet
  const longForm = node.headerLength > identifierLength(node.source, node.offset) + 1;
  return node.length === 0 && longForm && node.offset + node.headerLength === limit;
}

/** Whether a string, or any piece inside it, has a header OpenSSL refuses (isCutZeroLength) */
function hasCutZeroLength(node: Node, limit: number): boolean {
  if (isCutZeroLength(node, limit)) return true;
  const inner = node.length === undefined ? limit : node.offset + node.headerLength + node.length;
  return node.children.some((piece) => hasCutZeroLength(piece, inner));
}

/**
 * Whether OpenSSL decodes a subjectKeyIdentifier's value as an OCTET STRING (X509V3_EXT_d2i, ASN1_item_d2i): an
 * element of universal tag 4 at its start, in any tag form OpenSSL reads (04, 1f04, 1f8004); primitive, or
 * constructed with pieces as asn1_collect joins them (stringContent); with every header one ASN1_get_object reads.
 * Bytes after it are left out. Empty content decodes too: OpenSSL then refuses to copy it, without crashing
 */
export function decodesAsOctetString(value: Buffer): boolean {
  const node = readNode(value, 0);
  if (node?.tagClass !== 0 || node.tag !== 4) return false;
  try {
    stringContent(node);
    return !hasCutZeroLength(node, value.length);
  } catch (error) {
    if (error instanceof Unwalkable) return false;
    throw error;
  }
}

/** The constructed element's elements, none where they can't be read (OpenSSL then can't read the certificate) */
function children(node: Node | undefined): Node[] {
  try {
    return node?.children ?? [];
  } catch (error) {
    if (error instanceof Unwalkable) return [];
    throw error;
  }
}

/** What OpenSSL makes of a CA certificate's subjectKeyIdentifier when it copies it into authorityKeyIdentifier */
type CaKeyIdentifier =
  /** none, or one OpenSSL decodes as an OCTET STRING: it copies it, or refuses an empty one */
  | 'copyable'
  /** one OpenSSL can't decode, which OpenSSL 3.5.5 dies on */
  | 'uncopyable'
  /** a certificate that can't be read as OpenSSL reads it, so whether OpenSSL dies on it can't be told */
  | 'unreadable';

/**
 * The CA certificate's subjectKeyIdentifier as OpenSSL copies it. OpenSSL reads the CA's first subjectKeyIdentifier
 * back as an OCTET STRING to copy it into authorityKeyIdentifier ('keyid:always'), and OpenSSL 3.5.5 dies on a signal
 * where it can't decode one (decodesAsOctetString): another type (0101ff, 020101), an OCTET STRING cut short (04, 0481,
 * 04140102, a constructed one with a piece cut short), or a zero length in the long form with nothing after it
 * (048100). The certificate is read as OpenSSL reads the file (pem.ts readPemFile), then its extensions in any form
 * OpenSSL takes (reader.ts extensionElements). Where that read fails the answer is 'unreadable', which
 * readableCaKeyIdentifier refuses: a reading that differs from OpenSSL's must not let a CA certificate OpenSSL dies on
 * through
 */
function caKeyIdentifier(certificatePem: string): CaKeyIdentifier {
  const der = readPemFile(Buffer.from(certificatePem, 'utf8'), 'CERTIFICATE');
  if (der === undefined) return 'unreadable';
  const [tbs] = children(readNode(der, 0));
  if (tbs === undefined) return 'unreadable';
  const list = children(tbs).find((field) => isContext(field, 3, true));
  if (list === undefined) return 'copyable';
  const [extensions] = children(list);
  const elements = extensionElements(extensions);
  if (extensions === undefined || elements === undefined || hasCutExtnValue(extensions)) return 'unreadable';
  const identifier = elements.find(({ oid }) => oid === SUBJECT_KEY_IDENTIFIER);
  return identifier === undefined || decodesAsOctetString(identifier.content) ? 'copyable' : 'uncopyable';
}

/**
 * Whether an extnValue OpenSSL 3.5.0 to 3.5.8 reads with the certificate has a header it refuses (hasCutZeroLength):
 * a long-form zero length ending a piece or ending the extension, sent primitive or constructed (048100, 248100,
 * 2403048100). OpenSSL 3.5.0 to 3.5.8 refuse to load such a certificate and 3.5.9 signs with it; cert3 refuses
 * it on every version, so the answer doesn't depend on the patch (ADR 0007 decision 7). The extensions are walked as
 * extensionElements walks them (items), so a list sent primitive is checked as a constructed one is. Called only once
 * extensionElements has read the list, so the walk can't fail
 */
function hasCutExtnValue(list: Node): boolean {
  return items(list).some((extension) => {
    const value = children(extension).at(-1);
    // in an indefinite extension its end-of-contents octets follow the value, so its header never ends at the limit
    const limit =
      extension.length === undefined
        ? Number.POSITIVE_INFINITY
        : extension.offset + extension.headerLength + extension.length;
    return value !== undefined && hasCutZeroLength(value, limit);
  });
}

/**
 * caKeyIdentifier with a CA certificate that can't be read refused: the check certificate.sign and crl.create share, so
 * both refuse the same ones. crl.create needs it whether or not it copies the identifier: `openssl ca` wipes the key's
 * passphrase before it opens the certificate, so it would make a CRL with one encrypted with the empty passphrase
 */
export function readableCaKeyIdentifier(step: string, certificatePem: string): 'copyable' | 'uncopyable' {
  const identifier = caKeyIdentifier(certificatePem);
  if (identifier !== 'unreadable') return identifier;
  throw new Cert3Error(
    'INVALID_OPTION',
    step,
    "ca.certificate isn't a certificate OpenSSL reads without a passphrase: its PEM block has a header, its base64 or its DER can't be read, or an extension's value holds a zero length in the long form (such as 048100), which OpenSSL 3.5.0 to 3.5.8 can't read; give the CA certificate as OpenSSL writes it, its base64 lines alone between the BEGIN and END lines, or issue it again without such a length",
  );
}
