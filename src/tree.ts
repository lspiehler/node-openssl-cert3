/**
 * The elements of DER or BER as OpenSSL's ASN1_get_object reads their headers: tag, class, constructed bit and
 * length, with the long and indefinite forms BER allows. A constructed element's elements are read only when someone
 * asks for them, so a value OpenSSL keeps opaque (an ANY: a name's value, an algorithm's parameters, a CSR attribute's
 * value) is never walked, whatever it holds. The reader (ADR 0008) records which elements it walked, and asn1parse
 * confirms exactly those (confirm.ts); generateString (ADR 0007) writes elements back with it.
 */
export interface Header {
  /** 0 universal, 1 application, 2 context, 3 private */
  tagClass: number;
  constructed: boolean;
  /** the tag number as decoded, whatever form it was written in */
  tag: number;
  /** identifier and length octets */
  headerLength: number;
  /** the content's length, or undefined for the indefinite form */
  length: number | undefined;
  /** whether the header is written as DER writes it: the shortest tag and length forms, a definite length */
  minimal: boolean;
}

export interface Node extends Header {
  /** the bytes the element was read from */
  source: Buffer;
  /** where the element starts in `source` */
  offset: number;
  /** the whole element as sent, its header (and end-of-contents octets) included */
  bytes: Buffer;
  /** the content octets as sent; for the indefinite form, without the end-of-contents octets */
  content: Buffer;
  /** a constructed element's elements, in order, read on first use; empty for a primitive one */
  readonly children: Node[];
  /**
   * whether end-of-contents octets inside a definite length are read as an element here and in everything inside: in
   * an extension's value, which OpenSSL decodes only when asked, so the smallest part that holds them is raw
   */
  readonly endOfContentsIsElement: boolean;
}

/** Thrown where an element's content isn't the elements its header says: the reader takes it as not read */
export class Unwalkable extends RangeError {}

// OpenSSL reads a tag number into an int and a length into a long; 4 length octets are as far as any input here goes
const MAX_LENGTH_OCTETS = 4;

/** The header at `offset`, as ASN1_get_object reads it, or undefined where OpenSSL refuses it */
export function readHeader(bytes: Uint8Array, offset: number, end = bytes.length): Header | undefined {
  const identifier = bytes[offset];
  if (identifier === undefined || offset >= end) return undefined;
  let at = offset + 1;
  let tag = identifier & 0x1f;
  let minimal = true;
  if (tag === 0x1f) {
    tag = 0;
    if (bytes[at] === 0x80) minimal = false;
    let octet: number | undefined;
    do {
      octet = at < end ? bytes[at++] : undefined;
      if (octet === undefined) return undefined;
      tag = tag * 128 + (octet & 0x7f);
      if (tag > 0x7fffffff) return undefined;
    } while ((octet & 0x80) !== 0);
    if (tag < 31) minimal = false;
  }
  const constructed = (identifier & 0x20) !== 0;
  const first = at < end ? bytes[at++] : undefined;
  if (first === undefined) return undefined;
  let length: number | undefined = first;
  if (first === 0x80) {
    // the indefinite form is for constructed elements only
    if (!constructed) return undefined;
    length = undefined;
    minimal = false;
  } else if (first > 0x80) {
    const size = first & 0x7f;
    let value = 0;
    let significant = 0;
    for (let i = 0; i < size; i++) {
      const octet = at < end ? bytes[at++] : undefined;
      if (octet === undefined) return undefined;
      if (value === 0 && octet === 0) continue;
      if (++significant > MAX_LENGTH_OCTETS) return undefined;
      value = value * 256 + octet;
    }
    if (size !== significant || value < 0x80) minimal = false;
    length = value;
  }
  if (length !== undefined && at + length > end) return undefined;
  return { tagClass: identifier >> 6, constructed, tag, headerLength: at - offset, length, minimal };
}

const isEndOfContents = (bytes: Uint8Array, at: number, end: number): boolean =>
  at + 2 <= end && bytes[at] === 0 && bytes[at + 1] === 0;

/**
 * Where an indefinite element's content ends (its end-of-contents octets), as asn1_find_end finds it: headers only,
 * counting the indefinite elements inside, never reading a definite element's content. Undefined if it never ends.
 */
function findEnd(bytes: Uint8Array, start: number, end: number): number | undefined {
  let open = 1;
  let at = start;
  while (at < end) {
    if (isEndOfContents(bytes, at, end)) {
      if (--open === 0) return at;
      at += 2;
      continue;
    }
    const header = readHeader(bytes, at, end);
    if (header === undefined) return undefined;
    if (header.length === undefined) open++;
    at += header.headerLength + (header.length ?? 0);
  }
  return undefined;
}

// the elements a reader walked: confirm.ts has asn1parse confirm these and no others
const WALKED = new WeakSet<Node>();
// a SEQUENCE OF or SET OF sent primitive, as OpenSSL reads it: its content read as its elements
const PRIMITIVE_ITEMS = new WeakMap<Node, Node[]>();

class Element implements Node {
  tagClass: number;
  constructed: boolean;
  tag: number;
  headerLength: number;
  length: number | undefined;
  minimal: boolean;
  source: Buffer;
  offset: number;
  bytes: Buffer;
  content: Buffer;
  endOfContentsIsElement: boolean;
  #children: Node[] | undefined;

  constructor(
    header: Header,
    source: Buffer,
    offset: number,
    contentEnd: number,
    end: number,
    endOfContentsIsElement: boolean,
  ) {
    this.tagClass = header.tagClass;
    this.constructed = header.constructed;
    this.tag = header.tag;
    this.headerLength = header.headerLength;
    this.length = header.length;
    this.minimal = header.minimal;
    this.source = source;
    this.offset = offset;
    this.bytes = source.subarray(offset, end);
    this.content = source.subarray(offset + header.headerLength, contentEnd);
    this.endOfContentsIsElement = endOfContentsIsElement;
  }

  get children(): Node[] {
    if (!this.constructed) return [];
    if (this.#children === undefined) {
      const start = this.offset + this.headerLength;
      const children = readNodes(this.source, start, start + this.content.length, this.endOfContentsIsElement);
      if (children === undefined) throw new Unwalkable("an element's content isn't elements");
      this.#children = children;
      WALKED.add(this);
    }
    return this.#children;
  }
}

/**
 * The element at `offset`, its elements unread, or undefined where its header can't be read. `endOfContentsIsElement`
 * is for an extension's value (Node.endOfContentsIsElement).
 */
export function readNode(
  bytes: Buffer,
  offset: number,
  end = bytes.length,
  endOfContentsIsElement = false,
): Node | undefined {
  const header = readHeader(bytes, offset, end);
  if (header === undefined) return undefined;
  const start = offset + header.headerLength;
  if (header.length !== undefined) {
    return new Element(header, bytes, offset, start + header.length, start + header.length, endOfContentsIsElement);
  }
  const stop = findEnd(bytes, start, end);
  return stop === undefined ? undefined : new Element(header, bytes, offset, stop, stop + 2, endOfContentsIsElement);
}

/** Whether the element is end-of-contents octets, 00 00 exactly, as asn1_check_eoc tells them */
const isEndOfContentsElement = (node: Node): boolean =>
  node.tagClass === 0 && node.tag === 0 && !node.constructed && node.headerLength === 2 && node.length === 0;

/**
 * The elements that make up `bytes[start, end)` exactly, or undefined where they don't. End-of-contents octets (00 00)
 * are no element: inside a definite length, OpenSSL refuses them (in an extension's value they are one, see
 * Node.endOfContentsIsElement). Any other element of universal tag 0 (00 01 61, a constructed 20 03 …) is one, which
 * OpenSSL reads where it reads any element.
 */
export function readNodes(
  bytes: Buffer,
  start = 0,
  end = bytes.length,
  endOfContentsIsElement = false,
): Node[] | undefined {
  const nodes: Node[] = [];
  let at = start;
  while (at < end) {
    const node = readNode(bytes, at, end, endOfContentsIsElement);
    if (node === undefined || (isEndOfContentsElement(node) && !endOfContentsIsElement)) return undefined;
    nodes.push(node);
    at = node.offset + node.bytes.length;
  }
  return nodes;
}

/**
 * A SEQUENCE OF's or SET OF's elements: OpenSSL reads the list in either form, so a primitive one's content is read as
 * its elements (and confirmed apart, since asn1parse doesn't look inside a primitive element)
 */
export function items(node: Node): Node[] {
  if (node.constructed) return node.children;
  let found = PRIMITIVE_ITEMS.get(node);
  if (found === undefined) {
    const start = node.offset + node.headerLength;
    found = readNodes(node.source, start, start + node.content.length, node.endOfContentsIsElement);
    if (found === undefined) throw new Unwalkable("a list's content isn't elements");
    PRIMITIVE_ITEMS.set(node, found);
  }
  return found;
}

/** Whether a reader walked the constructed element's elements */
export const isWalked = (node: Node): boolean => WALKED.has(node);

/** The elements read from a primitive list's content, if a reader read them */
export const primitiveItems = (node: Node): Node[] | undefined => PRIMITIVE_ITEMS.get(node);

/** Whether the element has the universal tag given */
export function isUniversal(node: Node | undefined, tag: number, constructed = false): node is Node {
  return node?.tagClass === 0 && node.tag === tag && node.constructed === constructed;
}

/** Whether the element is a SEQUENCE OF (16) or SET OF (17) in either form */
export function isList(node: Node | undefined, tag: 16 | 17): node is Node {
  return node?.tagClass === 0 && node.tag === tag;
}

/** Whether the element has the context tag given */
export function isContext(node: Node | undefined, tag: number, constructed: boolean): node is Node {
  return node?.tagClass === 2 && node.tag === tag && node.constructed === constructed;
}

/** Takes the first of `parts` off when it is one `matches` takes; the fields of a SEQUENCE with optional ones */
export function take(parts: Node[], matches: (node: Node | undefined) => boolean): Node | undefined {
  return matches(parts[0]) ? parts.shift() : undefined;
}

// constructed strings inside constructed strings, as deep as OpenSSL's asn1_collect goes (ASN1_MAX_STRING_NEST)
const MAX_STRING_NEST = 5;

/**
 * A string's content, its pieces joined where it was sent in pieces (BER), as asn1_collect joins them: pieces of any
 * tag, at most MAX_STRING_NEST constructed levels below the first, and no end-of-contents octets inside a definite
 * length (readNodes refuses those). Throws Unwalkable where OpenSSL can't join them.
 */
export function stringContent(node: Node, depth = 0): Buffer {
  if (!node.constructed) return node.content;
  return Buffer.concat(
    node.children.map((piece) => {
      if (piece.constructed && depth >= MAX_STRING_NEST) throw new Unwalkable('a string is nested too deep');
      return stringContent(piece, depth + 1);
    }),
  );
}
