/**
 * A minimal DER reader for tests: enough to check what a CSR or certificate holds, byte for byte, without trusting
 * OpenSSL's text output. Not part of the package.
 */
export interface Node {
  /** the identifier octet, for example 0x30 for SEQUENCE, 0x0c for UTF8String, 0xa0 for [0] */
  tag: number;
  /** the content octets */
  content: Buffer;
  /** the whole element */
  bytes: Buffer;
  children: Node[];
}

export function parse(bytes: Buffer): Node {
  const [node, end] = read(bytes, 0);
  if (end !== bytes.length) throw new Error(`${bytes.length - end} bytes after the element`);
  return node;
}

function read(bytes: Buffer, start: number): [Node, number] {
  const tag = byte(bytes, start);
  if ((tag & 0x1f) === 0x1f) throw new Error('high tag numbers are not needed here');
  let offset = start + 1;
  let length = byte(bytes, offset++);
  if (length & 0x80) {
    const size = length & 0x7f;
    length = 0;
    for (let i = 0; i < size; i++) length = length * 256 + byte(bytes, offset++);
  }
  const end = offset + length;
  if (end > bytes.length) throw new Error('element runs past the end');
  const content = bytes.subarray(offset, end);
  const children: Node[] = [];
  // constructed elements; an OCTET STRING that holds DER (an extension value) is read with inner()
  if (tag & 0x20) {
    let at = 0;
    while (at < content.length) {
      const [child, next] = read(content, at);
      children.push(child);
      at = next;
    }
  }
  return [{ tag, content, bytes: bytes.subarray(start, end), children }, end];
}

function byte(bytes: Buffer, offset: number): number {
  const value = bytes[offset];
  if (value === undefined) throw new Error('unexpected end');
  return value;
}

export function child(node: Node, ...path: number[]): Node {
  let current = node;
  for (const index of path) {
    const next = current.children[index];
    if (next === undefined) throw new Error(`no child ${index} (tag 0x${current.tag.toString(16)})`);
    current = next;
  }
  return current;
}

/** The DER inside an OCTET STRING, such as an extension value */
export function inner(node: Node): Node {
  return parse(node.content);
}

export function oid(node: Node): string {
  if (node.tag !== 0x06) throw new Error(`tag 0x${node.tag.toString(16)} is not an OBJECT IDENTIFIER`);
  const arcs: number[] = [];
  let value = 0;
  for (const octet of node.content) {
    value = value * 128 + (octet & 0x7f);
    if (!(octet & 0x80)) {
      arcs.push(value);
      value = 0;
    }
  }
  const first = arcs.shift() ?? 0;
  const head = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80];
  return [...head, ...arcs].join('.');
}

export function pemBody(pem: string): Buffer {
  return Buffer.from(
    pem
      .split('\n')
      .filter((line) => line !== '' && !line.startsWith('-----'))
      .join(''),
    'base64',
  );
}

/** A Name as [[oid, tag, text]] per RDN, in DER order */
export function names(name: Node): [string, number, string][][] {
  return name.children.map((rdn) =>
    rdn.children.map((attribute) => {
      const value = child(attribute, 1);
      const text =
        value.tag === 0x1e ? Buffer.from(value.content).swap16().toString('utf16le') : value.content.toString('utf8');
      return [oid(child(attribute, 0)), value.tag, text];
    }),
  );
}

export const TAG = {
  UTF8: 0x0c,
  PRINTABLE: 0x13,
  IA5: 0x16,
  BMP: 0x1e,
} as const;
