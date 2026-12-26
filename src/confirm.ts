/**
 * Has `openssl asn1parse` confirm the elements the reader walked (ADR 0008 decision 2): every one, with its offset,
 * depth, header length, length, form and tag, and none besides. Values OpenSSL keeps opaque, which the reader didn't
 * walk, are replaced by an OCTET STRING of zeros of the same size, so asn1parse never looks inside them. asn1parse's
 * output is split by the lengths it prints itself: a string's value is skipped by its length, so text inside it can
 * never pass for a line. All regions go to one asn1parse run; where it fails or doesn't match, each tier (the input,
 * a CSR's extension request, the extensions) is run apart, so an input costs at most four runs.
 */
import { isRefusal } from './errors.ts';
import type { Command, RunResult } from './openssl.ts';
import { isWalked, primitiveItems, type Node } from './tree.ts';

type Run = (step: string, command: Command) => Promise<RunResult>;

/**
 * Elements of one buffer to confirm: `roots` tile `source[start, end)`. Group 0 is the input itself, REQUEST_GROUP a
 * CSR's extension request, and groups from 1 the extensions' values.
 */
export interface Region {
  source: Buffer;
  start: number;
  end: number;
  roots: Node[];
  group: number;
  /** elements inside that asn1parse sees as opaque here, walked or not, since another region confirms them */
  apart?: ReadonlySet<Node>;
}

export const REQUEST_GROUP = -1;

/** The regions run apart where one run over all of them fails: the input, the extension request, the extensions */
const tierOf = (group: number): number => Math.min(group, 1);

interface Entry {
  offset: number;
  depth: number;
  headerLength: number;
  length: number | 'inf';
  constructed: boolean;
  name: string;
}

// the names asn1parse (ASN1_tag2str) gives the universal tags; the rest are <ASN1 n>
const UNIVERSAL_NAMES: Record<number, string> = {
  0: 'EOC',
  1: 'BOOLEAN',
  2: 'INTEGER',
  3: 'BIT STRING',
  4: 'OCTET STRING',
  5: 'NULL',
  6: 'OBJECT',
  7: 'OBJECT DESCRIPTOR',
  8: 'EXTERNAL',
  9: 'REAL',
  10: 'ENUMERATED',
  12: 'UTF8STRING',
  16: 'SEQUENCE',
  17: 'SET',
  18: 'NUMERICSTRING',
  19: 'PRINTABLESTRING',
  20: 'T61STRING',
  21: 'VIDEOTEXSTRING',
  22: 'IA5STRING',
  23: 'UTCTIME',
  24: 'GENERALIZEDTIME',
  25: 'GRAPHICSTRING',
  26: 'VISIBLESTRING',
  27: 'GENERALSTRING',
  28: 'UNIVERSALSTRING',
  30: 'BMPSTRING',
};

// the types whose value asn1parse prints as it is, after a colon: exactly `length` bytes
const PRINTED_AS_IS = new Set([
  'UTF8STRING',
  'NUMERICSTRING',
  'PRINTABLESTRING',
  'T61STRING',
  'IA5STRING',
  'UTCTIME',
  'GENERALIZEDTIME',
  'VISIBLESTRING',
]);

function tagName(tagClass: number, tag: number): string {
  if (tagClass === 1) return `appl [ ${tag} ]`;
  if (tagClass === 2) return `cont [ ${tag} ]`;
  if (tagClass === 3) return `priv [ ${tag} ]`;
  return UNIVERSAL_NAMES[tag] ?? `<ASN1 ${tag}>`;
}

/** An OCTET STRING of zeros `size` bytes long in all (at least 2), its header as short as that allows */
function filler(size: number): { bytes: Buffer; headerLength: number; length: number } {
  for (let octets = 0; octets <= 4; octets++) {
    const headerLength = 2 + octets;
    const length = size - headerLength;
    if (length < 0) break;
    const fits = octets === 0 ? length < 0x80 : length < 256 ** octets;
    if (!fits) continue;
    const bytes = Buffer.alloc(size);
    bytes[0] = 0x04;
    if (octets === 0) bytes[1] = length;
    else {
      bytes[1] = 0x80 + octets;
      bytes.writeUIntBE(length, 2, octets);
    }
    return { bytes, headerLength, length };
  }
  throw new RangeError(`no OCTET STRING is ${size} bytes long`);
}

type Work = { node: Node; depth: number } | { end: Entry };

/** The bytes asn1parse gets for a region, the lines it must print for them, and the primitive lists to confirm apart */
function outline(region: Region): { skeleton: Buffer; entries: Entry[]; nested: Region[] } {
  const skeleton = Buffer.from(region.source.subarray(region.start, region.end));
  const entries: Entry[] = [];
  const nested: Region[] = [];
  const stack: Work[] = region.roots.map((node) => ({ node, depth: 0 })).reverse();
  for (let work = stack.pop(); work !== undefined; work = stack.pop()) {
    if ('end' in work) {
      entries.push(work.end);
      continue;
    }
    const { node, depth } = work;
    const offset = node.offset - region.start;
    if ((node.constructed && !isWalked(node)) || region.apart?.has(node) === true) {
      // a value the reader kept opaque: asn1parse sees an OCTET STRING of the same size, never what it holds
      const fill = filler(node.bytes.length);
      fill.bytes.copy(skeleton, offset);
      entries.push({
        offset,
        depth,
        headerLength: fill.headerLength,
        length: fill.length,
        constructed: false,
        name: 'OCTET STRING',
      });
      continue;
    }
    entries.push({
      offset,
      depth,
      headerLength: node.headerLength,
      length: node.length ?? 'inf',
      constructed: node.constructed,
      name: tagName(node.tagClass, node.tag),
    });
    if (node.constructed) {
      if (node.length === undefined) {
        const at = offset + node.bytes.length - 2;
        stack.push({
          end: { offset: at, depth: depth + 1, headerLength: 2, length: 0, constructed: false, name: 'EOC' },
        });
      }
      for (let i = node.children.length - 1; i >= 0; i--) {
        const child = node.children[i];
        if (child !== undefined) stack.push({ node: child, depth: depth + 1 });
      }
      continue;
    }
    const listed = primitiveItems(node);
    if (listed !== undefined) {
      // asn1parse never looks inside a primitive element, so a list sent primitive is its own region
      const start = node.offset + node.headerLength;
      nested.push({ ...region, source: node.source, start, end: start + node.content.length, roots: listed });
    }
  }
  return { skeleton, entries, nested };
}

interface Token extends Entry {
  /** where the line's value ends, for the next line */
  next: number;
}

const NAME = new RegExp(
  `(cont \\[ \\d+ \\]|appl \\[ \\d+ \\]|priv \\[ \\d+ \\]|<ASN1 \\d+>|${Object.values(UNIVERSAL_NAMES)
    .sort((a, b) => b.length - a.length)
    .join('|')}) *`,
  'y',
);
const HEAD = / *(\d+):d=(\d+) +hl=(\d+) l= *(\d+|inf) +(prim|cons): /y;

// an OBJECT IDENTIFIER asn1parse can't write as text (i2a_ASN1_OBJECT): then its content as a hex dump
const INVALID = ':<INVALID>';
const DUMP_LINE = /^([0-9a-f]{4,}) - /;
// each byte in a dump line is two hex digits and a space, or a dash after the eighth
const DUMP_BYTE = /^[0-9a-f]{2}[ -]$/;

/**
 * Skips the hex dump (BIO_dump) of `size` bytes that starts at `at`: a line for each 16 bytes, its offset first, then
 * the bytes in hex, then the bytes as characters with every one that isn't printable a dot, so no line break inside.
 * Where the dump ends, or undefined where it isn't the dump of `size` bytes.
 */
function skipDump(output: string, at: number, size: number): number | undefined {
  let cursor = at;
  for (let offset = 0; offset < size; offset += 16) {
    const end = output.indexOf('\n', cursor);
    if (end === -1) return undefined;
    const line = output.slice(cursor, end);
    const prefix = DUMP_LINE.exec(line);
    if (prefix === null || parseInt(prefix[1] ?? '', 16) !== offset) return undefined;
    let bytes = 0;
    while (bytes < 16 && DUMP_BYTE.test(line.slice(prefix[0].length + bytes * 3, prefix[0].length + bytes * 3 + 3))) {
      bytes++;
    }
    if (bytes !== Math.min(16, size - offset)) return undefined;
    cursor = end + 1;
  }
  return cursor;
}

/**
 * asn1parse's lines, split by the lengths it prints: a value printed as it is (a string, a printable OCTET STRING) is
 * skipped by its length, and the other values (numbers, object names, hex) hold no line break. Undefined where the
 * output isn't lines asn1parse writes.
 */
function tokenize(output: string): Token[] | undefined {
  const tokens: Token[] = [];
  let at = 0;
  while (at < output.length) {
    HEAD.lastIndex = at;
    const head = HEAD.exec(output);
    if (head === null) return undefined;
    NAME.lastIndex = HEAD.lastIndex;
    const named = NAME.exec(output);
    if (named === null) return undefined;
    const [, offset = '', depth = '', headerLength = '', length = '', form = ''] = head;
    const name = named[1] ?? '';
    let cursor = NAME.lastIndex;
    const size = length === 'inf' ? 0 : Number(length);
    if (form === 'prim' && name === 'OBJECT' && output.startsWith(INVALID, cursor)) {
      const after = skipDump(output, cursor + INVALID.length, size);
      if (after === undefined) return undefined;
      cursor = after;
    } else if (form === 'prim' && output[cursor] === ':' && (PRINTED_AS_IS.has(name) || name === 'OCTET STRING')) {
      cursor += 1 + size;
    } else if (form === 'prim' && name === 'OCTET STRING' && output.startsWith('[HEX DUMP]:', cursor)) {
      cursor += '[HEX DUMP]:'.length + 2 * size;
    } else {
      // numbers, object names and diagnostics: never a line break inside
      const end = output.indexOf('\n', cursor);
      cursor = end === -1 ? output.length : end;
    }
    if (output[cursor] !== '\n') return undefined;
    tokens.push({
      offset: Number(offset),
      depth: Number(depth),
      headerLength: Number(headerLength),
      length: length === 'inf' ? 'inf' : size,
      constructed: form === 'cons',
      name,
      next: cursor + 1,
    });
    at = cursor + 1;
  }
  return tokens;
}

const same = (token: Token | undefined, entry: Entry, base: number): boolean =>
  token?.offset === entry.offset + base &&
  token.depth === entry.depth &&
  token.headerLength === entry.headerLength &&
  token.length === entry.length &&
  token.constructed === entry.constructed &&
  token.name === entry.name;

/** asn1parse's tokens for the regions given, or undefined where it refuses them */
async function asn1parse(
  run: Run,
  step: string,
  input: Buffer,
  secret: string | undefined,
  signal: AbortSignal | undefined,
): Promise<Token[] | undefined> {
  if (input.length === 0) return [];
  try {
    const { stdout } = await run(step, {
      args: ['asn1parse', '-inform', 'DER'],
      stdin: secret === undefined ? { content: input } : { content: input, secret },
      signal,
    });
    const output = stdout.toString('latin1');
    // on Windows OpenSSL writes its output in text mode, so every LF, those inside values too, became CRLF: turning
    // each CRLF back into LF gives the bytes exactly (an LF can't have come from anything else)
    return tokenize(process.platform === 'win32' ? output.replaceAll('\r\n', '\n') : output);
  } catch (error) {
    // asn1parse refusing the bytes is its verdict; a crash or a stop is thrown as it is
    if (isRefusal(error)) return undefined;
    throw error;
  }
}

/** Which groups asn1parse confirms, from one run over their regions */
async function confirmRun(
  run: Run,
  step: string,
  regions: Region[],
  secret: string | undefined,
  signal: AbortSignal | undefined,
): Promise<Map<number, boolean>> {
  const outlined: { group: number; base: number; skeleton: Buffer; entries: Entry[] }[] = [];
  const queue = [...regions];
  let base = 0;
  for (let region = queue.shift(); region !== undefined; region = queue.shift()) {
    const { skeleton, entries, nested } = outline(region);
    outlined.push({ group: region.group, base, skeleton, entries });
    base += skeleton.length;
    queue.push(...nested);
  }
  const result = new Map<number, boolean>(regions.map(({ group }) => [group, true]));
  const tokens = await asn1parse(run, step, Buffer.concat(outlined.map(({ skeleton }) => skeleton)), secret, signal);
  if (tokens === undefined) {
    for (const group of result.keys()) result.set(group, false);
    return result;
  }
  let index = 0;
  for (const { group, base: start, entries } of outlined) {
    const matches = entries.every((entry, i) => same(tokens[index + i], entry, start));
    if (!matches) result.set(group, false);
    index += entries.length;
  }
  // a line asn1parse printed that no element accounts for
  if (index !== tokens.length) for (const group of result.keys()) result.set(group, false);
  return result;
}

/**
 * Whether asn1parse reads each group's walked elements exactly as the reader did. Group 0 is the input itself, the
 * others its extensions' values.
 */
export async function confirm(
  run: Run,
  step: string,
  regions: Region[],
  secret: string | undefined,
  signal: AbortSignal | undefined,
): Promise<Map<number, boolean>> {
  const all = await confirmRun(run, step, regions, secret, signal);
  const tiers = [...new Set(regions.map(({ group }) => tierOf(group)))];
  if ([...all.values()].every(Boolean) || tiers.length === 1) return all;
  // apart, so what asn1parse refuses in one tier doesn't take the others with it; a group a run confirmed stands
  const failing = tiers.filter((tier) =>
    regions.some(({ group }) => tierOf(group) === tier && all.get(group) !== true),
  );
  const results = await Promise.all(
    failing.map((tier) =>
      confirmRun(
        run,
        step,
        regions.filter(({ group }) => tierOf(group) === tier),
        secret,
        signal,
      ),
    ),
  );
  const confirmed = new Map(all);
  for (const result of results) for (const [group, value] of result) confirmed.set(group, value);
  return confirmed;
}
