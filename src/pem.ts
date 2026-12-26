/**
 * The CSR `openssl req` reads from standard input (load_csr_autofmt), found as OpenSSL 3.5 finds it, so that OpenSSL
 * can be given just that CSR, the same on every system. The PEM read is PEM_read_bio_X509_REQ over a file BIO
 * (`pem_bytes_read_bio_flags`, `PEM_read_bio_ex`, `get_name`, `get_header_and_data`, `sanitize_line` with
 * PEM_FLAG_EAY_COMPATIBLE, `EVP_DecodeUpdate`, `EVP_DecodeFinal`); when it fails, the DER read that follows takes the
 * input from where the PEM read stopped.
 *
 * Why OpenSSL isn't given the input itself: on Windows it opens standard input in text mode for the PEM read
 * (apps/lib/apps.c dup_bio_in with BIO_FP_TEXT), where a byte 0x1a ends the input and CR LF becomes LF, so the same
 * bytes would read otherwise there than on Linux.
 */

// BIO_gets(bp, linebuf, LINESIZE) with LINESIZE 255: fgets reads at most 254 bytes, up to and including a line feed
const PIECE = 254;
const BOM = '\xef\xbb\xbf';

/** How far OpenSSL has read the input: the end of the last piece BIO_gets gave */
interface Position {
  at: number;
}

/**
 * The pieces BIO_gets gives: at most 254 bytes each, up to and including a line feed. A file BIO's gets returns the
 * piece's strlen, so a NUL ends the piece's text (the bytes after it, up to the end of the piece, are lost), and a
 * piece whose first byte is NUL reads as the end of the input. fgets has read every byte of a piece, those after a
 * NUL too, so `position` moves past each piece as it is given, the one that reads as the end included.
 */
function* pieces(input: string, position: Position): Generator<string> {
  while (position.at < input.length) {
    const { at } = position;
    // looked for in the piece's bytes only: input without line feeds would otherwise be searched to its end each time
    const feed = input.slice(at, at + PIECE).indexOf('\n');
    const end = feed === -1 ? Math.min(input.length, at + PIECE) : at + feed + 1;
    const piece = input.slice(at, end);
    position.at = end;
    const nul = piece.indexOf('\0');
    const text = nul === -1 ? piece : piece.slice(0, nul);
    if (text === '') return;
    yield text;
  }
}

/**
 * A piece as sanitize_line leaves it, without the line feed it puts back: the trailing bytes `linebuf[len] <= ' '`
 * takes off, which are the control bytes and the space, and where char is signed every byte from 0x80 too. That is
 * how OpenSSL reads on x86-64 (Linux, macOS, Windows) and on Apple's arm64; where char is unsigned (Linux on arm64,
 * POWER and s390x) OpenSSL keeps those bytes, and a line ending in one reads otherwise. cert3 reads as signed char on
 * every system, so the CSR it gives OpenSSL is the same everywhere (ADR 0008 decision 8)
 */
function sanitized(piece: string): string {
  let end = piece.length;
  while (end > 0 && (piece.charCodeAt(end - 1) <= 0x20 || piece.charCodeAt(end - 1) >= 0x80)) end--;
  return piece.slice(0, end);
}

interface Block {
  name: string;
  /** the header lines, a line feed after each */
  header: string;
  /** the base64 data, a line feed after each line */
  data: string;
}

/** get_name: the name on the next BEGIN line, a UTF-8 BOM taken off the first piece read */
function nextName(read: Iterator<string>): string | undefined {
  for (let first = true; ; first = false) {
    const next = read.next();
    if (next.done === true) return undefined;
    // OpenSSL also asks for more than the BOM (len > 3): a piece of the BOM alone is the last, with no BEGIN either way
    const piece = first && next.value.startsWith(BOM) ? next.value.slice(3) : next.value;
    const line = sanitized(piece);
    if (line.startsWith('-----BEGIN ') && line.endsWith('-----')) return line.slice('-----BEGIN '.length, -5);
  }
}

/**
 * get_header_and_data: the lines up to the END line of `name`. Header lines start at the first line with a colon,
 * and an empty line ends them; with no empty line every line is data. Undefined where OpenSSL refuses the block.
 */
function blockData(read: Iterator<string>, name: string): Omit<Block, 'name'> | undefined {
  let state: 'maybe' | 'header' | 'after' = 'maybe';
  const header: string[] = [];
  const data: string[] = [];
  let partial = false;
  let short = false;
  for (;;) {
    const next = read.next();
    if (next.done === true) return undefined;
    const piece = next.value;
    // an empty piece right after a piece cut at 254 bytes is that line's end, not an empty line
    const afterPartial = partial;
    partial = piece.length === PIECE && !piece.endsWith('\n');
    if (state === 'maybe' && piece.includes(':')) state = 'header';
    const line = sanitized(piece);
    if (line === '') {
      if (afterPartial) continue;
      if (state === 'after') return undefined;
      state = 'after';
      continue;
    }
    if (line.startsWith('-----END ')) {
      if (line !== `-----END ${name}-----`) return undefined;
      // with no empty line, what was read as header is the data (the BIOs are swapped)
      return state === 'maybe'
        ? { header: '', data: header.join('') }
        : { header: header.join(''), data: data.join('') };
    }
    if (short) return undefined;
    (state === 'after' ? data : header).push(`${line}\n`);
    // past a header, every line but the last is 64 characters
    if (state === 'after') {
      if (line.length > 64) return undefined;
      short = line.length < 64;
    }
  }
}

const BASE64 = /[A-Za-z0-9+/]/;

/**
 * The bytes OpenSSL decodes from a block's data (EVP_DecodeUpdate over all of it, then EVP_DecodeFinal), or undefined
 * where it refuses them. Tab, space, CR and LF are skipped and a dash ends the data; any other byte that isn't base64
 * or '=' is refused, as are base64 after '=', a third '=', and a count of base64 characters and '=' that isn't a
 * multiple of 4. What is left is base64 with its padding at the end, which Node decodes to the same bytes.
 */
function decode(data: string): Buffer | undefined {
  let kept = '';
  let padding = 0;
  for (const character of data) {
    if (character === '-') break;
    if (character === '\t' || character === ' ' || character === '\r' || character === '\n') continue;
    if (character === '=') {
      if (++padding > 2) return undefined;
    } else if (!BASE64.test(character) || padding > 0) {
      return undefined;
    }
    kept += character;
  }
  return kept.length % 4 === 0 ? Buffer.from(kept, 'base64') : undefined;
}

/** The PEM blocks in the input, in order, as PEM_read_bio_ex reads them one after another, `position` following */
function* blocks(input: Buffer, position: Position): Generator<Block> {
  const read = pieces(input.toString('latin1'), position);
  for (;;) {
    const name = nextName(read);
    if (name === undefined) return;
    const block = blockData(read, name);
    if (block === undefined) return;
    yield { name, ...block };
  }
}

/** The number of characters from `at` in `text` that are in `set` (strspn) */
function span(text: string, at: number, set: string): number {
  let end = at;
  while (end < text.length && set.includes(text.charAt(end))) end++;
  return end - at;
}

/**
 * The ciphers EVP_get_cipherbyname finds in the openssl binary cert3 runs, by name in lower case (OpenSSL ignores
 * case), with their IV lengths. The length is undefined for a cipher the binary knows and Node's OpenSSL doesn't, where
 * it can't be told (ciphers.ts)
 */
export type CipherNames = ReadonlyMap<string, number | undefined>;

/** An encryption header up to its cipher's name: whether OpenSSL takes it depends on the ciphers the binary knows */
export interface DekInfo {
  /** the cipher's name as written, up to a space, a tab or a comma */
  name: string;
  /** what follows the name and the spaces and tabs after it */
  after: string;
}

/**
 * The DEK-Info of a block's header where PEM_get_EVP_CIPHER_INFO reads that far: 'Proc-Type:', 4 and a comma,
 * ENCRYPTED followed by white space up to a line feed, then 'DEK-Info:' and a cipher's name up to a space, a tab or a
 * comma. Undefined for any other header, which OpenSSL refuses without asking for a passphrase. The header's lines are
 * as sanitize_line leaves them, so a cipher's name at the end of its line runs into the line feed
 */
function dekInfo(header: string): DekInfo | undefined {
  let at = 0;
  const skip = (text: string): boolean => {
    if (!header.startsWith(text, at)) return false;
    at += text.length;
    return true;
  };
  if (!skip('Proc-Type:')) return undefined;
  at += span(header, at, ' \t');
  if (!skip('4,')) return undefined;
  at += span(header, at, ' \t');
  // ENCRYPTED, then spaces, tabs and CRs up to a line feed: sanitize_line took those off the line's end already
  if (!skip('ENCRYPTED\n') || !skip('DEK-Info:')) return undefined;
  at += span(header, at, ' \t');
  const start = at;
  while (at < header.length && !' \t,'.includes(header.charAt(at))) at++;
  const name = header.slice(start, at);
  return { name, after: header.slice(at + span(header, at, ' \t')) };
}

/**
 * Whether PEM_get_EVP_CIPHER_INFO takes the header, so that OpenSSL asks for a passphrase: a cipher the binary knows,
 * and its IV in hex after a comma where it takes one (exactly two digits a byte, what follows them not looked at), no
 * comma where it takes none. Otherwise OpenSSL refuses the header without asking, and the DER read follows. A cipher
 * whose IV length can't be told counts as taken: refusing a header OpenSSL would refuse too is safe, running OpenSSL
 * where it asks for a passphrase is not (it waits on a hidden console on Windows)
 */
export function takesCipher({ name, after }: DekInfo, ciphers: CipherNames): boolean {
  const key = name.toLowerCase();
  if (!ciphers.has(key)) return false;
  const ivLength = ciphers.get(key);
  if (ivLength === undefined) return true;
  if (ivLength === 0) return !after.startsWith(',');
  return new RegExp(`^,[0-9A-Fa-f]{${2 * ivLength}}`).test(after);
}

/**
 * The blocks PEM_read_bio_ex reads one after another, with the bytes it decodes from each. It decodes every block it
 * reads, and a block with no data or no bytes decoded (it can't allocate 0 bytes for them) ends the read
 */
function* decodedBlocks(input: Buffer, position: Position): Generator<Omit<Block, 'data'> & { der: Buffer }> {
  for (const { name, header, data } of blocks(input, position)) {
    // no data decodes to no bytes
    const der = decode(data);
    if (der === undefined || der.length === 0) return;
    yield { name, header, der };
  }
}

// the names PEM_read_bio_X509_REQ takes (check_pem)
const REQUEST_NAMES: ReadonlySet<string> = new Set(['CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST']);

/** What OpenSSL's PEM read of a CSR comes to */
export type RequestPem =
  /** the CSR block it reads: its bytes as OpenSSL decodes them, and the input after the block */
  | { found: 'block'; der: Buffer; rest: Buffer }
  /** a CSR block whose header names a cipher OpenSSL decrypts it with, for which it asks for a passphrase */
  | { found: 'encrypted' }
  /** no CSR block it reads: the input after where the read stopped, for the DER read that follows */
  | { found: 'none'; rest: Buffer };

/**
 * The PEM read of a CSR as OpenSSL 3.5 reads standard input, up to the ciphers the binary knows: a CSR block with an
 * encryption header is 'cipher', for takesCipher to decide (requestPemOf). Blocks of other names are passed over, but
 * one OpenSSL can't read (its layout or its base64) ends the read, as does a CSR block with another header. Whether
 * the CSR block's bytes are a CSR is left to OpenSSL.
 */
export function readRequestPem(input: Buffer): RequestPem | { found: 'cipher'; dekInfo: DekInfo; rest: Buffer } {
  const position: Position = { at: 0 };
  for (const { name, header, der } of decodedBlocks(input, position)) {
    if (!REQUEST_NAMES.has(name)) continue;
    if (header !== '') {
      const info = dekInfo(header);
      if (info !== undefined) return { found: 'cipher', dekInfo: info, rest: input.subarray(position.at) };
      break;
    }
    return { found: 'block', der, rest: input.subarray(position.at) };
  }
  return { found: 'none', rest: input.subarray(position.at) };
}

/** What OpenSSL's PEM read of a CSR comes to, the ciphers the binary knows asked for only where a header names one */
export async function requestPemOf(input: Buffer, ciphers: () => Promise<CipherNames>): Promise<RequestPem> {
  const read = readRequestPem(input);
  if (read.found !== 'cipher') return read;
  return takesCipher(read.dekInfo, await ciphers()) ? { found: 'encrypted' } : { found: 'none', rest: read.rest };
}

// decode_pem2der.c: a header longer than this is taken as an encryption header, whatever it says
const MAX_IGNORED_HEADER = 10;

/**
 * The bytes OpenSSL reads from a certificate file with one `name` block (load_cert through OSSL_STORE): file_store.c
 * opens the file as a file BIO, so its pieces are read as fgets reads them, as standard input is (a NUL ends a piece's
 * text, a piece starting with one ends the input). pem2der then ignores a header of up to 10 bytes, its line feeds
 * counted ('A: b'), and takes a longer one as encrypted. Undefined where OpenSSL reads no `name` block it decodes
 * without a passphrase
 */
export function readPemFile(input: Buffer, name: string): Buffer | undefined {
  const [block] = decodedBlocks(input, { at: 0 });
  return block?.name === name && block.header.length <= MAX_IGNORED_HEADER ? block.der : undefined;
}

/** A CSR's DER as PEM, as OpenSSL writes it: 64 base64 characters a line */
export function requestPem(der: Buffer): string {
  const lines = der.toString('base64').replace(/.{64}(?!$)/g, '$&\n');
  return `-----BEGIN CERTIFICATE REQUEST-----\n${lines}\n-----END CERTIFICATE REQUEST-----\n`;
}
