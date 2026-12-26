// The CSR openssl req reads from standard input: given what readRequestPem finds, OpenSSL must read the CSR the binary
// reads given the input itself, in every layout here, and the same on Windows, where it reads standard input as text
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { cn, pem, SPKI, signed, tlv } from '../test/build.ts';
import { certificates } from './certificate.ts';
import { Cert3Error, isRefusal, openSSLRefused, withCert3Errors } from './errors.ts';
import { opensslRun } from '../test/openssl.ts';
import { createOpenSSL, type Command, type OpenSSL, type RunResult } from './openssl.ts';
import { parseCsr, readCsr } from './parse.ts';
import { cipherNames, type Ciphers } from './ciphers.ts';
import { readPemFile, readRequestPem, requestPemOf, requestPem } from './pem.ts';
import { objectNames } from './strings.ts';
import { readNode } from './tree.ts';

const BEGIN = '-----BEGIN CERTIFICATE REQUEST-----';
const END = '-----END CERTIFICATE REQUEST-----';
const IV = '00112233445566778899AABBCCDDEEFF';

// CSRs told apart by their subjects
const csrDer = (subject: string) => signed(tlv('30', '020100', cn(subject), SPKI, 'a000'));
const csrPem = (subject: string) => pem(csrDer(subject), 'CERTIFICATE REQUEST');
const A = csrPem('a');
const B = csrPem('b');
const body = (block: string) => block.split('\n').slice(1, -2).join('\n');
const latin1 = (text: string) => Buffer.from(text, 'latin1');
const pad = (count: number) => 'x'.repeat(count);

// sanitize_line takes bytes from 0x80 off a line's end where char is signed: cert3 reads so on every system, and the
// openssl binary otherwise where char is unsigned (Linux on arm64, POWER and s390x; Apple's arm64 is signed)
const UNSIGNED_CHAR = process.platform !== 'darwin' && ['arm64', 'ppc64', 's390x'].includes(process.arch);

/** Layouts, each with the block a rule makes OpenSSL read (or refuse); signedChar where a byte from 0x80 ends a line */
const LAYOUTS: { label: string; input: Buffer; encrypted?: true; signedChar?: true }[] = [
  { label: 'A then B', input: latin1(A + B) },
  { label: 'a UTF-8 BOM before A', input: latin1(`\xef\xbb\xbf${A}${B}`) },
  { label: 'a BOM twice before A', input: latin1(`\xef\xbb\xbf\xef\xbb\xbf${A}${B}`) },
  { label: 'a BOM on a later line before A', input: latin1(`text\n\xef\xbb\xbf${A}${B}`) },
  { label: 'CRLF line ends', input: latin1(A.replace(/\n/g, '\r\n') + B) },
  { label: 'CR line ends in A', input: latin1(A.replace(/\n/g, '\r') + B) },
  { label: 'a tab before BEGIN', input: latin1(`\t${A}${B}`) },
  { label: 'a space before BEGIN', input: latin1(` ${A}${B}`) },
  { label: 'text before BEGIN', input: latin1(`x${A}${B}`) },
  { label: 'trailing spaces and tab after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}  \t`) + B) },
  { label: 'vertical tab and form feed after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}\v\f`) + B) },
  { label: 'a byte 0xff after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}\xff`) + B), signedChar: true },
  { label: 'bytes 0x80 and space after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}\x80 `) + B), signedChar: true },
  { label: 'UTF-8 é after BEGIN', input: Buffer.from(A.replace(BEGIN, `${BEGIN}é`) + B), signedChar: true },
  { label: 'a byte 0xff after END', input: latin1(A.replace(END, `${END}\xff`) + B), signedChar: true },
  { label: 'a byte 0xff before BEGIN', input: latin1(`\xff${A}${B}`) },
  { label: 'a NUL after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}\0`) + B) },
  { label: 'a NUL and text after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}\0junk`) + B) },
  { label: 'a NUL inside the name', input: latin1(A.replace(BEGIN, '-----BEGIN CERTIFICATE\0 REQUEST-----') + B) },
  { label: 'text after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}x`) + B) },
  { label: 'six dashes before BEGIN', input: latin1(A.replace(BEGIN, `-${BEGIN}`) + B) },
  { label: 'six dashes after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}-`) + B) },
  ...[253, 254, 256, 508, 510, 762, 1020].map((count) => ({
    label: `${count} bytes before BEGIN on its line`,
    input: latin1(pad(count) + A + B),
  })),
  { label: 'a line, then 254 bytes before BEGIN', input: latin1(`hello\n${pad(254)}${A}${B}`) },
  { label: '254 bytes before BEGIN, A alone', input: latin1(pad(254) + A) },
  { label: 'END indented in A', input: latin1(A.replace(END, ` ${END}`) + B) },
  { label: 'text after END in A', input: latin1(A.replace(END, `${END}x`) + B) },
  { label: 'another name on END in A', input: latin1(A.replace(END, '-----END CERTIFICATE-----') + B) },
  { label: 'an END of another name, then the real END', input: latin1(A.replace(END, `-----END X-----\n${END}`) + B) },
  { label: 'no END in A', input: latin1(A.replace(`${END}\n`, '') + B) },
  { label: "A's END and B's BEGIN on one line", input: latin1(A.replace(`${END}\n`, END) + B) },
  { label: 'a FOO block holding A, then B', input: latin1(`-----BEGIN FOO-----\n${A}-----END FOO-----\n${B}`) },
  {
    label: 'a CERTIFICATE block holding A, then B',
    input: latin1(`-----BEGIN CERTIFICATE-----\n${A}-----END CERTIFICATE-----\n${B}`),
  },
  { label: 'a FOO block, then A', input: latin1(`-----BEGIN FOO-----\nAAAA\n-----END FOO-----\n${A}${B}`) },
  {
    label: 'a FOO block with bad base64, then A',
    input: latin1(`-----BEGIN FOO-----\n!!!!\n-----END FOO-----\n${A}${B}`),
  },
  { label: 'a block with an empty name, then A', input: latin1(`-----BEGIN -----\nAAAA\n-----END -----\n${A}${B}`) },
  {
    label: 'a FOO data line of 254 bytes ending in END FOO, then A',
    input: latin1(`-----BEGIN FOO-----\n${'A'.repeat(254)}-----END FOO-----\n${A}${B}`),
    // 254 base64 characters are no whole number of bytes
  },
  {
    label: 'a FOO data line of 255 bytes, then BEGIN A on it',
    input: latin1(`-----BEGIN FOO-----\n${'A'.repeat(255)}${A}-----END FOO-----\n${B}`),
  },
  {
    label: 'a header and an empty line in A',
    input: latin1(A.replace(`${BEGIN}\n`, `${BEGIN}\nX-Note: hi\n\n`) + B),
  },
  {
    label: 'a header without an empty line in A',
    input: latin1(A.replace(`${BEGIN}\n`, `${BEGIN}\nX-Note: hi\n`) + B),
  },
  {
    label: 'a header whose value goes on, then B in A',
    input: latin1(`${BEGIN}\nX: y\n\n${body(B)}\n${END}\n${A}`),
  },
  {
    label: 'a Proc-Type header in A',
    input: latin1(
      A.replace(
        `${BEGIN}\n`,
        `${BEGIN}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n`,
      ) + B,
    ),
    // OpenSSL would ask for the passphrase, so cert3 refuses it before OpenSSL runs, and the binary isn't run here
    encrypted: true,
  },
  { label: 'an empty line after BEGIN in A', input: latin1(A.replace(`${BEGIN}\n`, `${BEGIN}\n\n`) + B) },
  {
    label: 'a data line of A cut at 254 bytes, its line feed alone',
    input: latin1(
      `${BEGIN}\n${body(A)
        .replace(/\n/g, '')
        .replace(/^.{254}/, '$&\n')}\n${END}\n${B}`,
    ),
  },
  { label: 'two empty lines after BEGIN in A', input: latin1(A.replace(`${BEGIN}\n`, `${BEGIN}\n\n\n`) + B) },
  {
    label: "an empty line after BEGIN, then A's data on one line",
    input: latin1(`${BEGIN}\n\n${body(A).replace(/\n/g, '')}\n${END}\n${B}`),
  },
  {
    label: "an empty line after BEGIN, then A's data in lines of 60",
    input: latin1(`${BEGIN}\n\n${body(A).replace(/\n/g, '').replace(/.{60}/g, '$&\n')}\n${END}\n${B}`),
  },
  { label: "A's data on one line", input: latin1(`${BEGIN}\n${body(A).replace(/\n/g, '')}\n${END}\n${B}`) },
  {
    label: "A's data lines with trailing spaces",
    input: latin1(`${BEGIN}\n${body(A).replace(/\n/g, '  \n')}\n${END}\n${B}`),
  },
  {
    label: "A's data lines with a byte 0xff after them",
    input: latin1(A.replace(/\n-----END/, '\xff\n-----END') + B),
    signedChar: true,
  },
  { label: "A's data lines indented", input: latin1(`${BEGIN}\n${body(A).replace(/\n/g, '\n ')}\n${END}\n${B}`) },
  { label: "a dash line, then text, after A's data", input: latin1(`${BEGIN}\n${body(A)}\n-\nAAAA\n${END}\n${B}`) },
  { label: "a line with a colon after A's data", input: latin1(`${BEGIN}\n${body(A)}\na:b\n${END}\n${B}`) },
  { label: "A's data, then B's", input: latin1(`${BEGIN}\n${body(A)}\n${body(B)}\n${END}\n`) },
  { label: "B's data, then A's", input: latin1(`${BEGIN}\n${body(B)}\n${body(A)}\n${END}\n`) },
  { label: 'a line starting with NUL before A', input: latin1(`\0text\n${A}${B}`) },
  { label: 'a data line of A starting with NUL', input: latin1(`${BEGIN}\n\0${body(A)}\n${END}\n${B}`) },
  { label: 'a NUL in a data line of A', input: latin1(`${BEGIN}\n${body(A).replace('\n', '\0\n')}\n${END}\n${B}`) },
  { label: 'a byte 0x7f after BEGIN', input: latin1(A.replace(BEGIN, `${BEGIN}\x7f`) + B) },
  {
    label: 'a block with an empty name and bad base64, then A',
    input: latin1(`-----BEGIN -----\n!!!!\n-----END -----\n${A}${B}`),
  },
  { label: "a line starting -----ENDX after A's data", input: latin1(`${BEGIN}\n${body(A)}\n-----ENDX\n${END}\n${B}`) },
  {
    label: 'a FOO block of header lines only, its data before the colon, then A',
    input: latin1(`-----BEGIN FOO-----\nAAAA-:\n-----END FOO-----\n${A}${B}`),
  },
  {
    label: "an empty line after BEGIN, then A's data with a first line of 63",
    input: latin1(
      `${BEGIN}\n\n${body(A)
        .replace(/\n/g, '')
        .replace(/^.{63}/, '$&\n')
        .replace(/(\n.{64})(?=.)/g, '$1\n')}\n${END}\n${B}`,
    ),
  },
  { label: 'NEW CERTIFICATE REQUEST', input: latin1(A.replace(/CERTIFICATE REQUEST/g, 'NEW CERTIFICATE REQUEST') + B) },
  { label: 'BEGIN NEW, END plain', input: latin1(A.replace(BEGIN, '-----BEGIN NEW CERTIFICATE REQUEST-----') + B) },
  { label: 'a lowercase name', input: latin1(A.replace(/CERTIFICATE REQUEST/g, 'certificate request') + B) },
  { label: 'no final line feed', input: latin1(A.trimEnd()) },
  { label: 'A, then a BEGIN with no END', input: latin1(`${A}${BEGIN}\n`) },
];

let scratch: string;
let openssl: OpenSSL;
// the ciphers the openssl binary takes in an encryption header
let ciphers: Ciphers;
before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-pem-test-'));
  await writeFile(join(scratch, 'empty.cnf'), '');
  openssl = await createOpenSSL({ tmpdir: scratch });
  const run: OpenSSL['run'] = (step, command) => openssl.run(step, command);
  ciphers = cipherNames(run, objectNames(run));
});
const readPem = (input: Buffer) => requestPemOf(input, ciphers);
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

// each CSR a layout holds, by its request info
const SUBJECTS = ['a', 'b', 'd', 'a\x1ab', 'a\r\nb'];
const subjectOfInfo = new Map(
  SUBJECTS.map((subject) => [readNode(csrDer(subject), 0)?.children[0]?.bytes.toString('hex'), subject]),
);

/** The subject of the CSR openssl req reads given the input itself, or undefined where it refuses it */
async function opensslReads(input: Buffer): Promise<string | undefined> {
  const { code, stdout } = await opensslRun(['req', '-outform', 'DER'], input, join(scratch, 'empty.cnf'));
  if (code !== 0) return undefined;
  const info = readNode(stdout, 0)?.children[0]?.bytes.toString('hex');
  return subjectOfInfo.get(info) ?? `another request info, ${info}`;
}

/** The subject of the CSR cert3 reads, or undefined where it refuses it */
async function cert3Reads(input: Buffer): Promise<string | undefined> {
  try {
    const attribute = (await openssl.csr.parse(input)).csr.subject[0]?.[0];
    return attribute !== undefined && 'value' in attribute ? attribute.value : 'no subject';
  } catch (error) {
    if (error instanceof Cert3Error && error.code === 'UNREADABLE_INPUT') return undefined;
    throw error;
  }
}

/** What openssl req writes, in hex, given what readRequestPem finds as parseCsr gives it; undefined where it refuses */
async function cert3Output(input: Buffer): Promise<string | undefined> {
  const found = await readPem(input);
  if (found.found === 'encrypted') return 'encrypted';
  try {
    return (
      await readCsr((step, command) => openssl.run(step, command), 'parse CSR', found, undefined)
    ).result.stdout.toString('hex');
  } catch (error) {
    if (error instanceof Cert3Error && error.code === 'UNREADABLE_INPUT') return undefined;
    throw error;
  }
}

const latin1Of = (...parts: (string | Buffer)[]) =>
  Buffer.concat(parts.map((part) => (typeof part === 'string' ? latin1(part) : part)));
// a CSR block with a header, which PEM_get_EVP_CIPHER_INFO refuses: the PEM read fails after its END line
const withHeader = (block: string) => block.replace(`${BEGIN}\n`, `${BEGIN}\nX-Note: hi\n\n`);

/**
 * Layouts that hold bytes a text-mode read changes, 0x1a (the end of the input there) or CR LF (LF there), and layouts
 * where the PEM read fails and the DER read that follows reads from where it stopped. `reads` is what openssl req reads
 * given the input on Linux; `windowsOtherwise` marks a layout it reads otherwise given the input on Windows.
 */
const TEXT_LAYOUTS: { label: string; input: Buffer; reads: string | undefined; windowsOtherwise?: true }[] = [
  { label: 'a line with 0x1a, then A', input: latin1Of(`junk\x1a\n${A}`), reads: 'a', windowsOtherwise: true },
  {
    label: "A's data lines, each ending in 0x1a",
    input: latin1Of(`${BEGIN}\n${body(A).replace(/\n/g, '\x1a\n')}\x1a\n${END}\n`),
    reads: 'a',
    windowsOtherwise: true,
  },
  {
    label: "a dash, then 0x1a, after A's data",
    input: latin1Of(`${BEGIN}\n${body(A)}\n-\x1aAAAA\n${END}\n`),
    reads: 'a',
  },
  { label: "0x1a inside A's data", input: latin1Of(A.replace(/\n(?=.*\n-----END)/, '\x1a')), reads: undefined },
  {
    label: 'a CSR block with a header, then a DER CSR holding 0x1a',
    input: latin1Of(withHeader(B), csrDer('a\x1ab')),
    reads: 'a\x1ab',
  },
  {
    label: 'a CSR block with a header, then a DER CSR holding CR LF',
    input: latin1Of(withHeader(B), csrDer('a\r\nb')),
    reads: 'a\r\nb',
  },
  { label: 'a CSR block with a header, then a DER CSR', input: latin1Of(withHeader(B), csrDer('d')), reads: 'd' },
  { label: 'a CSR block with a header, then A', input: latin1Of(withHeader(B), A), reads: undefined },
  {
    label: 'a block with bad base64, then a DER CSR',
    input: latin1Of('-----BEGIN FOO-----\n!!!!\n-----END FOO-----\n', csrDer('d')),
    reads: 'd',
  },
  {
    label: "a CSR block that isn't a CSR, then a DER CSR",
    input: latin1Of(pem(Buffer.from('3000', 'hex'), 'CERTIFICATE REQUEST'), csrDer('d')),
    reads: 'd',
  },
  {
    label: "a CSR block that isn't a CSR, then A",
    input: latin1Of(pem(Buffer.from('3000', 'hex'), 'CERTIFICATE REQUEST'), A),
    reads: undefined,
  },
  { label: 'a line starting with NUL, then a DER CSR', input: latin1Of('\0x\n', csrDer('d')), reads: 'd' },
  {
    label: 'a block with no data, then A',
    input: latin1Of(`-----BEGIN FOO-----\n-----END FOO-----\n${A}`),
    reads: undefined,
  },
  // no bytes decoded, which PEM_read_bio_ex refuses as it refuses no data
  {
    label: 'a block with a dash for data, then A',
    input: latin1Of(`-----BEGIN FOO-----\n-\n-----END FOO-----\n${A}`),
    reads: undefined,
  },
  { label: 'a DER CSR holding 0x1a, alone', input: csrDer('a\x1ab'), reads: undefined },
  ...['AAAA===', 'AAAAA===', 'AA=A', 'AAAAA', '!AAA', 'AA\x1aAA', 'AA\x1aA', 'AAA_', 'AAA.'].map((data) => ({
    label: `a block with base64 OpenSSL refuses (${JSON.stringify(data)}), then a DER CSR`,
    input: latin1Of(`-----BEGIN FOO-----\n${data}\n-----END FOO-----\n`, csrDer('d')),
    reads: 'd',
  })),
  ...['AA==-!!', 'A A\tA\rA', 'AA=\r=', 'AAAA-'].map((data) => ({
    label: `a block with base64 OpenSSL reads (${JSON.stringify(data)}), then A`,
    input: latin1Of(`-----BEGIN FOO-----\n${data}\n-----END FOO-----\n${A}`),
    reads: 'a',
  })),
  // a second empty line ends the read where it is: the DER read starts right after it. An empty piece counts as an
  // empty line unless the piece before was cut at 254 bytes, which a line of 253 and its line feed isn't, nor a piece
  // whose text a NUL cut short
  ...[
    ['a line of 253 bytes', `${'A'.repeat(253)}\n`],
    // fgets stops at 254 bytes, before the line feed, which is then a piece alone
    ['a line of 253 bytes and a NUL', `${'A'.repeat(253)}\0`],
    ['a line cut short by a NUL', 'A\0x\n'],
  ].map(([line, text]) => ({
    label: `${line}, then two empty lines, then a DER CSR`,
    input: latin1Of(`-----BEGIN FOO-----\n${text}\n\n`, csrDer('d')),
    reads: 'd',
  })),
  { label: 'A, then a DER CSR', input: latin1Of(A, csrDer('d')), reads: 'a' },
];

describe('readRequestPem', () => {
  test('OpenSSL reads the CSR it reads given the input itself, in every layout', async () => {
    const seen = { a: 0, b: 0, refused: 0 };
    for (const { label, input, encrypted, signedChar } of LAYOUTS) {
      if (signedChar === true && UNSIGNED_CHAR) continue;
      if (encrypted === true) {
        assert.equal((await readPem(input)).found, 'encrypted', label);
        await assert.rejects(openssl.csr.parse(input), { code: 'UNREADABLE_INPUT', step: 'parse CSR' }, label);
        seen.refused++;
        continue;
      }
      const read = await opensslReads(input);
      assert.equal(await cert3Reads(input), read, label);
      if (read === 'a' || read === 'b') seen[read]++;
      else seen.refused++;
    }
    // the layouts hold each outcome
    assert.ok(seen.a > 0 && seen.b > 0 && seen.refused > 0, JSON.stringify(seen));
  });

  test('reads what openssl req reads on Linux, on every system, where a text-mode read would change the bytes', async () => {
    for (const { label, input, reads, windowsOtherwise } of TEXT_LAYOUTS) {
      assert.equal(await cert3Reads(input), reads, label);
      if (process.platform !== 'win32') {
        assert.equal(await opensslReads(input), reads, `${label}: what openssl req reads on Linux`);
      } else if (windowsOtherwise === true) {
        assert.notEqual(await opensslReads(input), reads, `${label}: what openssl req reads on Windows`);
      }
    }
  });

  // the bytes a mutation puts in: those the PEM read, the base64 decoder and a text-mode read treat apart
  const BYTES = [
    ...['=', '-', '\x1a', '\r', '\n', '\r\n', ' ', '\t', 'A', '!', '\0', ':', '-----END FOO-----\n'],
    // a byte from 0x80, which can end a line: compared only where char is signed (UNSIGNED_CHAR)
    ...(UNSIGNED_CHAR ? [] : ['\xff']),
    ...['Proc-Type: 4,ENCRYPTED\n', 'DEK-Info: AES-128-CBC,', '0011223344556677', 'x'.repeat(250)],
  ];
  test(
    'reads what openssl req reads on Linux, in layouts changed at random',
    { skip: process.platform === 'win32' },
    async () => {
      // a seeded generator (mulberry32), so a failure replays
      let seed = 0x5eed;
      const random = () => {
        seed = (seed + 0x6d2b79f5) | 0;
        let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
      };
      const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
      const starts = [
        latin1Of(withHeader(B), csrDer('d')),
        latin1Of('-----BEGIN FOO-----\nAAAA\n-----END FOO-----\n', A),
        latin1Of(A, csrDer('d')),
        latin1Of('-----BEGIN FOO-----\nAA==\n-----END FOO-----\n', csrDer('d')),
        // an encryption header, a line near the 254 bytes fgets reads, and data after an empty line (64-column lines)
        latin1Of(B.replace('-----\n', `-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}\n\n`), csrDer('d')),
        latin1Of(`${'x'.repeat(250)}\n`, A),
        latin1Of(B.replace('-----\n', '-----\n\n'), csrDer('d')),
      ];
      const outcomes = new Set<string | undefined>();
      for (let i = 0; i < 400; i++) {
        let input = pick(starts).toString('latin1');
        for (let changes = 1 + Math.floor(random() * 3); changes > 0; changes--) {
          // mostly near the PEM text at the start, where the read decides
          const at = Math.floor(random() * Math.min(input.length, 200));
          input = input.slice(0, at) + pick(BYTES) + input.slice(at + (random() < 0.5 ? 1 : 0));
        }
        const bytes = latin1(input);
        const given = await opensslRun(['req', '-outform', 'DER'], bytes, join(scratch, 'empty.cnf'));
        const read = given.stderr.includes('pass phrase')
          ? 'encrypted'
          : given.code === 0
            ? given.stdout.toString('hex')
            : undefined;
        assert.equal(await cert3Output(bytes), read, `case ${i}: ${bytes.toString('base64')}`);
        const info = read === undefined || read === 'encrypted' ? undefined : Buffer.from(read, 'hex');
        outcomes.add(
          read === 'encrypted'
            ? read
            : (subjectOfInfo.get(
                info === undefined ? undefined : readNode(info, 0)?.children[0]?.bytes.toString('hex'),
              ) ?? (read === undefined ? undefined : 'other')),
        );
      }
      // the changes reach each outcome: A, the DER CSR, an encrypted block and refusal
      assert.ok(
        ['a', 'd', 'encrypted', undefined].every((outcome) => outcomes.has(outcome)),
        JSON.stringify([...outcomes]),
      );
    },
  );

  // headers, with whether PEM_get_EVP_CIPHER_INFO takes them as naming a cipher, so OpenSSL asks for a passphrase; a
  // cipher's name where that depends on the binary's build (the AES-CBC-HMAC ciphers exist only on x86-64 with AES instructions)
  const HEADERS: [header: string, encrypted: boolean | { ifListed: string }][] = [
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}\n`, true],
    [`Proc-Type:4,ENCRYPTED\nDEK-Info:AES-128-CBC,${IV}\n`, true],
    [`Proc-Type: \t4, \tENCRYPTED  \nDEK-Info: \taes-128-cbc \t,${IV}\n`, true],
    // white space and a CR before the line feed
    [`Proc-Type: 4,ENCRYPTED \r\nDEK-Info: AES-128-CBC,${IV}\n`, true],
    // what follows the IV's digits isn't looked at, nor are the lines after DEK-Info
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}junk\nX: y\n`, true],
    // names as EVP_get_cipherbyname finds them: aliases and OIDs too
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: des3,0011223344556677\n', true],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: 2.16.840.1.101.3.4.1.2,${IV}\n`, true],
    // a cipher without an IV, its name ended by a space: at the end of the line it would run into the line feed
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-ECB x\n', true],
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-ECB\n', false],
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-ECB \n', false],
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-ECB ,00\n', false],
    // no DEK-Info, or not right after Proc-Type
    ['Proc-Type: 4,ENCRYPTED\n', false],
    [`Proc-Type: 4,ENCRYPTED\nX: y\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    // ENCRYPTED not followed by white space up to the line feed
    [`Proc-Type: 4,ENCRYPTED foo\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    [`Proc-Type: 4,ENCRYPTED\tx\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    [`Proc-Type: 4,ENCRYPTEDX\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    [`Proc-Type: 4,MIC-CLEAR\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    [`Proc-Type: 5,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    [`X-Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    // a cipher OpenSSL doesn't know, or knows only from a provider, and IVs cut short or not hex
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: BOGUS,00\n', false],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC-CTS,${IV}\n`, false],
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n', false],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV.slice(0, 30)}g0\n`, false],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC ${IV}\n`, false],
    ['X-Note: hi\n', false],
    // white space only where OpenSSL skips it: not a CR inside a line, nor before the comma after 4 or the IV
    [`Proc-Type:\r4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    [`Proc-Type: 4 ,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}\n`, false],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC, ${IV}\n`, false],
    // the DEK-Info label itself, a tab ending the cipher's name, and an IV in lower case
    [`Proc-Type: 4,ENCRYPTED\nAES-128-CBC,${IV}\n`, false],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC\t,${IV}\n`, true],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV.toLowerCase()}\n`, true],
    // the binary's ciphers, not Node's: SM4-GCM has a provider only, AES-128-CBC-HMAC-SHA1 is a legacy cipher Node's
    // OpenSSL doesn't list, and a provider's name for a legacy cipher finds it
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: SM4-GCM,00112233445566778899AABB\n', false],
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: 1.2.156.10197.1.104.8,00112233445566778899AABB\n', false],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC-HMAC-SHA1,${IV}\n`, { ifListed: 'aes-128-cbc-hmac-sha1' }],
    // its IV is 16 bytes, which Node can't say: one cut short is refused, and the DER read follows
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC-HMAC-SHA1,0011\n', false],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC-HMAC-SHA256,${IV.slice(2)}\n`, false],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC-HMAC-SHA256,${IV}\n`, { ifListed: 'aes-256-cbc-hmac-sha256' }],
    ['Proc-Type: 4,ENCRYPTED\nDEK-Info: aes-128-gcm,001122334455667788990011\n', true],
    [`Proc-Type: 4,ENCRYPTED\nDEK-Info: AES128,${IV}\n`, true],
  ];

  test('a block is encrypted where PEM_get_EVP_CIPHER_INFO takes its header; for any other header the DER read follows', async () => {
    const listed = await ciphers();
    for (const [header, expected] of HEADERS) {
      const encrypted = typeof expected === 'boolean' ? expected : listed.has(expected.ifListed);
      const input = latin1Of(B.replace(`${BEGIN}\n`, `${BEGIN}\n${header}\n`), csrDer('d'));
      const label = JSON.stringify(header);
      assert.equal((await readPem(input)).found, encrypted ? 'encrypted' : 'none', label);
      if (encrypted) {
        await assert.rejects(openssl.csr.parse(input), { code: 'UNREADABLE_INPUT', step: 'parse CSR' }, label);
      } else {
        assert.equal(await cert3Reads(input), 'd', label);
      }
      // with no terminal OpenSSL says it asks, and reads no passphrase; on Windows it would wait on a hidden console
      if (process.platform !== 'win32') {
        const { stdout, stderr } = await opensslRun(['req', '-outform', 'DER'], input, join(scratch, 'empty.cnf'));
        assert.equal(stderr.includes('pass phrase'), encrypted, `${label}: openssl req asks for a passphrase`);
        if (!encrypted) assert.equal(subjectOfInfo.get(readNode(stdout, 0)?.children[0]?.bytes.toString('hex')), 'd');
      }
    }
    // only the block OpenSSL reads counts: an encrypted block of another name before it is passed over unread
    const DEK = `DEK-Info: AES-128-CBC,${IV}\n\n`;
    const other = `-----BEGIN X-----\nProc-Type: 4,ENCRYPTED\n${DEK}AAAA\n-----END X-----\n`;
    assert.equal((await readPem(latin1(other + A))).found, 'block');
    // and OpenSSL decodes a block before it reads the header, so one with bad base64 asks for no passphrase: its
    // data is one short line, so the base64 is what refuses it, and the DER read after it follows
    const bad = latin1Of(`${BEGIN}\nProc-Type: 4,ENCRYPTED\n${DEK}!!!!\n${END}\n`, csrDer('d'));
    assert.equal((await readPem(bad)).found, 'none');
    assert.equal(await cert3Reads(bad), 'd');
    if (process.platform !== 'win32') {
      const { stderr } = await opensslRun(['req', '-outform', 'DER'], bad, join(scratch, 'empty.cnf'));
      assert.ok(!stderr.includes('pass phrase'), 'openssl req asks for no passphrase');
      assert.equal(await opensslReads(bad), 'd');
    }
  });

  test('a CA certificate file is read as OSSL_STORE reads it: the first block, a header of up to 10 bytes ignored', () => {
    const der = Buffer.from(body(A).replace(/\n/g, ''), 'base64');
    const block = (name: string, header = '') =>
      latin1(`-----BEGIN ${name}-----\n${header}${body(A)}\n-----END ${name}-----\n`);
    assert.deepEqual(readPemFile(block('CERTIFICATE'), 'CERTIFICATE'), der);
    assert.equal(readPemFile(block('X509 CRL'), 'CERTIFICATE'), undefined);
    // 10 bytes, the line feeds counted, and 11
    assert.deepEqual(readPemFile(block('CERTIFICATE', 'A: b\nB: c\n\n'), 'CERTIFICATE'), der);
    assert.equal(readPemFile(block('CERTIFICATE', 'A: bc\nB: d\n\n'), 'CERTIFICATE'), undefined);
    // what follows a NUL on a line isn't read, and a line starting with one ends the file
    assert.deepEqual(readPemFile(block('CERTIFICATE', 'A\0: bcdefghijklmn\n\n'), 'CERTIFICATE'), der);
    assert.equal(readPemFile(block('CERTIFICATE', '\0\n'), 'CERTIFICATE'), undefined);
  });

  test('finds the line ends of input without line feeds in time linear in its size', () => {
    // each piece is searched for its line feed within its own 254 bytes, not to the end of the input
    const started = performance.now();
    assert.equal(readRequestPem(Buffer.alloc(16 << 20, 'x')).found, 'none');
    assert.ok(performance.now() - started < 2000, `${performance.now() - started} ms`);
  });

  test("gives OpenSSL a CSR block's bytes as it writes them: 64 base64 characters a line", async () => {
    for (const subject of ['a', 'x'.repeat(200)]) {
      const der = csrDer(subject);
      const { stdout } = await opensslRun(
        ['req', '-inform', 'DER', '-outform', 'PEM'],
        der,
        join(scratch, 'empty.cnf'),
      );
      assert.equal(requestPem(der), stdout.toString('latin1').replaceAll('\r\n', '\n'));
    }
  });
});

describe('readCsr', () => {
  const step = 'parse CSR';
  const refusal = () => openSSLRefused(step, 'OpenSSL exited with code 1', {});
  const crash = () => new Cert3Error('OPENSSL_FAILED', step, 'OpenSSL was stopped by SIGSEGV (it crashed)');

  /** A run that gives each answer in turn and keeps the commands */
  function scripted(...answers: (Error | Buffer)[]) {
    const commands: Command[] = [];
    const run = (_step: string, command: Command): Promise<RunResult> => {
      commands.push(command);
      const answer = answers.shift();
      if (answer === undefined) throw new Error('OpenSSL run once too often');
      return answer instanceof Error
        ? Promise.reject(answer)
        : Promise.resolve({
            stdout: answer,
            outputs: {},
            warnings: [],
            recipe: { requires: { openssl: '3.5.0' }, files: {}, steps: [] },
          });
    };
    return { run, commands };
  }

  test('gives OpenSSL the block as PEM, and the DER read the input after it when OpenSSL refuses the block', async () => {
    const d = csrDer('d');
    const found = await readPem(latin1Of(A, d));
    if (found.found !== 'block') assert.fail(found.found);
    const { run, commands } = scripted(refusal(), d);
    const { result, sentDer } = await readCsr(run, step, found, undefined);
    assert.deepEqual(result.stdout, d);
    assert.deepEqual(sentDer, d);
    assert.deepEqual(
      commands.map(({ args }) => args),
      [
        ['req', '-inform', 'PEM', '-outform', 'DER'],
        ['req', '-inform', 'DER', '-outform', 'DER'],
      ],
    );
    assert.equal(commands[0]?.stdin?.content, requestPem(Buffer.from(body(A).replace(/\n/g, ''), 'base64')));
  });

  test("with nothing after the block, OpenSSL's refusal of it is the answer, and no DER read runs", async () => {
    const found = await readPem(latin1(A));
    const { run, commands } = scripted(refusal());
    const error = await readCsr(run, step, found as Exclude<typeof found, { found: 'encrypted' }>, undefined).then(
      () => assert.fail('read'),
      (thrown: unknown) => thrown,
    );
    assert.ok(error instanceof Cert3Error && error.code === 'UNREADABLE_INPUT', String(error));
    assert.ok(isRefusal(error.cause));
    assert.equal(commands.length, 1);
  });

  test("a crash or a stop isn't OpenSSL refusing the block: it is thrown as it is, and no DER read runs", async () => {
    for (const failure of [crash(), new Cert3Error('ABORTED', step, 'stopped by the caller')]) {
      const found = await readPem(latin1Of(A, csrDer('d')));
      const { run, commands } = scripted(failure);
      await assert.rejects(
        readCsr(run, step, found as Exclude<typeof found, { found: 'encrypted' }>, undefined),
        (thrown) => thrown === failure,
      );
      assert.equal(commands.length, 1);
    }
    // and a crash on the DER read keeps its code: OpenSSL said nothing about the input
    const failure = crash();
    const { run } = scripted(failure);
    await assert.rejects(
      readCsr(run, step, (await readPem(csrDer('d'))) as { found: 'none'; rest: Buffer }, undefined),
      (thrown) => thrown === failure,
    );
  });

  test('options are checked before anything runs: no cipher listing, no OpenSSL', async () => {
    const encrypted = latin1(
      A.replace(`${BEGIN}\n`, `${BEGIN}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}\n\n`),
    );
    let listings = 0;
    const counted: Ciphers = () => {
      listings++;
      return ciphers();
    };
    const { run, commands } = scripted();
    // a call already stopped, and a signal that isn't one
    await assert.rejects(parseCsr(run, counted, encrypted, { signal: AbortSignal.abort() }), { code: 'ABORTED' });
    await assert.rejects(
      withCert3Errors(() => parseCsr(run, counted, encrypted, { signal: 'x' as unknown as AbortSignal }))(),
      { code: 'INVALID_OPTION' },
    );
    assert.equal(listings, 0);
    // signing refuses an encrypted CSR without asking for the ciphers: it is refused whether OpenSSL takes the header
    await assert.rejects(
      certificates(run, () => Promise.reject(new Error('no object listing expected'))).sign({
        csr: encrypted.toString('latin1'),
        ca: { certificate: 'not a certificate', key: { pem: 'not a key' } },
        subject: [[{ type: 'commonName', value: 'x' }]],
        validity: { notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z' },
        signal: AbortSignal.abort(),
      }),
      { code: 'UNREADABLE_INPUT', step: 'sign certificate' },
    );
    assert.equal(commands.length, 0);
  });

  test('an encrypted block is refused before OpenSSL runs, as OpenSSL refuses input, with no cause', async () => {
    const encrypted = latin1(
      A.replace(`${BEGIN}\n`, `${BEGIN}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${IV}\n\n`),
    );
    const { run, commands } = scripted();
    const error = await parseCsr(run, ciphers, encrypted).then(
      () => assert.fail('parsed'),
      (thrown: unknown) => thrown,
    );
    assert.ok(error instanceof Cert3Error && error.code === 'UNREADABLE_INPUT', String(error));
    assert.match(error.message, /^parse CSR: OpenSSL can't read the input as a CSR: pass the CSR in PEM form/);
    assert.equal(error.cause, undefined);
    assert.equal(error.recipe, undefined);
    assert.equal(commands.length, 0);
  });
});
