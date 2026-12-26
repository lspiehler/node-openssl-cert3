// Holds generateString to OpenSSL: every element it writes comes out of ASN1_generate_nconf byte for byte, and every
// element it refuses OpenSSL would refuse or write differently
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { after, before, describe, test } from 'node:test';
import { Config } from './config.ts';
import { generateString } from './generate.ts';

const exec = promisify(execFile);
let scratch: string;
let count = 0;

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-generate-test-'));
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

/** A whole element in DER: the shortest length form */
const tlv = (identifier: string, content = '') => {
  const length = content.length / 2;
  const octets = length.toString(16).padStart(length < 0x100 ? 2 : length < 0x10000 ? 4 : 6, '0');
  return `${identifier}${length < 0x80 ? '' : (0x80 + octets.length / 2).toString(16)}${octets}${content}`;
};

interface Loose {
  tagClass: number;
  constructed: boolean;
  tag: number;
  content: Buffer;
  children?: Loose[];
}

/** The test's own reader: any header form, definite lengths only; undefined where the bytes aren't whole elements */
function looseElements(bytes: Buffer): Loose[] | undefined {
  const found: Loose[] = [];
  let at = 0;
  while (at < bytes.length) {
    const identifier = bytes[at++] ?? 0;
    let tag = identifier & 0x1f;
    if (tag === 0x1f) {
      tag = 0;
      let octet;
      do {
        octet = bytes[at++];
        if (octet === undefined) return undefined;
        tag = tag * 128 + (octet & 0x7f);
      } while (octet & 0x80);
    }
    // universal tag 0 is BER's end-of-contents, not an element
    if (identifier >> 6 === 0 && tag === 0) return undefined;
    let length = bytes[at++];
    if (length === undefined || length === 0x80) return undefined;
    if (length > 0x80) {
      const size = length & 0x7f;
      length = 0;
      for (let i = 0; i < size; i++) length = length * 256 + (bytes[at++] ?? 0);
    }
    if (at + length > bytes.length) return undefined;
    const element: Loose = {
      tagClass: identifier >> 6,
      constructed: (identifier & 0x20) !== 0,
      tag,
      content: bytes.subarray(at, at + length),
    };
    if (element.constructed) {
      const children = looseElements(element.content);
      if (children === undefined) return undefined;
      element.children = children;
    }
    found.push(element);
    at += length;
  }
  return found;
}

/** The element written the only way OpenSSL's config can, with none of generateString's rules */
function forced(config: Config, element: Loose): string {
  const tagging = `IMPLICIT:${element.tag}${'UACP'[element.tagClass] ?? 'U'},`;
  if (element.children === undefined) {
    const hex = element.content.toString('hex');
    return `${tagging}${hex === '' ? 'OCTETSTRING:' : `FORMAT:HEX,OCTETSTRING:${hex}`}`;
  }
  const section = config.unique('forced');
  const lines = config.section(section);
  element.children.forEach((child, i) => lines.push(`${i} = ${forced(config, child)}`));
  return `${tagging}SEQUENCE:${section}`;
}

/** What `openssl asn1parse -genconf` writes for the string, or undefined where it fails */
async function generated(value: string, config: Config): Promise<string | undefined> {
  const name = join(scratch, `g${++count}`);
  await writeFile(`${name}.cnf`, `asn1 = ${value}\n${config.toString()}`);
  try {
    await exec('openssl', ['asn1parse', '-genconf', `${name}.cnf`, '-out', `${name}.der`, '-noout']);
  } catch {
    return undefined;
  }
  return (await readFile(`${name}.der`)).toString('hex');
}

const CONTENTS = [
  '',
  '00',
  '01',
  '7f',
  '80',
  'ff',
  '0000',
  '0080',
  '00ff',
  'ff7f',
  'ff80',
  '0700',
  '0701',
  '0780',
  // 8 unused bits: one more than a BIT STRING can have
  '0800',
  '0100',
  '2a03',
  '2a8001',
  '2a83',
  '8001',
  'c3a9',
  'd800',
  '00410042',
  '0000004100',
  Buffer.from('491231235959Z').toString('hex'),
  Buffer.from('4912312359Z').toString('hex'),
  // 12 characters: one short of the shortest UTCTime OpenSSL reads back
  Buffer.from('491231235959').toString('hex'),
  Buffer.from('20491231235959Z').toString('hex'),
  Buffer.from('20491231235959').toString('hex'),
];

/** Every universal tag number from 1 to 36 (the high-tag form from 31), primitive, with each content */
function universalElements(): string[] {
  const found: string[] = [];
  for (let tag = 1; tag <= 36; tag++) {
    const identifier = tag < 31 ? tag.toString(16).padStart(2, '0') : `1f${tag.toString(16)}`;
    for (const content of CONTENTS) found.push(tlv(identifier, content));
  }
  return found;
}

const CONSTRUCTED = [
  tlv('30'),
  tlv('31', `${tlv('02', '05')}${tlv('02', '01')}`),
  tlv('a3', `${tlv('0c', '41')}${tlv('9f2a', 'ff')}`),
  tlv('7f2a', tlv('05')),
  tlv('e5', tlv('31', tlv('30', tlv('a1', tlv('01', 'ff'))))),
  tlv('30', tlv('80', '61')),
  tlv('30', tlv('1f87ffffff7f')),
  tlv('30', tlv('03', '0701')),
  tlv('30', '00'.repeat(200)),
  tlv('30', tlv('04', 'ab'.repeat(300))),
  tlv('a3', 'ff'),
  // constructed universal elements other than SEQUENCE and SET: strings are joined, the rest refused
  tlv('24', `${tlv('04', 'aa')}${tlv('04', 'bb')}`),
  tlv('23', tlv('03', '0000')),
  tlv('2c', tlv('0c', '41')),
  tlv('3f28', tlv('04', 'aa')),
  tlv('21', tlv('01', 'ff')),
  tlv('22', tlv('02', '05')),
  tlv('28', tlv('05')),
  // elements inside that aren't DER: a long length that fits short, a leading zero length octet, an indefinite
  // length, a high tag with a leading 0x80 octet
  tlv('30', '04810161'),
  tlv('30', '0482000161'),
  tlv('30', '2480040161' + '0000'),
  tlv('30', '1f802a0161'),
];

// What generateString refuses, by reason: each count pinned, so a change that refuses more (all constructed
// elements, say) or less fails here
const WRITTEN = 811;
const REFUSED: Record<string, number> = {
  'it has a BOOLEAN that is not one octet': 24,
  'it has an INTEGER that is empty or has a needless leading octet': 5,
  'it has a BIT STRING whose unused-bits count is out of range': 18,
  'it has a BIT STRING that is empty but says it has unused bits': 1,
  'it has a BIT STRING whose unused bits are not zero': 2,
  'it has a NULL with content': 28,
  'it has an OBJECT IDENTIFIER that is not one in DER': 11,
  'it has an ENUMERATED that is empty or has a needless leading octet': 5,
  'it has a primitive SEQUENCE': 29,
  'it has a primitive SET': 29,
  'it has a UTCTime shorter than 13 characters': 26,
  'it has a GeneralizedTime shorter than 15 characters': 28,
  'it has a UniversalString that is not 4 octets a character': 26,
  'it has a BMPString that is not 2 octets a character': 10,
  "a constructed element's content isn't a series of DER elements": 6,
  'it has a constructed universal element other than SEQUENCE or SET': 7,
};

describe('generateString', () => {
  test('writes exactly what it takes, and refuses only what OpenSSL would refuse or change', async () => {
    let written = 0;
    const refused: Record<string, number> = {};
    for (const der of [...universalElements(), ...CONSTRUCTED]) {
      const config = new Config();
      const value = generateString(config, der);
      const tree = looseElements(Buffer.from(der, 'hex'));
      const [element] = tree?.length === 1 ? tree : [];
      if (typeof value === 'string') {
        assert.ok(element !== undefined, der);
        assert.equal(await generated(value, config), der, `${der} as ${value}`);
        // the test's own writer writes it too, so its failures below are OpenSSL's, not the writer's
        const plain = new Config();
        assert.equal(await generated(forced(plain, element), plain), der, `${der} forced`);
        written++;
        continue;
      }
      refused[value.why] = (refused[value.why] ?? 0) + 1;
      if (element === undefined) {
        // not whole elements: the config has no way to write it at all, so there is nothing for OpenSSL to try
        assert.match(value.why, /isn't one DER element|isn't a series of DER elements/, der);
        continue;
      }
      const plain = new Config();
      const out = await generated(forced(plain, element), plain);
      assert.ok(out === undefined || out !== der, `${der} is refused (${value.why}), but OpenSSL writes it exactly`);
    }
    assert.deepEqual({ written, ...refused }, { written: WRITTEN, ...REFUSED });
  });

  test('refuses what is not one element with a DER header', () => {
    for (const der of ['', 'zz', '0500' + '0500', '0581', '048100', '1f1e00', '0000', '0583']) {
      assert.deepEqual(generateString(new Config(), der), { why: "it isn't one DER element" }, der);
    }
  });

  test('writes the largest value schema takes, with a section per element, well under a second', () => {
    // 65536 bytes (node-pki-schema's MAX_DER_BYTES) of 32766 empty SEQUENCEs in one
    const der = `3082fffc${'3000'.repeat(32766)}`;
    const started = performance.now();
    const config = new Config();
    assert.equal(typeof generateString(config, der), 'string');
    config.toString();
    const took = performance.now() - started;
    assert.ok(took < 1000, `${Math.round(took)} ms`);
  });

  test("refuses elements nested deeper than cert3's cap of 32 (OpenSSL's own is 50)", () => {
    let der = tlv('05');
    for (let depth = 0; depth < 33; depth++) der = tlv('30', der);
    assert.deepEqual(generateString(new Config(), der), { why: 'it is nested more than 32 deep' });
  });
});
