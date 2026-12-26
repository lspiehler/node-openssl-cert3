// Headers as OpenSSL's ASN1_get_object reads them, and whether DER writes them so
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { readHeader, readNodes } from './tree.ts';

const header = (hex: string) => readHeader(Buffer.from(hex, 'hex'), 0);

describe('readHeader', () => {
  test('the tag and length as read, and minimal only where DER writes them so', () => {
    for (const [hex, tag, length, minimal] of [
      ['0400', 4, 0, true],
      ['1f2000', 32, 0, true],
      // a high tag with a leading 0x80, a tag below 31 in the high form, long-form lengths that DER writes short
      ['1f802000', 32, 0, false],
      ['1f1700', 23, 0, false],
      ['048100', 4, 0, false],
      ['04820001ff', 4, 1, false],
      ['048180' + '00'.repeat(128), 4, 128, true],
    ] as const) {
      const read = header(hex);
      assert.ok(read, hex);
      assert.deepEqual([read.tag, read.length, read.minimal], [tag, length, minimal], hex);
    }
    assert.equal(header('3080')?.length, undefined);
    assert.equal(header('0480'), undefined, 'the indefinite form is for constructed elements only');
  });

  test('end-of-contents octets are no element; any other element of universal tag 0 is one', () => {
    assert.equal(readNodes(Buffer.from('0500' + '0000', 'hex')), undefined);
    assert.equal(readNodes(Buffer.from('000161', 'hex'))?.length, 1);
    assert.equal(readNodes(Buffer.from('008100', 'hex'))?.length, 1);
    assert.equal(readNodes(Buffer.from('2003040161', 'hex'))?.[0]?.children.length, 1);
  });
});
