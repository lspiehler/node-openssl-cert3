import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { describe, test } from 'node:test';
import { certificate } from '../test/build.ts';
import { createOpenSSL } from './openssl.ts';
import { rsaModulusBits } from './rsa-modulus.ts';
import { readNode } from './tree.ts';

/** An element in hex from its tag and contents in hex */
function tlv(tag: string, ...contents: string[]): string {
  const content = contents.join('');
  const size = content.length / 2;
  return `${tag}${size < 0x80 ? size.toString(16).padStart(2, '0') : `82${size.toString(16).padStart(4, '0')}`}${content}`;
}

const ALGORITHMS = {
  rsaEncryption: '300d06092a864886f70d0101010500',
  'X.500 rsa': '3008060455080101' + '0500',
  'RSASSA-PSS': '300b06092a864886f70d01010a',
  // restricted to SHA-256, MGF1 SHA-256, 32 octets of salt and trailer field 2, which OpenSSL loads and can't write
  'RSASSA-PSS with trailer field 2':
    '304606092a864886f70d01010a3039a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120a303020102',
};
const MODULI = {
  '2048 bits': `00${'c5'.repeat(256)}`,
  '2047 bits': '7f'.repeat(256),
  '2049 bits': `01${'ff'.repeat(256)}`,
  'no sign octet': 'c5'.repeat(256),
  'leading zeros': `000000${'c5'.repeat(128)}`,
  one: '01',
  zero: '00',
  empty: '',
};

const keyInfo = (algorithm: string, modulus: string, exponent = '010001') =>
  Buffer.from(tlv('30', algorithm, tlv('03', '00', tlv('30', tlv('02', modulus), tlv('02', exponent)))), 'hex');

const load = (spki: Uint8Array) => createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });

describe('rsaModulusBits', () => {
  for (const [name, algorithm] of Object.entries(ALGORITHMS)) {
    test(`${name}: node:crypto's modulusLength`, () => {
      for (const [size, modulus] of Object.entries(MODULI)) {
        const spki = keyInfo(algorithm, modulus);
        const key = load(spki);
        assert.equal(
          rsaModulusBits(key, readNode(spki, 0)?.children[1]?.bytes ?? spki),
          key.asymmetricKeyDetails?.modulusLength,
          size,
        );
      }
    });

    test(`${name}: never asks for asymmetricKeyDetails, whose time grows with the square of the exponent's length`, (t) => {
      const spki = keyInfo(algorithm, MODULI['2048 bits'], '7f'.repeat(1000));
      const key = load(spki);
      const details = t.mock.getter(Object.getPrototypeOf(key) as typeof key, 'asymmetricKeyDetails');
      assert.equal(rsaModulusBits(key, readNode(spki, 0)?.children[1]?.bytes ?? spki), 2048);
      assert.equal(details.mock.callCount(), 0);
    });

    test(`${name}: nor does certificate.parse`, async (t) => {
      const spki = keyInfo(algorithm, MODULI['2048 bits'], '7f'.repeat(1000));
      const key = load(spki);
      const openssl = await createOpenSSL();
      const details = t.mock.getter(Object.getPrototypeOf(key) as typeof key, 'asymmetricKeyDetails');
      const { publicKey } = (await openssl.certificate.parse(certificate({ spki: spki.toString('hex') }))).certificate;
      // a key by X.500's identifier is read as 'other', without a size
      assert.equal('bits' in publicKey && publicKey.bits, name !== 'X.500 rsa' && 2048);
      assert.equal(details.mock.callCount(), 0);
    });
  }
});
