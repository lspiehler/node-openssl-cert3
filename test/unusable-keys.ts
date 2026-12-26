/**
 * Keys every operation refuses before OpenSSL runs (node-pki-schema ADR 0004), each with a part of its refusal: for
 * the tests that drive all five operations with them. Not part of the package.
 */
import { createPrivateKey, generateKeyPairSync, type KeyObject } from 'node:crypto';

/** A DER value: a tag and its content, with the length in the shortest form */
function tlv(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  const length = body.length;
  const header = length < 0x80 ? [length] : length < 0x100 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...header]), body]);
}

function pemOf(der: Buffer, label: string): string {
  return `-----BEGIN ${label}-----\n${(der.toString('base64').match(/.{1,64}/g) ?? []).join('\n')}\n-----END ${label}-----\n`;
}

/** An unsigned INTEGER of exactly this many bits */
function integer(bits: number): Buffer {
  const top = 1 << ((bits - 1) % 8);
  return tlv(0x02, Buffer.from(top & 0x80 ? [0, top] : [top]), Buffer.alloc(Math.floor((bits - 1) / 8), 1));
}

function rsa(version: number, bits: number): string {
  const small = tlv(0x02, Buffer.from([3]));
  return pemOf(
    tlv(0x30, tlv(0x02, Buffer.from([version])), integer(bits), ...Array.from({ length: 7 }, () => small)),
    'RSA PRIVATE KEY',
  );
}

/** A P-256 ECPrivateKey whose public key is the point at infinity (one zero byte): node:crypto opens it, can't write it */
export const INFINITY_EC_KEY = tlv(
  0x30,
  tlv(0x02, Buffer.from([1])),
  tlv(0x04, Buffer.alloc(32, 7)),
  tlv(0xa0, Buffer.from('06082a8648ce3d030107', 'hex')),
  tlv(0xa1, tlv(0x03, Buffer.from([0, 0]))),
);

/** P-256's order n: a private key is from 1 to n - 1 (node-pki-schema ADR 0004) */
export const P256_ORDER = Buffer.from('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551', 'hex');

/** A P-256 ECPrivateKey's DER with this private key as it is written, leading zeros included, and no public key */
export function p256Der(scalar: Buffer): Buffer {
  return tlv(
    0x30,
    tlv(0x02, Buffer.from([1])),
    tlv(0x04, scalar),
    tlv(0xa0, Buffer.from('06082a8648ce3d030107', 'hex')),
  );
}

/** That key in PEM */
export function p256Key(scalar: Buffer): string {
  return pemOf(p256Der(scalar), 'EC PRIVATE KEY');
}

/** The keys, with `passphrase` for the encrypted ones; `encryptedKey` is any key encrypted with it */
export function unusableKeys(passphrase: string, encryptedKey: string): [object, string][] {
  // Node's types leave out 'dh', which it generates
  const dh = (generateKeyPairSync as (type: string, options: object) => { privateKey: KeyObject })('dh', {
    group: 'modp14',
  }).privateKey;
  const secp256k1 = generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).privateKey;
  return [
    // a key of an algorithm that doesn't sign, plain or encrypted
    [
      { pem: dh.export({ type: 'pkcs8', format: 'pem' }) },
      "holds a DH key (1.2.840.113549.1.3.1), which can't be used here",
    ],
    [
      { pem: dh.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase }), passphrase },
      "holds a DH key (1.2.840.113549.1.3.1), which can't be used here",
    ],
    // an EC key on a curve that can't be used
    [
      { pem: secp256k1.export({ type: 'sec1', format: 'pem' }) },
      "holds an EC key on the curve 1.3.132.0.10, which can't be used here; give a key on P-256, P-384 or P-521",
    ],
    // RSA keys past the limits: more than two primes, or more than 16,384 bits
    [{ pem: rsa(1, 2048) }, 'holds a multi-prime RSA key'],
    [{ pem: rsa(0, 16385) }, 'holds a 16,385-bit RSA key, more than the 16,384 bits'],
    // EC private keys that aren't on their curve: 0, the order, and one written longer than the curve's
    [{ pem: p256Key(Buffer.alloc(32)) }, "holds an EC private key that isn't from 1 to one less than P-256's order"],
    [{ pem: p256Key(P256_ORDER) }, "holds an EC private key that isn't from 1 to one less than P-256's order"],
    [
      {
        pem: createPrivateKey(p256Key(P256_ORDER)).export({
          type: 'pkcs8',
          format: 'pem',
          cipher: 'aes-256-cbc',
          passphrase,
        }),
        passphrase,
      },
      "holds an EC private key that isn't from 1 to one less than P-256's order",
    ],
    [
      { pem: p256Key(Buffer.concat([Buffer.from([1]), Buffer.alloc(32)])) },
      'holds an EC private key of 33 bytes, more than the 32 a P-256 key has',
    ],
    // more text than a key reference holds
    [{ pem: `${'#'.repeat(70_000)}\n${encryptedKey}`, passphrase }, 'is longer than the 65,536 bytes'],
    // a key node:crypto opens and can't write: its public key is the point at infinity
    [
      { pem: pemOf(INFINITY_EC_KEY, 'EC PRIVATE KEY') },
      "but can't write its key (ERR_OSSL_EC_INVALID_FORM), so it can't be used here",
    ],
  ];
}

/**
 * A subject, and CRL extensions, whose string type OpenSSL has to be told, so an operation reads the object names
 * OpenSSL knows (`openssl list -objects`): a test that drives the unusable keys with them sees that the key is
 * refused before that command too
 */
export function printableName(value: string) {
  return [[{ type: 'commonName' as const, value, encoding: 'printable' as const }]];
}

export const PRINTABLE_CRL_EXTENSIONS = [
  { name: 'issuingDistributionPoint' as const, fullName: [{ type: 'dirName' as const, value: printableName('CRL') }] },
];
