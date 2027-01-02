import { createPublicKey, type KeyObject } from 'node:crypto';

// SEQUENCE { rsaEncryption, NULL }
const RSA = Buffer.from('300d06092a864886f70d0101010500', 'hex');

/**
 * The bits in an RSA or RSA-PSS key's modulus as OpenSSL counts them (BN_num_bits): node:crypto's modulusLength,
 * without its asymmetricKeyDetails. That also gives the public exponent as a number, in a time that grows with the
 * square of the exponent's length, and whoever sends a certificate or CSR picks it. `bitString` is the
 * subjectPublicKey the key was loaded from, as sent. Node gives an RSA-PSS key no JWK, and OpenSSL can't write every
 * one it loads (another trailer field than 1), so that one is loaded again as an RSA key, without its parameters.
 */
export function rsaModulusBits(key: KeyObject, bitString: Uint8Array): number {
  let plain = key;
  if (key.asymmetricKeyType === 'rsa-pss') {
    plain = createPublicKey({ key: sequence(RSA, bitString), format: 'der', type: 'spki' });
  }
  const modulus = Buffer.from(String(plain.export({ format: 'jwk' }).n), 'base64url');
  const first = modulus.findIndex((octet) => octet !== 0);
  return first < 0 ? 0 : (modulus.length - first) * 8 - Math.clz32(modulus[first] ?? 0) + 24;
}

function sequence(...elements: Uint8Array[]): Buffer {
  const content = Buffer.concat(elements);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(content.length);
  return Buffer.concat([Buffer.from([0x30, 0x84]), length, content]);
}
