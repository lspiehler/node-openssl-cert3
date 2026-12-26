import { getCipherInfo } from 'node:crypto';
import type { Command, RunResult } from './openssl.ts';
import type { CipherNames } from './pem.ts';
import type { ObjectNames } from './strings.ts';

type Run = (step: string, command: Command) => Promise<RunResult>;

/** The ciphers the openssl binary's PEM read knows, read once when first needed */
export type Ciphers = () => Promise<CipherNames>;

/**
 * The names EVP_get_cipherbyname finds in `openssl list -cipher-algorithms` output, each with the legacy cipher it
 * finds. It looks a name up among the legacy ciphers ('Legacy:', with their aliases as 'alias => NAME'), then among
 * the other names of the name's group in the provider name map ('Provided:', as '{ oid, name, alias } @ provider'):
 * so a provider name finds a cipher only where its group has a legacy one (aes-128-gcm, AES128 and 2.16.840.1.101.3.4.1.2
 * do, SM4-GCM and AES-128-CBC-CTS don't)
 */
export function listedCiphers(listing: string): Map<string, string> {
  const found = new Map<string, string>();
  let section: 'legacy' | 'provided' | undefined;
  const groups: string[][] = [];
  for (const line of listing.split(/\r?\n/)) {
    if (line === 'Legacy:') section = 'legacy';
    else if (line === 'Provided:') section = 'provided';
    else if (section === 'legacy') {
      const match = /^ {2}(?:(\S+) => )?(\S+)$/.exec(line);
      if (match?.[2] !== undefined) {
        found.set(match[2].toLowerCase(), match[2]);
        if (match[1] !== undefined) found.set(match[1].toLowerCase(), match[2]);
      }
    } else if (section === 'provided') {
      const match = /^ {2}\{ (.+) \} @ \S+$/.exec(line) ?? /^ {2}(\S+) @ \S+$/.exec(line);
      if (match?.[1] !== undefined) groups.push(match[1].split(', '));
    }
  }
  for (const group of groups) {
    const legacy = group.map((name) => found.get(name.toLowerCase())).find((name) => name !== undefined);
    if (legacy === undefined) continue;
    for (const name of group) if (!found.has(name.toLowerCase())) found.set(name.toLowerCase(), legacy);
  }
  return found;
}

// legacy ciphers a binary can list where Node's OpenSSL doesn't, with their IV lengths. The AES-CBC-HMAC ones exist
// only where the CPU has AES instructions: CBC with AES, so an AES block, held against openssl req in the tests
// (openssl enc won't say, it refuses them as AEAD). RC5 is left out of OpenSSL builds unless enabled (Configure's
// default-disabled list), and of Node's: a 64-bit block, its IV one block, none in ECB (crypto/evp/e_rc5.c,
// IMPLEMENT_BLOCK_CIPHER). Every other legacy cipher OpenSSL 3.5 has (crypto/evp/c_allc.c), IDEA included, Node knows
const IV_LENGTHS: ReadonlyMap<string, number> = new Map([
  ...['AES-128-CBC-HMAC-SHA1', 'AES-128-CBC-HMAC-SHA256', 'AES-256-CBC-HMAC-SHA1', 'AES-256-CBC-HMAC-SHA256'].map(
    (name): [string, number] => [name.toLowerCase(), 16],
  ),
  ['rc5-cbc', 8],
  ['rc5-cfb', 8],
  ['rc5-ofb', 8],
  ['rc5-ecb', 0],
]);

/** A legacy cipher's IV length: Node's, else IV_LENGTHS, else undefined (pem.ts takesCipher then takes any IV) */
function ivLength(legacy: string): number | undefined {
  const info = getCipherInfo(legacy);
  // Node leaves ivLength out for a cipher without an IV
  return info === undefined ? IV_LENGTHS.get(legacy.toLowerCase()) : (info.ivLength ?? 0);
}

/**
 * Reads the ciphers the openssl binary cert3 runs takes in a PEM encryption header (PEM_get_EVP_CIPHER_INFO, by
 * EVP_get_cipherbyname), once, when a header first names one: its legacy ciphers and their names (listedCiphers), and
 * the object identifier of each (`openssl list -objects`). The binary's list, not the one of the OpenSSL Node links,
 * as the two can be built with other ciphers (IDEA) or be other versions. The IV length of each is Node's for the
 * cipher, undefined where Node doesn't know it (pem.ts takesCipher then counts any IV as taken)
 */
export function cipherNames(run: Run, objects: ObjectNames): Ciphers {
  let known: Promise<CipherNames> | undefined;
  const read = async (): Promise<CipherNames> => {
    const { stdout } = await run('list known ciphers', { args: ['list', '-cipher-algorithms'] });
    const found = listedCiphers(stdout.toString('utf8'));
    for (const [oid, name] of await objects()) {
      const legacy = found.get(name.toLowerCase());
      if (legacy !== undefined) found.set(oid, legacy);
    }
    const names = new Map<string, number | undefined>();
    for (const [name, legacy] of found) names.set(name, ivLength(legacy));
    return names;
  };
  return () => {
    known ??= read().catch((error: unknown) => {
      // the next caller tries again
      known = undefined;
      throw error;
    });
    return known;
  };
}
