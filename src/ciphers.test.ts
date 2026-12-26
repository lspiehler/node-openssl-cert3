import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cipherNames, listedCiphers } from './ciphers.ts';
import type { Command, RunResult } from './openssl.ts';

const LISTING = [
  'Legacy:',
  '  AES-128-CBC',
  '  aes128 => AES-128-CBC',
  '  id-aes128-GCM',
  '  BF-CBC',
  '  AES-128-CBC-HMAC-SHA1',
  '  RC5-CBC',
  '  RC5-ECB',
  '  rc5 => RC5-CBC',
  '  CIPHER-NOBODY-KNOWS',
  '  blowfish => BF-CBC',
  'Provided:',
  '  { 2.16.840.1.101.3.4.1.2, AES-128-CBC, AES128 } @ default',
  '  { 2.16.840.1.101.3.4.1.6, aes-128-gcm, id-aes128-GCM } @ default',
  '  { 1.2.156.10197.1.104.8, SM4-GCM } @ default',
  '  AES-128-CBC-CTS @ default',
  '',
].join('\r\n');

test('the names EVP_get_cipherbyname finds: legacy ciphers, their aliases, and the names grouped with one', () => {
  const found = listedCiphers(LISTING);
  assert.deepEqual(Object.fromEntries(found), {
    'aes-128-cbc': 'AES-128-CBC',
    aes128: 'AES-128-CBC',
    'id-aes128-gcm': 'id-aes128-GCM',
    'bf-cbc': 'BF-CBC',
    'aes-128-cbc-hmac-sha1': 'AES-128-CBC-HMAC-SHA1',
    'rc5-cbc': 'RC5-CBC',
    'rc5-ecb': 'RC5-ECB',
    rc5: 'RC5-CBC',
    'cipher-nobody-knows': 'CIPHER-NOBODY-KNOWS',
    blowfish: 'BF-CBC',
    '2.16.840.1.101.3.4.1.2': 'AES-128-CBC',
    '2.16.840.1.101.3.4.1.6': 'id-aes128-GCM',
    'aes-128-gcm': 'id-aes128-GCM',
  });
});

test("reads the binary's list once, with each legacy cipher's object identifier and Node's IV length", async () => {
  const commands: Command[] = [];
  const run = (_step: string, command: Command): Promise<RunResult> => {
    commands.push(command);
    return Promise.resolve({
      stdout: Buffer.from(LISTING),
      outputs: {},
      warnings: [],
      recipe: {} as RunResult['recipe'],
    });
  };
  const objects = () => Promise.resolve(new Map([['1.3.6.1.4.1.3029.1.2', 'BF-CBC']]));
  const ciphers = cipherNames(run, objects);
  const names = await ciphers();
  assert.equal(await ciphers(), names);
  assert.deepEqual(
    commands.map(({ args }) => args),
    [['list', '-cipher-algorithms']],
  );
  assert.equal(names.get('aes128'), 16);
  assert.equal(names.get('aes-128-gcm'), 12);
  assert.equal(names.get('1.3.6.1.4.1.3029.1.2'), names.get('bf-cbc'));
  assert.equal(names.has('sm4-gcm'), false);
  // an IV length Node can't give, from cert3's own list, and none for a cipher neither knows
  assert.equal(names.get('aes-128-cbc-hmac-sha1'), 16);
  assert.equal(names.get('rc5'), 8);
  assert.equal(names.get('rc5-ecb'), 0);
  assert.equal(names.has('cipher-nobody-knows'), true);
  assert.equal(names.get('cipher-nobody-knows'), undefined);
});

test('a listing that fails is asked for again by the next caller', async () => {
  let calls = 0;
  const run = (step: string): Promise<RunResult> =>
    ++calls === 1
      ? Promise.reject(new Error(`${step} failed`))
      : Promise.resolve({ stdout: Buffer.from(LISTING), outputs: {}, warnings: [], recipe: {} as RunResult['recipe'] });
  const ciphers = cipherNames(run, () => Promise.resolve(new Map()));
  await assert.rejects(ciphers(), /failed/);
  assert.equal((await ciphers()).get('aes128'), 16);
  assert.equal(calls, 2);
});
