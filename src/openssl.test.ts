import assert from 'node:assert/strict';
import { access, chmod, constants, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { replay } from '../test/replay.ts';
import { Cert3Error } from './errors.ts';
import { compareVersions, createOpenSSL, isException, parseVersion, type OpenSSL } from './openssl.ts';

const windows = process.platform === 'win32';

let scratch: string;
let openssl: OpenSSL;

before(async () => {
  scratch = await mkdtemp(join(tmpdir(), 'cert3-test-'));
  openssl = await createOpenSSL({ tmpdir: await folder('work') });
});
after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

async function folder(name: string): Promise<string> {
  const path = join(scratch, name);
  await mkdir(path, { recursive: true });
  return path;
}

/** A stand-in openssl that answers `version` like OpenSSL 3.5.5 and runs `script` for anything else */
async function fakeBin(script: string): Promise<string> {
  const dir = await mkdtemp(join(scratch, 'bin-'));
  const bin = join(dir, 'openssl');
  await writeFile(
    bin,
    `#!/bin/sh\nif [ "$1" = version ]; then echo "OpenSSL 3.5.5 27 Jan 2026"; exit 0; fi\n${script}\n`,
  );
  await chmod(bin, 0o755);
  return bin;
}

async function rejectsWith(promise: Promise<unknown>, code: string): Promise<Cert3Error> {
  const error = await promise.then(
    () => assert.fail(`expected ${code}`),
    (caught: unknown) => caught,
  );
  assert.ok(error instanceof Cert3Error, `expected a Cert3Error, got ${String(error)}`);
  assert.equal(error.code, code, error.message);
  return error;
}

describe('versions', () => {
  test('reads the version OpenSSL reports', () => {
    assert.equal(parseVersion('OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)'), '3.5.5');
    assert.equal(parseVersion('OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)'), '3.0.13');
    assert.equal(parseVersion('LibreSSL 3.3.6'), undefined);
    assert.equal(parseVersion('OpenSSL 3.5.0-dev  (Library: OpenSSL 3.5.0-dev )'), undefined);
    assert.equal(parseVersion('OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.0.13 30 Jan 2024)'), '3.0.13');
  });

  test('compares versions part by part', () => {
    assert.equal(compareVersions('3.5.0', '3.5.0'), 0);
    assert.equal(compareVersions('3.10.0', '3.5.0'), 1);
    assert.equal(compareVersions('3.4.9', '3.5.0'), -1);
    assert.equal(compareVersions('10.0.0', '3.5.0'), 1);
  });

  test('the OpenSSL under test is 3.5 or later', () => {
    assert.ok(compareVersions(openssl.version, '3.5.0') >= 0, openssl.version);
  });

  test('refuses an OpenSSL older than 3.5', { skip: windows && 'needs a shell script as bin' }, async () => {
    const bin = join(await folder('old'), 'openssl');
    await writeFile(bin, '#!/bin/sh\necho "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)"\n');
    await chmod(bin, 0o755);
    const error = await rejectsWith(createOpenSSL({ bin }), 'OPENSSL_TOO_OLD');
    assert.equal(error.step, 'check OpenSSL version');
    assert.match(error.message, /3\.0\.13/);
    assert.match(error.message, /needs OpenSSL 3\.5\.0 or later/);
  });

  test('says when the binary is missing', async () => {
    const error = await rejectsWith(createOpenSSL({ bin: join(scratch, 'no-such-openssl') }), 'OPENSSL_NOT_FOUND');
    assert.match(error.message, /Install OpenSSL 3\.5 or later/);
  });
});

describe('crashes', () => {
  test('a Windows exit code from 0xC0000000 (NTSTATUS errors) is a crash, a smaller one OpenSSL refusing', () => {
    for (const code of [0xc0000005, 0xc0000409, 0xc0000000, 0xffffffff]) assert.equal(isException(code, 'win32'), true);
    for (const code of [1, 2, 0xbfffffff, null]) assert.equal(isException(code, 'win32'), false);
    // elsewhere an exit code is at most 255, and a crash is a signal
    assert.equal(isException(0xc0000005, 'linux'), false);
  });
});

describe('run', () => {
  test('writes input files, reads outputs back and leaves no working folder', async () => {
    const work = await folder('clean');
    const own = await createOpenSSL({ tmpdir: work });
    const key = await own.run('make key', {
      args: ['genpkey', '-algorithm', 'ED25519', '-out', 'key.pem'],
      outputs: ['key.pem'],
    });
    const pem = key.outputs['key.pem']!;
    assert.match(pem.toString(), /BEGIN PRIVATE KEY/);
    const pub = await own.run('read public key', {
      args: ['pkey', '-in', 'key.pem', '-pubout'],
      files: { 'key.pem': { content: pem, secret: 'private key' } },
    });
    assert.match(pub.stdout.toString(), /BEGIN PUBLIC KEY/);
    assert.deepEqual(await readdir(work), []);
  });

  test('keeps secrets out of the recipe', async () => {
    const result = await openssl.run('hash a secret', {
      args: ['dgst', '-sha256'],
      stdin: { content: 'hunter2', secret: 'challenge password' },
    });
    assert.deepEqual(result.recipe.steps[0]!.stdin, { secret: 'challenge password' });
    assert.ok(!JSON.stringify(result.recipe).includes('hunter2'));
  });

  test('records binary files in base64 and text files as text', async () => {
    const result = await openssl.run('read DER', {
      args: ['asn1parse', '-inform', 'DER', '-in', 'null.der'],
      files: { 'null.der': { content: Buffer.from('0500', 'hex') }, 'note.txt': { content: 'plain' } },
    });
    assert.deepEqual(result.recipe.files['null.der'], { base64: 'BQA=' });
    assert.equal(result.recipe.files['note.txt'], 'plain');
  });

  test('a recipe replays to the same output', async () => {
    const result = await openssl.run('print a fixed structure', {
      args: ['asn1parse', '-genstr', 'UTF8:héllo', '-noout', '-out', 'out.der'],
      outputs: ['out.der'],
    });
    assert.deepEqual((await replay(scratch, result.recipe)).stdout, result.stdout);
    const again = await openssl.run('print it from the file', {
      args: ['asn1parse', '-inform', 'DER', '-in', 'out.der'],
      files: { 'out.der': { content: result.outputs['out.der']! } },
    });
    assert.deepEqual((await replay(scratch, again.recipe)).stdout, again.stdout);
  });

  test('returns warnings OpenSSL prints when it succeeds', async () => {
    const result = await openssl.run('self-sign with an unknown attribute', {
      args: [
        'req',
        '-x509',
        '-newkey',
        'ED25519',
        '-noenc',
        '-keyout',
        'key.pem',
        '-subj',
        '/1.2.3.4.5=skipped/CN=kept',
        '-days',
        '1',
      ],
    });
    assert.ok(
      result.warnings.some((line) => line.includes('Skipping unknown subject name attribute')),
      result.warnings.join('\n'),
    );
  });

  test('a failing command reports the step, stderr and recipe', async () => {
    const error = await rejectsWith(
      openssl.run('read certificate', { args: ['x509', '-in', 'missing.pem', '-noout'] }),
      'OPENSSL_FAILED',
    );
    assert.equal(error.step, 'read certificate');
    assert.match(error.message, /^read certificate: OpenSSL exited with code 1$/);
    assert.match(error.stderr ?? '', /missing\.pem/);
    assert.deepEqual(error.recipe?.steps[0]?.argv, ['openssl', 'x509', '-in', 'missing.pem', '-noout']);
  });

  test('refuses file names that leave the working folder', async () => {
    for (const name of ['../key.pem', 'a/b.pem', '', '.', '..', '.hidden', 'key.pem.', 'CON', 'nul.txt', 'com1.pem']) {
      await rejectsWith(
        openssl.run('write file', { args: ['version'], files: { [name]: { content: 'x' } } }),
        'INVALID_OPTION',
      );
    }
    for (const name of ['/etc/passwd', '.', '..']) {
      await rejectsWith(openssl.run('read file', { args: ['version'], outputs: [name] }), 'INVALID_OPTION');
    }
    await rejectsWith(
      openssl.run('write files', {
        args: ['version'],
        files: { 'A.pem': { content: 'x' }, 'a.pem': { content: 'y' } },
      }),
      'INVALID_OPTION',
    );
    await rejectsWith(
      openssl.run('write files', { args: ['version'], files: { 'default.cnf': { content: 'x' } } }),
      'INVALID_OPTION',
    );
    await rejectsWith(openssl.run('nul', { args: ['version', 'a\0b'] }), 'INVALID_OPTION');
  });

  test('says when an expected output is missing', async () => {
    const error = await rejectsWith(
      openssl.run('version', { args: ['version'], outputs: ['out.pem'] }),
      'OPENSSL_FAILED',
    );
    assert.match(error.message, /didn't write out\.pem/);
  });

  test('names the signal when OpenSSL crashes', { skip: windows && 'needs a shell script as bin' }, async () => {
    const crashing = await createOpenSSL({ bin: await fakeBin('kill -SEGV $$'), tmpdir: await folder('crash') });
    const error = await rejectsWith(crashing.run('crash', { args: ['anything'] }), 'OPENSSL_FAILED');
    assert.equal(error.message, 'crash: OpenSSL was stopped by SIGSEGV (it crashed); the recipe replays it');
  });

  test('stops a command that runs past the timeout', { skip: windows && 'needs a shell script as bin' }, async () => {
    const slow = await createOpenSSL({ bin: await fakeBin('sleep 5'), timeout: 300, tmpdir: await folder('slow') });
    const started = Date.now();
    const error = await rejectsWith(slow.run('wait', { args: ['anything'] }), 'TIMEOUT');
    assert.ok(Date.now() - started < 4000);
    assert.match(error.message, /within 300 ms/);
    assert.deepEqual(await readdir(join(scratch, 'slow')), []);
  });

  test('stops a command when the caller aborts, at any point', async () => {
    const controller = new AbortController();
    setTimeout(() => {
      controller.abort();
    }, 100);
    await rejectsWith(
      openssl.run('benchmark', { args: ['speed', '-seconds', '5', 'sha256'], signal: controller.signal }),
      'ABORTED',
    );
    await rejectsWith(openssl.run('version', { args: ['version'], signal: AbortSignal.abort() }), 'ABORTED');
    // aborted while the working folder is being prepared, before OpenSSL starts
    const early = new AbortController();
    const running = openssl.run('benchmark', { args: ['speed', '-seconds', '5', 'sha256'], signal: early.signal });
    queueMicrotask(() => {
      early.abort();
    });
    const started = Date.now();
    await rejectsWith(running, 'ABORTED');
    assert.ok(Date.now() - started < 4000);
  });

  test("refuses a signal that isn't an AbortSignal before anything runs", async () => {
    const signal = 'x' as unknown as AbortSignal;
    const { privateKey } = await openssl.key.generate({ algorithm: 'ED25519' });
    for (const call of [
      openssl.run('version', { args: ['version'], signal }),
      openssl.key.generate({ algorithm: 'ED25519', signal }),
      openssl.key.publicKey({ key: { pem: privateKey }, signal }),
      openssl.csr.create({ key: { pem: privateKey }, subject: [[{ type: 'commonName', value: 'x' }]], signal }),
    ]) {
      const error = await rejectsWith(call, 'INVALID_OPTION');
      assert.match(error.message, /signal must be an AbortSignal/);
    }
  });

  test('a queued command can be aborted, and failures free their slot', async () => {
    const work = await folder('queue');
    const one = await createOpenSSL({ maxConcurrent: 1, tmpdir: work });
    const first = one.run('benchmark', { args: ['speed', '-seconds', '1', '-bytes', '16', 'sha256'] });
    const controller = new AbortController();
    const queued = one.run('version', { args: ['version'], signal: controller.signal });
    controller.abort();
    const error = await rejectsWith(queued, 'ABORTED');
    assert.ok(error.recipe !== undefined);
    await first;
    await rejectsWith(one.run('fail', { args: ['x509', '-in', 'missing.pem'] }), 'OPENSSL_FAILED');
    await one.run('after a failure', { args: ['version'] });
  });

  test('a working folder that cannot be made is a Cert3Error and frees the slot', async () => {
    const work = await folder('vanishing');
    const one = await createOpenSSL({ maxConcurrent: 1, tmpdir: work });
    await rm(work, { recursive: true });
    const error = await rejectsWith(one.run('version', { args: ['version'] }), 'WORKING_FOLDER_FAILED');
    assert.match(error.message, /pass another tmpdir/);
    await mkdir(work);
    await one.run('version again', { args: ['version'] });
  });

  test('rejects bad options', async () => {
    for (const timeout of [Number.NaN, Infinity, 0, -1, 1.5]) {
      await rejectsWith(createOpenSSL({ timeout }), 'INVALID_OPTION');
    }
    for (const maxConcurrent of [Number.NaN, 0, 2.5]) {
      await rejectsWith(createOpenSSL({ maxConcurrent }), 'INVALID_OPTION');
    }
  });

  test(
    'makes working folders in /dev/shm on Linux when no tmpdir is given',
    { skip: process.platform !== 'linux' && 'Linux only' },
    async (t) => {
      try {
        await access('/dev/shm', constants.W_OK | constants.X_OK);
      } catch {
        t.skip('/dev/shm is not writable here');
        return;
      }
      const own = await createOpenSSL({ bin: await fakeBin('pwd') });
      const result = await own.run('where', { args: ['x'] });
      assert.match(result.stdout.toString().trim(), /^\/dev\/shm\/cert3-/);
    },
  );

  test(
    'runs with a private folder, private files and only the recipe environment',
    { skip: windows && 'POSIX modes' },
    async () => {
      const bin = await fakeBin('stat -c %a . key.pem; echo "conf=$OPENSSL_CONF home=$HOME"');
      const fake = await createOpenSSL({ bin, tmpdir: await folder('modes') });
      process.env.OPENSSL_CONF = '/nonexistent/openssl.cnf';
      try {
        const result = await fake.run('look', { args: ['x'], files: { 'key.pem': { content: 'k', secret: 'key' } } });
        assert.deepEqual(result.stdout.toString().trim().split('\n'), ['700', '600', 'conf=default.cnf home=']);
        assert.deepEqual(result.recipe.steps[0]!.env, { OPENSSL_CONF: 'default.cnf' });
        assert.equal(result.recipe.files['default.cnf'], '');
      } finally {
        delete process.env.OPENSSL_CONF;
      }
    },
  );

  test('secret arguments and variables are placeholders in the recipe', async () => {
    const key = await openssl.run('make encrypted key', {
      args: ['genpkey', '-algorithm', 'ED25519', '-aes256', '-pass', 'env:PW', '-out', 'key.pem'],
      env: { PW: { value: 'correct horse', secret: 'key passphrase' } },
      outputs: ['key.pem'],
    });
    assert.deepEqual(key.recipe.steps[0]!.env.PW, { secret: 'key passphrase' });
    const pub = await openssl.run('read encrypted key', {
      args: ['pkey', '-in', 'key.pem', '-passin', { value: 'pass:correct horse', secret: 'key passphrase' }, '-pubout'],
      files: { 'key.pem': { content: key.outputs['key.pem']!, secret: 'private key' } },
    });
    assert.match(pub.stdout.toString(), /BEGIN PUBLIC KEY/);
    assert.deepEqual(pub.recipe.steps[0]!.argv[5], { secret: 'key passphrase' });
    assert.ok(!JSON.stringify([key.recipe, pub.recipe]).includes('correct horse'));
  });

  test('stderr never repeats a secret', async () => {
    const error = await rejectsWith(
      openssl.run('build structure', {
        args: ['asn1parse', '-genconf', 'value.cnf'],
        files: { 'value.cnf': { content: 'asn1 = INTEGER:hunter2secret\n', secret: 'test secret' } },
      }),
      'OPENSSL_FAILED',
    );
    assert.ok(!(error.stderr ?? '').includes('hunter2secret'), error.stderr);
    assert.match(error.stderr ?? '', /\[test secret\]/);
  });

  test('stderr never repeats a plain value of 4 characters in a secret config file', async () => {
    const content = 'asn1 = SEQUENCE:fields\n[fields]\nfield = INT:wxyz\n';
    const error = await rejectsWith(
      openssl.run('build structure', {
        args: ['asn1parse', '-genconf', 'value.cnf'],
        files: { 'value.cnf': { content, secret: 'test secret' } },
      }),
      'OPENSSL_FAILED',
    );
    assert.ok(!(error.stderr ?? '').includes('wxyz'), error.stderr);
    assert.match(error.stderr ?? '', /string=\[test secret\]/);
  });

  test('stderr never repeats a secret a config file takes from the environment, in any form', async () => {
    const content = 'asn1 = SEQUENCE:fields\n[fields]\nfield = INT:$ENV::FIELD\n';
    for (const value of ['wxyz', '"wxyz"', 'wx\\yz', 'wxyz # note', 'wx:yz', 'p:s,w=d']) {
      const error = await rejectsWith(
        openssl.run('build structure', {
          args: ['asn1parse', '-genconf', 'value.cnf'],
          env: { FIELD: { value, secret: 'test secret' } },
          files: { 'value.cnf': { content } },
        }),
        'OPENSSL_FAILED',
      );
      assert.match(error.stderr ?? '', /string=\[test secret\]\s/, value);
    }
  });

  test('runs at most maxConcurrent commands at once', async () => {
    const one = await createOpenSSL({ maxConcurrent: 1, tmpdir: await folder('one') });
    const started = Date.now();
    await Promise.all([
      one.run('a', { args: ['speed', '-seconds', '1', '-bytes', '16', 'sha256'] }),
      one.run('b', { args: ['speed', '-seconds', '1', '-bytes', '16', 'sha256'] }),
    ]);
    assert.ok(Date.now() - started >= 1900, 'the second waited for the first');
  });

  test('a long stdin that OpenSSL stops reading is not an error', async () => {
    const pem = (await readFile(join(import.meta.dirname, '..', 'test', 'fixtures', 'ed25519.pem'))).toString();
    const result = await openssl.run('read key', {
      args: ['pkey', '-pubout'],
      stdin: { content: pem + 'x'.repeat(150000), secret: 'private key' },
    });
    assert.match(result.stdout.toString(), /BEGIN PUBLIC KEY/);
  });
});
