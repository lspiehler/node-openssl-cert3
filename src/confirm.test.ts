// asn1parse's confirmation: every element the reader walked, as asn1parse reads it, and nothing a value can forge
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { opensslRun } from '../test/openssl.ts';
import { confirm, type Region } from './confirm.ts';
import { Cert3Error, openSSLRefused } from './errors.ts';
import type { Command, RunResult } from './openssl.ts';
import { items, readNode, Unwalkable, type Node } from './tree.ts';

/** openssl asn1parse over standard input, as run() would run it */
async function asn1parse(input: Buffer): Promise<Buffer> {
  const { code, stdout } = await opensslRun(['asn1parse', '-inform', 'DER'], input);
  if (code !== 0) throw new Cert3Error('OPENSSL_FAILED', 'test', `asn1parse exited with ${code ?? 'none'}`);
  return stdout;
}

/** A run that records each command and lets the test change what asn1parse printed */
function runner(change: (stdout: string) => string = (stdout) => stdout) {
  const commands: Command[] = [];
  const run = async (_step: string, command: Command): Promise<RunResult> => {
    commands.push(command);
    assert.deepEqual(command.args, ['asn1parse', '-inform', 'DER']);
    assert.equal(command.files, undefined, 'no file is written');
    const stdout = await asn1parse(Buffer.from(command.stdin?.content ?? ''));
    return { stdout: Buffer.from(change(stdout.toString('latin1')), 'latin1'), outputs: {}, warnings: [] } as never;
  };
  return { run, commands };
}

const node = (hex: string): Node => {
  const read = readNode(Buffer.from(hex, 'hex'), 0);
  assert.ok(read);
  return read;
};

const region = (root: Node, group = 0): Region => ({
  source: root.source,
  start: root.offset,
  end: root.offset + root.bytes.length,
  roots: [root],
  group,
});

/** Walks every constructed element the reader would */
function walkAll(root: Node): Node {
  for (const child of root.children) if (child.constructed) walkAll(child);
  return root;
}

/** Takes away the last line asn1parse printed that holds `text` */
const dropLast = (text: string) => (out: string) => {
  const lines = out.split('\n');
  const last = lines.findLastIndex((line) => line.includes(text));
  return lines.filter((_, i) => i !== last).join('\n');
};

async function confirmed(root: Node, change?: (stdout: string) => string): Promise<boolean> {
  const { run } = runner(change);
  return (await confirm(run, 'test', [region(root)], undefined, undefined)).get(0) === true;
}

describe('confirm', () => {
  test('every walked element, with its tag, depth, lengths and form', async () => {
    const root = walkAll(node('3011020101' + '0c0141' + '3080' + '0500' + '0000' + 'a003020102'));
    assert.equal(await confirmed(root), true);
    // a line taken away, a line added, another tag, another depth
    assert.equal(await confirmed(root, (out) => out.replace(/^.*INTEGER.*\r?\n/m, '')), false);
    assert.equal(await confirmed(root, (out) => `${out}${out.split('\n')[1] ?? ''}\n`), false);
    assert.equal(await confirmed(root, (out) => out.replace('INTEGER  ', 'ENUMERATED')), false);
    // another offset, all else the same
    assert.equal(await confirmed(root, (out) => out.replace('    2:d=1', '    3:d=1')), false);
    assert.equal(
      await confirmed(root, (out) => out.replace('d=1  hl=2 l=   1 prim: INTEGER', 'd=2  hl=2 l=   1 prim: INTEGER')),
      false,
    );
  });

  test("a string's value never passes for a line: asn1parse's own lengths split its output", async () => {
    const fake = '\n    5:d=1  hl=2 l=   1 prim: INTEGER           :01';
    const text = Buffer.from(fake, 'latin1').toString('hex');
    const root = walkAll(
      node(
        `30${(2 + text.length / 2 + 3).toString(16).padStart(2, '0')}0c${(text.length / 2).toString(16)}${text}020101`,
      ),
    );
    assert.equal(await confirmed(root), true);
    // the real INTEGER line taken away: the same text inside the string doesn't stand in for it
    assert.equal(await confirmed(root, dropLast('prim: INTEGER')), false);
  });

  test('a hex dump is skipped by its length, not to the end of its line', async () => {
    const root = walkAll(node('3006' + '0404ff00ff00'));
    assert.equal(await confirmed(root), true);
    assert.equal(await confirmed(root, (out) => out.replace('[HEX DUMP]:FF00FF00', '[HEX DUMP]:FF00FF')), false);
    assert.equal(await confirmed(root, (out) => out.replace('[HEX DUMP]:FF00FF00', '[HEX DUMP]:FF00FF000')), false);
  });

  test("an OBJECT IDENTIFIER asn1parse can't write as text: its hex dump, by its length", async () => {
    const content = '2a' + '81'.repeat(2000) + '01';
    const root = walkAll(
      node(
        `3082${(content.length / 2 + 4 + 2).toString(16).padStart(4, '0')}0682${(content.length / 2).toString(16).padStart(4, '0')}${content}0500`,
      ),
    );
    assert.equal(await confirmed(root), true);
    // a dump a byte short, and one whose last line says another offset
    assert.equal(await confirmed(root, (out) => out.replace(/(\n07d0 - 81) 01/, '$1   ')), false);
    assert.equal(await confirmed(root, (out) => out.replace(/\n07d0 - /, '\n07e0 - ')), false);
  });

  test('elements of universal tag 0 other than end-of-contents, walked or kept opaque', async () => {
    assert.equal(await confirmed(walkAll(node('300a' + '000161' + '2003040161' + '0500'))), true);
    const opaque = node('300a' + '000161' + '2003040161' + '0500');
    assert.equal(opaque.children.length, 3);
    assert.equal(await confirmed(opaque), true);
  });

  test('a value the reader keeps opaque is an OCTET STRING to asn1parse, whatever it holds', async () => {
    // the inner SEQUENCE's content isn't elements: OpenSSL keeps such a value opaque, and so does the reader
    const root = node('3007' + '06012a' + '3002ff00');
    const [, value] = root.children;
    assert.ok(value);
    assert.throws(() => value.children, Unwalkable);
    assert.equal(await confirmed(root), true);
    // 300 bytes of opaque value: a long-form filler of the same size
    const big = node(`3082012f06012a30820128${'00'.repeat(296)}`);
    assert.equal(big.children.length, 2);
    assert.equal(await confirmed(big), true);
  });

  test('a list sent primitive is confirmed apart, element for element', async () => {
    const root = node('3008' + '1106020101020102');
    const [list] = root.children;
    assert.ok(list);
    assert.equal(items(list).length, 2);
    assert.equal(await confirmed(root), true);
    assert.equal(await confirmed(root, dropLast('prim: INTEGER')), false);
  });

  test('at most three asn1parse runs, however many extensions fail', async () => {
    const main = walkAll(node('3003020101'));
    const regions: Region[] = [region(main)];
    for (let i = 1; i <= 200; i++) regions.push(region(walkAll(node(i === 100 ? '3003010100' : '3003020102')), i));
    const { run: real } = runner();
    let calls = 0;
    // asn1parse "fails" whenever extension 100 is in its input
    const run = async (step: string, command: Command): Promise<RunResult> => {
      calls++;
      if (Buffer.from(command.stdin?.content ?? '').includes(Buffer.from('3003010100', 'hex'))) {
        throw openSSLRefused(step, 'refused', {});
      }
      return real(step, command);
    };
    const result = await confirm(run, 'test', regions, 'CSR', undefined);
    assert.ok(calls <= 3, `${calls} runs`);
    assert.equal(result.get(0), true);
    assert.equal(result.get(1), false);
  });

  test('the input goes to standard input, marked secret when it is one', async () => {
    const { run, commands } = runner();
    await confirm(run, 'test', [region(walkAll(node('3003020101')))], 'CSR', undefined);
    assert.equal(commands.length, 1);
    assert.equal(commands[0]?.stdin?.secret, 'CSR');
  });
});
