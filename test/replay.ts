import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Placeholder, Recipe, RecipeContent } from '../src/recipe.ts';

/**
 * Replays a recipe the way a person would: its files in an empty folder, then each step with its stdin and env.
 * `secrets` fills the placeholders in, by the name each one gives. Returns the last stdout and the folder.
 */
export async function replay(
  scratch: string,
  recipe: Recipe,
  secrets: Record<string, string> = {},
): Promise<{ stdout: Buffer; folder: string }> {
  const folder = await mkdtemp(join(scratch, 'replay-'));
  const fill = ({ secret }: Placeholder): string => secrets[secret] ?? assert.fail(`no value given for "${secret}"`);
  const value = (given: string | Placeholder): string => (typeof given === 'string' ? given : fill(given));
  const content = (given: RecipeContent): string | Buffer =>
    typeof given === 'object' && 'base64' in given ? Buffer.from(given.base64, 'base64') : value(given);
  for (const [name, given] of Object.entries(recipe.files)) await writeFile(join(folder, name), content(given));
  let stdout: Buffer = Buffer.alloc(0);
  for (const step of recipe.steps) {
    assert.equal(step.argv[0], 'openssl');
    const env: Record<string, string> = { PATH: process.env.PATH ?? '' };
    for (const [name, given] of Object.entries(step.env)) env[name] = value(given);
    const child = execFile('openssl', step.argv.slice(1).map(value), { cwd: folder, encoding: 'buffer', env });
    child.stdin?.end(step.stdin === undefined ? undefined : content(step.stdin));
    stdout = await new Promise<Buffer>((resolve, reject) => {
      const chunks: Buffer[] = [];
      child.stdout?.on('data', (chunk: Buffer) => chunks.push(chunk));
      child.on('close', (code) => {
        if (code === 0) resolve(Buffer.concat(chunks));
        else reject(new Error(`replay exited with ${code}`));
      });
    });
  }
  return { stdout, folder };
}
