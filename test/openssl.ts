// Runs the openssl binary as the reader runs it, standard input in and standard output back. `conf` is an empty
// config file the test made, for commands a system config could change
import { spawn } from 'node:child_process';

export function opensslRun(
  args: string[],
  input: string | Uint8Array | undefined,
  conf?: string,
): Promise<{ code: number | null; stdout: Buffer; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn('openssl', args, {
      env: { PATH: process.env.PATH ?? '', ...(conf === undefined ? {} : { OPENSSL_CONF: conf }) },
      stdio: ['pipe', 'pipe', 'pipe'],
      // as cert3's run(): no terminal or console, so OpenSSL never waits for a passphrase
      windowsHide: true,
      detached: true,
    });
    const chunks: Buffer[] = [];
    const errors: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => chunks.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => errors.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code, stdout: Buffer.concat(chunks), stderr: Buffer.concat(errors).toString('latin1') });
    });
    child.stdin.on('error', () => undefined);
    child.stdin.end(input);
  });
}
