import { spawn, type ChildProcess } from 'node:child_process';
import { access, constants, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { availableParallelism, tmpdir as systemTmpdir } from 'node:os';
import { join } from 'node:path';
import { certificates, type Certificates } from './certificate.ts';
import { checkSignal } from 'node-pki-schema/internal';
import { crls, type Crls } from './crl.ts';
import { csrs, type Csrs } from './csr.ts';
import { Cert3Error, openSSLRefused, withCert3Errors } from './errors.ts';
import { keys, type Keys } from './key.ts';
import { cipherNames } from './ciphers.ts';
import { objectNames } from './strings.ts';
import {
  plainValue,
  recipeContent,
  recipeValue,
  type Input,
  type Placeholder,
  type Recipe,
  type RecipeStep,
  type SecretValue,
} from './recipe.ts';

/** The oldest OpenSSL this package runs on (3.5 LTS, for exact dates and post-quantum algorithms) */
export const MINIMUM_OPENSSL = '3.5.0';

/** The empty config every command gets unless it sets OPENSSL_CONF itself, so no system config changes output */
export const DEFAULT_CONFIG = 'default.cnf';

const MAX_TIMEOUT = 2 ** 31 - 1;

const MEMORY_FOLDER = '/dev/shm';

export interface OpenSSLOptions {
  /** the openssl binary; default 'openssl' from PATH */
  bin?: string;
  /** milliseconds one command may run before it is stopped; default 30000 */
  timeout?: number;
  /** where working folders are made; default /dev/shm (memory) on Linux when it is there, else the system's temporary folder */
  tmpdir?: string;
  /** how many commands may run at once; default the number of CPUs */
  maxConcurrent?: number;
}

/** One openssl command, run in a fresh working folder that holds only the files given here */
export interface Command {
  /** the arguments after 'openssl'; file names are relative to the working folder */
  args: (string | SecretValue)[];
  /** files to write before the command runs, by name (no folders) */
  files?: Record<string, Input>;
  stdin?: Input;
  /** files the command writes, read back after it succeeds */
  outputs?: string[];
  /** environment variables besides PATH; the caller's other variables are not passed on */
  env?: Record<string, string | SecretValue>;
  signal?: AbortSignal;
}

export interface RunResult {
  stdout: Buffer;
  /** the files named in Command.outputs */
  outputs: Record<string, Buffer>;
  /** lines OpenSSL wrote to stderr although it succeeded (OpenSSL skips some input with only a warning) */
  warnings: string[];
  recipe: Recipe;
}

export interface OpenSSL {
  /** the version the binary reported, for example '3.5.5' */
  readonly version: string;
  /** runs one command; rejects with a Cert3Error that names the step */
  run(step: string, command: Command): Promise<RunResult>;
  readonly key: Keys;
  readonly csr: Csrs;
  readonly certificate: Certificates;
  readonly crl: Crls;
}

// plain names only: no folders, no '.' or '..', no trailing dot, none of the names Windows reserves
const NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]*$/;
const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;

/** Finds the binary, checks it is OpenSSL 3.5 or later, and returns an instance with its own settings */
export async function createOpenSSL(options: OpenSSLOptions = {}): Promise<OpenSSL> {
  const step = 'check OpenSSL version';
  const timeout = options.timeout ?? 30000;
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > MAX_TIMEOUT) {
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      `timeout must be a whole number of milliseconds from 1 to ${MAX_TIMEOUT}`,
    );
  }
  const maxConcurrent = options.maxConcurrent ?? availableParallelism();
  if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1) {
    throw new Cert3Error('INVALID_OPTION', step, 'maxConcurrent must be a whole number of 1 or more');
  }
  const settings: Settings = {
    bin: options.bin ?? 'openssl',
    timeout,
    tmpdir: options.tmpdir ?? (await defaultTmpdir()),
    // /dev/shm can be full or emptied (systemd's RemoveIPC); the system's folder is the fallback, not a chosen tmpdir
    fallbackTmpdir: options.tmpdir === undefined ? systemTmpdir() : undefined,
    slots: new Slots(maxConcurrent),
    version: undefined,
  };
  const probe = await execute(settings, step, { args: ['version'] });
  const reported = probe.stdout.toString('utf8').trim();
  const version = parseVersion(reported);
  if (version === undefined || compareVersions(version, MINIMUM_OPENSSL) < 0) {
    throw new Cert3Error(
      'OPENSSL_TOO_OLD',
      step,
      `${settings.bin} reports "${reported || 'no version'}"; node-openssl-cert3 needs OpenSSL ${MINIMUM_OPENSSL} or later. Install OpenSSL 3.5 or later, or pass its path as bin.`,
    );
  }
  settings.version = version;
  const run = withCert3Errors((runStep: string, command: Command) => execute(settings, runStep, command));
  const objects = objectNames(run);
  const ciphers = cipherNames(run, objects);
  return {
    version,
    run,
    key: keys(run),
    csr: csrs(run, objects, ciphers),
    certificate: certificates(run, objects),
    crl: crls(run, objects),
  };
}

/** /dev/shm on Linux when it is a folder this process can write, so working files stay in memory; else the system's */
async function defaultTmpdir(): Promise<string> {
  if (process.platform === 'linux') {
    try {
      await access(MEMORY_FOLDER, constants.W_OK | constants.X_OK);
      if ((await stat(MEMORY_FOLDER)).isDirectory()) return MEMORY_FOLDER;
    } catch {
      // not there or not writable: the system's temporary folder instead
    }
  }
  return systemTmpdir();
}

/**
 * '3.5.5' from 'OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)'. The older of the program and the
 * library version counts. Undefined for pre-releases ('3.5.0-dev'), LibreSSL and anything else.
 */
export function parseVersion(text: string): string | undefined {
  const match = /^OpenSSL (\d+\.\d+\.\d+)(\S*)/.exec(text.trim());
  if (match?.[1] === undefined || match[2] !== '') return undefined;
  const library = /\(Library: OpenSSL (\d+\.\d+\.\d+)(\S*)/.exec(text);
  if (library?.[1] === undefined) return match[1];
  if (library[2] !== '') return undefined;
  return compareVersions(library[1], match[1]) < 0 ? library[1] : match[1];
}

export function compareVersions(a: string, b: string): number {
  const left = a.split('.').map(Number);
  const right = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const difference = (left[i] ?? 0) - (right[i] ?? 0);
    if (difference !== 0) return Math.sign(difference);
  }
  return 0;
}

interface Settings {
  bin: string;
  timeout: number;
  tmpdir: string;
  fallbackTmpdir: string | undefined;
  slots: Slots;
  version: string | undefined;
}

function checkCommand(step: string, command: Command): void {
  for (const name of [...Object.keys(command.files ?? {}), ...(command.outputs ?? [])]) {
    if (!NAME.test(name) || name.endsWith('.') || WINDOWS_RESERVED.test(name)) {
      throw new Cert3Error(
        'INVALID_OPTION',
        step,
        `the file name "${name}" isn't allowed: use letters, digits, '.', '_' and '-', not starting or ending with '.'`,
      );
    }
  }
  const seen = new Set<string>();
  for (const name of Object.keys(command.files ?? {})) {
    const key = name.toLowerCase();
    if (seen.has(key) || (key === DEFAULT_CONFIG && command.env?.OPENSSL_CONF === undefined)) {
      throw new Cert3Error(
        'INVALID_OPTION',
        step,
        `the file name "${name}" is used twice (names ignore case, and ${DEFAULT_CONFIG} is the default config)`,
      );
    }
    seen.add(key);
  }
  const values = [...command.args, ...Object.entries(command.env ?? {}).flat()];
  if (values.some((value) => plainValue(value).includes('\0'))) {
    throw new Cert3Error('INVALID_OPTION', step, 'an argument or environment variable contains a NUL character');
  }
}

function makeRecipe(settings: Settings, command: Command, env: Record<string, string | SecretValue>): Recipe {
  const files: Recipe['files'] = {};
  if (command.env?.OPENSSL_CONF === undefined) files[DEFAULT_CONFIG] = '';
  for (const [name, input] of Object.entries(command.files ?? {})) files[name] = recipeContent(input);
  const recipeEnv: Record<string, string | Placeholder> = {};
  for (const [name, value] of Object.entries(env)) recipeEnv[name] = recipeValue(value);
  const step: RecipeStep = { argv: ['openssl', ...command.args.map(recipeValue)], env: recipeEnv };
  if (command.stdin !== undefined) step.stdin = recipeContent(command.stdin);
  const recipe: Recipe = { requires: { openssl: MINIMUM_OPENSSL }, files, steps: [step] };
  if (settings.version !== undefined) recipe.ranWith = settings.version;
  return recipe;
}

async function execute(settings: Settings, step: string, command: Command): Promise<RunResult> {
  checkCommand(step, command);
  checkSignal(step, command.signal);
  const env: Record<string, string | SecretValue> = { OPENSSL_CONF: DEFAULT_CONFIG, ...command.env };
  const recipe = makeRecipe(settings, command, env);
  const scrub = scrubber(command);
  const aborted = () =>
    new Cert3Error('ABORTED', step, 'stopped by the caller', { recipe, cause: command.signal?.reason });
  if (isAborted(command.signal)) throw aborted();
  const release = await settings.slots.take(command.signal, aborted);
  let folder: string | undefined;
  try {
    // the signal may have been aborted while the command waited for a slot
    if (isAborted(command.signal)) throw aborted();
    const places = [settings.tmpdir, ...(settings.fallbackTmpdir === undefined ? [] : [settings.fallbackTmpdir])];
    for (const [index, place] of places.entries()) {
      try {
        // a folder only this user can read (0700 on Linux and macOS); a private key is written only encrypted
        folder = await mkdtemp(join(place, 'cert3-'));
        if (command.env?.OPENSSL_CONF === undefined) {
          await writeFile(join(folder, DEFAULT_CONFIG), '', { mode: 0o600 });
        }
        for (const [name, input] of Object.entries(command.files ?? {})) {
          await writeFile(join(folder, name), input.content, { mode: 0o600 });
        }
        break;
      } catch (cause) {
        if (folder !== undefined) await rm(folder, { recursive: true, force: true }).catch(() => undefined);
        folder = undefined;
        if (index < places.length - 1) continue;
        throw new Cert3Error(
          'WORKING_FOLDER_FAILED',
          step,
          `couldn't prepare a working folder in ${places.join(' or ')}: ${(cause as Error).message}. Check that the folder exists, is writable and has space, or pass another tmpdir.`,
          { recipe, cause },
        );
      }
    }
    if (folder === undefined) throw new Error('no working folder was prepared');
    const { stdout, stderr } = await spawnOpenSSL(settings, step, command, env, folder, recipe, scrub);
    const outputs: Record<string, Buffer> = {};
    for (const name of command.outputs ?? []) {
      try {
        outputs[name] = await readFile(join(folder, name));
      } catch (cause) {
        throw new Cert3Error('OPENSSL_FAILED', step, `OpenSSL succeeded but didn't write ${name}`, {
          stderr,
          recipe,
          cause,
        });
      }
    }
    const warnings = stderr
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== '');
    return { stdout, outputs, warnings, recipe };
  } finally {
    release();
    // Windows may hold a killed process's files for a moment; a folder that can't be removed never hides the result
    if (folder !== undefined) {
      await rm(folder, { recursive: true, force: true, maxRetries: 5 }).catch(() => undefined);
    }
  }
}

/**
 * Whether an exit code is a Windows exception (an NTSTATUS error, 0xC0000000 and up, such as 0xC0000005 for an access
 * violation): the process crashed, where elsewhere a signal stops it
 */
export const isException = (code: number | null, platform = process.platform): boolean =>
  platform === 'win32' && code !== null && code >= 0xc0000000;

function isAborted(signal: AbortSignal | undefined): boolean {
  return signal?.aborted === true;
}

/**
 * OpenSSL echoes some input in its messages (a config line after 'HERE-->', a bad value), so stderr is cleaned of
 * every secret's content, each line of it and each plain value in a line, before callers see it. A value a config file
 * holds in quotes, with escapes or before a comment is printed as OpenSSL read it, which isn't found here: such secrets
 * go in an environment variable the file names.
 */
function scrubber(command: Command): (text: string) => string {
  const secrets: { text: string; name: string }[] = [];
  const add = (text: string, name: string) => {
    const lines = text.split(/\r?\n/);
    // and each value inside a config line ('name = TYPE:value'): OpenSSL quotes values alone
    const values = lines.flatMap((line) => line.split(/[=:,]/));
    for (const piece of [text, ...lines, ...values].map((part) => part.trim())) {
      if (piece.length >= 4) secrets.push({ text: piece, name });
    }
  };
  for (const input of [...Object.values(command.files ?? {}), command.stdin]) {
    if (input?.secret !== undefined) add(input.content.toString(), input.secret);
  }
  for (const value of [...command.args, ...Object.values(command.env ?? {})]) {
    if (typeof value !== 'string') add(value.value, value.secret);
  }
  secrets.sort((a, b) => b.text.length - a.text.length);
  return (text) => secrets.reduce((clean, secret) => clean.split(secret.text).join(`[${secret.name}]`), text);
}

function spawnOpenSSL(
  settings: Settings,
  step: string,
  command: Command,
  env: Record<string, string | SecretValue>,
  folder: string,
  recipe: Recipe,
  scrub: (text: string) => string,
): Promise<{ stdout: Buffer; stderr: string }> {
  return new Promise((resolve, reject) => {
    const childEnv: Record<string, string> = {};
    // only what finding the binary needs comes from the caller's environment; the rest is in the recipe
    for (const name of ['PATH', 'Path', 'SystemRoot']) {
      const value = process.env[name];
      if (value !== undefined) childEnv[name] = value;
    }
    for (const [name, value] of Object.entries(env)) childEnv[name] = plainValue(value);
    let child: ChildProcess;
    try {
      child = spawn(settings.bin, command.args.map(plainValue), {
        cwd: folder,
        env: childEnv,
        // standard input is the input or nothing, so a prompt OpenSSL falls back to it for reads its end at once
        stdio: [command.stdin === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
        // no controlling terminal, and on Windows no console (DETACHED_PROCESS: windowsHide alone gives it a hidden
        // one, where OpenSSL waits for a passphrase until the timeout): OpenSSL can't stop to ask for one
        windowsHide: true,
        detached: true,
      });
    } catch (cause) {
      reject(
        new Cert3Error('OPENSSL_FAILED', step, `couldn't start ${settings.bin}: ${(cause as Error).message}`, {
          recipe,
          cause,
        }),
      );
      return;
    }
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    const stderrText = () => scrub(Buffer.concat(stderr).toString('utf8'));
    let failure: (() => Cert3Error) | undefined;
    const stop = (error: () => Cert3Error) => {
      failure ??= error;
      kill(child);
    };
    const timer = setTimeout(() => {
      stop(
        () =>
          new Cert3Error('TIMEOUT', step, `OpenSSL didn't finish within ${settings.timeout} ms and was stopped`, {
            stderr: stderrText(),
            recipe,
          }),
      );
    }, settings.timeout);
    const onAbort = () => {
      stop(
        () =>
          new Cert3Error('ABORTED', step, 'stopped by the caller', {
            stderr: stderrText(),
            recipe,
            cause: command.signal?.reason,
          }),
      );
    };
    command.signal?.addEventListener('abort', onAbort, { once: true });
    // a signal aborted while the folder was being prepared never fires the listener
    if (isAborted(command.signal)) onAbort();
    const finish = () => {
      clearTimeout(timer);
      command.signal?.removeEventListener('abort', onAbort);
    };

    child.stdout?.on('data', (chunk: Buffer) => stdout.push(chunk));
    child.stderr?.on('data', (chunk: Buffer) => stderr.push(chunk));
    // OpenSSL may stop reading before the end of its input; the exit code decides, not the closed pipe
    if (child.stdin !== null && command.stdin !== undefined) {
      child.stdin.on('error', () => undefined);
      child.stdin.end(command.stdin.content);
    }

    let settled = false;
    child.on('error', (cause: NodeJS.ErrnoException) => {
      finish();
      if (settled) return;
      settled = true;
      reject(
        failure?.() ??
          (cause.code === 'ENOENT'
            ? new Cert3Error(
                'OPENSSL_NOT_FOUND',
                step,
                `couldn't find ${settings.bin}. Install OpenSSL 3.5 or later, or pass its path as bin.`,
                { recipe, cause },
              )
            : new Cert3Error('OPENSSL_FAILED', step, `couldn't start ${settings.bin}: ${cause.message}`, {
                recipe,
                cause,
              })),
      );
    });
    child.on('close', (code, signal) => {
      finish();
      if (settled) return;
      settled = true;
      if (failure !== undefined) {
        reject(failure());
      } else if ((code === null && signal !== null) || isException(code)) {
        // a crash, not a refusal: OpenSSL said nothing about the input
        reject(
          new Cert3Error(
            'OPENSSL_FAILED',
            step,
            `OpenSSL was stopped by ${signal ?? `exception 0x${(code ?? 0).toString(16)}`} (it crashed); the recipe replays it`,
            {
              stderr: stderrText(),
              recipe,
            },
          ),
        );
      } else if (code !== 0) {
        reject(openSSLRefused(step, `OpenSSL exited with code ${code ?? 'none'}`, { stderr: stderrText(), recipe }));
      } else {
        resolve({ stdout: Buffer.concat(stdout), stderr: stderrText() });
      }
    });
  });
}

/** Kills OpenSSL and, on Linux and macOS, every process it started (it runs in its own process group) */
function kill(child: ChildProcess): void {
  if (process.platform !== 'win32' && child.pid !== undefined) {
    try {
      process.kill(-child.pid, 'SIGKILL');
      return;
    } catch {
      // the group is already gone; fall through to the process itself
    }
  }
  child.kill('SIGKILL');
}

/** A concurrency cap: at most `size` commands run at once, the rest wait in order */
class Slots {
  readonly #size: number;
  #running = 0;
  readonly #waiting: (() => void)[] = [];

  constructor(size: number) {
    this.#size = size;
  }

  async take(signal: AbortSignal | undefined, aborted: () => Cert3Error): Promise<() => void> {
    if (this.#running >= this.#size) {
      await new Promise<void>((resolve, reject) => {
        const go = () => {
          signal?.removeEventListener('abort', cancel);
          resolve();
        };
        const cancel = () => {
          const index = this.#waiting.indexOf(go);
          if (index >= 0) this.#waiting.splice(index, 1);
          reject(aborted());
        };
        signal?.addEventListener('abort', cancel, { once: true });
        this.#waiting.push(go);
      });
    } else {
      this.#running++;
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this.#waiting.shift();
      if (next === undefined) this.#running--;
      else next();
    };
  }
}
