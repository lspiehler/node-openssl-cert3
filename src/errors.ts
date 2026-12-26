import { Refusal, type ErrorCode } from 'node-pki-schema';
import type { Recipe } from './recipe.ts';

/** Every way an operation can fail, shared with node-pki-signer2; callers branch on the code, never on the message */
export type { ErrorCode };

export interface ErrorDetails {
  /** what OpenSSL wrote to stderr, when it ran */
  stderr?: string;
  /** the commands that ran, with secrets replaced by placeholders */
  recipe?: Recipe;
  cause?: unknown;
}

/** The one error type every function rejects with: a code, the step that failed, and what OpenSSL said */
export class Cert3Error extends Error {
  override readonly name = 'Cert3Error';
  readonly code: ErrorCode;
  /** the step that failed, for example 'sign certificate' or 'check OpenSSL version' */
  readonly step: string;
  readonly stderr: string | undefined;
  readonly recipe: Recipe | undefined;

  constructor(code: ErrorCode, step: string, message: string, details: ErrorDetails = {}) {
    super(`${step}: ${message}`, details.cause === undefined ? undefined : { cause: details.cause });
    this.code = code;
    this.step = step;
    this.stderr = details.stderr;
    this.recipe = details.recipe;
  }
}

// the failures where OpenSSL ran to its end and said no: not a crash, a stop, or OpenSSL not starting
const REFUSALS = new WeakSet<Cert3Error>();

/** OpenSSL refusing what it was given: it exited with a code other than 0 (OPENSSL_FAILED) */
export function openSSLRefused(step: string, message: string, details: ErrorDetails): Cert3Error {
  const error = new Cert3Error('OPENSSL_FAILED', step, message, details);
  REFUSALS.add(error);
  return error;
}

/** Whether the error is OpenSSL refusing what it was given (openSSLRefused) */
export const isRefusal = (error: unknown): error is Cert3Error => error instanceof Cert3Error && REFUSALS.has(error);

/** A refusal from node-pki-schema's checks as a Cert3Error: the same code, step and message, and the stack of the check */
function asCert3Error(error: unknown): unknown {
  if (!(error instanceof Refusal)) return error;
  const converted = new Cert3Error(
    error.code,
    error.step,
    error.reason,
    error.cause === undefined ? {} : { cause: error.cause },
  );
  if (error.stack !== undefined) converted.stack = error.stack.replace(/^Refusal/, 'Cert3Error');
  return converted;
}

/** The operation, rejecting with a Cert3Error where node-pki-schema's checks refuse an option */
export function withCert3Errors<A extends unknown[], R>(
  operation: (...args: A) => Promise<R>,
): (...args: A) => Promise<R> {
  return async (...args) => {
    try {
      return await operation(...args);
    } catch (error) {
      throw asCert3Error(error);
    }
  };
}
