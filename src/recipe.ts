/**
 * A recipe is what an operation ran, in a form someone can replay with the openssl command line: the files it
 * wrote into an empty working folder, then each command with its arguments, standard input and environment.
 * Secrets never appear: a secret file, input, argument or variable is a placeholder naming what belongs there.
 */
export interface Recipe {
  /** the oldest OpenSSL version these commands need */
  requires: { openssl: string };
  /** the OpenSSL version that ran them, when known */
  ranWith?: string;
  /** files written into the working folder before the first step, by name */
  files: Record<string, RecipeContent>;
  steps: RecipeStep[];
}

export interface RecipeStep {
  /** the command line, starting with 'openssl'; file names are relative to the working folder */
  argv: (string | Placeholder)[];
  stdin?: RecipeContent;
  /** the environment the step ran with, besides PATH (the only variable taken from the caller's process) */
  env: Record<string, string | Placeholder>;
}

/** Stands where a secret was left out, naming it, for example { secret: 'CA private key' } */
export interface Placeholder {
  secret: string;
}

/** Text as it was written, binary content in base64, or a placeholder for a secret that was left out */
export type RecipeContent = string | { base64: string } | Placeholder;

/** Something to write to a file or to standard input; secret content is left out of the recipe */
export interface Input {
  content: string | Buffer;
  /** names the secret, for example 'CA private key'; when set, the recipe holds { secret } instead of the content */
  secret?: string;
}

/** An argument or environment value that is a secret, for example a passphrase */
export interface SecretValue {
  value: string;
  /** names the secret, for example 'key passphrase' */
  secret: string;
}

export function recipeContent(input: Input): RecipeContent {
  if (input.secret !== undefined) return { secret: input.secret };
  return typeof input.content === 'string' ? input.content : { base64: input.content.toString('base64') };
}

export function recipeValue(value: string | SecretValue): string | Placeholder {
  return typeof value === 'string' ? value : { secret: value.secret };
}

export function plainValue(value: string | SecretValue): string {
  return typeof value === 'string' ? value : value.value;
}
