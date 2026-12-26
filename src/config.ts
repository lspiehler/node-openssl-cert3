/**
 * A value for an OpenSSL config file, in double quotes so OpenSSL reads it back exactly: leading and trailing
 * spaces kept, and '\', '"' and '$' (which would start a variable) taken literally.
 */
export function quote(value: string): string {
  return `"${value.replace(/[\\"$]/g, (character) => `\\${character}`)}"`;
}

/** A config file built section by section; sections are written in the order they were added */
export class Config {
  readonly #sections = new Map<string, string[]>();
  // the last index unique() gave each prefix, so a value with thousands of sections takes linear time, not quadratic
  readonly #last = new Map<string, number>();

  /** Adds a section (or returns it, if it exists) and returns its lines, to push 'name = value' entries to */
  section(name: string): string[] {
    let lines = this.#sections.get(name);
    if (lines === undefined) {
      lines = [];
      this.#sections.set(name, lines);
    }
    return lines;
  }

  /** A section name not used yet, from a prefix: dir_1, dir_2, ... */
  unique(prefix: string): string {
    let index = (this.#last.get(prefix) ?? 0) + 1;
    while (this.#sections.has(`${prefix}_${index}`)) index++;
    this.#last.set(prefix, index);
    return `${prefix}_${index}`;
  }

  toString(): string {
    return [...this.#sections].map(([name, lines]) => [`[${name}]`, ...lines, ''].join('\n')).join('\n');
  }
}
