// Counts what the reader makes of a corpus: how many inputs it reads and refuses, and the raw parts by kind. Prints
// counts only, never a value, so it can run over certificates and CSRs that must stay private (a CSR can hold a
// challenge password).
//
//   node test/corpus-count.ts cert:<file or folder> csr:<file or folder> ...
//
// A file ending in .tsv holds one input per line as id<TAB>base64(PEM), its line breaks written as \n; a folder holds
// PEM files.
import { readFile, readdir, stat } from 'node:fs/promises';
import { join } from 'node:path';
import {
  EXTENSION_OIDS,
  type ParsedCertificate,
  type ParsedCsr,
  type ParsedExtension,
  type ParsedGeneralName,
  type ParsedSubject,
} from 'node-pki-schema';
import { createOpenSSL, type OpenSSL } from '../src/index.ts';

const NAMES = new Map(Object.entries(EXTENSION_OIDS).map(([name, oid]) => [oid, name]));

export interface Counts {
  inputs: number;
  parsed: number;
  refused: Record<string, number>;
  raw: Record<string, number>;
}

/** The inputs a file or folder holds */
export async function inputs(path: string): Promise<string[]> {
  if ((await stat(path)).isDirectory()) {
    const names = (await readdir(path)).filter((name) => name.endsWith('.pem')).sort();
    return Promise.all(names.map((name) => readFile(join(path, name), 'utf8')));
  }
  const text = await readFile(path, 'utf8');
  if (!path.endsWith('.tsv')) return [text];
  return text
    .split('\n')
    .filter((line) => line.includes('\t'))
    .map((line) => Buffer.from(line.slice(line.indexOf('\t') + 1).replaceAll('\\n', ''), 'base64').toString('utf8'));
}

function add(counts: Record<string, number>, kind: string): void {
  counts[kind] = (counts[kind] ?? 0) + 1;
}

function countSubject(raw: Record<string, number>, subject: ParsedSubject, kind: string): void {
  for (const attribute of subject.flat()) if ('der' in attribute) add(raw, kind);
}

function countNames(raw: Record<string, number>, names: ParsedGeneralName[] = []): void {
  for (const name of names) {
    if (name.type === 'raw') add(raw, 'general name');
    if (name.type === 'otherName' && 'der' in name.value) add(raw, 'otherName value');
    if (name.type === 'dirName') countSubject(raw, name.value, 'directory name value');
  }
}

function countExtensions(raw: Record<string, number>, extensions: ParsedExtension[]): void {
  for (const extension of extensions) {
    if (!('name' in extension)) {
      // named extensions by name, the rest together: never an identifier from the input
      add(raw, `extension ${NAMES.get(extension.oid) ?? '(not named)'}`);
      continue;
    }
    if (extension.name === 'subjectAltName') countNames(raw, extension.names);
    if (extension.name === 'authorityInfoAccess')
      countNames(
        raw,
        extension.access.map(({ location }) => location),
      );
    if (extension.name === 'nameConstraints') {
      for (const given of [...(extension.permitted ?? []), ...(extension.excluded ?? [])]) {
        if (given.type === 'dirName') countSubject(raw, given.value, 'directory name value');
      }
    }
    if (extension.name === 'crlDistributionPoints') {
      for (const point of extension.points) countNames(raw, [...(point.fullName ?? []), ...(point.crlIssuer ?? [])]);
    }
  }
}

/** Reads every input as a certificate or a CSR and counts the results */
export async function count(openssl: OpenSSL, kind: 'cert' | 'csr', given: string[]): Promise<Counts> {
  const counts: Counts = { inputs: given.length, parsed: 0, refused: {}, raw: {} };
  await Promise.all(
    given.map(async (input) => {
      try {
        if (kind === 'cert') {
          const parsed: ParsedCertificate = (await openssl.certificate.parse(input)).certificate;
          countSubject(counts.raw, parsed.subject, 'subject value');
          countExtensions(counts.raw, parsed.extensions);
          if (parsed.validity.notBeforeDer !== undefined || parsed.validity.notAfterDer !== undefined) {
            add(counts.raw, 'time as sent');
          }
        } else {
          const parsed: ParsedCsr = (await openssl.csr.parse(input)).csr;
          countSubject(counts.raw, parsed.subject, 'subject value');
          countExtensions(counts.raw, parsed.requestedExtensions);
          if (parsed.attributes.other.length > 0) add(counts.raw, 'CSR with other attributes');
        }
        counts.parsed++;
      } catch (error) {
        add(counts.refused, (error as { code?: string }).code ?? 'other');
      }
    }),
  );
  return counts;
}

if (import.meta.main) {
  const openssl = await createOpenSSL();
  for (const argument of process.argv.slice(2)) {
    const [kind, path] = argument.split(/:(.*)/s) as ['cert' | 'csr', string];
    console.log(argument.replace(/^.*\//, ''), JSON.stringify(await count(openssl, kind, await inputs(path))));
  }
}
