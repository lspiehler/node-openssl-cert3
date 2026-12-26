import { isAscii, type ExtensionTarget, type Subject } from 'node-pki-schema';
import { attributeOid, type Content } from 'node-pki-schema/internal';
import { Cert3Error } from './errors.ts';
import { directoryNames, orderExtensions, writeExtensions } from './extensions.ts';
import type { RunResult } from './openssl.ts';
import {
  encodingOverrides,
  pendingConfig,
  type CsrAttribute,
  type ObjectNames,
  type PendingConfig,
} from './strings.ts';
import { STRING_MASK, textName, writeSubject } from './subject.ts';

/**
 * The config of an `openssl req` command that issues this content. `subjectArgument` says the subject goes in -subj,
 * which needs every identifier declared; `csrAttributes` are the request's own attributes. Everything is checked
 * here, and OpenSSL runs, if it must, only for the text.
 */
export function contentConfig(
  step: string,
  given: Subject,
  content: Content,
  target: ExtensionTarget,
  objects: ObjectNames,
  { subjectArgument = false, csrAttributes = [] }: { subjectArgument?: boolean; csrAttributes?: CsrAttribute[] } = {},
): PendingConfig {
  const { extensions, ordering, stringEncoding } = content;
  // the caller's order first, so a refusal names a value or an attribute where the caller put it
  textName(step, 'subject', given, 'subject');
  const subject = textName(step, 'subject', content.subject, 'subject');
  const overrides = encodingOverrides(
    step,
    [{ path: 'subject', name: given }, ...directoryNames('extensions', extensions)],
    stringEncoding,
    csrAttributes,
  );
  const declare = subjectArgument ? subject.flatMap((rdn) => rdn.map(({ type }) => attributeOid(type))) : [];
  const pending = pendingConfig(overrides, declare, objects);
  const { config } = pending;
  config
    .section('req')
    .push('prompt = no', 'utf8 = yes', 'distinguished_name = subject', `string_mask = ${STRING_MASK[stringEncoding]}`);
  const lines = config.section('subject');
  if (!subjectArgument) writeSubject(lines, subject);
  if (extensions.length > 0 || target === 'certificate') {
    config.section('req').push(`${target === 'certificate' ? 'x509_extensions' : 'req_extensions'} = extensions`);
    writeExtensions(
      step,
      'extensions',
      config,
      'extensions',
      orderExtensions(step, 'extensions', extensions, ordering),
      subject,
      target,
    );
  }
  return pending;
}

/**
 * The variable a command needs where `text` reaches OpenSSL on its command line or in a variable the config names
 * ($ENV::): OpenSSL on Windows reads both in the ANSI code page, and as UTF-8 only with this set. Elsewhere it changes
 * nothing. It doesn't change how -pass env: is read (key.ts generatePassphrase)
 */
export function utf8Environment(text: string): Record<string, string> {
  return isAscii(text) ? {} : { OPENSSL_WIN32_UTF8: '1' };
}

/** OpenSSL skips some input with only a warning; a result that isn't exactly what was asked for is refused */
export function refuseWarnings(step: string, { warnings, recipe }: RunResult): void {
  if (warnings.length > 0) {
    throw new Cert3Error('OPENSSL_FAILED', step, `OpenSSL warned: ${warnings.join(' ')}`, {
      stderr: warnings.join('\n'),
      recipe,
    });
  }
}
