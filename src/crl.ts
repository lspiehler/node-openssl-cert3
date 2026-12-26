import {
  checkKeyReference,
  type CreateCrlOptions,
  type CrlExtension,
  type GeneralName,
  type Rdn,
} from 'node-pki-schema';
import {
  CRL_OPTIONS,
  checkAscii,
  checkCrl,
  checkFields,
  checkSignatureOptions,
  onePem,
  serialNumberContents,
  snapshot,
  type CheckedCrl,
  type CheckedCrlEntry,
} from 'node-pki-schema/internal';
import { explain } from './certificate.ts';
import { Config } from './config.ts';
import { Cert3Error, withCert3Errors } from './errors.ts';
import { readableCaKeyIdentifier } from './issuer-key-identifier.ts';
import { authorityKeyIdentifier, customExtension, derValue } from './extensions.ts';
import { keyInput, signatureArgs, text } from './key.ts';
import { REASONS, writePoints } from './locations.ts';
import { writeGeneralNames } from './names.ts';
import type { Command, RunResult } from './openssl.ts';
import type { Recipe } from './recipe.ts';
import { refuseWarnings } from './request.ts';
import { encodingOverrides, pendingConfig, type ObjectNames, type PendingConfig, type PlacedName } from './strings.ts';
import { textRdn, writeSubject } from './subject.ts';

export interface SignedCrl {
  /** PEM */
  crl: string;
  recipe: Recipe;
}

export interface Crls {
  /** A CRL signed by the CA, listing the entries given */
  create(options: CreateCrlOptions): Promise<SignedCrl>;
}

type Run = (step: string, command: Command) => Promise<RunResult>;

/** The reason names OpenSSL's index takes (it compares them ignoring case) */
const INDEX_REASONS = {
  unspecified: 'unspecified',
  keyCompromise: 'keyCompromise',
  cACompromise: 'CACompromise',
  affiliationChanged: 'affiliationChanged',
  superseded: 'superseded',
  cessationOfOperation: 'cessationOfOperation',
  certificateHold: 'certificateHold',
  removeFromCRL: 'removeFromCRL',
} as const;

/** OpenSSL writes an invalidity date only with these two reasons, as keyTime and CAkeyTime in the index */
const WITH_INVALIDITY = { keyCompromise: 'keyTime', cACompromise: 'CAkeyTime' } as const;

/** What `openssl ca` prints on stderr every time it runs */
const CONFIG_NOTICE = 'Using configuration from crl.cnf';

export function crls(run: Run, objects: ObjectNames): Crls {
  return {
    create: withCert3Errors(async (given: CreateCrlOptions) => {
      const step = 'create CRL';
      const fields = checkFields(step, 'options', snapshot(step, given), CRL_OPTIONS);
      const ca = checkFields(step, 'ca', fields.ca, ['certificate', 'key']);
      const certificate = onePem(step, 'ca.certificate', ca.certificate, /^CERTIFICATE$/, 'certificate');
      const key = checkKeyReference(step, 'ca.key', ca.key);
      const crl = checkCrl(step, fields);
      checkCaKeyIdentifier(step, crl.extensions, certificate);
      const signature = checkSignatureOptions(step, fields.signature);
      // the checks only OpenSSL needs come after the shared ones, as in certificate.sign
      const index = writeIndex(step, crl.entries);
      const signal = fields.signal as AbortSignal | undefined;
      const pending = crlConfig(step, crl, objects);
      const { files, passin, env, publicKey } = keyInput(step, 'ca.key', key, signal);
      // after the key is opened, so OpenSSL runs for no key that is refused
      const config = await pending.text();
      const signing = signatureArgs(step, publicKey, signature, (hash) => ['-md', hash]);
      const result = await run(step, {
        args: [
          ...['ca', '-config', 'crl.cnf', '-gencrl', '-cert', 'ca.pem', '-keyfile', 'key.pem', ...passin],
          ...['-crl_lastupdate', crl.thisUpdate, '-crl_nextupdate', crl.nextUpdate],
          ...signing,
          ...['-out', 'crl.pem'],
        ],
        files: {
          ...files,
          'ca.pem': { content: certificate },
          'crl.cnf': { content: config },
          'index.txt': { content: index },
          // OpenSSL issues this number and writes the next one back
          crlnumber: { content: `${crl.number.toUpperCase()}\n` },
        },
        env,
        outputs: ['crl.pem'],
        signal,
      }).catch((error: unknown) => {
        throw explain(step, error);
      });
      refuseWarnings(step, { ...result, warnings: result.warnings.filter((line) => line !== CONFIG_NOTICE) });
      return { crl: text(result, 'crl.pem'), recipe: result.recipe };
    }),
  };
}

/**
 * The CA database `openssl ca -gencrl` reads, one revoked line per entry: type, expiry (unused for a CRL), revocation
 * date with the reason, serial number, file name and subject (unused too). OpenSSL issues the entries sorted by
 * serial number.
 */
function writeIndex(step: string, entries: CheckedCrlEntry[]): string {
  return entries
    .map((entry) => {
      // entries come sorted, so a refusal names the entry by its place in the caller's list
      const at = `entries[${entry.index}]`;
      return ['R', '491231235959Z', revocation(step, at, entry), entry.serialNumber.toUpperCase(), 'unknown', '/']
        .join('\t')
        .concat('\n');
    })
    .join('');
}

/** The index's revocation field: the date as UTCTime, then the reason and, for an invalidity date, its time */
function revocation(step: string, at: string, entry: CheckedCrlEntry): string {
  const year = Number(entry.revocationDate.slice(0, 4));
  // the index takes UTCTime only, which RFC 5280 uses up to 2049
  if (year < 1950 || year > 2049) {
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      `${at}.revocationDate is outside 1950 to 2049, which OpenSSL can't write (its database takes UTCTime only); give a date from 1950 to 2049`,
    );
  }
  const date = entry.revocationDate.slice(2);
  if (entry.certificateIssuer !== undefined) {
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      `${at}.certificateIssuer isn't supported: openssl ca can't write it, so indirect CRLs can't name other issuers yet; leave it out`,
    );
  }
  if (entry.invalidityDate !== undefined) {
    if (entry.reason !== 'keyCompromise' && entry.reason !== 'cACompromise') {
      throw new Cert3Error(
        'INVALID_OPTION',
        step,
        `${at}.invalidityDate needs reason keyCompromise or cACompromise: OpenSSL writes an invalidity date only with those; leave it out, or give one of them`,
      );
    }
    return `${date},${WITH_INVALIDITY[entry.reason]},${entry.invalidityDate}`;
  }
  if (entry.reason === undefined) return date;
  if (entry.reason === 'privilegeWithdrawn' || entry.reason === 'aACompromise') {
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      `${at}.reason ${entry.reason} isn't supported: openssl ca can't write it; give another reason, or leave it out`,
    );
  }
  return `${date},${INDEX_REASONS[entry.reason]}`;
}

/** The config of `openssl ca -gencrl`: the database, the number file and the CRL extensions */
function crlConfig(step: string, crl: CheckedCrl, objects: ObjectNames): PendingConfig {
  // directory names in the extensions get their string types as in a certificate
  const pending = pendingConfig(encodingOverrides(step, crlNames(crl.extensions), 'default'), [], objects);
  const { config } = pending;
  config.section('ca').push('default_ca = crl');
  const settings = config.section('crl');
  // 'default' leaves the hash to the key: sha256, or none for EdDSA and ML-DSA; -md overrides it
  settings.push('database = index.txt', 'crlnumber = crlnumber', 'default_md = default', 'string_mask = utf8only');
  if (crl.extensions.length === 0) return pending;
  settings.push('crl_extensions = extensions');
  const lines = config.section('extensions');
  crl.extensions.forEach((extension, i) => {
    lines.push(extensionLine(step, `extensions[${i}]`, config, extension));
  });
  return pending;
}

function extensionLine(step: string, path: string, config: Config, extension: CrlExtension): string {
  if (!('name' in extension)) return customExtension(extension);
  switch (extension.name) {
    case 'authorityKeyIdentifier':
      return `authorityKeyIdentifier = ${authorityKeyIdentifier(extension.keyIdentifier)}`;
    case 'issuingDistributionPoint':
      return `issuingDistributionPoint = critical,@${writeIssuingDistributionPoint(step, path, config, extension)}`;
    case 'deltaCRLIndicator': {
      // OpenSSL has no option for it: an INTEGER of the normalized number, whose contents are at most 21 octets (20,
      // and a zero octet before a top bit), so its length fits one octet
      const contents = serialNumberContents(extension.baseCrlNumber);
      return `deltaCRL = critical,${derValue(`02${(contents.length / 2).toString(16).padStart(2, '0')}${contents}`)}`;
    }
    case 'freshestCRL':
      return `freshestCRL = ${writePoints(step, `${path}.points`, config, extension.points, 'crlExtension')}`;
  }
}

function writeIssuingDistributionPoint(
  step: string,
  path: string,
  config: Config,
  extension: Extract<CrlExtension, { name: 'issuingDistributionPoint' }>,
): string {
  const section = config.unique('idp');
  const lines = config.section(section);
  if (extension.fullName !== undefined) {
    lines.push(
      `fullname = @${writeGeneralNames(step, `${path}.fullName`, config, extension.fullName, 'crlExtension')}`,
    );
  }
  if (extension.nameRelativeToCRLIssuer !== undefined) {
    lines.push(
      `relativename = ${writeRelativeName(step, `${path}.nameRelativeToCRLIssuer`, config, extension.nameRelativeToCRLIssuer)}`,
    );
  }
  if (extension.onlyContainsUserCerts === true) lines.push('onlyuser = TRUE');
  if (extension.onlyContainsCACerts === true) lines.push('onlyCA = TRUE');
  if (extension.onlyContainsAttributeCerts === true) lines.push('onlyAA = TRUE');
  if (extension.onlySomeReasons !== undefined) {
    lines.push(`onlysomereasons = ${extension.onlySomeReasons.map((reason) => REASONS[reason]).join(',')}`);
  }
  if (extension.indirectCRL === true) lines.push('indirectCRL = TRUE');
  return section;
}

/** The RDN in a section of its own (named without '@'); OpenSSL reads its values as ASCII */
function writeRelativeName(step: string, path: string, config: Config, given: Rdn): string {
  const rdn = textRdn(step, path, given, 'crlExtension');
  rdn.forEach(({ value }, j) => {
    checkAscii(
      step,
      `${path}[${j}].value`,
      value,
      "OpenSSL reads a relative name as ASCII, so other characters aren't supported there yet",
    );
  });
  const section = config.unique('rdn');
  writeSubject(config.section(section), [rdn]);
  return section;
}

/** Every directory name and relative name in the extensions, with its path, for their string types */
function crlNames(extensions: CrlExtension[]): PlacedName[] {
  const found: PlacedName[] = [];
  const addAll = (at: string, names: GeneralName[] = []) => {
    names.forEach((name, i) => {
      if (name.type === 'dirName') found.push({ path: `${at}[${i}].value`, name: name.value });
    });
  };
  extensions.forEach((extension, i) => {
    if (!('name' in extension)) return;
    const at = `extensions[${i}]`;
    if (extension.name === 'issuingDistributionPoint') {
      addAll(`${at}.fullName`, extension.fullName);
      if (extension.nameRelativeToCRLIssuer !== undefined) {
        found.push({ path: `${at}.nameRelativeToCRLIssuer`, rdn: extension.nameRelativeToCRLIssuer });
      }
    }
    if (extension.name === 'freshestCRL') {
      extension.points.forEach(({ fullName }, j) => {
        addAll(`${at}.points[${j}].fullName`, fullName);
      });
    }
  });
  return found;
}

/**
 * ca.certificate refused when it can't be read as OpenSSL reads it, as certificate.sign refuses it, and, only where an
 * authorityKeyIdentifier copies its subjectKeyIdentifier, when OpenSSL can't copy that
 */
function checkCaKeyIdentifier(step: string, extensions: CrlExtension[], caCertificate: string): void {
  const identifier = readableCaKeyIdentifier(step, caCertificate);
  const authority = extensions.find(
    (extension): extension is Extract<CrlExtension, { name: 'authorityKeyIdentifier' }> =>
      'name' in extension && extension.name === 'authorityKeyIdentifier',
  );
  if (identifier === 'copyable' || authority === undefined || authority.keyIdentifier !== undefined) return;
  throw new Cert3Error(
    'INVALID_OPTION',
    step,
    "ca.certificate's subjectKeyIdentifier isn't an OCTET STRING, which OpenSSL can't copy into authorityKeyIdentifier; give authorityKeyIdentifier a keyIdentifier",
  );
}
