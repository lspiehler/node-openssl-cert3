import { Cert3Error } from './errors.ts';
import { Config } from './config.ts';
import type { Command, RunResult } from './openssl.ts';
import {
  CSR_ATTRIBUTE_OIDS,
  type ParsedEncoding,
  type Rdn,
  type StringEncoding,
  type Subject,
  type TextAttribute,
} from 'node-pki-schema';
import { attributeOid, naturalEncoding } from 'node-pki-schema/internal';

type Run = (step: string, command: Command) => Promise<RunResult>;

/** The object identifiers this OpenSSL knows, and its name for each */
export type ObjectNames = () => Promise<ReadonlyMap<string, string>>;

/**
 * Reads the identifiers OpenSSL knows once, when first needed. -subj skips an identifier OpenSSL doesn't know, and
 * declaring one it does know is an error, so both have to be told apart.
 */
export function objectNames(run: Run): ObjectNames {
  let known: Promise<ReadonlyMap<string, string>> | undefined;
  const read = async () => {
    const { stdout } = await run('list known object identifiers', { args: ['list', '-objects'] });
    const names = new Map<string, string>();
    // 'CN = commonName, 2.5.4.3', or 'businessCategory = 2.5.4.15' when both names are the same
    for (const line of stdout.toString('utf8').split(/\r?\n/)) {
      const match = /^(\S+) = (?:.*, )?([0-9]+(?:\.[0-9]+)+)$/.exec(line);
      if (match?.[1] !== undefined && match[2] !== undefined) names.set(match[2], match[1]);
    }
    return names;
  };
  return () => {
    known ??= read().catch((error: unknown) => {
      // the next caller tries again
      known = undefined;
      throw error;
    });
    return known;
  };
}

/** A name whose attributes' string types are chosen, with its path for messages: a whole name, or one RDN */
export type PlacedName = { path: string; name: Subject } | { path: string; rdn: Rdn };

/**
 * A CSR attribute (challengePassword or unstructuredName), with its path for messages. OpenSSL looks
 * its string type up by its identifier, in the entry names' attributes of that type share
 */
export interface CsrAttribute {
  path: string;
  type: string;
  value: string;
  encoding?: ParsedEncoding | undefined;
}

/** OpenSSL's names of the string types (asn1_str2tag), as a mask takes them */
const MASKS: Record<ParsedEncoding, string> = {
  utf8: 'UTF8String',
  printable: 'PRINTABLESTRING',
  ia5: 'IA5STRING',
  teletex: 'T61STRING',
  bmp: 'BMPSTRING',
  universal: 'UNIVERSALSTRING',
  numeric: 'NUMERICSTRING',
};

/**
 * The attribute types (by object identifier) whose string type has to be set, because an attribute asks for another
 * one than stringEncoding gives. OpenSSL sets it for a type everywhere in the certificate, so a type whose
 * attributes would come out differently is refused, a CSR's own attributes included.
 */
export function encodingOverrides(
  step: string,
  names: PlacedName[],
  stringEncoding: StringEncoding,
  csrAttributes: CsrAttribute[] = [],
): Map<string, ParsedEncoding> {
  const placed = names
    .flatMap(
      (placedName) =>
        'rdn' in placedName
          ? placedName.rdn.map((attribute, j) => ({ path: `${placedName.path}[${j}]`, attribute }))
          : placedName.name.flatMap((rdn, i) =>
              rdn.map((attribute, j) => ({ path: `${placedName.path}[${i}][${j}]`, attribute })),
            ),
      // a value given as der has its string type in it, and the writers refuse it: OpenSSL writes names from text
    )
    .filter((placed): placed is { path: string; attribute: TextAttribute } => 'value' in placed.attribute);
  // OpenSSL's table gives a challengePassword the string types of an unstructuredName, which naturalEncoding knows
  const natural = ({ type, value }: { type: string; value: string }) =>
    naturalEncoding(
      { type: type === CSR_ATTRIBUTE_OIDS.challengePassword ? 'unstructuredName' : type, value },
      stringEncoding,
    );
  const overrides = new Map<string, ParsedEncoding>();
  for (const attribute of [...placed.map((each) => each.attribute), ...csrAttributes]) {
    if (attribute.encoding !== undefined && attribute.encoding !== natural(attribute)) {
      overrides.set(attributeOid(attribute.type), attribute.encoding);
    }
  }
  const refuseConflict = (path: string, type: string, wanted: string | undefined, fix: string) => {
    const override = overrides.get(attributeOid(type));
    if (override === undefined || wanted === override) return;
    throw new Cert3Error(
      'INVALID_OPTION',
      step,
      `${path} would be written as ${wanted ?? "OpenSSL's default for the type"}, but another ${type} asks for ${override}; OpenSSL writes every ${type} the same way, so ${fix}`,
    );
  };
  // a CSR's attributes first: names that were given one encoding could still be refused for them
  for (const { path, type, value, encoding } of csrAttributes) {
    const fix = `leave encoding out of every ${type} in the subject and the extensions`;
    refuseConflict(path, type, encoding ?? natural({ type, value }), fix);
  }
  for (const { path, attribute } of placed) {
    const wanted = attribute.encoding ?? natural(attribute);
    const oid = attributeOid(attribute.type);
    // only the challenge password has an encoding of its own
    const asks = csrAttributes.some(({ type, encoding }) => encoding !== undefined && attributeOid(type) === oid);
    const fix = asks
      ? `leave attributes.challengePasswordEncoding out, and encoding out of every ${attribute.type} in the subject and the extensions`
      : 'give them all the same encoding';
    refuseConflict(path, attribute.type, wanted, fix);
  }
  return overrides;
}

/**
 * A config whose start-up section (writeStrings) is written only when its text is asked for, since knowing which
 * identifiers OpenSSL knows can take a command: every check, and opening the key, comes first, so OpenSSL runs for
 * nothing an operation refuses. `config` takes every other section, which follow the start-up one.
 */
export interface PendingConfig {
  config: Config;
  text: () => Promise<string>;
}

export function pendingConfig(
  overrides: Map<string, ParsedEncoding>,
  declare: string[],
  objects: ObjectNames,
): PendingConfig {
  const config = new Config();
  return {
    config,
    text: async () => {
      const startup = new Config();
      await writeStrings(startup, overrides, declare, objects);
      return [startup.toString(), config.toString()].filter((part) => part !== '').join('\n');
    },
  };
}

/**
 * Tells OpenSSL about the identifiers it doesn't know (`declare`) and the string types to use (`overrides`), in the
 * config's start-up section. Writes nothing when there is nothing to tell.
 */
async function writeStrings(
  config: Config,
  overrides: Map<string, ParsedEncoding>,
  declare: string[],
  objects: ObjectNames,
): Promise<void> {
  if (overrides.size === 0 && declare.length === 0) return;
  const known = await objects();
  const unknown = [...new Set([...overrides.keys(), ...declare])].filter((oid) => !known.has(oid));
  const declared = new Map(unknown.map((oid, index) => [oid, `cert3_attribute_${index + 1}`]));
  if (overrides.size === 0 && declared.size === 0) return;
  // OpenSSL's default section: read before the named ones, and where it looks for openssl_conf
  config.section('default').push('openssl_conf = startup');
  const startup = config.section('startup');
  if (declared.size > 0) {
    startup.push('oid_section = identifiers');
    for (const [oid, name] of declared) config.section('identifiers').push(`${name} = ${oid}`);
  }
  if (overrides.size > 0) {
    startup.push('stbl_section = strings');
    for (const [oid, encoding] of overrides) {
      // nomask: string_mask doesn't apply to this type
      config
        .section('strings')
        .push(`${declared.get(oid) ?? known.get(oid) ?? oid} = mask:${MASKS[encoding]},flags:nomask`);
    }
  }
}
