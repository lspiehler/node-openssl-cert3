import type { NameConstraints } from 'node-pki-schema';
import { checkIpRange, formatBits, type IpRange } from 'node-pki-schema/internal';
import { quote, type Config } from './config.ts';
import { writeDirectoryName } from './subject.ts';

// the constraint types and the name OpenSSL's config gives each
const CONFIG_NAME = { dns: 'DNS', email: 'email', uri: 'URI', ip: 'IP', dirName: 'dirName' } as const;

/** The range as OpenSSL's address/mask */
function addressMask({ address, family, maskBits }: IpRange): string {
  return `${address}/${formatBits(maskBits, family)}`;
}

/** Writes the constraints into a new section, permitted first, each list in the order given; returns the section */
export function writeNameConstraints(step: string, path: string, config: Config, constraints: NameConstraints): string {
  const section = config.unique('nameConstraints');
  const lines = config.section(section);
  let index = 0;
  for (const list of ['permitted', 'excluded'] as const) {
    (constraints[list] ?? []).forEach((constraint, i) => {
      const at = `${path}.${list}[${i}]`;
      const value =
        constraint.type === 'dirName'
          ? writeDirectoryName(step, `${at}.value`, config, constraint.value, 'extension')
          : constraint.type === 'ip'
            ? addressMask(checkIpRange(step, `${at}.value`, constraint.value))
            : quote(constraint.value);
      lines.push(`${list};${CONFIG_NAME[constraint.type]}.${index++} = ${value}`);
    });
  }
  return section;
}
