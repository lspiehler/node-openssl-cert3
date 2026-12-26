import type { AccessDescription, CrlReason, DistributionPoint } from 'node-pki-schema';
import type { Config } from './config.ts';
import { generalName, writeGeneralNames } from './names.ts';
import type { NamePlace } from './subject.ts';

/** The name OpenSSL's config gives each revocation reason */
export const REASONS: Record<CrlReason, string> = {
  keyCompromise: 'keyCompromise',
  cACompromise: 'CACompromise',
  affiliationChanged: 'affiliationChanged',
  superseded: 'superseded',
  cessationOfOperation: 'cessationOfOperation',
  certificateHold: 'certificateHold',
  privilegeWithdrawn: 'privilegeWithdrawn',
  aACompromise: 'AACompromise',
};

// the name OpenSSL's config gives each access method known by name
const METHODS: Record<string, string> = { caIssuers: 'caIssuers', ocsp: 'OCSP' };

/** Writes the descriptions, in order, into a section and returns the extension's value */
export function writeAccess(step: string, path: string, config: Config, access: AccessDescription[]): string {
  const section = config.unique('access');
  const lines = config.section(section);
  access.forEach(({ method, location }, i) => {
    const { type, value } = generalName(step, `${path}[${i}].location`, config, location, 'extension');
    lines.push(`${METHODS[method] ?? method};${type}.${i} = ${value}`);
  });
  return `@${section}`;
}

/** Writes each point into its own section and returns the extension's value */
export function writePoints(
  step: string,
  path: string,
  config: Config,
  points: DistributionPoint[],
  place: NamePlace,
): string {
  return points
    .map(({ fullName, reasons, crlIssuer }, i) => {
      const section = config.unique('point');
      const lines = config.section(section);
      const at = `${path}[${i}]`;
      if (fullName !== undefined)
        lines.push(`fullname = @${writeGeneralNames(step, `${at}.fullName`, config, fullName, place)}`);
      if (reasons !== undefined) lines.push(`reasons = ${reasons.map((reason) => REASONS[reason]).join(',')}`);
      if (crlIssuer !== undefined) {
        lines.push(`CRLissuer = @${writeGeneralNames(step, `${at}.crlIssuer`, config, crlIssuer, place)}`);
      }
      return section;
    })
    .join(',');
}
