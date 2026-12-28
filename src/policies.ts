import type { CertificatePolicy, UserNotice } from 'node-pki-schema';
import { quote, type Config } from './config.ts';

/** Writes each policy into its own section and returns the extension's value; ia5org makes organizations IA5String */
export function writePolicies(config: Config, policies: CertificatePolicy[]): string {
  const sections = policies.map(({ oid, qualifiers = [] }) => {
    const section = config.unique('policy');
    const lines = config.section(section);
    lines.push(`policyIdentifier = ${oid}`);
    qualifiers.forEach((qualifier, index) => {
      if ('cps' in qualifier) lines.push(`CPS.${index} = ${quote(qualifier.cps)}`);
      else lines.push(`userNotice.${index} = @${writeNotice(config, qualifier.userNotice)}`);
    });
    return `@${section}`;
  });
  return ['ia5org', ...sections].join(',');
}

function writeNotice(config: Config, notice: UserNotice): string {
  const section = config.unique('notice');
  const lines = config.section(section);
  if (notice.explicitText !== undefined) {
    // always with a type: OpenSSL would read 'BMP:' at the start of the caller's own text as one. One asked for as a
    // BMPString isn't written here (extensions.ts hasBmpNotice)
    const type = notice.encoding === 'visible' ? 'VISIBLE' : 'UTF8';
    lines.push(`explicitText = ${quote(`${type}:${notice.explicitText}`)}`);
  }
  if (notice.organization !== undefined) lines.push(`organization = ${quote(notice.organization)}`);
  if (notice.noticeNumbers !== undefined) lines.push(`noticeNumbers = ${notice.noticeNumbers.join(',')}`);
  return section;
}
