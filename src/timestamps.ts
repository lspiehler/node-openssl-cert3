/**
 * The list of signed certificate timestamps a certificate holds (RFC 6962 3.3), read from and written to its TLS form in
 * hex: a length of 2 octets, then each timestamp with its own length of 2 octets.
 */
import type { SignedCertificateTimestamp } from 'node-pki-schema';
import { TIMESTAMP_ALGORITHMS, timestampOctets, timestampText } from 'node-pki-schema/internal';

const SHA256 = '04';
const VERSION_1 = '00';

/** Takes fields off the front of some hex; throws a RangeError where there isn't enough of it */
class Fields {
  #rest: string;

  constructor(hex: string) {
    this.#rest = hex;
  }

  take(octets: number): string {
    if (this.#rest.length < octets * 2) throw new RangeError('a timestamp list cut short');
    const field = this.#rest.slice(0, octets * 2);
    this.#rest = this.#rest.slice(octets * 2);
    return field;
  }

  /** A field with its length in 2 octets in front */
  vector(): string {
    return this.take(parseInt(this.take(2), 16));
  }

  get done(): boolean {
    return this.#rest === '';
  }
}

function vector(content: string): string {
  const length = content.length / 2;
  if (length > 0xffff) throw new RangeError('a timestamp list over 65535 bytes');
  return `${length.toString(16).padStart(4, '0')}${content}`;
}

const ALGORITHMS = Object.entries(TIMESTAMP_ALGORITHMS) as [SignedCertificateTimestamp['algorithm'], number][];

function readTimestamp(hex: string): SignedCertificateTimestamp {
  const fields = new Fields(hex);
  if (fields.take(1) !== VERSION_1) throw new RangeError('a timestamp of another version');
  const logId = fields.take(32);
  const timestamp = timestampText(fields.take(8));
  const extensions = fields.vector();
  const hash = fields.take(1);
  const number = parseInt(fields.take(1), 16);
  const algorithm = ALGORITHMS.find(([, each]) => each === number)?.[0];
  if (hash !== SHA256 || algorithm === undefined) throw new RangeError('a timestamp signed in another way');
  const signature = fields.vector();
  if (!fields.done) throw new RangeError('a timestamp with more after its signature');
  return { logId, timestamp, ...(extensions === '' ? {} : { extensions }), algorithm, signature };
}

/** The timestamps of a list, or a RangeError where one has no typed form */
export function readTimestamps(hex: string): SignedCertificateTimestamp[] {
  const outer = new Fields(hex);
  const list = new Fields(outer.vector());
  if (!outer.done) throw new RangeError('a timestamp list with more after it');
  const timestamps: SignedCertificateTimestamp[] = [];
  while (!list.done) timestamps.push(readTimestamp(list.vector()));
  return timestamps;
}

export const writeTimestamps = (timestamps: readonly SignedCertificateTimestamp[]): string =>
  vector(
    timestamps
      .map(({ logId, timestamp, extensions = '', algorithm, signature }) =>
        vector(
          [
            VERSION_1,
            logId,
            timestampOctets(timestamp),
            vector(extensions),
            SHA256,
            TIMESTAMP_ALGORITHMS[algorithm].toString(16).padStart(2, '0'),
            vector(signature),
          ].join(''),
        ),
      )
      .join(''),
  );
