// @ts-ignore
import { Bitstring } from '@techsavvyash/bitstring';
import { gzipSync, gunzipSync } from 'zlib';

type BitstringConstructorParam = {
  length?: number,
  buffer?: Uint8Array
};

export class RevocationList {

  private bitstring: any;
  constructor({ length, buffer }: BitstringConstructorParam = { length: 100000 }) {
    this.bitstring = new Bitstring({ length, buffer });
  }

  setRevoked(index, revoked) {
    if (typeof revoked !== 'boolean') {
      throw new TypeError('revoked must be a boolean.');
    }

    return this.bitstring.set(index, revoked);
  }

  isRevoked(index) {
    return this.bitstring.get(index);
  }

  // @techsavvyash/bitstring@3.2.0 wraps `import("base64url-universal")` (a Promise), so its
  // encodeBits/decodeBits hit `base64url.encode is not a function`. Same format: base64url(GZIP(bits)).
  async encode() {
    return Buffer.from(gzipSync(this.bitstring.bits)).toString('base64url');
  }

  static async decode({ encodedList }) {
    const bits = gunzipSync(Buffer.from(encodedList, 'base64url'));
    // copy: Bitstring reads `buffer.buffer`, which for a pooled Node Buffer is the whole slab
    return new RevocationList({ buffer: new Uint8Array(bits) });
  }
}
