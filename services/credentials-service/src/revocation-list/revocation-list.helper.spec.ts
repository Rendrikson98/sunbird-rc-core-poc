import { gunzipSync } from 'zlib';
import { RevocationList } from './revocation-list.helper';

describe('RevocationList encode/decode', () => {
  it('round-trips revoked bits through base64url(GZIP)', async () => {
    const list = new RevocationList({ length: 100000 });
    for (const i of [0, 7, 8, 4242, 99999]) list.setRevoked(i, true);

    const encoded = await list.encode();
    expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/); // base64url, no padding

    const decoded = await RevocationList.decode({ encodedList: encoded });
    for (const i of [0, 7, 8, 4242, 99999]) expect(decoded.isRevoked(i)).toBe(true);
    for (const i of [1, 9, 4241, 99998]) expect(decoded.isRevoked(i)).toBe(false);
  });

  it('uses left-to-right bit order (index 0 is the MSB of byte 0)', async () => {
    const list = new RevocationList({ length: 16 });
    list.setRevoked(0, true);
    const bytes = gunzipSync(Buffer.from(await list.encode(), 'base64url'));
    expect([...bytes]).toEqual([0x80, 0x00]);
  });

  it('decodes an empty 100k list to all-unrevoked', async () => {
    const encoded = await new RevocationList().encode();
    const decoded = await RevocationList.decode({ encodedList: encoded });
    expect(decoded.isRevoked(0)).toBe(false);
    expect(decoded.isRevoked(99999)).toBe(false);
  });
});
