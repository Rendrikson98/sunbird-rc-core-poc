import * as jose from 'jose';
import { toLowS } from './low-s.util';

const N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const sOf = (jws: string) => BigInt('0x' + Buffer.from(jws.split('.')[2], 'base64url').subarray(32).toString('hex'));

describe('toLowS', () => {
  it('always yields s <= n/2 and the JWS still verifies', async () => {
    const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
    let sawHigh = false;
    for (let i = 0; i < 40; i++) {
      const jws = await new jose.CompactSign(new TextEncoder().encode(`{"i":${i}}`))
        .setProtectedHeader({ alg: 'ES256' })
        .sign(privateKey);
      if (sOf(jws) > N / BigInt(2)) sawHigh = true;
      const low = toLowS(jws);
      expect(sOf(low) <= N / BigInt(2)).toBe(true);
      await expect(jose.compactVerify(low, publicKey)).resolves.toBeDefined();
    }
    // ~50% of raw signatures are high-S; 40 tries without one is ~1e-12.
    expect(sawHigh).toBe(true);
  });

  it('leaves a low-S signature untouched', async () => {
    const { privateKey } = await jose.generateKeyPair('ES256');
    const jws = toLowS(await new jose.CompactSign(new TextEncoder().encode('{}')).setProtectedHeader({ alg: 'ES256' }).sign(privateKey));
    expect(toLowS(jws)).toBe(jws);
  });

  it('rejects malformed input', () => {
    expect(() => toLowS('a.b')).toThrow();
    expect(() => toLowS('a.b.' + Buffer.alloc(10).toString('base64url'))).toThrow();
  });
});
