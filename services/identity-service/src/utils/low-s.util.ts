// ES256 (RFC 7518) accepts any s, but many verifiers (e.g. @noble/curves by default,
// Bitcoin-style libs) only accept low-S. (r, n - s) is an equally valid ECDSA
// signature, so emitting the low-S form costs nothing and widens interoperability.
const P256_N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const HALF_N = P256_N / BigInt(2);

export function toLowS(compactJws: string): string {
  const parts = compactJws.split('.');
  if (parts.length !== 3) throw new Error('not a compact JWS');
  const sig = Buffer.from(parts[2], 'base64url');
  if (sig.length !== 64) throw new Error('ES256 signature must be 64 bytes (r || s)');
  const s = BigInt('0x' + sig.subarray(32).toString('hex'));
  if (s <= HALF_N) return compactJws;
  const lowS = Buffer.from((P256_N - s).toString(16).padStart(64, '0'), 'hex');
  return `${parts[0]}.${parts[1]}.${Buffer.concat([sig.subarray(0, 32), lowS]).toString('base64url')}`;
}
