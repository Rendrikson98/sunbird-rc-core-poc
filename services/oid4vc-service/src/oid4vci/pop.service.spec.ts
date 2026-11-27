import * as jose from 'jose';
import { PopService } from './pop.service';

const AUD = 'https://issuer.example';
const NONCE = 'n1';
const INLINE_ERR = 'inline jwk header not permitted when kid/iss names a non-self-contained DID (did:rcw:123)';

describe('PopService.verifyJwtProof', () => {
  const identityMock = { resolveDID: jest.fn() };
  let service: PopService;
  let privateKey: jose.KeyLike;
  let publicJwk: jose.JWK;
  let didJwk: string;

  // Signs a proof with `signer`, putting `jwk` in the header and `claims` in the payload.
  const sign = (claims: Record<string, unknown>, jwk: jose.JWK = publicJwk, signer = privateKey) =>
    new jose.SignJWT({ aud: AUD, nonce: NONCE, ...claims })
      .setProtectedHeader({ typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk })
      .sign(signer);

  beforeAll(async () => {
    const kp = await jose.generateKeyPair('ES256');
    privateKey = kp.privateKey as jose.KeyLike;
    publicJwk = await jose.exportJWK(kp.publicKey);
    didJwk = `did:jwk:${Buffer.from(JSON.stringify(publicJwk)).toString('base64url')}`;
  });

  beforeEach(() => {
    identityMock.resolveDID.mockReset();
    service = new PopService(identityMock as any);
  });

  it('accepts inline jwk with a non-DID iss (client_id) and derives did:jwk', async () => {
    const r = await service.verifyJwtProof(await sign({ iss: 'eudiw-abca' }), { audience: AUD, nonce: NONCE });
    expect(r.valid).toBe(true);
    expect(r.holderDid).toMatch(/^did:jwk:/);
    expect(r.holderDid).toBe(didJwk);
    expect(r.holderJwk).toEqual(publicJwk);
    expect(identityMock.resolveDID).not.toHaveBeenCalled();
  });

  it('accepts inline jwk with no iss and derives did:jwk', async () => {
    const r = await service.verifyJwtProof(await sign({}), { audience: AUD, nonce: NONCE });
    expect(r.valid).toBe(true);
    expect(r.holderDid).toBe(didJwk);
    expect(r.holderKid).toBeUndefined();
  });

  it('accepts inline jwk with iss equal to the matching did:jwk', async () => {
    const r = await service.verifyJwtProof(await sign({ iss: didJwk }), { audience: AUD, nonce: NONCE });
    expect(r.valid).toBe(true);
    expect(r.holderDid).toBe(didJwk);
    expect(identityMock.resolveDID).not.toHaveBeenCalled();
  });

  it('rejects inline jwk alongside a registry-resolved DID iss (did:rcw)', async () => {
    const r = await service.verifyJwtProof(await sign({ iss: 'did:rcw:123' }), { audience: AUD, nonce: NONCE });
    expect(r.valid).toBe(false);
    expect(r.error).toContain(INLINE_ERR);
  });

  it('names the real rule when kid (a thumbprint, not a DID) comes with jwk', async () => {
    const thumb = await jose.calculateJwkThumbprint(publicJwk);
    const proof = await new jose.SignJWT({ aud: AUD, nonce: NONCE })
      .setProtectedHeader({ typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk: publicJwk, kid: thumb })
      .sign(privateKey);
    const r = await service.verifyJwtProof(proof, { audience: AUD, nonce: NONCE });
    expect(r.valid).toBe(false);
    expect(r.error).toContain('both kid and jwk');
    expect(r.error).toContain('Appendix F.1');
    expect(r.error).not.toContain('registry');
  });

  it('rejects a wrong nonce', async () => {
    const r = await service.verifyJwtProof(await sign({ nonce: 'bad' }), { audience: AUD, nonce: NONCE });
    expect(r).toMatchObject({ valid: false, error: 'PoP nonce mismatch' });
  });

  it('rejects a wrong audience', async () => {
    const r = await service.verifyJwtProof(await sign({ aud: 'https://other' }), { audience: AUD, nonce: NONCE });
    expect(r).toMatchObject({ valid: false, error: 'PoP audience mismatch' });
  });

  it('rejects a signature made by a different key than the jwk header', async () => {
    const other = await jose.generateKeyPair('ES256');
    const jwt = await sign({}, publicJwk, other.privateKey as jose.KeyLike);
    const r = await service.verifyJwtProof(jwt, { audience: AUD, nonce: NONCE });
    expect(r.valid).toBe(false);
  });
});
