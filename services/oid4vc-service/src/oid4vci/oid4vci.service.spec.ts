import { BadRequestException } from '@nestjs/common';
import { Oid4vciService } from './oid4vci.service';
import { MemoryStoreService } from '../session/memory-store.service';

// Covers the OID4VCI 1.0 final vs draft-13 differences: metadata format naming,
// proof / proofs input shapes, and the `credentials` array in the response.
describe('Oid4vciService 1.0 final / draft-13 compatibility', () => {
  const ORIGINAL_ENV = process.env;
  const OFFER_ID = 'offer-1';
  const CREDENTIAL = 'sd.jwt~disclosure~';
  let store: MemoryStoreService;
  let credentials: any;
  let schema: any;
  let tokens: any;
  let pop: any;

  const sdJwtCfg = {
    schemaId: 'did:schema:sd',
    version: '1.0.0',
    name: 'SdCred',
    tags: [],
    formats: ['vc+sd-jwt'],
    vct: 'https://issuer.example/vct/sd',
    display: [],
  };
  const ldpCfg = { ...sdJwtCfg, schemaId: 'did:schema:ldp', name: 'LdpCred', formats: ['ldp_vc'] };

  // Unsigned compact JWT: the service only decodes the payload before PopService.
  const popJwt = (nonce: string) =>
    ['e30', Buffer.from(JSON.stringify({ nonce })).toString('base64url'), 'sig'].join('.');

  const build = () => new Oid4vciService(store, credentials, schema, tokens, pop);

  const seed = async (extra: Record<string, any> = {}) => {
    await store.set(`oid4vc:offer:${OFFER_ID}`, {
      credentialConfigurationId: 'did:schema:sd',
      format: 'vc+sd-jwt',
      schemaId: 'did:schema:sd',
      schemaVersion: '1.0.0',
      schemaName: 'SdCred',
      vct: 'https://issuer.example/vct/sd',
      issuerDid: 'did:example:issuer',
      claims: { name: 'Alice' },
      preAuthCode: 'pre',
      txCodeRequired: false,
      tags: [],
      ...extra,
    }, 60);
    await store.set('oid4vc:nonce:n1', '1', 60);
  };

  beforeEach(() => {
    process.env = { ...ORIGINAL_ENV };
    delete process.env.DRAFT13_COMPAT_MODE;
    store = new MemoryStoreService();
    credentials = { issue: jest.fn().mockResolvedValue({ credential: CREDENTIAL }) };
    schema = { getOid4vciConfigs: jest.fn().mockResolvedValue([sdJwtCfg, ldpCfg]) };
    tokens = { validateAccessToken: jest.fn().mockResolvedValue({ sub: OFFER_ID }) };
    pop = {
      verifyJwtProof: jest.fn().mockResolvedValue({
        valid: true,
        holderDid: 'did:key:holder',
        holderJwk: { kty: 'OKP' },
      }),
    };
  });

  afterEach(() => {
    process.env = ORIGINAL_ENV;
  });

  describe('issuerMetadata', () => {
    it('1.0 mode: SD-JWT advertises dc+sd-jwt with vct; ldp_vc unchanged', async () => {
      const meta: any = await build().issuerMetadata();
      const supported = meta.credential_configurations_supported;
      expect(meta.credentials_supported).toBeUndefined();
      expect(supported['did:schema:sd'].format).toBe('dc+sd-jwt');
      expect(supported['did:schema:sd'].vct).toBeDefined();
      expect(supported['did:schema:ldp'].format).toBe('ldp_vc');
      expect(supported['did:schema:ldp'].credential_definition).toBeDefined();
      // OID4VCI 1.0 Appendix A.1.2: ldp_vc requires @context, as plain URL strings
      const ctx = supported['did:schema:ldp'].credential_definition['@context'];
      expect(ctx[0]).toBe('https://www.w3.org/2018/credentials/v1');
      expect(ctx.every((c: unknown) => typeof c === 'string')).toBe(true);
      expect(supported['did:schema:sd'].credential_definition).toBeUndefined();
      // signing algs: omitted (OPTIONAL) for ldp_vc, JWS alg for SD-JWT
      expect(supported['did:schema:ldp'].credential_signing_alg_values_supported).toBeUndefined();
      expect(supported['did:schema:sd'].credential_signing_alg_values_supported).toEqual(['ES256']);
    });

    it('draft-13 mode: SD-JWT stays vc+sd-jwt under credentials_supported', async () => {
      process.env.DRAFT13_COMPAT_MODE = 'true';
      const meta: any = await build().issuerMetadata();
      expect(meta.credential_configurations_supported).toBeUndefined();
      expect(meta.credentials_supported['did:schema:sd'].format).toBe('vc+sd-jwt');
    });
  });

  describe('credential', () => {
    it('accepts proof.jwt (draft 13) and returns credentials[] plus legacy fields', async () => {
      await seed();
      const res: any = await build().credential('Bearer t', { proof: { jwt: popJwt('n1') } });
      expect(res.credentials[0].credential).toEqual(res.credential);
      expect(res.credential).toBe(CREDENTIAL);
      expect(res.c_nonce).toEqual(expect.any(String));
      expect(res.format).toBe('vc+sd-jwt');
    });

    it('accepts proofs.jwt[0] (1.0 final) with the same result', async () => {
      await seed();
      const res: any = await build().credential('Bearer t', { proofs: { jwt: [popJwt('n1')] } });
      expect(res.credentials[0].credential).toEqual(res.credential);
      expect(res.credential).toBe(CREDENTIAL);
      expect(res.c_nonce).toEqual(expect.any(String));
      expect(res.format).toBe('vc+sd-jwt');
    });

    it('deferred path returns transaction_id and no credentials', async () => {
      await seed({ deferredClaimId: 'claim-1' });
      const svc: any = build();
      svc.isClaimReady = jest.fn().mockResolvedValue(false);
      const res: any = await svc.credential('Bearer t', { proof: { jwt: popJwt('n1') } });
      expect(res.transaction_id).toEqual(expect.any(String));
      expect(res).not.toHaveProperty('credentials');
      expect(credentials.issue).not.toHaveBeenCalled();
    });

    it('rejects a request without any proof', async () => {
      await seed();
      await expect(build().credential('Bearer t', {})).rejects.toBeInstanceOf(BadRequestException);
    });
  });
});
