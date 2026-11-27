import { RenderingUtilsService, buildValidationUrl } from './rendering.utils.service';

// each render also builds the PixelPass `qr`, which is slow
jest.setTimeout(30000);

describe('RenderingUtilsService', () => {
  const service = new RenderingUtilsService();
  const cred = (subject: object) =>
    ({ id: 'did:rcw:abc-1', credentialSubject: { ...subject } } as any);

  it('builds the validation url by appending or replacing {id}', () => {
    expect(buildValidationUrl('http://x/v.html?id=', 'did:rcw:1')).toBe('http://x/v.html?id=did%3Arcw%3A1');
    expect(buildValidationUrl('http://x/{id}/ok', 'a')).toBe('http://x/a/ok');
    expect(buildValidationUrl('', 'a')).toBeNull();
  });

  it('exposes the validation variables, header first', async () => {
    process.env.CREDENTIAL_VALIDATION_URL = 'http://env/v.html?id=';
    const tpl = '{{credentialId}}|{{{validationUrl}}}|{{validationPage}}|{{#if validationQr}}qr{{/if}}';
    expect(await service.compileHBSTemplate(cred({}), tpl)).toBe(
      'did:rcw:abc-1|http://env/v.html?id=did%3Arcw%3Aabc-1|http://env/v.html|qr'
    );
    expect(await service.compileHBSTemplate(cred({}), '{{validationPage}}', 'http://hdr/c.html?id=')).toBe('http://hdr/c.html');
    delete process.env.CREDENTIAL_VALIDATION_URL;
    expect(await service.compileHBSTemplate(cred({}), '{{#if validationQr}}qr{{else}}none{{/if}}')).toBe('none');
  });

  it('registers eq, replace, formatDate and formatNumber', async () => {
    const tpl =
      '{{#if (eq grau "Bacharelado")}}B{{/if}}|{{replace inst "Universidade DPI" "DPI University"}}|' +
      '{{formatDate d "pt-BR"}}|{{formatDate d "en-US"}}|{{formatNumber n 1 "pt-BR"}}|{{formatNumber vazio 1 "pt-BR"}}';
    const out = await service.compileHBSTemplate(
      cred({ grau: 'Bacharelado', inst: 'Universidade DPI', d: '2025-12-12', n: 8.47 }),
      tpl
    );
    expect(out).toBe('B|DPI University|12/12/2025|December 12, 2025|8,5|');
  });
});
