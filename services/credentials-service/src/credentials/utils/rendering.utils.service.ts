import {
  Injectable,
  InternalServerErrorException,
  Logger,
} from '@nestjs/common';
import { W3CCredential } from 'vc.types';
import { JwtCredentialSubject } from 'src/app.interface';
// eslint-disable-next-line @typescript-eslint/no-var-requires
const wkhtmltopdf = require('wkhtmltopdf');
import * as Handlebars from 'handlebars';
import * as QRCode from 'qrcode';
import {generateQRCode } from '@mosip/pixelpass';

// Template helpers (the service's Handlebars has none by default).
Handlebars.registerHelper('eq', (a, b) => a === b);
Handlebars.registerHelper('replace', (s, from, to) =>
  s == null ? '' : String(s).split(String(from)).join(to == null ? '' : String(to))
);
// formatDate date "pt-BR" -> 12/12/2025; formatDate date "en-US" -> December 12, 2025
Handlebars.registerHelper('formatDate', (value, locale) => {
  if (!value) return '';
  const lang = typeof locale === 'string' ? locale : 'pt-BR';
  const d = new Date(value);
  if (isNaN(d.getTime())) return String(value);
  return d.toLocaleDateString(lang, {
    // a bare date is midnight UTC; a timestamp is shown in Brazilian time
    timeZone: /^\d{4}-\d{2}-\d{2}$/.test(String(value)) ? 'UTC' : 'America/Sao_Paulo',
    ...(lang.startsWith('en')
      ? { year: 'numeric', month: 'long', day: 'numeric' }
      : { year: 'numeric', month: '2-digit', day: '2-digit' }),
  });
});
// formatNumber value 1 "pt-BR" -> 8,5
Handlebars.registerHelper('formatNumber', (value, digits, locale) => {
  const n = Number(value);
  if (value === null || value === undefined || value === '' || isNaN(n)) return '';
  const fd = typeof digits === 'number' ? digits : 2;
  const lang = typeof locale === 'string' ? locale : 'pt-BR';
  return n.toLocaleString(lang, { minimumFractionDigits: fd, maximumFractionDigits: fd });
});

/** Public validation link: `{id}` in the base is replaced by the id, otherwise the id is appended. */
export function buildValidationUrl(base: string, id: string): string | null {
  if (!base || !id) return null;
  const encoded = encodeURIComponent(id);
  return base.includes('{id}') ? base.split('{id}').join(encoded) : base + encoded;
}

@Injectable()
export class RenderingUtilsService {
  private logger = new Logger(RenderingUtilsService.name);

  async generateQR(cred: W3CCredential) {
    try {
      if(!QRCode) {
        console.log("library QRCode is not loaded!");
      }
      let qrData = `${process.env.CREDENTIAL_SERVICE_BASE_URL}/credentials/${cred.id}/verify`;
      if(process?.env?.QR_TYPE === "W3C_VC") {
        return generateQRCode(JSON.stringify(cred))
      }
      return generateQRCode(qrData);
    } catch (err) {
      console.log(err);
      this.logger.error('Error rendering QR: ', err);
      throw new InternalServerErrorException('Error rendering QR');
    }
  }

  async compileHBSTemplate(
    credential: W3CCredential,
    template: string,
    validationBase?: string
  ): Promise<string> {
    try {
      const subject: JwtCredentialSubject = credential.credentialSubject;
      subject['qr'] = await this.generateQR(credential);
      subject['credentialId'] = credential.id;
      // the request's validationurl header wins over the service-wide default
      const validationUrl = buildValidationUrl(
        validationBase || process.env.CREDENTIAL_VALIDATION_URL,
        credential.id as string
      );
      if (validationUrl) {
        subject['validationUrl'] = validationUrl;
        subject['validationPage'] = validationUrl.split('?')[0];
        subject['validationQr'] = await QRCode.toDataURL(validationUrl, { margin: 1, width: 240 });
      }
      return Handlebars.compile(template)(subject);
    } catch (err) {
      this.logger.error('Error compiling HBS template: ', err);
      throw new InternalServerErrorException('Error compiling HBS template');
    }
  }

  async renderAsPDF(credential: W3CCredential, template: string, validationBase?: string) {
    try {
      const data = await this.compileHBSTemplate(credential, template, validationBase);
      // wkhtmltopdf ignores CSS @page, so the template declares its orientation in a meta tag
      const landscape = /<meta[^>]+name=["']pdf-orientation["'][^>]+content=["']landscape["']/i.test(template || '');
      return wkhtmltopdf(data, {
        pageSize: 'A4',
        orientation: landscape ? 'Landscape' : 'Portrait',
        disableExternalLinks: true,
        disableInternalLinks: true,
        disableJavascript: true,
        encoding: 'UTF-8',
      });
    } catch (err) {
      console.log(err);
      this.logger.error('Error rendering PDF: ', err);
      throw new InternalServerErrorException('Error rendering PDF');
    }
  }
}
