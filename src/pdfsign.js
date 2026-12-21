'use strict';

const { PDFDocument } = require('pdf-lib');
const { pdflibAddPlaceholder } = require('@signpdf/placeholder-pdf-lib');
const { SignPdf, Signer } = require('@signpdf/signpdf');
const { buildCmsDetached, verifyCmsDetached, readTlv } = require('./cms');

const DEFAULT_REASON = 'Documento adjunto a presentación electrónica';
const DEFAULT_SIGNATURE_LENGTH = 16384; // capacidad en bytes del hex placeholder (2x en el PDF)

class TokenCmsSigner extends Signer {
  constructor({ certRecord, signer, hashAlg = 'sha256' }) {
    super();
    this.certRecord = certRecord;
    this.signer = signer;
    this.hashAlg = hashAlg;
  }

  async sign(pdfBuffer, signingTime) {
    const { cmsDer } = buildCmsDetached({
      content: pdfBuffer,
      certRecord: this.certRecord,
      signer: this.signer,
      hashAlg: this.hashAlg,
      signingTime: signingTime instanceof Date ? signingTime : new Date(),
    });
    return cmsDer;
  }
}

async function signPdfDetached({ pdfBuffer, certRecord, signer, hashAlg = 'sha256', reason, signingTime = new Date() }) {
  if (!Buffer.isBuffer(pdfBuffer) || pdfBuffer.length < 8) throw new Error('PDF vacío o inválido');
  if (pdfBuffer.subarray(0, 5).toString('latin1') !== '%PDF-') throw new Error('El archivo no comienza con %PDF-');
  const pdfDoc = await PDFDocument.load(pdfBuffer, { updateMetadata: false });
  if (pdfDoc.getPageCount() < 1) throw new Error('El PDF no tiene páginas');
  pdflibAddPlaceholder({
    pdfDoc,
    pdfPage: pdfDoc.getPage(0),
    reason: reason || DEFAULT_REASON,
    contactInfo: '',
    name: 'FlameXSign',
    location: '',
    signingTime,
    signatureLength: DEFAULT_SIGNATURE_LENGTH,
    subFilter: 'adbe.pkcs7.detached',
    widgetRect: [0, 0, 0, 0],
    appName: 'FlameXSign',
  });
  const withPlaceholder = Buffer.from(await pdfDoc.save({ useObjectStreams: false }));
  const signerImpl = new TokenCmsSigner({ certRecord, signer, hashAlg });
  const signed = await new SignPdf().sign(withPlaceholder, signerImpl, signingTime);
  return Buffer.from(signed);
}

function extractPdfSignature(pdfBuffer) {
  const buf = Buffer.from(pdfBuffer);
  const latin = buf.toString('latin1');
  const brMatch = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(latin);
  if (!brMatch) throw new Error('PDF: no se encontró /ByteRange');
  const byteRange = brMatch.slice(1).map(Number);
  const brEnd = brMatch.index + brMatch[0].length;
  const contentsTag = latin.indexOf('/Contents', brEnd);
  if (contentsTag < 0) throw new Error('PDF: no se encontró /Contents');
  const lt = latin.indexOf('<', contentsTag);
  const gt = latin.indexOf('>', lt);
  if (lt < 0 || gt < 0) throw new Error('PDF: /Contents inválido');
  const hex = latin.slice(lt + 1, gt).replace(/\s+/g, '');
  if (!/^[0-9a-fA-F]+$/.test(hex)) throw new Error('PDF: /Contents no es hexadecimal');
  const rawContents = Buffer.from(hex, 'hex');
  let cmsLength = rawContents.length;
  try {
    const tlv = readTlv(rawContents, 0);
    if (tlv.contentEnd <= rawContents.length) cmsLength = tlv.contentEnd;
  } catch (_) { /* usar todo */ }
  const cmsDer = rawContents.subarray(0, cmsLength);
  const [a, b, c, d] = byteRange;
  if (a !== 0) throw new Error('PDF: ByteRange debe comenzar en 0');
  if (b !== lt) throw new Error('PDF: ByteRange no coincide con /Contents');
  if (c !== gt + 1) throw new Error('PDF: ByteRange no coincide con el fin de /Contents');
  if (c + d !== buf.length) throw new Error('PDF: ByteRange no cubre el archivo completo');
  const content = Buffer.concat([buf.subarray(a, a + b), buf.subarray(c, c + d)]);
  const subFilterMatch = /\/SubFilter\s*\/([A-Za-z0-9._-]+)/.exec(latin.slice(0, brEnd));
  return {
    cmsDer,
    content,
    byteRange,
    rawContentsLength: rawContents.length,
    subFilter: subFilterMatch ? subFilterMatch[1] : null,
  };
}

function verifyPdfSignature(pdfBuffer, opts = {}) {
  const ex = extractPdfSignature(pdfBuffer);
  if (ex.subFilter && ex.subFilter !== 'adbe.pkcs7.detached') {
    throw new Error('PDF: SubFilter no soportado: ' + ex.subFilter);
  }
  const res = verifyCmsDetached(ex.cmsDer, ex.content, opts);
  return { ...res, byteRange: ex.byteRange, subFilter: ex.subFilter };
}

module.exports = { signPdfDetached, verifyPdfSignature, extractPdfSignature, DEFAULT_REASON };
