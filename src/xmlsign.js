'use strict';

const { DOMParser, XMLSerializer } = require('@xmldom/xmldom');
const { SignedXml } = require('xml-crypto');
const { parseCertificate, certToInfo } = require('./certutil');

const XMLDSIG_NS = 'http://www.w3.org/2000/09/xmldsig#';
const C14N_INCLUSIVE = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
const C14N_EXCLUSIVE = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

const HASH_ALGS = {
  sha1: {
    hash: 'sha1',
    sigUri: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
    digestUri: 'http://www.w3.org/2000/09/xmldsig#sha1',
  },
  sha256: {
    hash: 'sha256',
    sigUri: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    digestUri: 'http://www.w3.org/2001/04/xmlenc#sha256',
  },
  sha384: {
    hash: 'sha384',
    sigUri: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
    digestUri: 'http://www.w3.org/2001/04/xmldsig-more#sha384',
  },
  sha512: {
    hash: 'sha512',
    sigUri: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
    digestUri: 'http://www.w3.org/2001/04/xmlenc#sha512',
  },
};

function pickHash(options = []) {
  const opts = new Set(options || []);
  if (opts.has('XSIGN_OPTION_SHA512')) return 'sha512';
  if (opts.has('XSIGN_OPTION_SHA384')) return 'sha384';
  if (opts.has('XSIGN_OPTION_SHA1')) return 'sha1';
  return 'sha256';
}

function pickC14n(options = []) {
  const opts = new Set(options || []);
  if (opts.has('XSIGN_EXCLUSIVE_CANON')) return C14N_EXCLUSIVE;
  return C14N_INCLUSIVE;
}

function parseXmlInput(raw) {
  if (typeof raw !== 'string' || !raw.length) throw new Error('XML vacío');
  let xml = raw.replace(/^\uFEFF/, '');
  if (xml.startsWith('XML:')) xml = xml.slice(4);
  if (!xml.trim().startsWith('<')) throw new Error('El contenido XML no es válido');
  const errors = [];
  const parser = new DOMParser({
    onError: (level, message) => {
      if (level === 'error' || level === 'fatalError') errors.push(String(message));
    },
  });
  const doc = parser.parseFromString(xml, 'text/xml');
  if (errors.length) throw new Error('XML inválido');
  const root = doc.documentElement;
  if (!root) throw new Error('XML sin elemento raíz');
  return { xml, doc, root };
}

function selectTargetPath(xmlNodePaths) {
  // SCBA envía ["X;@"]. En la sintaxis de proXSign eso referencia el elemento raíz.
  const p = Array.isArray(xmlNodePaths) && xmlNodePaths.length ? String(xmlNodePaths[0]) : 'X;@';
  if (!p || p === 'X;@' || p === '0;X;@' || p === '/*' || p === '/') return '/*';
  if (p.startsWith('/')) return p;
  if (p.includes(';@')) return '/*';
  return '/*';
}

function signXmlEnveloped({ xml: rawXml, certRecord, signer, options = [], xmlNodePaths = ['X;@'], URIId = [''], sigId }) {
  const { xml, root } = parseXmlInput(rawXml);
  const hashAlg = pickHash(options);
  const alg = HASH_ALGS[hashAlg];
  const c14nUri = pickC14n(options);
  const uriId = Array.isArray(URIId) && URIId.length ? String(URIId[0] || '') : '';

  let inputXml = xml;
  if (uriId) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(xml, 'text/xml');
    const r = doc.documentElement;
    if (r && !r.getAttribute('Id') && !r.getAttribute('ID') && !r.getAttribute('id')) {
      r.setAttribute('Id', uriId);
    }
    inputXml = new XMLSerializer().serializeToString(doc);
  }

  const xpath = selectTargetPath(xmlNodePaths);
  const sig = new SignedXml({
    signatureAlgorithm: alg.sigUri,
    canonicalizationAlgorithm: c14nUri,
    getKeyInfoContent: ({ prefix }) => {
      const p = prefix ? `${prefix}:` : '';
      return `<${p}X509Data><${p}X509Certificate>${certRecord.der.toString('base64')}</${p}X509Certificate></${p}X509Data>`;
    },
  });
  sig.addReference({
    xpath,
    transforms: [ENVELOPED, c14nUri],
    digestAlgorithm: alg.digestUri,
    uri: uriId ? '#' + uriId : '',
    isEmptyUri: !uriId,
  });

  // Firma externa: la clave privada nunca sale del token. El callback signer(data, hashAlg) devuelve Buffer.
  sig.calculateSignatureValue = function (doc) {
    const signedInfoCanon = this.getCanonSignedInfoXml(doc);
    const signature = signer(Buffer.from(signedInfoCanon, 'utf8'), hashAlg);
    if (!Buffer.isBuffer(signature) || !signature.length) throw new Error('Firma XML vacía');
    this.signatureValue = signature.toString('base64');
  };

  const attrs = {};
  if (sigId) attrs.Id = String(sigId);
  sig.computeSignature(inputXml, {
    prefix: 'ds',
    attrs,
    location: { reference: xpath, action: 'append' },
  });
  let signedXml = sig.getSignedXml();
  if (/^\s*<\?xml/i.test(xml) && !/^\s*<\?xml/i.test(signedXml)) {
    const decl = xml.match(/^\s*<\?xml[^>]*\?>/i);
    if (decl) signedXml = decl[0].trim() + '\n' + signedXml.replace(/^\s+/, '');
  }
  return { signedXml, hashAlg, signatureMechanism: null };
}

function verifyXmlSignature(xml, expectedCertDer = null) {
  if (typeof xml !== 'string') xml = Buffer.isBuffer(xml) ? xml.toString('utf8') : String(xml || '');
  const parser = new DOMParser();
  const doc = parser.parseFromString(xml, 'text/xml');
  if (!doc || !doc.documentElement) throw new Error('XML inválido');
  const sig = new SignedXml();
  const sigNodes = sig.findSignatures(doc);
  if (!sigNodes.length) throw new Error('No se encontró firma XMLDSig');
  sig.loadSignature(sigNodes[0]);
  const certPem = SignedXml.getCertFromKeyInfo(sig.keyInfo);
  if (!certPem) throw new Error('La firma XML no incluye certificado X.509');
  const der = Buffer.from(certPem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
  const cert = parseCertificate(der);
  if (expectedCertDer && Buffer.compare(cert.der, Buffer.from(expectedCertDer)) !== 0) {
    throw new Error('El certificado de la firma XML no coincide con el esperado');
  }
  sig.publicCert = cert.pem;
  const valid = sig.checkSignature(xml);
  if (!valid) throw new Error('Firma XMLDSig inválida');
  return {
    valid: true,
    signer: cert,
    certInfo: certToInfo(cert),
    signatureCount: sigNodes.length,
  };
}

module.exports = { signXmlEnveloped, verifyXmlSignature, pickHash, HASH_ALGS, XMLDSIG_NS };
