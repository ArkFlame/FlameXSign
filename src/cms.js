'use strict';

const crypto = require('crypto');
const { parseCertificate } = require('./certutil');

// ---------- Minimal DER encoder ----------
function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let x = n;
  while (x > 0) { bytes.unshift(x & 0xff); x >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function der(tag, content) {
  const c = Buffer.isBuffer(content) ? content : Buffer.from(content || []);
  return Buffer.concat([Buffer.from([tag]), derLen(c.length), c]);
}

function derSeq(items) {
  return der(0x30, Buffer.concat(items || []));
}

function derSet(items) {
  const sorted = (items || []).slice().sort((a, b) => Buffer.compare(a, b));
  return der(0x31, Buffer.concat(sorted));
}

function derInt(value) {
  let b;
  if (Buffer.isBuffer(value)) b = Buffer.from(value);
  else if (typeof value === 'bigint') {
    let hex = value.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    b = Buffer.from(hex, 'hex');
  } else {
    let n = Number(value);
    if (n === 0) b = Buffer.from([0]);
    else {
      const bytes = [];
      while (n > 0) { bytes.unshift(n & 0xff); n = Math.floor(n / 256); }
      b = Buffer.from(bytes);
    }
  }
  if (b.length === 0) b = Buffer.from([0]);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return der(0x02, b);
}

function oidToBuffer(oid) {
  const parts = String(oid).split('.').map((x) => BigInt(x));
  const out = [Number(parts[0] * 40n + parts[1])];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    if (v === 0n) { out.push(0); continue; }
    const tmp = [];
    while (v > 0n) { tmp.unshift(Number(v & 0x7fn)); v >>= 7n; }
    for (let j = 0; j < tmp.length - 1; j++) tmp[j] |= 0x80;
    out.push(...tmp);
  }
  return Buffer.from(out);
}

function derOid(oid) {
  return der(0x06, oidToBuffer(oid));
}

function derOctet(buf) {
  return der(0x04, Buffer.from(buf));
}

function derNull() {
  return Buffer.from([0x05, 0x00]);
}

function derUtcTime(date) {
  const d = date instanceof Date ? date : new Date(date);
  const pad = (n) => String(n).padStart(2, '0');
  const yy = pad(d.getUTCFullYear() % 100);
  const s = yy + pad(d.getUTCMonth() + 1) + pad(d.getUTCDate()) + pad(d.getUTCHours()) + pad(d.getUTCMinutes()) + pad(d.getUTCSeconds()) + 'Z';
  return der(0x17, Buffer.from(s, 'ascii'));
}

// ---------- Minimal DER parser ----------
function readTlv(buf, offset = 0) {
  if (offset >= buf.length) throw new Error('DER truncado');
  const tag = buf[offset];
  let pos = offset + 1;
  if (pos >= buf.length) throw new Error('DER truncado (largo)');
  let len = buf[pos++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || pos + n > buf.length) throw new Error('Largo DER inválido');
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[pos++];
  }
  const contentStart = pos;
  const contentEnd = pos + len;
  if (contentEnd > buf.length) throw new Error('DER truncado (contenido)');
  return {
    tag,
    length: len,
    headerLen: contentStart - offset,
    contentStart,
    contentEnd,
    raw: buf.subarray(offset, contentEnd),
    content: buf.subarray(contentStart, contentEnd),
  };
}

function parseChildren(tlvOrBuf) {
  const buf = Buffer.isBuffer(tlvOrBuf) ? tlvOrBuf : tlvOrBuf.content;
  const out = [];
  let off = 0;
  while (off < buf.length) {
    const t = readTlv(buf, off);
    out.push(t);
    off = t.contentEnd;
  }
  return out;
}

function decodeOid(content) {
  const parts = [];
  let first = content[0];
  parts.push(Math.floor(first / 40), first % 40);
  let val = 0;
  for (let i = 1; i < content.length; i++) {
    val = (val << 7) | (content[i] & 0x7f);
    if (!(content[i] & 0x80)) { parts.push(val); val = 0; }
  }
  return parts.join('.');
}

const OID = {
  data: '1.2.840.113549.1.7.1',
  signedData: '1.2.840.113549.1.7.2',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  signingTime: '1.2.840.113549.1.9.5',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47',
  rsaEncryption: '1.2.840.113549.1.1.1',
  sha1: '1.3.14.3.2.26',
  sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3',
};

const DIGEST_BY_HASH = {
  sha1: { oid: OID.sha1, hash: 'sha1', len: 20 },
  sha256: { oid: OID.sha256, hash: 'sha256', len: 32 },
  sha384: { oid: OID.sha384, hash: 'sha384', len: 48 },
  sha512: { oid: OID.sha512, hash: 'sha512', len: 64 },
};

const HASH_BY_OID = Object.fromEntries(Object.entries(DIGEST_BY_HASH).map(([k, v]) => [v.oid, v.hash]));

function algId(oid, withNull = true) {
  return derSeq(withNull ? [derOid(oid), derNull()] : [derOid(oid)]);
}

function extractIssuerAndSerial(certDer) {
  const cert = readTlv(certDer, 0);
  const certKids = parseChildren(cert);
  const tbs = certKids[0];
  if (!tbs || tbs.tag !== 0x30) throw new Error('Certificado X.509 inválido');
  const tbsKids = parseChildren(tbs);
  let serialIdx = 0;
  if (tbsKids[0] && tbsKids[0].tag === 0xa0) serialIdx = 1;
  const serial = tbsKids[serialIdx];
  const issuer = tbsKids[serialIdx + 2];
  if (!serial || serial.tag !== 0x02 || !issuer || issuer.tag !== 0x30) {
    throw new Error('No se pudo extraer emisor/serie del certificado');
  }
  return { issuerRaw: Buffer.from(issuer.raw), serialRaw: Buffer.from(serial.raw) };
}

function buildSignedAttribute(oid, valueDer) {
  return derSeq([derOid(oid), derSet([valueDer])]);
}

function buildSigningCertificateV2(certDer, hashName = 'sha256') {
  const info = DIGEST_BY_HASH[hashName] || DIGEST_BY_HASH.sha256;
  const certHash = crypto.createHash(info.hash).update(certDer).digest();
  const essCertId = derSeq([derOctet(certHash)]); // hashAlgorithm omitted = default SHA-256
  const certs = derSeq([essCertId]);
  const signingCertV2 = derSeq([certs]);
  return buildSignedAttribute(OID.signingCertificateV2, signingCertV2);
}

function buildCmsDetached({ content, certRecord, signer, hashAlg = 'sha256', signingTime = new Date() }) {
  const info = DIGEST_BY_HASH[hashAlg];
  if (!info) throw new Error('Hash no soportado para CMS: ' + hashAlg);
  const certDer = certRecord.der;
  const contentHash = crypto.createHash(info.hash).update(content).digest();
  const { issuerRaw, serialRaw } = extractIssuerAndSerial(certDer);

  const attrs = [
    buildSignedAttribute(OID.contentType, derOid(OID.data)),
    buildSignedAttribute(OID.messageDigest, derOctet(contentHash)),
    buildSignedAttribute(OID.signingTime, derUtcTime(signingTime)),
  ];
  if (hashAlg === 'sha256') attrs.push(buildSigningCertificateV2(certDer, 'sha256'));
  attrs.sort((a, b) => Buffer.compare(a, b));
  const attrsSetForSign = der(0x31, Buffer.concat(attrs));
  const attrsImplicit = der(0xa0, Buffer.concat(attrs));

  const signature = signer(attrsSetForSign, hashAlg);
  if (!Buffer.isBuffer(signature) || !signature.length) throw new Error('Firma CMS vacía');

  const digestAlg = algId(info.oid, true);
  const signerInfo = derSeq([
    derInt(1),
    derSeq([issuerRaw, serialRaw]),
    digestAlg,
    attrsImplicit,
    algId(OID.rsaEncryption, true),
    derOctet(signature),
  ]);

  const encapContentInfo = derSeq([derOid(OID.data)]);
  const signedData = derSeq([
    derInt(1),
    derSet([digestAlg]),
    encapContentInfo,
    der(0xa0, certDer),
    derSet([signerInfo]),
  ]);
  const contentInfo = derSeq([
    derOid(OID.signedData),
    der(0xa0, signedData),
  ]);
  return { cmsDer: contentInfo, contentHash, signingTime };
}

function parseSigningCertificateV2(valueTlv) {
  // Attribute value is a SET containing SigningCertificateV2 SEQUENCE
  const setKids = parseChildren(valueTlv);
  if (!setKids.length) return null;
  const scv2 = parseChildren(setKids[0]);
  if (!scv2.length) return null;
  const certs = parseChildren(scv2[0]);
  if (!certs.length) return null;
  const ess = parseChildren(certs[0]);
  for (const item of ess) {
    if (item.tag === 0x04) return item.content;
  }
  return null;
}

function verifyCmsDetached(cmsDer, content, opts = {}) {
  const buf = Buffer.from(cmsDer);
  const ci = readTlv(buf, 0);
  if (ci.tag !== 0x30) throw new Error('CMS: ContentInfo inválido');
  const ciKids = parseChildren(ci);
  if (!ciKids[0] || ciKids[0].tag !== 0x06 || decodeOid(ciKids[0].content) !== OID.signedData) {
    throw new Error('CMS: no es SignedData');
  }
  const explicit = ciKids[1];
  if (!explicit || explicit.tag !== 0xa0) throw new Error('CMS: contenido SignedData ausente');
  const sd = readTlv(explicit.content, 0);
  if (sd.tag !== 0x30) throw new Error('CMS: SignedData inválido');
  const sdKids = parseChildren(sd);
  let idx = 0;
  const version = sdKids[idx++];
  const digestAlgs = sdKids[idx++];
  const encap = sdKids[idx++];
  let certsTlv = null;
  let signerInfos = null;
  while (idx < sdKids.length) {
    const k = sdKids[idx++];
    if (k.tag === 0xa0) certsTlv = k;
    else if (k.tag === 0xa1) { /* crls */ }
    else if (k.tag === 0x31) signerInfos = k;
  }
  if (!digestAlgs || !encap || !signerInfos) throw new Error('CMS: estructura incompleta');
  const certs = [];
  if (certsTlv) {
    for (const c of parseChildren(certsTlv)) {
      if (c.tag === 0x30) {
        try { certs.push(parseCertificate(Buffer.from(c.raw))); } catch (_) { /* ignore non-X509 */ }
      }
    }
  }
  const signerInfosKids = parseChildren(signerInfos);
  if (!signerInfosKids.length) throw new Error('CMS: sin SignerInfo');
  const si = parseChildren(signerInfosKids[0]);
  // version, sid, digestAlgorithm, [signedAttrs], signatureAlgorithm, signature
  const sid = si[1];
  const digestAlg = si[2];
  let p = 3;
  let signedAttrsTlv = null;
  if (si[p] && si[p].tag === 0xa0) { signedAttrsTlv = si[p]; p++; }
  const sigAlg = si[p++];
  const signatureTlv = si[p++];
  if (!sid || !digestAlg || !signatureTlv || signatureTlv.tag !== 0x04) throw new Error('CMS: SignerInfo inválido');
  const digestOid = decodeOid(parseChildren(digestAlg)[0].content);
  const hashName = HASH_BY_OID[digestOid];
  if (!hashName) throw new Error('CMS: algoritmo de digest no soportado ' + digestOid);
  const sigOid = sigAlg && sigAlg.tag === 0x30 ? decodeOid(parseChildren(sigAlg)[0].content) : null;
  if (sigOid && sigOid !== OID.rsaEncryption) throw new Error('CMS: algoritmo de firma no soportado ' + sigOid);

  // match certificate by issuer+serial
  const sidKids = parseChildren(sid);
  let signerCert = null;
  if (sidKids.length === 2) {
    const sidIssuer = sidKids[0].raw;
    const sidSerial = sidKids[1].raw;
    signerCert = certs.find((c) => {
      try {
        const e = extractIssuerAndSerial(c.der);
        return Buffer.compare(e.issuerRaw, sidIssuer) === 0 && Buffer.compare(e.serialRaw, sidSerial) === 0;
      } catch (_) { return false; }
    }) || null;
  }
  if (!signerCert && certs.length === 1) signerCert = certs[0];
  if (!signerCert) throw new Error('CMS: certificado del firmante no encontrado');
  if (opts.expectedCertDer && Buffer.compare(signerCert.der, Buffer.from(opts.expectedCertDer)) !== 0) {
    throw new Error('CMS: el certificado del firmante no coincide con el esperado');
  }

  let signatureValid = false;
  let digestMatches = false;
  let attrs = {};
  if (signedAttrsTlv) {
    const raw = Buffer.from(signedAttrsTlv.raw);
    raw[0] = 0x31; // implicit [0] -> SET OF for signature verification
    signatureValid = crypto.verify(hashName, raw, { key: signerCert.x509.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, signatureTlv.content);
    for (const attr of parseChildren(signedAttrsTlv)) {
      const kids = parseChildren(attr);
      if (kids.length !== 2) continue;
      const oid = decodeOid(kids[0].content);
      if (oid === OID.messageDigest) {
        const vals = parseChildren(kids[1]);
        if (vals[0] && vals[0].tag === 0x04) {
          const expected = crypto.createHash(hashName).update(content).digest();
          digestMatches = Buffer.compare(vals[0].content, expected) === 0;
          attrs.messageDigest = vals[0].content.toString('hex');
        }
      } else if (oid === OID.contentType) {
        const vals = parseChildren(kids[1]);
        if (vals[0] && vals[0].tag === 0x06) attrs.contentType = decodeOid(vals[0].content);
      } else if (oid === OID.signingTime) {
        const vals = parseChildren(kids[1]);
        if (vals[0] && (vals[0].tag === 0x17 || vals[0].tag === 0x18)) attrs.signingTime = vals[0].content.toString('ascii');
      } else if (oid === OID.signingCertificateV2) {
        const certHash = parseSigningCertificateV2(kids[1]);
        if (certHash) {
          const actual = crypto.createHash('sha256').update(signerCert.der).digest();
          attrs.signingCertHashMatches = Buffer.compare(certHash, actual) === 0;
        }
      }
    }
  } else {
    // No signed attrs: signature is over content directly
    signatureValid = crypto.verify(hashName, content, { key: signerCert.x509.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, signatureTlv.content);
    digestMatches = signatureValid;
  }
  const valid = Boolean(signatureValid && digestMatches && attrs.signingCertHashMatches !== false && (!attrs.contentType || attrs.contentType === OID.data));
  return {
    valid,
    signatureValid,
    digestMatches,
    signedAttributes: attrs,
    signer: signerCert,
    hashAlg: hashName,
    cmsLength: buf.length,
  };
}

module.exports = {
  OID, DIGEST_BY_HASH, HASH_BY_OID,
  der, derSeq, derSet, derInt, derOid, derOctet, derNull, derUtcTime,
  readTlv, parseChildren, decodeOid, algId,
  extractIssuerAndSerial, buildCmsDetached, verifyCmsDetached,
};
