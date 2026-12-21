'use strict';

const crypto = require('crypto');

function parseDn(dn) {
  // Node returns newline-separated "key=value" lines; keep a stable display form.
  const lines = String(dn || '').split('\n').map((s) => s.trim()).filter(Boolean);
  const map = {};
  for (const line of lines) {
    const idx = line.indexOf('=');
    if (idx > 0) map[line.slice(0, idx)] = line.slice(idx + 1);
  }
  return { lines, map, cn: map.CN || map.CN || '' };
}

function hexPairs(buf) {
  return Buffer.from(buf).toString('hex').replace(/(..)(?=.)/g, '$1 ');
}

function parseCertificate(der) {
  const raw = Buffer.from(der);
  const x509 = new crypto.X509Certificate(raw);
  const sha1 = crypto.createHash('sha1').update(raw).digest();
  const sha256 = crypto.createHash('sha256').update(raw).digest();
  const subject = parseDn(x509.subject);
  const issuer = parseDn(x509.issuer);
  const pem = x509.toString();
  return {
    der: raw,
    pem,
    x509,
    sha1,
    sha256,
    certHash: hexPairs(sha1),
    certHashB64: sha1.toString('base64'),
    sha256Hex: sha256.toString('hex'),
    sha256B64: sha256.toString('base64'),
    subject: subject.cn || subject.lines.join(', '),
    subjectDN: subject.lines.join(', '),
    issuer: issuer.cn || issuer.lines.join(', '),
    issuerDN: issuer.lines.join(', '),
    serialNumber: x509.serialNumber,
    validFrom: new Date(x509.validFrom),
    validTo: new Date(x509.validTo),
    validFromISO: new Date(x509.validFrom).toISOString(),
    validToISO: new Date(x509.validTo).toISOString(),
    publicKeyPem: x509.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function certToInfo(cert) {
  return {
    certHash: cert.certHash,
    certHashB64: cert.certHashB64,
    serialNumber: cert.serialNumber,
    subject: cert.subject,
    subjectDN: cert.subjectDN,
    issuer: cert.issuer,
    issuerDN: cert.issuerDN,
    status: 'valid',
  };
}

function normalizeHashToken(s) {
  return String(s || '').replace(/[\s:\-]/g, '').toLowerCase();
}

function matchCertFilter(cert, filter) {
  if (!filter) return true;
  let any = false;
  if (filter.certHash) {
    any = true;
    const want = normalizeHashToken(filter.certHash);
    if (want && want !== cert.sha1.toString('hex') && want !== cert.sha256.toString('hex')) return false;
  }
  if (filter.certHashB64) {
    any = true;
    const want = String(filter.certHashB64).trim();
    if (want && want !== cert.certHashB64 && want !== cert.sha256B64) return false;
  }
  if (filter.serialNumber) {
    any = true;
    const want = String(filter.serialNumber).replace(/[\s:]/g, '').toLowerCase().replace(/^0x/, '');
    const have = String(cert.serialNumber).toLowerCase().replace(/^0x/, '');
    if (want && want !== have && want !== have.replace(/^0+/, '')) return false;
  }
  if (filter.subject) {
    any = true;
    if (!cert.subjectDN.toLowerCase().includes(String(filter.subject).toLowerCase())) return false;
  }
  if (filter.issuer) {
    any = true;
    if (!cert.issuerDN.toLowerCase().includes(String(filter.issuer).toLowerCase())) return false;
  }
  return any ? true : true;
}

function hasCertFilter(filter) {
  if (!filter) return false;
  return Boolean(filter.certHash || filter.certHashB64 || filter.serialNumber || filter.subject || filter.issuer);
}

function certIsTimeValid(cert, now = new Date()) {
  return now >= cert.validFrom && now <= cert.validTo;
}

module.exports = { parseCertificate, certToInfo, matchCertFilter, hasCertFilter, certIsTimeValid, hexPairs, normalizeHashToken };
