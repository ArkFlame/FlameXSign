#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { loadConfig, PROJECT_ROOT } = require('./config');
const { Pkcs11Token, Pkcs11Error, CKR_NAMES } = require('./pkcs11');
const { createBridgeServer } = require('./server');
const { createLogger } = require('./logger');
const { promptPin, toSecretBuffer, zeroBuffer } = require('./pin');
const { certToInfo, certIsTimeValid } = require('./certutil');
const { verifyXmlSignature } = require('./xmlsign');
const { verifyPdfSignature } = require('./pdfsign');
const { configureBrowserModules, discoverNssProfiles, isSnapProfile } = require('./browserSetup');
const { spawnSync } = require('child_process');

function cmdServe() {
  const config = loadConfig();
  const log = createLogger({ logFile: config.logFile, echo: process.env.SCBA_BRIDGE_ECHO !== '0' });
  const token = new Pkcs11Token({ modulePath: config.pkcs11Module, logger: (lvl, msg, extra) => log(lvl, 'pkcs11', { message: msg, ...extra }) });
  // El token se inicializa de forma perezosa en la primera operación que lo
  // necesite. Así el servicio HTTPS arranca aunque falte el token, el driver
  // esté ocupado o no haya permisos USB; el panel muestra el error y la firma
  // se reintenta cuando el token esté disponible.
  let bridge;
  try {
    bridge = createBridgeServer({ config, token, logger: log });
  } catch (e) {
    const message = e && e.message ? e.message : String(e);
    console.error('FlameXSign no pudo crear el servidor: ' + message);
    log('error', 'startup_failed', { reason: 'server_create', error: message });
    process.exit(1);
  }
  bridge.start().then((addr) => {
    try {
      fs.mkdirSync(path.dirname(config.pidFile), { recursive: true, mode: 0o700 });
      fs.writeFileSync(config.pidFile, String(process.pid) + '\n', { mode: 0o600 });
    } catch (_) { /* ignore */ }
    log('info', 'server_started', {
      url: `https://localhost:${config.port}`,
      bind: `${config.host}:${config.port}`,
      compatPorts: config.compatPorts,
      pid: process.pid,
      identifier: config.identifier,
      version: config.reportedVersion,
      pkcs11Module: config.pkcs11Module,
      tokenStatus: 'unchecked',
      allowedOrigins: config.allowedOrigins,
      tlsCert: config.tlsCert,
      tlsKey: config.tlsKey,
    });
    console.log(`FlameXSign escuchando en ${config.compatPorts.map((p) => `https://localhost:${p}`).join(', ')} (127.0.0.1, PID ${process.pid}). Token: no verificado al inicio (use scripts/diagnose.sh).`);
  }).catch((e) => {
    console.error('FlameXSign no pudo escuchar: ' + (e && e.message ? e.message : String(e)));
    log('error', 'startup_failed', { reason: 'listen', error: e.message, code: e.code });
    try { token.finalize(); } catch (_) { /* ignore */ }
    process.exit(1);
  });

  let shuttingDown = false;
  const shutdown = async (sig) => {
    if (shuttingDown) return;
    shuttingDown = true;
    log('info', 'server_stopping', { signal: sig, pid: process.pid });
    // Un driver PKCS#11 bloqueado no debe retrasar el reinicio del servicio.
    const forceExit = setTimeout(() => {
      console.error('FlameXSign: cierre forzado tras 3 s');
      process.exit(0);
    }, 3000);
    forceExit.unref();
    try { await bridge.stop(); } catch (_) { /* ignore */ }
    try { token.finalize(); } catch (_) { /* ignore */ }
    try {
      if (fs.existsSync(config.pidFile) && fs.readFileSync(config.pidFile, 'utf8').trim() === String(process.pid)) {
        fs.unlinkSync(config.pidFile);
      }
    } catch (_) { /* ignore */ }
    clearTimeout(forceExit);
    process.exit(0);
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('uncaughtException', (e) => {
    console.error('FlameXSign error no capturado: ' + (e && e.stack ? e.stack : e));
    try { log('error', 'uncaught_exception', { error: e && e.message ? e.message : String(e) }); } catch (_) { /* ignore */ }
    process.exit(1);
  });
  process.on('unhandledRejection', (e) => {
    console.error('FlameXSign promesa rechazada: ' + (e && e.stack ? e.stack : e));
    try { log('error', 'unhandled_rejection', { error: e && e.message ? e.message : String(e) }); } catch (_) { /* ignore */ }
  });
}

function portIsFree(port) {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.once('error', () => resolve(false));
    s.once('listening', () => s.close(() => resolve(true)));
    s.listen(port, '127.0.0.1');
  });
}

async function cmdDiag() {
  const config = loadConfig();
  const out = {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    openssl: process.versions.openssl,
    os: `${process.getuid ? 'uid=' + process.getuid() : ''}`,
    koffi: require('koffi').version,
    pkcs11Module: config.pkcs11Module,
    moduleExists: fs.existsSync(config.pkcs11Module),
    allowedOrigins: config.allowedOrigins,
    bind: `${config.host}:${config.port}`,
    portFree: await portIsFree(config.port),
    tlsCert: config.tlsCert,
    tlsCertExists: fs.existsSync(config.tlsCert),
    tlsKeyExists: fs.existsSync(config.tlsKey),
    tokenPresent: false,
  };
  try {
    const cert = new crypto.X509Certificate(fs.readFileSync(config.tlsCert));
    out.tlsCertSubject = cert.subject.replace(/\n/g, ', ');
    out.tlsCertValidTo = cert.validTo;
    out.tlsCertFingerprint256 = cert.fingerprint256;
  } catch (_) { out.tlsCertError = 'no se pudo leer el certificado TLS'; }
  try {
    const token = new Pkcs11Token({ modulePath: config.pkcs11Module });
    token.initialize();
    try {
      const allSlots = token.getSlots(false);
      const presentSlots = token.getSlots(true);
      const tokenInfoErrors = [];
      out.slots = allSlots.map((s) => {
        let si = { description: '' };
        let slotInfoError;
        try { si = token.getSlotInfo(s); } catch (e) {
          slotInfoError = e instanceof Pkcs11Error ? (e.ckr || e.message) : e.message;
        }
        const ti = token.getTokenInfo(s);
        const listed = presentSlots.includes(s);
        const verified = listed && ti.present && ti.rv === undefined;
        if (listed && !verified) {
          const ckr = ti.rv !== undefined ? (CKR_NAMES[ti.rv] || ('0x' + Number(ti.rv).toString(16))) : 'C_GetTokenInfo sin token presente';
          tokenInfoErrors.push(`slot ${s}: ${ckr}`);
        }
        const entry = {
          slot: s,
          description: si.description,
          tokenPresent: verified,
          tokenLabel: ti.label || '',
          tokenModel: ti.model || '',
        };
        if (slotInfoError) entry.slotInfoError = slotInfoError;
        if (listed && ti.rv !== undefined) entry.tokenInfoError = CKR_NAMES[ti.rv] || ('0x' + Number(ti.rv).toString(16));
        return entry;
      });
      out.tokenPresent = out.slots.some((s) => s.tokenPresent);
      if (!out.tokenPresent && presentSlots.length > 0) {
        out.tokenStatus = 'error';
        out.pkcs11Error = 'C_GetTokenInfo falló: ' + tokenInfoErrors.join('; ');
      } else if (!out.tokenPresent) {
        out.tokenStatus = 'absent';
      }
      if (out.tokenPresent) {
        out.tokenStatus = 'verified';
        const slot = out.slots.find((s) => s.tokenPresent).slot;
        const mechs = token.getMechanisms(slot);
        out.mechanisms = {
          CKM_RSA_PKCS: mechs.includes(0x1),
          CKM_SHA256_RSA_PKCS: mechs.includes(0x40),
          CKM_SHA256_RSA_PKCS_PSS: mechs.includes(0x43),
          CKM_RSA_X_509: mechs.includes(0x3),
        };
        try {
          const { certs } = token.listCertificatesPublic();
          out.certificatesVisibleWithoutPin = certs.map((c) => ({
            subject: c.subject,
            issuer: c.issuer,
            validTo: c.validToISO,
            valid: certIsTimeValid(c),
            certHash: c.certHash,
            certHashB64: c.certHashB64,
          }));
        } catch (e) {
          out.certificatesError = e.message;
        }
      }
    } finally {
      token.finalize();
    }
  } catch (e) {
    out.pkcs11Error = e.message;
  }
  console.log(JSON.stringify(out, null, 2));
}

async function cmdListCerts(args) {
  const config = loadConfig();
  const token = new Pkcs11Token({ modulePath: config.pkcs11Module });
  token.initialize();
  let pinBuf = null;
  try {
    let certs;
    if (args.includes('--login')) {
      pinBuf = toSecretBuffer(await Promise.resolve(promptPin({ title: 'ePass2003 — Certificados', description: 'Ingrese el PIN para verificar la clave privada' })));
      if (!pinBuf || !pinBuf.length) throw new Error('PIN no ingresado');
      const sess = token.openLoggedSession(pinBuf);
      try { certs = sess.certs; } finally { token.closeSession(sess.session); }
    } else {
      certs = token.listCertificatesPublic().certs;
    }
    if (!certs.length) {
      console.log('No se encontraron certificados visibles en el token.');
      return;
    }
    for (const c of certs) {
      console.log('Certificado:');
      console.log('  Titular (CN): ' + c.subject);
      console.log('  Subject DN:   ' + c.subjectDN);
      console.log('  Emisor:       ' + c.issuer);
      console.log('  Vigencia:     ' + c.validFromISO + ' a ' + c.validToISO + (certIsTimeValid(c) ? ' (vigente)' : ' (fuera de vigencia)'));
      console.log('  certHash:     ' + c.certHash);
      console.log('  certHashB64:  ' + c.certHashB64);
      console.log('  SHA-256:      ' + c.sha256Hex);
      if (c.key) console.log('  Clave privada asociada por CKA_ID: ' + (c.hasPrivateKey ? 'sí' : 'no (sin permiso de firma)'));
      else console.log('  Clave privada asociada por CKA_ID: no verificada (requiere --login)');
    }
  } finally {
    zeroBuffer(pinBuf);
    token.finalize();
  }
}

function cmdVerify(kind, args) {
  const idx = args.indexOf('--file');
  if (idx < 0 || !args[idx + 1]) throw new Error('Uso: verify-' + kind + ' --file <archivo>');
  const file = args[idx + 1];
  const buf = fs.readFileSync(file);
  let r;
  if (kind === 'xml') {
    r = verifyXmlSignature(buf.toString('utf8'));
    console.log(JSON.stringify({ valid: r.valid, signer: { subject: r.signer.subject, issuer: r.signer.issuer, validTo: r.signer.validToISO }, certHash: r.signer.certHash, signatureCount: r.signatureCount }, null, 2));
  } else {
    r = verifyPdfSignature(buf);
    console.log(JSON.stringify({ valid: r.valid, signatureValid: r.signatureValid, digestMatches: r.digestMatches, signer: { subject: r.signer.subject, issuer: r.signer.issuer, validTo: r.signer.validToISO }, certHash: r.signer.certHash, hashAlg: r.hashAlg, subFilter: r.subFilter, byteRange: r.byteRange }, null, 2));
  }
  if (!r.valid) process.exitCode = 1;
}

async function main() {
  const [, , cmd, ...args] = process.argv;
  try {
    if (!cmd || cmd === 'serve') cmdServe();
    else if (cmd === 'diag') await cmdDiag();
    else if (cmd === 'list-certs') await cmdListCerts(args);
    else if (cmd === 'verify-xml') cmdVerify('xml', args);
    else if (cmd === 'verify-pdf') cmdVerify('pdf', args);
    else if (cmd === 'configure-browsers') {
      const log = (level, message) => {
        const line = `${new Date().toISOString()} ${level} flamexsign-browser: ${message}`;
        (level === 'ERROR' || level === 'WARN' ? console.error : console.log)(line);
      };
      log('INFO', 'escaneando perfiles NSS');
      const result = configureBrowserModules();
      log('INFO', `módulo NSS: ${result.configured.length} actualizado(s), ${result.unchanged.length} sin cambios, ${result.skippedSnap.length} Snap omitido(s)`);
      const certutil = process.env.CERTUTIL || 'certutil';
      const caFile = path.join(PROJECT_ROOT, 'certs', 'local-ca.crt');
      if (fs.existsSync(caFile)) {
        const nickname = 'SCBA ePass Bridge Local CA';
        const caPem = fs.readFileSync(caFile, 'utf8').replace(/\s+/g, '');
        const deadline = Date.now() + 20000;
        for (const dir of discoverNssProfiles().filter((profile) => !isSnapProfile(profile))) {
          if (Date.now() >= deadline) {
            log('WARN', 'límite de 20 s para importar CA alcanzado; perfiles restantes omitidos');
            break;
          }
          log('INFO', `verificando CA: ${dir}`);
          const check = spawnSync(certutil, ['-L', '-d', `sql:${dir}`, '-n', nickname, '-a', '-f', '/dev/null'], {
            stdio: ['ignore', 'pipe', 'ignore'], encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL',
          });
          if (check.error && check.error.code === 'ENOENT') {
            log('WARN', 'certutil no está instalado; se omitió importar la CA local');
            break;
          }
          if (check.error && check.error.code === 'ETIMEDOUT') {
            log('WARN', `certutil excedió 5 s; CA omitida para ${dir}`);
            continue;
          }
          const current = (check.stdout || '').replace(/\s+/g, '');
          if (check.status === 0 && current === caPem) {
            log('INFO', `CA ya confiada: ${dir}`);
            continue;
          }
          if (check.status === 0) {
            log('INFO', `CA distinta; reemplazando en ${dir}`);
            spawnSync(certutil, ['-D', '-d', `sql:${dir}`, '-n', nickname, '-f', '/dev/null'], {
              stdio: 'ignore', timeout: 5000, killSignal: 'SIGKILL',
            });
          }
          const added = spawnSync(certutil, ['-A', '-d', `sql:${dir}`, '-n', nickname, '-t', 'CT,C,C', '-i', caFile, '-f', '/dev/null'], {
            stdio: 'ignore', timeout: 5000, killSignal: 'SIGKILL',
          });
          if (added.error && added.error.code === 'ETIMEDOUT') log('WARN', `importación CA excedió 5 s: ${dir}`);
          else if (added.status !== 0) log('WARN', `no se pudo importar CA: ${dir}`);
          else log('INFO', `CA importada: ${dir}`);
        }
      }
      log('INFO', 'configuración NSS finalizada');
    }
    else {
      console.error('Uso: scba-bridge <serve|diag|configure-browsers|list-certs [--login]|verify-xml --file f|verify-pdf --file f>');
      process.exit(2);
    }
  } catch (e) {
    console.error('Error: ' + (e && e.message ? e.message : String(e)));
    process.exit(1);
  }
}

if (require.main === module) main();

module.exports = { main };
