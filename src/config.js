'use strict';

const os = require('os');
const path = require('path');
const fs = require('fs');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const SCBA_ORIGIN = 'https://notificaciones.scba.gov.ar';
const IDENTIFIER = 'f8e5f470-bcff-4c50-8fd6-ccfa2fea12d6';
const REPORTED_VERSION = '2.2.13.38';

function defaultPkcs11Module() {
  const candidates = [
    process.env.SCBA_BRIDGE_PKCS11,
    path.join(os.homedir(), '.local', 'lib', 'libcastle.so'),
    '/usr/lib/libcastle.so',
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      if (fs.existsSync(c)) return c;
    } catch (_) { /* ignore */ }
  }
  return candidates[0] || '/usr/lib/libcastle.so';
}

function parseOriginList(envValue, defaults, varName) {
  const list = [...defaults];
  if (envValue) {
    for (const raw of String(envValue).split(',')) {
      const o = raw.trim();
      if (!o) continue;
      if (o === '*' || /[*\s]/.test(o)) {
        throw new Error('Origen no permitido en ' + varName + ': no se aceptan comodines');
      }
      let u;
      try { u = new URL(o); } catch (_) { throw new Error('Origen inválido en ' + varName); }
      if (u.protocol !== 'https:' || u.origin !== o.replace(/\/$/, '')) {
        throw new Error('Cada origen permitido debe ser https://host[:puerto] exacto');
      }
      if (!list.includes(u.origin)) list.push(u.origin);
    }
  }
  return list;
}

function parseFileOrigins(envValue) {
  return parseOriginList(envValue, [SCBA_ORIGIN], 'SCBA_BRIDGE_FILE_ORIGINS');
}

function loadConfig(overrides = {}) {
  const port = Number(overrides.port || process.env.SCBA_BRIDGE_PORT || 14972);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Puerto inválido');
  const compatPorts = overrides.compatPorts || (port === 14972 ? [14972, 41472, 57214, 61427] : [port]);
  const certDir = overrides.certDir || path.join(PROJECT_ROOT, 'certs');
  return {
    projectRoot: PROJECT_ROOT,
    host: '127.0.0.1',
    port,
    compatPorts,
    identifier: IDENTIFIER,
    reportedVersion: REPORTED_VERSION,
    pkcs11Module: overrides.pkcs11Module || defaultPkcs11Module(),
    fileOrigins: overrides.fileOrigins || parseFileOrigins(process.env.SCBA_BRIDGE_FILE_ORIGINS),
    allowRemotePdf: overrides.allowRemotePdf !== undefined
      ? overrides.allowRemotePdf
      : process.env.SCBA_BRIDGE_ALLOW_REMOTE_PDF !== '0',
    remotePdfMaxBytes: overrides.remotePdfMaxBytes || (32 * 1024 * 1024),
    remotePdfTimeoutMs: overrides.remotePdfTimeoutMs || 15000,
    tlsCert: overrides.tlsCert || path.join(certDir, 'localhost.crt'),
    tlsKey: overrides.tlsKey || path.join(certDir, 'localhost.key'),
    tlsCa: overrides.tlsCa || path.join(certDir, 'local-ca.crt'),
    maxBodyBytes: overrides.maxBodyBytes || (64 * 1024 * 1024),
    pidFile: overrides.pidFile || path.join(PROJECT_ROOT, 'run', 'bridge.pid'),
    logFile: overrides.logFile || path.join(PROJECT_ROOT, 'logs', 'bridge.log'),
    dataDir: overrides.dataDir || path.join(PROJECT_ROOT, 'data'),
    historyFile: overrides.historyFile || path.join(overrides.dataDir || path.join(PROJECT_ROOT, 'data'), 'signatures.jsonl'),
    trustedOriginsFile: overrides.trustedOriginsFile || path.join(overrides.dataDir || path.join(PROJECT_ROOT, 'data'), 'trusted-origins.json'),
    dashboardFile: overrides.dashboardFile || path.join(PROJECT_ROOT, 'ui', 'index.html'),
    allowSoleCertFallback: overrides.allowSoleCertFallback !== undefined
      ? overrides.allowSoleCertFallback
      : process.env.SCBA_BRIDGE_ALLOW_SOLE_CERT_FALLBACK !== '0',
  };
}

module.exports = { loadConfig, defaultPkcs11Module, SCBA_ORIGIN, IDENTIFIER, REPORTED_VERSION, PROJECT_ROOT };
