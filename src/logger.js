'use strict';

const fs = require('fs');
const path = require('path');

const SECRET_KEY_RE = /^(pin|pwd|password|secret|private|key|serial|serialNumber|body|bytes|document|content|xml|pdf|license|fileContent|securityToken|token|signature)$/i;

function sanitizeValue(v, depth = 0) {
  if (v == null) return v;
  if (depth > 4) return '[omitido]';
  if (Buffer.isBuffer(v)) return '[buffer omitido]';
  if (typeof v === 'string') return v.length > 300 ? v.slice(0, 300) + '…' : v;
  if (typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.slice(0, 20).map((x) => sanitizeValue(x, depth + 1));
  const out = {};
  for (const [k, val] of Object.entries(v)) {
    if (SECRET_KEY_RE.test(k)) continue;
    out[k] = sanitizeValue(val, depth + 1);
  }
  return out;
}

function createLogger({ logFile, echo = true } = {}) {
  let fileReady = false;
  if (logFile) {
    try {
      fs.mkdirSync(path.dirname(logFile), { recursive: true, mode: 0o700 });
      fileReady = true;
    } catch (_) { fileReady = false; }
  }
  function write(level, event, fields = {}) {
    const entry = {
      ts: new Date().toISOString(),
      level,
      event,
      ...sanitizeValue(fields),
    };
    const line = JSON.stringify(entry);
    if (echo || level === 'error' || level === 'warn') {
      if (level === 'error' || level === 'warn') console.error(line);
      else console.log(line);
    }
    if (fileReady && logFile) {
      try { fs.appendFileSync(logFile, line + '\n', { mode: 0o600 }); } catch (_) { /* ignore */ }
    }
    return entry;
  }
  return write;
}

module.exports = { createLogger, sanitizeValue };
