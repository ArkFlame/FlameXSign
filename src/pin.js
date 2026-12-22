'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const CONFIRM_DIALOG_SCRIPT = path.join(PROJECT_ROOT, 'scripts', 'confirm-dialog.py');

function hasCommand(cmd) {
  const r = spawnSync('which', [cmd], { encoding: 'utf8' });
  return r.status === 0 && r.stdout.trim().length > 0;
}

function canUseZenity() {
  return Boolean(process.env.DISPLAY) && hasCommand('zenity');
}

function cleanSecretOutput(s) {
  return String(s || '').replace(/\r?\n$/, '');
}

function toSecretBuffer(v) {
  if (Buffer.isBuffer(v)) return Buffer.from(v);
  return Buffer.from(String(v == null ? '' : v), 'utf8');
}

function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf)) {
    try { buf.fill(0); } catch (_) { /* ignore */ }
  }
}

function promptPin({ title = 'ePass2003 — FlameXSign', description = 'Ingrese el PIN del token ePass2003' } = {}) {
  if (canUseZenity()) {
    const r = spawnSync('zenity', ['--password', '--title=' + title, '--timeout=180'], {
      encoding: 'utf8',
      timeout: 185000,
    });
    if (r.status !== 0) return null;
    return toSecretBuffer(cleanSecretOutput(r.stdout));
  }
  let ttyFd;
  try {
    ttyFd = fs.openSync('/dev/tty', 'r+');
  } catch (_) {
    throw new Error('No hay entorno gráfico ni terminal para solicitar el PIN');
  }
  let echoOff = false;
  try {
    process.stderr.write(`\n${title}\n${description}: `);
    const st = spawnSync('stty', ['-echo'], { stdio: [ttyFd, ttyFd, ttyFd] });
    echoOff = st.status === 0;
    const bytes = [];
    const one = Buffer.alloc(1);
    for (;;) {
      const n = fs.readSync(ttyFd, one, 0, 1, null);
      if (n === 0) break;
      const c = one[0];
      if (c === 0x0a || c === 0x0d) break;
      bytes.push(c);
      if (bytes.length > 512) break;
    }
    process.stderr.write('\n');
    return Buffer.from(bytes);
  } finally {
    if (echoOff) {
      try { spawnSync('stty', ['echo'], { stdio: [ttyFd, ttyFd, ttyFd] }); } catch (_) { /* ignore */ }
    }
    try { fs.closeSync(ttyFd); } catch (_) { /* ignore */ }
  }
}

function confirmWithZenity({ title, text, okLabel = 'Firmar' }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'flamexsign-confirm-'));
  const textFile = path.join(tmpDir, 'confirm.txt');
  try {
    fs.writeFileSync(textFile, text + '\n', { mode: 0o600 });
    const r = spawnSync('zenity', [
      '--text-info',
      '--title=' + title,
      '--filename=' + textFile,
      '--width=700',
      '--height=520',
      '--ok-label=' + okLabel,
      '--cancel-label=Cancelar',
      '--timeout=180',
    ], { timeout: 185000 });
    return r.status === 0;
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) { /* ignore */ }
  }
}

function confirmDownload({ title = 'Descargar PDF remoto — FlameXSign', text = '¿Permitir esta descarga?' } = {}) {
  if (process.env.DISPLAY && fs.existsSync(CONFIRM_DIALOG_SCRIPT) && hasCommand('python3')) {
    const r = spawnSync('python3', [
      CONFIRM_DIALOG_SCRIPT,
      '--title=' + title,
      '--ok-label=Descargar',
      '--cancel-label=Cancelar',
      '--timeout=180',
    ], { input: text, encoding: 'utf8', timeout: 185000 });
    if (r.error && r.error.code === 'ETIMEDOUT') return false;
    if (r.status === 0) return true;
    if (r.status === 1) return false;
  }
  if (canUseZenity()) return confirmWithZenity({ title, text, okLabel: 'Descargar' });
  let ttyFd;
  try { ttyFd = fs.openSync('/dev/tty', 'r+'); } catch (_) {
    throw new Error('No hay entorno gráfico ni terminal para confirmar la descarga');
  }
  try {
    process.stderr.write(`\n${title}\n${text}\n¿Descargar? [s/N]: `);
    const one = Buffer.alloc(1);
    let line = '';
    for (;;) {
      const n = fs.readSync(ttyFd, one, 0, 1, null);
      if (n === 0) break;
      const c = String.fromCharCode(one[0]);
      if (c === '\n' || c === '\r') break;
      line += c;
    }
    return /^s(i)?$/i.test(line.trim());
  } finally {
    try { fs.closeSync(ttyFd); } catch (_) { /* ignore */ }
  }
}

function confirmSign({ title = 'Confirmar firma — FlameXSign', text = '¿Desea firmar el documento?' } = {}) {
  if (process.env.DISPLAY && fs.existsSync(CONFIRM_DIALOG_SCRIPT) && hasCommand('python3')) {
    const r = spawnSync('python3', [
      CONFIRM_DIALOG_SCRIPT,
      '--title=' + title,
      '--ok-label=Firmar',
      '--cancel-label=Cancelar',
      '--timeout=180',
    ], { input: text, encoding: 'utf8', timeout: 185000 });
    if (r.error && r.error.code === 'ETIMEDOUT') return false;
    if (r.status === 0) return true;
    if (r.status === 1) return false;
    // status 3 (sin GTK/DISPLAY) u otro fallo: probar el diálogo zenity.
  }
  if (canUseZenity()) return confirmWithZenity({ title, text });
  let ttyFd;
  try {
    ttyFd = fs.openSync('/dev/tty', 'r+');
  } catch (_) {
    throw new Error('No hay entorno gráfico ni terminal para confirmar la firma');
  }
  try {
    process.stderr.write(`\n${title}\n${text}\n¿Firmar? [s/N]: `);
    const one = Buffer.alloc(1);
    let line = '';
    for (;;) {
      const n = fs.readSync(ttyFd, one, 0, 1, null);
      if (n === 0) break;
      const c = String.fromCharCode(one[0]);
      if (c === '\n' || c === '\r') break;
      line += c;
    }
    return /^s(i)?$/i.test(line.trim());
  } finally {
    try { fs.closeSync(ttyFd); } catch (_) { /* ignore */ }
  }
}

module.exports = { promptPin, confirmSign, confirmDownload, toSecretBuffer, zeroBuffer, cleanSecretOutput };
