'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const MODULE_NAME = 'ePass2003 libcastle';
const IGNORED_PROFILE_DIRS = new Set(['Crash Reports', 'Profile Groups', 'Pending Pings', 'firefox-mpris']);
const BROWSER_COMM = /^(firefox|firefox-bin|brave|brave-browser|chromium|chromium-browser)$/i;

function browserProcesses(procDir = '/proc') {
  let entries;
  try { entries = fs.readdirSync(procDir); } catch (_) { return []; }
  const found = [];
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) continue;
    try {
      const comm = fs.readFileSync(path.join(procDir, entry, 'comm'), 'utf8').trim();
      if (BROWSER_COMM.test(comm)) found.push({ pid: Number(entry), name: comm });
    } catch (_) { /* process ended while scanning */ }
  }
  return found;
}

function isSnapProfile(profileDir) {
  const normalized = profileDir.split(path.sep).join('/');
  return /\/snap\/(?:firefox|brave|chromium)\//i.test(normalized);
}

function discoverNssProfiles(home = os.homedir()) {
  const profiles = [];
  const seen = new Set();
  const roots = [
    path.join(home, '.mozilla', 'firefox'),
    path.join(home, '.config', 'mozilla', 'firefox'),
    path.join(home, 'snap', 'firefox', 'common', '.mozilla', 'firefox'),
    path.join(home, 'snap', 'firefox', 'current', '.mozilla', 'firefox'),
    path.join(home, 'snap', 'brave', 'common', '.pki', 'nssdb'),
  ];
  for (const root of roots) {
    if (!fs.existsSync(root)) continue;
    let dirs = [root];
    try {
      const stat = fs.statSync(root);
      if (stat.isDirectory() && !fs.existsSync(path.join(root, 'cert9.db'))) {
        dirs = fs.readdirSync(root, { withFileTypes: true })
          .filter((entry) => entry.isDirectory() && !IGNORED_PROFILE_DIRS.has(entry.name) && !/mpris/i.test(entry.name))
          .map((entry) => path.join(root, entry.name));
      }
    } catch (_) { continue; }
    for (const dir of dirs) {
      const certDb = path.join(dir, 'cert9.db');
      const moduleDb = path.join(dir, 'pkcs11.txt');
      if (!fs.existsSync(certDb) || !fs.existsSync(moduleDb)) continue;
      let resolved;
      try { resolved = fs.realpathSync(dir); } catch (_) { continue; }
      if (!seen.has(resolved)) {
        seen.add(resolved);
        profiles.push(resolved);
      }
    }
  }

  const chromiumNss = path.join(home, '.pki', 'nssdb');
  if (fs.existsSync(path.join(chromiumNss, 'cert9.db')) && fs.existsSync(path.join(chromiumNss, 'pkcs11.txt'))) {
    let resolved;
    try { resolved = fs.realpathSync(chromiumNss); } catch (_) { resolved = chromiumNss; }
    if (!seen.has(resolved)) profiles.push(resolved);
  }
  return profiles;
}

function moduleBlocks(text) {
  return String(text).split(/\n[ \t]*\n/).map((block) => block.trim()).filter(Boolean);
}

function addModuleEntry(text, modulePath) {
  const blocks = moduleBlocks(text);
  const exactPath = blocks.find((block) => block.split('\n').some((line) => line === `library=${modulePath}`));
  if (exactPath) return { text: String(text).replace(/\s*$/, '\n'), changed: false };

  const preserved = blocks.filter((block) => !block.split('\n').some((line) => line === `name=${MODULE_NAME}`));
  preserved.push(`library=${modulePath}\nname=${MODULE_NAME}`);
  return { text: preserved.join('\n\n') + '\n', changed: true };
}

function atomicWrite(file, text) {
  const tmp = `${file}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, text, { mode: 0o600, flag: 'wx' });
  fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, file);
}

function configureBrowserModules({
  home = os.homedir(),
  modulePath = process.env.SCBA_BRIDGE_PKCS11 || path.join(os.homedir(), '.local', 'lib', 'libcastle.so'),
  profileDirs = discoverNssProfiles(home),
  running = browserProcesses(),
  timestamp = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14),
} = {}) {
  const resolvedModule = path.resolve(modulePath);
  if (!fs.existsSync(resolvedModule)) throw new Error('No se encontró libcastle.so en la ruta configurada');
  if (running.length) {
    const names = [...new Set(running.map((p) => p.name))].join(', ');
    throw new Error('Cierre Firefox/Brave/Chromium antes de editar sus bases NSS (' + names + ')');
  }

  const result = { configured: [], unchanged: [], skippedSnap: [], missing: [] };
  for (const rawDir of profileDirs) {
    const dir = path.resolve(rawDir);
    const configFile = path.join(dir, 'pkcs11.txt');
    if (!fs.existsSync(path.join(dir, 'cert9.db')) || !fs.existsSync(configFile)) {
      result.missing.push(dir);
      continue;
    }
    if (isSnapProfile(dir)) {
      result.skippedSnap.push(dir);
      continue;
    }
    const previous = fs.readFileSync(configFile, 'utf8');
    const updated = addModuleEntry(previous, resolvedModule);
    if (!updated.changed) {
      result.unchanged.push(dir);
      continue;
    }
    fs.copyFileSync(configFile, `${configFile}.bak.${timestamp}`, fs.constants.COPYFILE_EXCL);
    atomicWrite(configFile, updated.text);
    result.configured.push(dir);
  }
  return result;
}

module.exports = {
  MODULE_NAME,
  browserProcesses,
  discoverNssProfiles,
  isSnapProfile,
  addModuleEntry,
  configureBrowserModules,
};
