'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  addModuleEntry,
  configureBrowserModules,
  discoverNssProfiles,
  isSnapProfile,
} = require('../src/browserSetup');

test('adds libcastle once and preserves unrelated NSS modules', () => {
  const original = 'library=\nname=NSS Internal PKCS #11 Module\n\nlibrary=/other.so\nname=Other module\n';
  const first = addModuleEntry(original, '/home/test/.local/lib/libcastle.so');
  assert.equal(first.changed, true);
  assert.match(first.text, /name=Other module/);
  assert.match(first.text, /library=\/home\/test\/\.local\/lib\/libcastle\.so\nname=ePass2003 libcastle/);
  const second = addModuleEntry(first.text, '/home/test/.local/lib/libcastle.so');
  assert.equal(second.changed, false);
});

test('discovers NSS browser profiles and shared Chromium database', (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'scba-nss-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const dirs = [
    path.join(home, '.mozilla/firefox/default'),
    path.join(home, '.pki/nssdb'),
    path.join(home, 'snap/firefox/common/.mozilla/firefox/default'),
  ];
  for (const dir of dirs) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'cert9.db'), '');
    fs.writeFileSync(path.join(dir, 'pkcs11.txt'), '');
  }
  assert.deepEqual(discoverNssProfiles(home).sort(), dirs.map((d) => fs.realpathSync(d)).sort());
  assert.equal(isSnapProfile(dirs[2]), true);
});

test('updates only non-Snap profiles, backs up NSS configuration, and refuses open browsers', (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'scba-configure-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const modulePath = path.join(home, 'libcastle.so');
  fs.writeFileSync(modulePath, 'mock');
  const regular = path.join(home, 'firefox-profile');
  const snap = path.join(home, 'snap/firefox/profile');
  for (const dir of [regular, snap]) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'cert9.db'), 'db');
    fs.writeFileSync(path.join(dir, 'pkcs11.txt'), 'library=\nname=NSS Internal PKCS #11 Module\n');
  }
  const result = configureBrowserModules({
    home,
    modulePath,
    profileDirs: [regular, snap],
    running: [],
    timestamp: 'test',
  });
  assert.deepEqual(result.configured, [regular]);
  assert.deepEqual(result.skippedSnap, [snap]);
  assert.equal(fs.existsSync(path.join(regular, 'pkcs11.txt.bak.test')), true);
  assert.match(fs.readFileSync(path.join(regular, 'pkcs11.txt'), 'utf8'), /libcastle\.so/);
  assert.doesNotMatch(fs.readFileSync(path.join(snap, 'pkcs11.txt'), 'utf8'), /libcastle\.so/);
  assert.throws(() => configureBrowserModules({
    home, modulePath, profileDirs: [regular], running: [{ pid: 123, name: 'firefox' }],
  }), /Cierre Firefox/);
});
