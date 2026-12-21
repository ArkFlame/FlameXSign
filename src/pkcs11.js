'use strict';

const fs = require('fs');
const crypto = require('crypto');
const koffi = require('koffi');
const { parseCertificate } = require('./certutil');
const { zeroBuffer } = require('./pin');

const CK = {
  CKA_CLASS: 0x00000000,
  CKA_TOKEN: 0x00000001,
  CKA_PRIVATE: 0x00000002,
  CKA_LABEL: 0x00000003,
  CKA_VALUE: 0x00000011,
  CKA_CERTIFICATE_TYPE: 0x00000080,
  CKA_ID: 0x00000102,
  CKA_SIGN: 0x00000108,
  CKA_KEY_TYPE: 0x00000100,
  CKA_ALWAYS_AUTHENTICATE: 0x00000202,
  CKA_MODULUS: 0x00000120,
  CKA_PUBLIC_EXPONENT: 0x00000122,

  CKO_CERTIFICATE: 0x00000001,
  CKO_PRIVATE_KEY: 0x00000003,
  CKC_X_509: 0x00000000,
  CKK_RSA: 0x00000000,

  CKF_SERIAL_SESSION: 0x00000004,
  CKF_RW_SESSION: 0x00000002,
  CKF_TOKEN_PRESENT: 0x00000001,
  CKF_TOKEN_INITIALIZED: 0x00000400,
  CKU_USER: 1,
  CKU_CONTEXT_SPECIFIC: 2,

  CKM_RSA_PKCS: 0x00000001,
  CKM_RSA_X_509: 0x00000003,
  CKM_SHA1_RSA_PKCS: 0x00000006,
  CKM_SHA256_RSA_PKCS: 0x00000040,
  CKM_SHA384_RSA_PKCS: 0x00000041,
  CKM_SHA512_RSA_PKCS: 0x00000042,
  CKM_SHA256_RSA_PKCS_PSS: 0x00000043,
  CKM_SHA384_RSA_PKCS_PSS: 0x00000044,
  CKM_SHA512_RSA_PKCS_PSS: 0x00000045,
  CKM_SHA_1: 0x00000220,
  CKM_SHA256: 0x00000250,
  CKM_SHA384: 0x00000260,
  CKM_SHA512: 0x00000270,

  CKG_MGF1_SHA1: 0x00000001,
  CKG_MGF1_SHA256: 0x00000002,
  CKG_MGF1_SHA384: 0x00000003,
  CKG_MGF1_SHA512: 0x00000004,
};

const CKR = {
  OK: 0x0,
  ATTRIBUTE_TYPE_INVALID: 0x12,
  MECHANISM_INVALID: 0x70,
  PIN_INCORRECT: 0xa0,
  PIN_INVALID: 0xa1,
  PIN_LOCKED: 0xa4,
  USER_ALREADY_LOGGED_IN: 0x100,
  BUFFER_TOO_SMALL: 0x150,
  CRYPTOKI_ALREADY_INITIALIZED: 0x191,
  TOKEN_NOT_PRESENT: 0xe0,
  DEVICE_ERROR: 0x30,
  GENERAL_ERROR: 0x5,
  FUNCTION_FAILED: 0x6,
};

const CKR_NAMES = Object.fromEntries(Object.entries(CKR).map(([k, v]) => [v, 'CKR_' + k]));

const HASH_INFO = {
  sha1: { node: 'sha1', ckm: CK.CKM_SHA1_RSA_PKCS, ckmPss: null, ckmHash: CK.CKM_SHA_1, mgf: CK.CKG_MGF1_SHA1, len: 20, digestInfo: '3021300906052b0e03021a05000414' },
  sha256: { node: 'sha256', ckm: CK.CKM_SHA256_RSA_PKCS, ckmPss: CK.CKM_SHA256_RSA_PKCS_PSS, ckmHash: CK.CKM_SHA256, mgf: CK.CKG_MGF1_SHA256, len: 32, digestInfo: '3031300d060960864801650304020105000420' },
  sha384: { node: 'sha384', ckm: CK.CKM_SHA384_RSA_PKCS, ckmPss: CK.CKM_SHA384_RSA_PKCS_PSS, ckmHash: CK.CKM_SHA384, mgf: CK.CKG_MGF1_SHA384, len: 48, digestInfo: '3041300d060960864801650304020205000430' },
  sha512: { node: 'sha512', ckm: CK.CKM_SHA512_RSA_PKCS, ckmPss: CK.CKM_SHA512_RSA_PKCS_PSS, ckmHash: CK.CKM_SHA512, mgf: CK.CKG_MGF1_SHA512, len: 64, digestInfo: '3051300d060960864801650304020305000440' },
};

class Pkcs11Error extends Error {
  constructor(message, rv, step) {
    super(message);
    this.name = 'Pkcs11Error';
    this.rv = rv;
    this.step = step;
    this.ckr = rv !== undefined ? (CKR_NAMES[rv] || ('0x' + Number(rv).toString(16))) : undefined;
  }
}

function ckMessage(rv) {
  const name = CKR_NAMES[rv] || ('0x' + Number(rv).toString(16));
  switch (rv) {
    case CKR.TOKEN_NOT_PRESENT: return 'Token ePass2003 no presente';
    case CKR.PIN_INCORRECT:
    case CKR.PIN_INVALID: return 'PIN incorrecto';
    case CKR.PIN_LOCKED: return 'PIN bloqueado';
    case CKR.MECHANISM_INVALID: return 'Mecanismo PKCS#11 no soportado por el token';
    case CKR.USER_ALREADY_LOGGED_IN: return 'Sesión ya autenticada';
    default: return 'Error PKCS#11 ' + name;
  }
}

function makeAttrs(attrs) {
  const keepAlive = [];
  const buf = Buffer.alloc(24 * attrs.length);
  for (let i = 0; i < attrs.length; i++) {
    const a = attrs[i];
    let value = a.value;
    let ptr = 0n;
    let len = 0;
    if (value !== null && value !== undefined) {
      if (Buffer.isBuffer(value)) {
        keepAlive.push(value);
        ptr = koffi.address(value);
        len = value.length;
      } else if (typeof value === 'boolean') {
        const b = Buffer.alloc(1);
        b[0] = value ? 1 : 0;
        keepAlive.push(b);
        ptr = koffi.address(b);
        len = 1;
      } else {
        const b = Buffer.alloc(8);
        b.writeBigUInt64LE(BigInt(value), 0);
        keepAlive.push(b);
        ptr = koffi.address(b);
        len = 8;
      }
    }
    const off = i * 24;
    buf.writeBigUInt64LE(BigInt(a.type), off);
    buf.writeBigUInt64LE(BigInt(ptr), off + 8);
    buf.writeBigUInt64LE(BigInt(len), off + 16);
  }
  return { buf, keepAlive };
}

function readAttrLen(attrBuf, index = 0) {
  return Number(attrBuf.readBigUInt64LE(index * 24 + 16));
}

function buildMechanism(mechType, paramBuf = null) {
  const buf = Buffer.alloc(24);
  buf.writeBigUInt64LE(BigInt(mechType), 0);
  buf.writeBigUInt64LE(paramBuf ? BigInt(koffi.address(paramBuf)) : 0n, 8);
  buf.writeBigUInt64LE(BigInt(paramBuf ? paramBuf.length : 0), 16);
  return buf;
}

function mgf1(seed, maskLen, hashName) {
  const out = Buffer.alloc(maskLen);
  let counter = 0;
  let pos = 0;
  while (pos < maskLen) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(counter++, 0);
    const h = crypto.createHash(hashName).update(seed).update(c).digest();
    const take = Math.min(h.length, maskLen - pos);
    h.copy(out, pos, 0, take);
    pos += take;
  }
  return out;
}

function emsaPssEncode(message, emBits, hashName, saltLen) {
  const mHash = crypto.createHash(hashName).update(message).digest();
  const hLen = mHash.length;
  const emLen = Math.ceil(emBits / 8);
  const salt = crypto.randomBytes(saltLen);
  const mPrime = Buffer.concat([Buffer.alloc(8, 0), mHash, salt]);
  const H = crypto.createHash(hashName).update(mPrime).digest();
  const psLen = emLen - saltLen - hLen - 2;
  if (psLen < 0) throw new Error('emLen demasiado corto para PSS');
  const DB = Buffer.concat([Buffer.alloc(psLen, 0), Buffer.from([0x01]), salt]);
  const dbMask = mgf1(H, emLen - hLen - 1, hashName);
  const maskedDB = Buffer.alloc(DB.length);
  for (let i = 0; i < DB.length; i++) maskedDB[i] = DB[i] ^ dbMask[i];
  const unusedBits = 8 * emLen - emBits;
  if (unusedBits > 0) maskedDB[0] &= (0xff >>> unusedBits);
  return Buffer.concat([maskedDB, H, Buffer.from([0xbc])]);
}

function verifyWithCert(cert, data, signature, hashName, scheme) {
  const key = cert.x509.publicKey;
  const opts = scheme === 'pss'
    ? { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.createHash(hashName).digest().length }
    : { key, padding: crypto.constants.RSA_PKCS1_PADDING };
  try {
    return crypto.verify(hashName, data, opts, signature);
  } catch (_) {
    return false;
  }
}

class Pkcs11Token {
  constructor({ modulePath, logger } = {}) {
    this.modulePath = modulePath;
    this.logger = logger || (() => {});
    this.lib = null;
    this.fn = null;
    this.initialized = false;
  }

  _log(level, msg, extra) {
    try { this.logger(level, msg, extra); } catch (_) { /* ignore */ }
  }

  load() {
    if (this.lib) return this;
    if (!this.modulePath) throw new Error('Ruta del módulo PKCS#11 no configurada');
    if (!fs.existsSync(this.modulePath)) throw new Error('Módulo PKCS#11 no encontrado: ' + this.modulePath);
    const lib = koffi.load(this.modulePath);
    this.lib = lib;
    this.fn = {
      C_Initialize: lib.func('unsigned long C_Initialize(void *args)'),
      C_Finalize: lib.func('unsigned long C_Finalize(void *args)'),
      C_GetSlotList: lib.func('unsigned long C_GetSlotList(uint8 present, void *list, void *count)'),
      C_GetSlotInfo: lib.func('unsigned long C_GetSlotInfo(unsigned long slot, void *info)'),
      C_GetTokenInfo: lib.func('unsigned long C_GetTokenInfo(unsigned long slot, void *info)'),
      C_OpenSession: lib.func('unsigned long C_OpenSession(unsigned long slot, unsigned long flags, void *app, void *notify, void *session)'),
      C_CloseSession: lib.func('unsigned long C_CloseSession(unsigned long session)'),
      C_Login: lib.func('unsigned long C_Login(unsigned long session, unsigned long userType, void *pin, unsigned long pinLen)'),
      C_Logout: lib.func('unsigned long C_Logout(unsigned long session)'),
      C_FindObjectsInit: lib.func('unsigned long C_FindObjectsInit(unsigned long session, void *tpl, unsigned long count)'),
      C_FindObjects: lib.func('unsigned long C_FindObjects(unsigned long session, void *objects, unsigned long maxCount, void *count)'),
      C_FindObjectsFinal: lib.func('unsigned long C_FindObjectsFinal(unsigned long session)'),
      C_GetAttributeValue: lib.func('unsigned long C_GetAttributeValue(unsigned long session, unsigned long obj, void *tpl, unsigned long count)'),
      C_SignInit: lib.func('unsigned long C_SignInit(unsigned long session, void *mech, unsigned long key)'),
      C_Sign: lib.func('unsigned long C_Sign(unsigned long session, void *data, unsigned long dataLen, void *sig, void *sigLen)'),
      // Extra functions used by test token provisioning / diagnostics
      C_InitToken: lib.func('unsigned long C_InitToken(unsigned long slot, void *pin, unsigned long pinLen, void *label)'),
      C_InitPIN: lib.func('unsigned long C_InitPIN(unsigned long session, void *pin, unsigned long pinLen)'),
      C_CreateObject: lib.func('unsigned long C_CreateObject(unsigned long session, void *tpl, unsigned long count, void *obj)'),
      C_GetMechanismList: lib.func('unsigned long C_GetMechanismList(unsigned long slot, void *list, void *count)'),
      C_DestroyObject: lib.func('unsigned long C_DestroyObject(unsigned long session, unsigned long obj)'),
    };
    return this;
  }

  initialize() {
    this.load();
    if (this.initialized) return this;
    const rv = Number(this.fn.C_Initialize(null));
    if (rv !== CKR.OK && rv !== CKR.CRYPTOKI_ALREADY_INITIALIZED) {
      throw new Pkcs11Error(ckMessage(rv), rv, 'C_Initialize');
    }
    this.initialized = true;
    return this;
  }

  finalize() {
    if (!this.initialized || !this.fn) return;
    try { this.fn.C_Finalize(null); } catch (_) { /* ignore */ }
    this.initialized = false;
  }

  getSlots(presentOnly = true) {
    this.initialize();
    const countBuf = Buffer.alloc(8);
    countBuf.writeBigUInt64LE(0n, 0);
    let rv = Number(this.fn.C_GetSlotList(presentOnly ? 1 : 0, null, countBuf));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_GetSlotList');
    const n = Number(countBuf.readBigUInt64LE(0));
    if (n === 0) return [];
    const slotBuf = Buffer.alloc(8 * n);
    countBuf.writeBigUInt64LE(BigInt(n), 0);
    rv = Number(this.fn.C_GetSlotList(presentOnly ? 1 : 0, slotBuf, countBuf));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_GetSlotList');
    const got = Number(countBuf.readBigUInt64LE(0));
    const slots = [];
    for (let i = 0; i < got; i++) slots.push(Number(slotBuf.readBigUInt64LE(i * 8)));
    return slots;
  }

  getSlotInfo(slot) {
    this.initialize();
    const buf = Buffer.alloc(256);
    const rv = Number(this.fn.C_GetSlotInfo(slot, buf));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_GetSlotInfo');
    return {
      slot,
      description: buf.subarray(0, 64).toString('utf8').replace(/\0.*$/s, '').trim(),
      manufacturer: buf.subarray(64, 96).toString('utf8').replace(/\0.*$/s, '').trim(),
      flags: buf.readBigUInt64LE(96),
    };
  }

  getTokenInfo(slot) {
    this.initialize();
    const buf = Buffer.alloc(256);
    const rv = Number(this.fn.C_GetTokenInfo(slot, buf));
    if (rv !== CKR.OK) return { slot, present: false, rv, label: '', model: '' };
    const flags = buf.readBigUInt64LE(96);
    return {
      slot,
      present: Boolean(flags & BigInt(CK.CKF_TOKEN_PRESENT)),
      initialized: Boolean(flags & BigInt(CK.CKF_TOKEN_INITIALIZED)),
      label: buf.subarray(0, 32).toString('utf8').replace(/\0.*$/s, '').trim(),
      model: buf.subarray(64, 80).toString('utf8').replace(/\0.*$/s, '').trim(),
      manufacturer: buf.subarray(32, 64).toString('utf8').replace(/\0.*$/s, '').trim(),
      serial: buf.subarray(80, 96).toString('utf8').replace(/\0.*$/s, '').trim(),
      flags,
    };
  }

  getMechanisms(slot) {
    this.initialize();
    const countBuf = Buffer.alloc(8);
    let rv = Number(this.fn.C_GetMechanismList(slot, null, countBuf));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_GetMechanismList');
    const n = Number(countBuf.readBigUInt64LE(0));
    if (n === 0) return [];
    const listBuf = Buffer.alloc(8 * n);
    countBuf.writeBigUInt64LE(BigInt(n), 0);
    rv = Number(this.fn.C_GetMechanismList(slot, listBuf, countBuf));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_GetMechanismList');
    const got = Number(countBuf.readBigUInt64LE(0));
    const out = [];
    for (let i = 0; i < got; i++) out.push(Number(listBuf.readBigUInt64LE(i * 8)));
    return out;
  }

  hasToken() {
    try {
      return Boolean(this.selectTokenSlot());
    } catch (e) {
      if (e instanceof Pkcs11Error && e.rv === CKR.DEVICE_ERROR) return false;
      throw e;
    }
  }

  selectTokenSlot() {
    const slots = this.getSlots(true);
    let firstPresent = null;
    for (const slot of slots) {
      const info = this.getTokenInfo(slot);
      if (!info.present) continue;
      if (!firstPresent) firstPresent = { slot, info };
      if (info.initialized) return { slot, info };
    }
    return firstPresent;
  }

  openSession(slot) {
    this.initialize();
    const sessBuf = Buffer.alloc(8);
    const rv = Number(this.fn.C_OpenSession(slot, CK.CKF_SERIAL_SESSION, null, null, sessBuf));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_OpenSession');
    return Number(sessBuf.readBigUInt64LE(0));
  }

  closeSession(session) {
    if (!session || !this.fn) return;
    try { this.fn.C_Logout(session); } catch (_) { /* ignore */ }
    try { this.fn.C_CloseSession(session); } catch (_) { /* ignore */ }
  }

  login(session, pin, userType = CK.CKU_USER) {
    const pinBuf = Buffer.isBuffer(pin) ? Buffer.from(pin) : Buffer.from(String(pin || ''), 'utf8');
    try {
      const rv = Number(this.fn.C_Login(session, userType, pinBuf, pinBuf.length));
      if (rv !== CKR.OK && rv !== CKR.USER_ALREADY_LOGGED_IN) {
        throw new Pkcs11Error(ckMessage(rv), rv, 'C_Login');
      }
    } finally {
      zeroBuffer(pinBuf);
    }
  }

  findObjects(session, attrs) {
    const { buf, keepAlive } = makeAttrs(attrs);
    let rv = Number(this.fn.C_FindObjectsInit(session, buf, attrs.length));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_FindObjectsInit');
    const handles = [];
    try {
      const objBuf = Buffer.alloc(8 * 32);
      const countBuf = Buffer.alloc(8);
      for (;;) {
        countBuf.writeBigUInt64LE(0n, 0);
        rv = Number(this.fn.C_FindObjects(session, objBuf, 32, countBuf));
        if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_FindObjects');
        const n = Number(countBuf.readBigUInt64LE(0));
        if (n === 0) break;
        for (let i = 0; i < n; i++) handles.push(Number(objBuf.readBigUInt64LE(i * 8)));
        if (n < 32) break;
      }
    } finally {
      try { this.fn.C_FindObjectsFinal(session); } catch (_) { /* ignore */ }
      void keepAlive;
    }
    return handles;
  }

  getAttribute(session, obj, type) {
    const first = makeAttrs([{ type, value: null }]);
    let rv = Number(this.fn.C_GetAttributeValue(session, obj, first.buf, 1));
    if (rv === CKR.ATTRIBUTE_TYPE_INVALID) return null;
    if (rv !== CKR.OK && rv !== CKR.BUFFER_TOO_SMALL) {
      throw new Pkcs11Error(ckMessage(rv), rv, 'C_GetAttributeValue(len)');
    }
    const len = readAttrLen(first.buf, 0);
    void first.keepAlive;
    if (!len) return Buffer.alloc(0);
    const valueBuf = Buffer.alloc(len);
    const second = makeAttrs([{ type, value: valueBuf }]);
    rv = Number(this.fn.C_GetAttributeValue(session, obj, second.buf, 1));
    void second.keepAlive;
    if (rv === CKR.ATTRIBUTE_TYPE_INVALID) return null;
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_GetAttributeValue');
    return valueBuf.subarray(0, len);
  }

  _attrBool(buf) {
    return Boolean(buf && buf.length && buf[0]);
  }

  _enumerate(session) {
    const certHandles = this.findObjects(session, [{ type: CK.CKA_CLASS, value: CK.CKO_CERTIFICATE }]);
    const keyHandles = this.findObjects(session, [{ type: CK.CKA_CLASS, value: CK.CKO_PRIVATE_KEY }]);
    const keys = [];
    for (const h of keyHandles) {
      const id = this.getAttribute(session, h, CK.CKA_ID);
      const label = this.getAttribute(session, h, CK.CKA_LABEL);
      const sign = this.getAttribute(session, h, CK.CKA_SIGN);
      const keyType = this.getAttribute(session, h, CK.CKA_KEY_TYPE);
      const alwaysAuth = this.getAttribute(session, h, CK.CKA_ALWAYS_AUTHENTICATE);
      keys.push({
        handle: h,
        id: id || Buffer.alloc(0),
        label: label ? label.toString('utf8').replace(/\0.*$/s, '') : '',
        canSign: sign === null ? true : this._attrBool(sign),
        keyType: keyType && keyType.length >= 8 ? Number(keyType.readBigUInt64LE(0)) : CK.CKK_RSA,
        alwaysAuthenticate: this._attrBool(alwaysAuth),
      });
    }
    const certs = [];
    for (const h of certHandles) {
      const certType = this.getAttribute(session, h, CK.CKA_CERTIFICATE_TYPE);
      if (certType && certType.length >= 8 && Number(certType.readBigUInt64LE(0)) !== CK.CKC_X_509) continue;
      const value = this.getAttribute(session, h, CK.CKA_VALUE);
      if (!value || !value.length) continue;
      let parsed;
      try { parsed = parseCertificate(value); } catch (_) { continue; }
      const id = this.getAttribute(session, h, CK.CKA_ID) || Buffer.alloc(0);
      const label = this.getAttribute(session, h, CK.CKA_LABEL);
      const match = keys.find((k) => k.id.length && id.length && Buffer.compare(k.id, id) === 0)
        || keys.find((k) => k.id.length === 0 && id.length === 0 && label && k.label === label.toString('utf8').replace(/\0.*$/s, ''));
      certs.push({
        ...parsed,
        ckaId: id,
        ckaIdHex: id.toString('hex'),
        label: label ? label.toString('utf8').replace(/\0.*$/s, '') : '',
        key: match || null,
        hasPrivateKey: Boolean(match && match.canSign),
      });
    }
    return { certs, keys };
  }

  listCertificatesPublic() {
    const selected = this.selectTokenSlot();
    if (!selected) throw new Pkcs11Error(ckMessage(CKR.TOKEN_NOT_PRESENT), CKR.TOKEN_NOT_PRESENT, 'C_GetSlotList');
    const slot = selected.slot;
    const session = this.openSession(slot);
    try {
      const { certs } = this._enumerate(session);
      return { slot, certs };
    } finally {
      this.closeSession(session);
    }
  }

  openLoggedSession(pin) {
    const selected = this.selectTokenSlot();
    if (!selected) throw new Pkcs11Error(ckMessage(CKR.TOKEN_NOT_PRESENT), CKR.TOKEN_NOT_PRESENT, 'C_GetSlotList');
    const slot = selected.slot;
    const session = this.openSession(slot);
    try {
      this.login(session, pin, CK.CKU_USER);
      const { certs } = this._enumerate(session);
      return { slot, session, certs };
    } catch (e) {
      this.closeSession(session);
      throw e;
    }
  }

  _rawSign(session, key, mechType, data, paramBuf, pinBuf) {
    const mech = buildMechanism(mechType, paramBuf);
    let rv = Number(this.fn.C_SignInit(session, mech, key.handle));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_SignInit');
    if (key.alwaysAuthenticate && pinBuf) {
      this.login(session, pinBuf, CK.CKU_CONTEXT_SPECIFIC);
    }
    const sigLenBuf = Buffer.alloc(8);
    sigLenBuf.writeBigUInt64LE(0n, 0);
    rv = Number(this.fn.C_Sign(session, data, data.length, null, sigLenBuf));
    if (rv !== CKR.OK && rv !== CKR.BUFFER_TOO_SMALL) throw new Pkcs11Error(ckMessage(rv), rv, 'C_Sign(len)');
    const len = Number(sigLenBuf.readBigUInt64LE(0));
    if (!len) throw new Pkcs11Error('El token devolvió una firma vacía', CKR.GENERAL_ERROR, 'C_Sign');
    const sigBuf = Buffer.alloc(len);
    sigLenBuf.writeBigUInt64LE(BigInt(len), 0);
    rv = Number(this.fn.C_Sign(session, data, data.length, sigBuf, sigLenBuf));
    if (rv !== CKR.OK) throw new Pkcs11Error(ckMessage(rv), rv, 'C_Sign');
    const got = Number(sigLenBuf.readBigUInt64LE(0));
    return sigBuf.subarray(0, got || len);
  }

  sign(session, key, data, opts = {}) {
    const hashAlg = opts.hashAlg || 'sha256';
    const scheme = opts.scheme || 'pkcs1v15';
    const info = HASH_INFO[hashAlg];
    if (!info) throw new Error('Algoritmo hash no soportado: ' + hashAlg);
    if (!key || !key.handle) throw new Pkcs11Error('No hay clave privada asociada al certificado', CKR.GENERAL_ERROR, 'sign');
    const cert = opts.cert;
    const pinBuf = opts.pinBuf || null;
    const attempts = [];
    const tryMechanism = (label, fn) => {
      try {
        const sig = fn();
        attempts.push({ label, ok: true });
        return sig;
      } catch (e) {
        attempts.push({ label, ok: false, rv: e.rv, ckr: e.ckr });
        this._log('warn', 'Mecanismo PKCS#11 falló; se intentará alternativa', {
          mechanism: label,
          ckr: e.ckr || e.message,
        });
        return null;
      }
    };

    if (scheme === 'pss') {
      if (info.ckmPss) {
        const params = Buffer.alloc(24);
        params.writeBigUInt64LE(BigInt(info.ckmHash), 0);
        params.writeBigUInt64LE(BigInt(info.mgf), 8);
        params.writeBigUInt64LE(BigInt(info.len), 16);
        const sig = tryMechanism('CKM_SHA*_RSA_PKCS_PSS', () => this._rawSign(session, key, info.ckmPss, data, params, pinBuf));
        if (sig && (!cert || verifyWithCert(cert, data, sig, info.node, 'pss'))) {
          return { signature: sig, mechanism: 'CKM_SHA*_RSA_PKCS_PSS', fallback: false, verified: true, attempts };
        }
        if (sig) this._log('warn', 'Firma PSS del token no verificó; se intentará EMSA-PSS en software', {});
      }
      // RFC 8017 EMSA-PSS encoding in software, RSA private-key operation still in token via CKM_RSA_X_509.
      const modBits = cert && cert.x509.publicKey.asymmetricKeyDetails
        ? cert.x509.publicKey.asymmetricKeyDetails.modulusLength
        : (data.length * 8);
      const emBits = modBits - 1;
      const em = emsaPssEncode(data, emBits, info.node, info.len);
      const sig = tryMechanism('CKM_RSA_X_509+EMSA-PSS', () => this._rawSign(session, key, CK.CKM_RSA_X_509, em, null, pinBuf));
      if (!sig) throw new Pkcs11Error('No se pudo firmar con PSS en el token', CKR.MECHANISM_INVALID, 'C_SignInit');
      if (cert && !verifyWithCert(cert, data, sig, info.node, 'pss')) {
        throw new Pkcs11Error('La firma PSS no superó la verificación independiente', CKR.GENERAL_ERROR, 'verify');
      }
      return { signature: sig, mechanism: 'CKM_RSA_X_509 (EMSA-PSS software, RFC 8017)', fallback: true, verified: true, attempts };
    }

    // PKCS#1 v1.5: prefer hash+sign inside token; fallback to software hash + DigestInfo + CKM_RSA_PKCS.
    const sig1 = tryMechanism('CKM_SHA*_RSA_PKCS', () => this._rawSign(session, key, info.ckm, data, null, pinBuf));
    if (sig1 && (!cert || verifyWithCert(cert, data, sig1, info.node, 'pkcs1v15'))) {
      return { signature: sig1, mechanism: 'CKM_SHA*_RSA_PKCS', fallback: false, verified: true, attempts };
    }
    if (sig1) this._log('warn', 'Firma del token no verificó; se intentará hash en software + CKM_RSA_PKCS', {});
    const digest = crypto.createHash(info.node).update(data).digest();
    const digestInfo = Buffer.concat([Buffer.from(info.digestInfo, 'hex'), digest]);
    const sig2 = tryMechanism('CKM_RSA_PKCS+DigestInfo', () => this._rawSign(session, key, CK.CKM_RSA_PKCS, digestInfo, null, pinBuf));
    if (!sig2) throw new Pkcs11Error('No se pudo firmar con RSA PKCS#1 v1.5 en el token', CKR.MECHANISM_INVALID, 'C_SignInit');
    if (cert && !verifyWithCert(cert, data, sig2, info.node, 'pkcs1v15')) {
      throw new Pkcs11Error('La firma RSA no superó la verificación independiente', CKR.GENERAL_ERROR, 'verify');
    }
    return { signature: sig2, mechanism: 'CKM_RSA_PKCS (hash SHA en software + DigestInfo RFC 8017)', fallback: true, verified: true, attempts };
  }
}

module.exports = { Pkcs11Token, Pkcs11Error, CK, CKR, CKR_NAMES, HASH_INFO, makeAttrs, verifyWithCert, emsaPssEncode };
