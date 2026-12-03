import fs from 'node:fs';
import assert from 'node:assert/strict';

const wasmPath = process.argv[2];
assert(wasmPath, 'Usage: node interop.mjs <path-or-file-url-to-silent.mjs>');
const { default: load } = await import(wasmPath);
const m = await load();

const SILENT_OK = 0;
const SILENT_MAX_SECRET = 145;
const SILENT_MAX_PUBLIC = 1249;
const SILENT_MAX_SIGNATURE = 17088;

const allocBytes = (bytes) => {
  if (!bytes || bytes.length === 0) return 0;
  const ptr = m._malloc(bytes.length);
  assert(ptr !== 0, 'malloc failed');
  m.HEAPU8.set(bytes, ptr);
  return ptr;
};

const readBytes = (ptr, len) =>
  Buffer.from(m.HEAPU8.subarray(ptr, ptr + len));

const b64enc = (buf) => buf.toString('base64');
const b64dec = (str) => Buffer.from(str, 'base64');

const getSuiteInfo = (suite) => {
  const ptr = m._malloc(24);
  try {
    const st = m._silent_get_suite_info(suite, ptr);
    assert.equal(st, SILENT_OK, `silent_get_suite_info(${suite}) failed: ${st}`);
    const base = ptr >> 2;
    return {
      suite: m.HEAPU8[ptr],
      secretLen: m.HEAPU32[base + 1],
      publicLen: m.HEAPU32[base + 2],
      kemCtLen: m.HEAPU32[base + 3],
      sigLen: m.HEAPU32[base + 4],
      overhead: m.HEAPU32[base + 5],
    };
  } finally {
    m._free(ptr);
  }
};

const createIdentity = (secretBuf) => {
  const secPtr = allocBytes(secretBuf);
  const outPtr = m._malloc(4);
  try {
    const st = m._silent_identity_create(secPtr, secretBuf.length, outPtr);
    assert.equal(st, SILENT_OK, `silent_identity_create failed: ${st}`);
    const id = m.HEAPU32[outPtr >> 2];
    assert(id !== 0, 'null identity handle');
    return id;
  } finally {
    m._free(secPtr);
    m._free(outPtr);
  }
};

const exportPublic = (id) => {
  const pubPtr = m._malloc(SILENT_MAX_PUBLIC);
  const lenPtr = m._malloc(4);
  try {
    const st = m._silent_identity_public(id, pubPtr, SILENT_MAX_PUBLIC, lenPtr);
    assert.equal(st, SILENT_OK, `silent_identity_public failed: ${st}`);
    const len = m.HEAPU32[lenPtr >> 2];
    return readBytes(pubPtr, len);
  } finally {
    m._free(pubPtr);
    m._free(lenPtr);
  }
};

assert.equal(m._silent_version(), 0x00020000);

const req = JSON.parse(fs.readFileSync(0, 'utf8'));

if (req.op === 'generate') {
  const suite = req.suite;
  const info = getSuiteInfo(suite);
  const secPtr = m._malloc(SILENT_MAX_SECRET);
  const lenPtr = m._malloc(4);
  try {
    const st = m._silent_generate(suite, secPtr, SILENT_MAX_SECRET, lenPtr);
    assert.equal(st, SILENT_OK);
    const secLen = m.HEAPU32[lenPtr >> 2];
    assert.equal(secLen, info.secretLen);
    const secret = readBytes(secPtr, secLen);
    const id = createIdentity(secret);
    try {
      assert.equal(m._silent_identity_suite(id), suite);
      const pub = exportPublic(id);
      assert.equal(pub.length, info.publicLen);
      const pubPtr = allocBytes(pub);
      try {
        assert.equal(m._silent_public_validate(pubPtr, pub.length), SILENT_OK);
      } finally {
        m._free(pubPtr);
      }
      console.log(JSON.stringify({ secret: b64enc(secret), public: b64enc(pub) }));
    } finally {
      m._silent_identity_free(id);
    }
  } finally {
    m._free(secPtr);
    m._free(lenPtr);
  }
} else if (req.op === 'derive') {
  const secret = b64dec(req.secret);
  const id = createIdentity(secret);
  try {
    const pub = exportPublic(id);
    console.log(JSON.stringify({ public: b64enc(pub), suite: m._silent_identity_suite(id) }));
  } finally {
    m._silent_identity_free(id);
  }
} else if (req.op === 'open_and_reply') {
  const secret = b64dec(req.peer_secret);
  const peerPub = b64dec(req.sender_public);
  const wire = b64dec(req.wire);
  const openCtx = req.open_context;
  const replyCtx = req.reply_context;

  const senderInfo = getSuiteInfo(peerPub[0]);
  const ptCap = Math.max(0, wire.length - senderInfo.overhead);

  const id = createIdentity(secret);
  const mySuite = m._silent_identity_suite(id);
  const myInfo = getSuiteInfo(mySuite);

  const pubPtr = allocBytes(peerPub);
  const wirePtr = allocBytes(wire);
  const ptPtr = ptCap > 0 ? m._malloc(ptCap) : 0;
  const ptLenPtr = m._malloc(4);
  const replyCap = myInfo.overhead + ptCap;
  const replyPtr = m._malloc(replyCap);
  const replyLenPtr = m._malloc(4);
  try {
    const ost = m._silent_open(id, pubPtr, peerPub.length, openCtx,
                               wirePtr, wire.length, ptPtr, ptCap, ptLenPtr);
    assert.equal(ost, SILENT_OK, `WASM silent_open failed: ${ost}`);
    const ptLen = m.HEAPU32[ptLenPtr >> 2];
    assert.equal(ptLen, ptCap);
    const opened = ptLen > 0 ? readBytes(ptPtr, ptLen) : Buffer.alloc(0);

    const sst = m._silent_seal(id, pubPtr, peerPub.length, replyCtx,
                               ptLen > 0 ? ptPtr : 0, ptLen,
                               replyPtr, replyCap, replyLenPtr);
    assert.equal(sst, SILENT_OK, `WASM silent_seal failed: ${sst}`);
    const replyLen = m.HEAPU32[replyLenPtr >> 2];
    assert.equal(replyLen, replyCap);
    const replyWire = readBytes(replyPtr, replyLen);

    console.log(JSON.stringify({
      opened: b64enc(opened),
      wire: b64enc(replyWire),
    }));
  } finally {
    m._free(pubPtr);
    m._free(wirePtr);
    if (ptPtr) m._free(ptPtr);
    m._free(ptLenPtr);
    m._free(replyPtr);
    m._free(replyLenPtr);
    m._silent_identity_free(id);
  }
} else if (req.op === 'auth_sign') {
  const secret = b64dec(req.secret);
  const alias = b64dec(req.alias);
  const nonce = b64dec(req.nonce);
  const purpose = req.purpose;

  const id = createIdentity(secret);
  const aliasPtr = allocBytes(alias);
  const noncePtr = allocBytes(nonce);
  const sigPtr = m._malloc(SILENT_MAX_SIGNATURE);
  const sigLenPtr = m._malloc(4);
  try {
    const st = m._silent_auth_sign(id, purpose,
                                   aliasPtr, alias.length,
                                   noncePtr, nonce.length,
                                   sigPtr, SILENT_MAX_SIGNATURE, sigLenPtr);
    assert.equal(st, SILENT_OK, `WASM silent_auth_sign failed: ${st}`);
    const sigLen = m.HEAPU32[sigLenPtr >> 2];
    console.log(JSON.stringify({ sig: b64enc(readBytes(sigPtr, sigLen)) }));
  } finally {
    m._free(aliasPtr);
    m._free(noncePtr);
    m._free(sigPtr);
    m._free(sigLenPtr);
    m._silent_identity_free(id);
  }
} else if (req.op === 'auth_verify') {
  const pub = b64dec(req.public);
  const alias = b64dec(req.alias);
  const nonce = b64dec(req.nonce);
  const sig = b64dec(req.sig);
  const purpose = req.purpose;

  const pubPtr = allocBytes(pub);
  const aliasPtr = allocBytes(alias);
  const noncePtr = allocBytes(nonce);
  const sigPtr = allocBytes(sig);
  try {
    const st = m._silent_auth_verify(pubPtr, pub.length, purpose,
                                     aliasPtr, alias.length,
                                     noncePtr, nonce.length,
                                     sigPtr, sig.length);
    console.log(JSON.stringify({ status: st }));
  } finally {
    m._free(pubPtr);
    m._free(aliasPtr);
    m._free(noncePtr);
    m._free(sigPtr);
  }
} else {
  throw new Error(`Unknown op: ${req.op}`);
}
