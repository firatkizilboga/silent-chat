// Crypto-agile WebAssembly wrapper mirroring libsilent/include/silent.h.
import { arrayBufferToBase64, base64ToArrayBuffer } from './utils.js';

export const SUITE_HYBRID_SLHDSA = 2;
export const SUITE_DEFAULT = SUITE_HYBRID_SLHDSA;

export const AUTH_PURPOSE = {
    register: 1,
    login: 2
};

const types = { TEXT: 1, FILE: 2, SELF_SYNC: 3 };
const MAX_CACHED_IDENTITIES = 8;

let modulePromise;
const suiteInfoCache = new Map();
const identityHandleCache = new Map();

async function moduleInstance() {
    if (!modulePromise) {
        const url = new URL(import.meta.env.BASE_URL + 'libsilent/silent.mjs', document.baseURI);
        modulePromise = import(/* @vite-ignore */ url.href).then(m => m.default()).catch(error => {
            modulePromise = undefined;
            throw error;
        });
    }
    return modulePromise;
}

function makeAllocator(mod) {
    const allocations = [];
    return {
        alloc(n) {
            const size = Math.max(n, 1);
            const ptr = mod._malloc(size);
            if (!ptr) throw new Error('Insufficient WebAssembly memory');
            allocations.push([ptr, size]);
            return ptr;
        },
        copyIn(bytes) {
            if (!bytes || bytes.length === 0) return 0;
            const ptr = this.alloc(bytes.length);
            mod.HEAPU8.set(bytes, ptr);
            return ptr;
        },
        freeAll() {
            for (const [ptr, len] of allocations) {
                mod.HEAPU8.fill(0, ptr, ptr + len);
                mod._free(ptr);
            }
            allocations.length = 0;
        }
    };
}

function getSuiteInfoSync(mod, suite) {
    if (suite !== SUITE_HYBRID_SLHDSA) {
        throw new Error(`Unsupported cryptographic suite: ${suite}`);
    }
    if (suiteInfoCache.has(suite)) return suiteInfoCache.get(suite);
    const mem = makeAllocator(mod);
    try {
        // wasm32 struct silent_suite_info:
        // offset 0: uint8_t suite; offsets 4..20: five 32-bit size_t fields.
        const outPtr = mem.alloc(24);
        const rc = mod._silent_get_suite_info(suite, outPtr);
        if (rc !== 0) throw new Error(`Unsupported cryptographic suite: ${suite}`);
        const info = {
            suite: mod.HEAPU8[outPtr],
            secret_len: mod.HEAPU32[(outPtr + 4) >> 2],
            public_len: mod.HEAPU32[(outPtr + 8) >> 2],
            kem_ct_len: mod.HEAPU32[(outPtr + 12) >> 2],
            sig_len: mod.HEAPU32[(outPtr + 16) >> 2],
            overhead: mod.HEAPU32[(outPtr + 20) >> 2]
        };
        suiteInfoCache.set(suite, info);
        return info;
    } finally {
        mem.freeAll();
    }
}

export async function getSuiteInfo(suite) {
    const mod = await moduleInstance();
    return getSuiteInfoSync(mod, suite);
}

function decodeSecretBytes(mod, encoded) {
    if (typeof encoded !== 'string' || !encoded.startsWith('sc2:')) {
        throw new Error('Unsupported identity version');
    }
    const bytes = new Uint8Array(base64ToArrayBuffer(encoded.slice(4)));
    if (bytes.length === 0) throw new Error('Invalid identity length');
    const info = getSuiteInfoSync(mod, bytes[0]);
    if (bytes.length !== info.secret_len) throw new Error('Invalid identity length');
    return { bytes, info };
}

function getOrCreateHandle(mod, secretEncoded) {
    if (identityHandleCache.has(secretEncoded)) {
        const entry = identityHandleCache.get(secretEncoded);
        // Refresh LRU order
        identityHandleCache.delete(secretEncoded);
        identityHandleCache.set(secretEncoded, entry);
        return entry;
    }

    const { bytes, info } = decodeSecretBytes(mod, secretEncoded);
    const mem = makeAllocator(mod);
    try {
        const secPtr = mem.copyIn(bytes);
        const outHandlePtr = mem.alloc(4);
        const rc = mod._silent_identity_create(secPtr, bytes.length, outHandlePtr);
        if (rc !== 0) throw new Error(`Failed to load identity (status ${rc})`);
        const handle = mod.HEAPU32[outHandlePtr >> 2];

        const entry = { handle, suite: info.suite, info };
        identityHandleCache.set(secretEncoded, entry);

        if (identityHandleCache.size > MAX_CACHED_IDENTITIES) {
            const oldestKey = identityHandleCache.keys().next().value;
            const oldest = identityHandleCache.get(oldestKey);
            identityHandleCache.delete(oldestKey);
            if (oldest?.handle) mod._silent_identity_free(oldest.handle);
        }
        return entry;
    } finally {
        bytes.fill(0);
        mem.freeAll();
    }
}

export async function releaseIdentity(pairOrSecret) {
    const secret = typeof pairOrSecret === 'string' ? pairOrSecret : pairOrSecret?.secret;
    if (!secret || !identityHandleCache.has(secret)) return;
    const entry = identityHandleCache.get(secret);
    identityHandleCache.delete(secret);
    if (entry?.handle && modulePromise) {
        const mod = await moduleInstance();
        mod._silent_identity_free(entry.handle);
    }
}

export async function releaseAllIdentities() {
    if (identityHandleCache.size === 0) return;
    const entries = Array.from(identityHandleCache.values());
    identityHandleCache.clear();
    if (modulePromise) {
        const mod = await moduleInstance();
        for (const entry of entries) {
            if (entry?.handle) mod._silent_identity_free(entry.handle);
        }
    }
}

export async function decodePublicKey(encoded) {
    if (typeof encoded !== 'string' || !encoded.startsWith('sc2:')) {
        throw new Error('Unsupported identity version');
    }
    const mod = await moduleInstance();
    const bytes = new Uint8Array(base64ToArrayBuffer(encoded.slice(4)));
    if (bytes.length === 0) throw new Error('Invalid public key length');
    const info = getSuiteInfoSync(mod, bytes[0]);
    if (bytes.length !== info.public_len) throw new Error('Invalid public key length');

    const mem = makeAllocator(mod);
    try {
        const pubPtr = mem.copyIn(bytes);
        const rc = mod._silent_public_validate(pubPtr, bytes.length);
        if (rc !== 0) throw new Error(`Invalid peer public key (status ${rc})`);
    } finally {
        mem.freeAll();
    }
    return { bytes, suite: info.suite, info };
}

export async function identity(secret, suite = SUITE_DEFAULT) {
    const mod = await moduleInstance();
    let secretEncoded = secret;

    if (!secretEncoded) {
        const info = getSuiteInfoSync(mod, suite);
        const mem = makeAllocator(mod);
        try {
            const secPtr = mem.alloc(info.secret_len);
            const lenPtr = mem.alloc(4);
            const rc = mod._silent_generate(suite, secPtr, info.secret_len, lenPtr);
            if (rc !== 0) throw new Error(`Key generation failed (status ${rc})`);
            const actualLen = mod.HEAPU32[lenPtr >> 2];
            const secBytes = mod.HEAPU8.slice(secPtr, secPtr + actualLen);
            secretEncoded = 'sc2:' + arrayBufferToBase64(secBytes);
            secBytes.fill(0);
        } finally {
            mem.freeAll();
        }
    }

    const { handle, info } = getOrCreateHandle(mod, secretEncoded);
    const mem = makeAllocator(mod);
    try {
        const pubPtr = mem.alloc(info.public_len);
        const lenPtr = mem.alloc(4);
        const rc = mod._silent_identity_public(handle, pubPtr, info.public_len, lenPtr);
        if (rc !== 0) throw new Error(`Public key export failed (status ${rc})`);
        const actualLen = mod.HEAPU32[lenPtr >> 2];
        const pubBytes = mod.HEAPU8.slice(pubPtr, pubPtr + actualLen);
        return {
            secret: secretEncoded,
            public: 'sc2:' + arrayBufferToBase64(pubBytes),
            suite: info.suite
        };
    } finally {
        mem.freeAll();
    }
}

function resolvePurpose(purpose) {
    if (purpose === AUTH_PURPOSE.register || purpose === 'register') return AUTH_PURPOSE.register;
    if (purpose === AUTH_PURPOSE.login || purpose === 'login') return AUTH_PURPOSE.login;
    throw new Error('Unsupported authentication purpose');
}

export async function authSignature(pair, purpose, alias, nonce) {
    const mod = await moduleInstance();
    const purposeCode = resolvePurpose(purpose);
    const { handle, info } = getOrCreateHandle(mod, pair.secret);
    const encoder = new TextEncoder();
    const aliasBytes = encoder.encode(alias);
    const nonceBytes = encoder.encode(nonce);

    const mem = makeAllocator(mod);
    try {
        const aliasPtr = mem.copyIn(aliasBytes);
        const noncePtr = mem.copyIn(nonceBytes);
        const sigPtr = mem.alloc(info.sig_len);
        const sigLenPtr = mem.alloc(4);
        const rc = mod._silent_auth_sign(
            handle,
            purposeCode,
            aliasPtr,
            aliasBytes.length,
            noncePtr,
            nonceBytes.length,
            sigPtr,
            info.sig_len,
            sigLenPtr
        );
        if (rc !== 0) throw new Error(`Authentication signing failed (status ${rc})`);
        const actualLen = mod.HEAPU32[sigLenPtr >> 2];
        return arrayBufferToBase64(mod.HEAPU8.slice(sigPtr, sigPtr + actualLen));
    } finally {
        mem.freeAll();
    }
}

export async function authVerify(pubEncoded, purpose, alias, nonce, signatureB64) {
    const mod = await moduleInstance();
    const purposeCode = resolvePurpose(purpose);
    const { bytes: pubBytes } = await decodePublicKey(pubEncoded);
    const encoder = new TextEncoder();
    const aliasBytes = encoder.encode(alias);
    const nonceBytes = encoder.encode(nonce);
    const sigBytes = new Uint8Array(base64ToArrayBuffer(signatureB64));

    const mem = makeAllocator(mod);
    try {
        const pubPtr = mem.copyIn(pubBytes);
        const aliasPtr = mem.copyIn(aliasBytes);
        const noncePtr = mem.copyIn(nonceBytes);
        const sigPtr = mem.copyIn(sigBytes);
        return mod._silent_auth_verify(
            pubPtr,
            pubBytes.length,
            purposeCode,
            aliasPtr,
            aliasBytes.length,
            noncePtr,
            nonceBytes.length,
            sigPtr,
            sigBytes.length
        ) === 0;
    } finally {
        mem.freeAll();
    }
}

export async function seal(pair, peer, type, text) {
    if (!Object.hasOwn(types, type)) throw new Error('Unsupported message type');
    const mod = await moduleInstance();
    const { handle, info: senderInfo } = getOrCreateHandle(mod, pair.secret);
    const { bytes: peerBytes } = await decodePublicKey(peer);
    const data = new TextEncoder().encode(text);
    const outCap = senderInfo.overhead + data.length;

    const mem = makeAllocator(mod);
    try {
        const peerPtr = mem.copyIn(peerBytes);
        const msgPtr = mem.copyIn(data);
        const outPtr = mem.alloc(outCap);
        const outLenPtr = mem.alloc(4);
        const rc = mod._silent_seal(
            handle,
            peerPtr,
            peerBytes.length,
            types[type],
            msgPtr,
            data.length,
            outPtr,
            outCap,
            outLenPtr
        );
        if (rc !== 0) throw new Error(`Message encryption failed (status ${rc})`);
        const wireLen = mod.HEAPU32[outLenPtr >> 2];
        const wire = mod.HEAPU8.slice(outPtr, outPtr + wireLen);
        return {
            signature: arrayBufferToBase64(wire.subarray(0, senderInfo.sig_len)),
            encryptedMessage: arrayBufferToBase64(wire.subarray(senderInfo.sig_len))
        };
    } finally {
        data.fill(0);
        mem.freeAll();
    }
}

export async function open(pair, peer, type, signature, encrypted) {
    if (!Object.hasOwn(types, type)) throw new Error('Unsupported message type');
    const mod = await moduleInstance();
    const { handle } = getOrCreateHandle(mod, pair.secret);
    const { bytes: peerBytes, info: peerInfo } = await decodePublicKey(peer);

    const sig = new Uint8Array(base64ToArrayBuffer(signature));
    const body = new Uint8Array(base64ToArrayBuffer(encrypted));
    const bodyOverhead = peerInfo.overhead - peerInfo.sig_len;
    if (sig.length !== peerInfo.sig_len || body.length < bodyOverhead) {
        throw new Error('Invalid envelope');
    }

    const wire = new Uint8Array(sig.length + body.length);
    wire.set(sig);
    wire.set(body, sig.length);
    const ptLen = wire.length - peerInfo.overhead;

    const mem = makeAllocator(mod);
    try {
        const peerPtr = mem.copyIn(peerBytes);
        const wirePtr = mem.copyIn(wire);
        const outPtr = ptLen > 0 ? mem.alloc(ptLen) : 0;
        const outLenPtr = mem.alloc(4);
        const rc = mod._silent_open(
            handle,
            peerPtr,
            peerBytes.length,
            types[type],
            wirePtr,
            wire.length,
            outPtr,
            ptLen,
            outLenPtr
        );
        if (rc !== 0) throw new Error(`Message decryption failed (status ${rc})`);
        const actualLen = mod.HEAPU32[outLenPtr >> 2];
        const data = actualLen > 0 ? mod.HEAPU8.slice(outPtr, outPtr + actualLen) : new Uint8Array(0);
        try {
            return new TextDecoder().decode(data);
        } finally {
            data.fill(0);
        }
    } finally {
        mem.freeAll();
    }
}
