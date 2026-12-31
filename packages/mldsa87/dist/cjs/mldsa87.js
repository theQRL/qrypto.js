'use strict';

const Shake128Rate = 168;
const Shake256Rate = 136;
const Stream128BlockBytes = Shake128Rate;
const Stream256BlockBytes = Shake256Rate;

const SeedBytes = 32;
const CRHBytes = 64;
const TRBytes = 64;
const RNDBytes = 32;
const N = 256;
const Q = 8380417;
const QInv = 58728449;
const D = 13;

const K = 8;
const L = 7;
const ETA = 2;
const TAU = 60;
const BETA = 120;
const GAMMA1 = 1 << 19;
const GAMMA2 = Math.floor((Q - 1) / 32);
const OMEGA = 75;
const CTILDEBytes = 64;

const PolyT1PackedBytes = 320;
const PolyT0PackedBytes = 416;
const PolyETAPackedBytes = 96;
const PolyZPackedBytes = 640;
const PolyVecHPackedBytes = OMEGA + K;
const PolyW1PackedBytes = 128;

const CryptoPublicKeyBytes = SeedBytes + K * PolyT1PackedBytes;
const CryptoSecretKeyBytes =
  2 * SeedBytes + TRBytes + L * PolyETAPackedBytes + K * PolyETAPackedBytes + K * PolyT0PackedBytes;
const CryptoBytes = CTILDEBytes + L * PolyZPackedBytes + PolyVecHPackedBytes;

const PolyUniformNBlocks = Math.floor((768 + Stream128BlockBytes - 1) / Stream128BlockBytes);
const PolyUniformETANBlocks = Math.floor((136 + Stream256BlockBytes - 1) / Stream256BlockBytes);
const PolyUniformGamma1NBlocks = Math.floor((PolyZPackedBytes + Stream256BlockBytes - 1) / Stream256BlockBytes);

const zetas = [
  0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347, 2353451, -359251, -2091905, 3119733, -2884855,
  3111497, 2680103, 2725464, 1024112, -1079900, 3585928, -549488, -1119584, 2619752, -2108549, -2118186, -3859737,
  -1399561, -3277672, 1757237, -19422, 4010497, 280005, 2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516,
  3915439, -3861115, -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299, -1699267, -1643818, 3505694,
  -3821735, 3507263, -2140649, -1600420, 3699596, 811944, 531354, 954230, 3881043, 3900724, -2556880, 2071892, -2797779,
  -3930395, -1528703, -3677745, -3041255, -1452451, 3475950, 2176455, -1585221, -1257611, 1939314, -4083598, -1000202,
  -3190144, -3157330, -3632928, 126922, 3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047,
  -671102, -1228525, -22981, -1308169, -381987, 1349076, 1852771, -1430430, -3343383, 264944, 508951, 3097992, 44288,
  -1100098, 904516, 3958618, -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969, -1316856, 189548, -3553272,
  3159746, -1851402, -2409325, -177440, 1315589, 1341330, 1285669, -1584928, -812732, -1439742, -3019102, -3881060,
  -3628969, 3839961, 2091667, 3407706, 2316500, 3817976, -3342478, 2244091, -2446433, -3562462, 266997, 2434439,
  -1235728, 3513181, -3520352, -3759364, -1197226, -3193378, 900702, 1859098, 909542, 819034, 495491, -1613174, -43260,
  -522500, -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838, 342297, 286988, -2437823, 4108315,
  3437287, -3342277, 1735879, 203044, 2842341, 2691481, -2590150, 1265009, 4055324, 1247620, 2486353, 1595974, -3767016,
  1250494, 2635921, -3548272, -2994039, 1869119, 1903435, -1050970, -1333058, 1237275, -3318210, -1430225, -451100,
  1312455, 3306115, -1962642, -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031, -542412,
  -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993, -2013608, 2432395, 2454455, -164721, 1957272,
  3369112, 185531, -1207385, -3183426, 162844, 1616392, 3014001, 810149, 1652634, -3694233, -1799107, -3038916, 3523897,
  3866901, 269760, 2213111, -975884, 1717735, 472078, -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646,
  -3833893, -2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687, -554416, 3919660, -48306,
  -1362209, 3937738, 1400424, -846154, 1976782,
];

/**
 * Checks if something is Uint8Array. Be careful: nodejs Buffer will return true.
 * @param a - value to test
 * @returns `true` when the value is a Uint8Array-compatible view.
 * @example
 * Check whether a value is a Uint8Array-compatible view.
 * ```ts
 * isBytes(new Uint8Array([1, 2, 3]));
 * ```
 */
function isBytes(a) {
    // Plain `instanceof Uint8Array` is too strict for some Buffer / proxy / cross-realm cases.
    // The fallback still requires a real ArrayBuffer view, so plain
    // JSON-deserialized `{ constructor: ... }` spoofing is rejected, and
    // `BYTES_PER_ELEMENT === 1` keeps the fallback on byte-oriented views.
    return (a instanceof Uint8Array ||
        (ArrayBuffer.isView(a) &&
            a.constructor.name === 'Uint8Array' &&
            'BYTES_PER_ELEMENT' in a &&
            a.BYTES_PER_ELEMENT === 1));
}
// Shared error-message prefix builder. Only called on throw paths, so assert
// success paths never pay for the string concatenation.
const atitle = (title) => (title ? `"${title}" ` : '');
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
/**
 * Asserts something is a non-negative integer.
 * @param n - number to validate
 * @param title - label included in thrown errors
 * @returns The validated number.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate a non-negative integer option.
 * ```ts
 * anumber(32, 'length');
 * ```
 */
function anumber(n, title = '') {
    if (typeof n !== 'number')
        throw new TypeError(atitle(title) + 'expected number, got ' + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
        throw new RangeError(atitle(title) + 'expected integer >= 0, got ' + n);
    return n;
}
/**
 * Validates an output length for APIs that allocate their own output.
 * @param length - Requested number of bytes.
 * @param title - Argument name used in errors.
 * @returns The validated length.
 * @throws If the length is not a number. {@link TypeError}
 * @throws If the length is invalid or reaches 512 MiB. {@link RangeError}
 * @example
 * ```ts
 * import { _checkOutputLength } from '@noble/hashes/utils.js';
 * const out = new Uint8Array(_checkOutputLength(32));
 * ```
 * @internal
 */
function _checkOutputLength(length, title = 'outputLen') {
    anumber(length, title);
    if (length >= 2 ** 29)
        throw new RangeError(atitle(title) + 'expected fewer than 2^29 bytes');
    return length;
}
/**
 * Asserts something is a boolean.
 * @param value - value to validate
 * @param title - label included in thrown errors
 * @returns The validated boolean.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Validate a boolean option.
 * ```ts
 * abool(true, 'enableXOF');
 * ```
 */
function abool(value, title = '') {
    if (typeof value !== 'boolean')
        throw new TypeError(atitle(title) + 'expected boolean, got type=' + typeof value);
    return value;
}
/**
 * Asserts something is Uint8Array.
 * @param value - value to validate
 * @param length - optional exact length constraint
 * @param title - label included in thrown errors
 * @returns The validated byte array.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate that a value is a byte array.
 * ```ts
 * abytes(new Uint8Array([1, 2, 3]));
 * ```
 */
function abytes(value, length, title = '') {
    // Success path first: this runs at the start of every update() / digestInto(), and the
    // common `abytes(data)` form must not pay for length handling it does not use.
    if (isBytes(value) && (length === undefined))
        return value;
    const bytes = isBytes(value);
    const ofLen = '';
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + 'expected Uint8Array' + ofLen + ', got ' + got;
    if (!bytes)
        throw new TypeError(message);
    throw new RangeError(message);
}
// Brand check via the built-in tag: plain, null-prototype, class-instance, cross-realm and Proxy
// objects all report "[object Object]"; exotic built-ins (Date, Map, RegExp, Error, Promise, boxed
// primitives, ArrayBuffer, typed arrays, arguments...) report their own tag and are rejected
// instead of being silently treated as an empty options object.
const aobject = (value, label) => {
    if (value === null ||
        typeof value !== 'object' ||
        Array.isArray(value) ||
        Object.prototype.toString.call(value) !== '[object Object]')
        throw new TypeError(atitle(label === 'object' ? '' : label) + 'expected object, got type=' + typeof value);
};
const aopts = (value, label) => {
    aobject(value, label);
    // Prototype does not matter (class instances, null-prototype and cross-realm objects are
    // fine); known keys are checked one by one in checkOpts() instead.
    if (ArrayBuffer.isView(value))
        throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
    // Object.assign() treats an own "__proto__" source key as a write to the target's legacy
    // prototype setter. Reject it before merging so inherited option values cannot be injected.
    if (hasOwn(value, '__proto__'))
        throw new TypeError(`"${label}.__proto__" is not allowed`);
};
/**
 * Asserts a hash instance has not been destroyed or finished.
 * @param instance - hash instance to validate
 * @param checkFinished - whether to reject finalized instances
 * @throws If `checkFinished` is not a boolean. {@link TypeError}
 * @throws If the hash instance has already been destroyed or finalized. {@link Error}
 * @example
 * Validate that a hash instance is still usable.
 * ```ts
 * import { aexists } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * const hash = sha256.create();
 * aexists(hash);
 * ```
 */
function aexists(instance, checkFinished = true) {
    // Runs on every update()/digestInto(); the flags are library-owned booleans, so only their
    // truthiness is checked - re-validating their type per call was pure hot-path overhead.
    // `checkFinished` is caller-provided, so it must still be a real boolean.
    if (checkFinished !== true && checkFinished !== false)
        throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
    if (instance.destroyed)
        throw new Error('hash was destroyed');
    if (checkFinished && instance.finished)
        throw new Error('digest() was already called');
}
/**
 * Asserts output is a sufficiently-sized byte array.
 * @param out - destination buffer
 * @param instance - hash instance providing output length
 * Oversized buffers are allowed; downstream code only promises to fill the first `outputLen` bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate a caller-provided digest buffer.
 * ```ts
 * import { aoutput } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * const hash = sha256.create();
 * aoutput(new Uint8Array(hash.outputLen), hash);
 * ```
 */
function aoutput(out, instance) {
    abytes(out, undefined, 'output');
    // `outputLen` is a library-owned readonly number; the negated comparison keeps failing fast
    // when it is missing/NaN (comparisons with undefined/NaN are false) without an anumber() call.
    const min = instance.outputLen;
    if (!(out.length >= min)) {
        throw new RangeError('"output" expected length >= ' + min);
    }
}
/**
 * Signed word view for SHA-3 and scrypt. Keep byte lengths full-width for large inputs.
 * @param arr - source view with a four-byte-aligned offset
 * @returns Signed view over the complete words in the source.
 * @internal
 */
function _i32(arr) {
    return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
/**
 * Zeroizes typed arrays in place. Warning: JS provides no guarantees.
 * @param arrays - arrays to overwrite with zeros
 * @example
 * Zeroize sensitive buffers in place.
 * ```ts
 * clean(new Uint8Array([1, 2, 3]));
 * ```
 */
function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
        arrays[i].fill(0);
    }
}
/** Whether the current platform is little-endian. */
const isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([0x11223344]).buffer)[0] === 0x44)();
/**
 * Byte-swap operation for uint32 values.
 * @param word - source word
 * @returns Word with reversed byte order.
 * @example
 * Reverse the byte order of a 32-bit word.
 * ```ts
 * byteSwap(0x11223344);
 * ```
 */
function byteSwap(word) {
    return (((word << 24) & 0xff000000) |
        ((word << 8) & 0xff0000) |
        ((word >>> 8) & 0xff00) |
        ((word >>> 24) & 0xff));
}
/**
 * Byte-swaps every word of a Uint32Array in place.
 * @param arr - array to mutate
 * @returns The same array after mutation; callers pass live state arrays here.
 * @example
 * Reverse the byte order of every word in place.
 * ```ts
 * byteSwap32(new Uint32Array([0x11223344]));
 * ```
 */
function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
        arr[i] = byteSwap(arr[i]);
    }
    return arr;
}
/**
 * Conditionally byte-swaps a Uint32Array on big-endian platforms.
 * @param u - array to normalize for host endianness
 * @returns Original or byte-swapped array depending on platform endianness.
 *   On big-endian runtimes this mutates `u` in place via `byteSwap32(...)`.
 * @example
 * Normalize a word array for host endianness.
 * ```ts
 * swap32IfBE(new Uint32Array([0x11223344]));
 * ```
 */
const swap32IfBE = isLE
    ? (u) => u
    : byteSwap32;
// Built-in hex conversion https://caniuse.com/mdn-javascript_builtins_uint8array_fromhex
const hasHexBuiltin = /* @__PURE__ */ (() => 
// @ts-ignore
typeof Uint8Array.from([]).toHex === 'function' && typeof Uint8Array.fromHex === 'function')();
// Strict ASCII nibble parser: non-ASCII hex lookalikes are rejected as undefined.
// ASCII codes: '0'..'9' = 48..57, 'A'..'F' = 65..70, 'a'..'f' = 97..102.
// prettier-ignore
function asciiToBase16(ch) {
    return ch >= 48 && ch <= 57 ? ch - 48 // '2' => 50-48
        : ch >= 65 && ch <= 70 ? ch - (65 - 10) // 'B' => 66-(65-10)
            : ch >= 97 && ch <= 102 ? ch - (97 - 10) // 'b' => 98-(97-10)
                : undefined;
}
/**
 * Convert hex string to byte array. Uses built-in function, when available.
 * @param hex - hexadecimal string to decode
 * @returns Decoded bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Decode lowercase hexadecimal into bytes.
 * ```ts
 * hexToBytes('cafe0123'); // Uint8Array.from([0xca, 0xfe, 0x01, 0x23])
 * ```
 */
function hexToBytes$1(hex) {
    if (typeof hex !== 'string')
        throw new TypeError('hex string expected, got ' + typeof hex);
    if (hasHexBuiltin) {
        try {
            return Uint8Array.fromHex(hex);
        }
        catch (error) {
            if (error instanceof SyntaxError)
                throw new RangeError(error.message);
            throw error;
        }
    }
    const hl = hex.length;
    const al = hl / 2;
    if (hl % 2)
        throw new RangeError('hex string expected, got unpadded hex of length ' + hl);
    const array = new Uint8Array(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
        const n1 = asciiToBase16(hex.charCodeAt(hi)); // parse first char, multiply it by 16
        const n2 = asciiToBase16(hex.charCodeAt(hi + 1)); // parse second char
        if (n1 === undefined || n2 === undefined) {
            const char = hex[hi] + hex[hi + 1];
            throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
        }
        array[ai] = n1 * 16 + n2; // example: 'A9' => 10*16 + 9
    }
    return array;
}
/**
 * Merges default options and passed options.
 * @param defaults - base option object
 * @param opts - user overrides
 * @param title - label included in thrown override errors
 * @param keys - extra option keys the caller reads (besides `defaults` keys). Each must be an own
 *   property of `opts` if present; values inherited from `Object.prototype` are ignored and other
 *   inherited values throw.
 * @returns Fresh merged option object with a null prototype.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Merge user overrides onto default options.
 * ```ts
 * checkOpts({ dkLen: 32 }, { asyncTick: 10 });
 * ```
 */
function checkOpts(defaults, opts, title = 'opts', keys = []) {
    aopts(defaults, 'defaults');
    if (opts !== undefined)
        aopts(opts, title);
    // Callers read optional fields directly, so omitted values must not fall through to ambient
    // Object.prototype pollution (for example a forged `dkLen` changing SHAKE's default output).
    const merged = Object.assign(Object.create(null), defaults, opts);
    if (opts === undefined)
        return merged;
    // Fast path: a plain / null-prototype object can only inherit from Object.prototype, whose
    // values Object.assign() already skipped (pollution ignored). Only own non-enumerable keys remain.
    const proto = Object.getPrototypeOf(opts);
    if ((proto === Object.prototype || proto === null) &&
        Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
        return merged;
    for (const k of keys.concat(Object.keys(defaults))) {
        // Object.assign() only copies own enumerable keys: pick up own non-enumerable ones too.
        if (hasOwn(opts, k)) {
            if (!Object.prototype.propertyIsEnumerable.call(opts, k))
                merged[k] = opts[k];
        }
        else if (k in opts) {
            // Reject inherited option keys unless they come from polluted Object.prototype.
            for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
                if (!hasOwn(p, k))
                    continue;
                if (p === Object.prototype)
                    break; // pollution: ignore
                throw new TypeError(`"${k}" option must be an own property`);
            }
        }
    }
    return merged;
}
/**
 * Absorbs a message and digests it, destroying the owned instance if either step throws.
 * @param hash - Owned hash instance.
 * @param message - Message to absorb.
 * @returns Digest bytes.
 * @example
 * ```ts
 * import { sha256 } from '@noble/hashes/sha2.js';
 * import { _hashOnce } from '@noble/hashes/utils.js';
 * const digest = _hashOnce(sha256.create(), Uint8Array.of(1));
 * ```
 * @internal
 */
function _hashOnce(hash, message) {
    try {
        // Fail on an unusable output length (e.g. a huge XOF dkLen) before absorbing a possibly
        // large message, instead of hashing it all and only then rejecting the allocation.
        _checkOutputLength(hash.outputLen);
        return hash.update(message).digest();
    }
    catch (error) {
        hash.destroy();
        throw error;
    }
}
/**
 * Allocates and fills an owned digest buffer, wiping it and the hash on failure.
 * @param hash - Hash instance to finalize.
 * @returns Digest bytes.
 * @throws If the digest size has the wrong type. {@link TypeError}
 * @throws If the digest size is out of range. {@link RangeError}
 * @example
 * ```ts
 * import { shake128 } from '@noble/hashes/sha3.js';
 * import { _digestOutput } from '@noble/hashes/utils.js';
 * const digest = _digestOutput(shake128.create().update(Uint8Array.of(1)));
 * ```
 * @internal
 */
function _digestOutput(hash) {
    let out;
    try {
        out = new Uint8Array(_checkOutputLength(hash.outputLen));
        hash.digestInto(out);
        return out;
    }
    catch (error) {
        if (out)
            clean(out);
        hash.destroy();
        throw error;
    }
}
function _initHasher(hashC, hashCons, info) {
    const tmp = hashCons(undefined);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    if (info)
        Object.assign(hashC, info);
    return Object.freeze(hashC);
}
/**
 * Internal factory for library-owned XOF / variable-output hashes. Validates `outputLen` before
 * absorbing input via `_hashOnce`, without pulling public `createHasher`'s `info` checks.
 * @param hashCons - hash constructor or factory
 * @param info - library-owned metadata such as DER OID
 * @returns Frozen callable hash wrapper with `.create()`.
 * @example
 * ```ts
 * import { _createXOFHasher } from '@noble/hashes/utils.js';
 * import { shake128 } from '@noble/hashes/sha3.js';
 * const wrapped = _createXOFHasher(shake128.create);
 * wrapped(new Uint8Array([1]));
 * ```
 * @internal
 */
function _createXOFHasher(hashCons, info) {
    const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
    return _initHasher(hashC, hashCons, info);
}
/**
 * Creates OID metadata for NIST hashes with prefix `06 09 60 86 48 01 65 03 04 02`.
 * @param suffix - final OID byte for the selected hash.
 *   The helper accepts any byte even though only the documented NIST hash
 *   suffixes are meaningful downstream.
 * @returns Object containing the DER-encoded OID.
 * @example
 * Build OID metadata for a NIST hash.
 * ```ts
 * oidNist(0x01);
 * ```
 */
const oidNist = (suffix) => ({
    // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
    // Larger suffix values would need base-128 OID encoding and a different length byte.
    oid: Uint8Array.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, suffix]),
});

/**
 * SHA3 (keccak) hash function, based on a new "Sponge function" design.
 * Different from older hashes, the internal state is bigger than output size.
 *
 * Check out
 * {@link https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf | FIPS-202},
 * {@link https://keccak.team/keccak.html | Website}, and
 * {@link https://crypto.stackexchange.com/q/15727 | the differences between
 * SHA-3 and Keccak}.
 *
 * Check out `sha3-addons` module for cSHAKE, k12, and others.
 * @module
 */
// prettier-ignore
// BEGIN generated SHA3 permutation
// Generated by test/misc/unrolled-sha3.js. Do not edit by hand.
// Every typed array read here is an Int32Array: JSC can speculate that Uint32Array loads fit
// in int32 and then keep deoptimizing on words with bit 31 set. XOR results are identical.
// FIPS 202 Algorithm 5 rc() directly in bit-interleaved form: bit 2^j - 1 is bit 0 of the
// even word for j = 0, and bit 2^(j-1) - 1 of the odd word for j = 1..6.
const SHA3_IOTA = /* @__PURE__ */ (() => {
    const t = new Int32Array(48);
    for (let round = 0, R = 1; round < 24; round++) {
        for (let j = 0; j < 7; j++) {
            R = ((R << 1) ^ ((R >> 7) * 0x71)) & 0xff;
            if (R & 2) {
                if (j === 0)
                    t[round] ^= 1;
                else
                    t[round + 24] ^= 1 << ((1 << (j - 1)) - 1);
            }
        }
    }
    return t;
})();
// Bit-interleaved, lane-complemented (lanes 1, 7, 8, 14, 17, 22) Keccak-p[1600].
// Caller converts state to/from bit-interleaved form, flips the 6 complemented lanes,
// and owns/wipes scratch `t`.
const rotl = (x, s) => (x << s) | (x >>> (32 - s));
/**
 * Bit-interleaved, lane-complemented Keccak-p[1600] permutation with caller-owned scratch.
 * Lanes 1, 7, 8, 14, 17, and 22 are stored complemented (bitmask 0x424182).
 * @param s - 50-int bit-interleaved, lane-complemented state (mutated in place)
 * @param t - 50-int caller-owned scratch buffer (overwritten; caller must wipe)
 * @param rounds - number of rounds to execute (1..24, default 24)
 * @internal
 */
// prettier-ignore
function _keccakP1600BI(s, t, rounds = 24) {
    let v;
    let c0, c1, c2, c3, c4;
    let c5, c6, c7, c8, c9;
    let d0, d1, d2, d3, d4;
    let d5, d6, d7, d8, d9;
    let e0, e1, e2, e3, e4;
    c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
    c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
    c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
    c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
    c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
    c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
    c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
    c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
    c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
    c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
    // Rounds run in pairs s -> t -> s; an odd count replaces the first half with a copy.
    // Both halves read `a` and write `b`: identical text, so gzip stores the second half as a
    // back-reference. The aliases are block-scoped constants and cost nothing at run time.
    const start = 24 - rounds;
    for (let round = start & -2; round < 24; round++) {
        if (round < start)
            t.set(s);
        else {
            const a = s, b = t;
            // Theta θ column effects in bit-interleaved form (odd half needs no shift)
            d0 = rotl(c3, 1) ^ c8;
            d1 = c2 ^ c9;
            d2 = rotl(c5, 1) ^ c0;
            d3 = c4 ^ c1;
            d4 = rotl(c7, 1) ^ c2;
            d5 = c6 ^ c3;
            d6 = rotl(c9, 1) ^ c4;
            d7 = c8 ^ c5;
            d8 = rotl(c1, 1) ^ c6;
            d9 = c0 ^ c7;
            // Even-bit half of all 5 planes: Rho ρ, Pi π, Chi χ
            e0 = a[0] ^ d0;
            e1 = rotl(a[12] ^ d2, 22);
            e2 = rotl(a[25] ^ d5, 22);
            e3 = rotl(a[37] ^ d7, 11);
            e4 = rotl(a[48] ^ d8, 7);
            v = e0 ^ (e1 & e2) ^ SHA3_IOTA[round];
            b[0] = v;
            c0 = v;
            v = e1 ^ (~e2 & e3);
            b[2] = v;
            c2 = v;
            v = ~e2 ^ (e3 | e4);
            b[4] = v;
            c4 = v;
            v = e3 ^ (e4 & e0);
            b[6] = v;
            c6 = v;
            v = e4 ^ (e0 | e1);
            b[8] = v;
            c8 = v;
            e0 = rotl(a[6] ^ d6, 14);
            e1 = rotl(a[18] ^ d8, 10);
            e2 = rotl(a[21] ^ d1, 2);
            e3 = rotl(a[33] ^ d3, 23);
            e4 = rotl(a[45] ^ d5, 31);
            v = e0 ^ (e1 & e2);
            b[10] = v;
            c0 ^= v;
            v = e1 ^ (e2 | e3);
            b[12] = v;
            c2 ^= v;
            v = e2 ^ (~e3 | e4);
            b[14] = v;
            c4 ^= v;
            v = e3 ^ (e4 & e0);
            b[16] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[18] = v;
            c8 ^= v;
            e0 = rotl(a[3] ^ d3, 1);
            e1 = rotl(a[14] ^ d4, 3);
            e2 = rotl(a[27] ^ d7, 13);
            e3 = rotl(a[38] ^ d8, 4);
            e4 = rotl(a[40] ^ d0, 9);
            v = e0 ^ (e1 & e2);
            b[20] = v;
            c0 ^= v;
            v = e1 ^ (e2 | e3);
            b[22] = v;
            c2 ^= v;
            v = e2 ^ (e3 & e4);
            b[24] = v;
            c4 ^= v;
            v = e3 ^ (e4 | ~e0);
            b[26] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[28] = v;
            c8 ^= v;
            e0 = rotl(a[9] ^ d9, 14);
            e1 = rotl(a[10] ^ d0, 18);
            e2 = rotl(a[22] ^ d2, 5);
            e3 = rotl(a[35] ^ d5, 8);
            e4 = rotl(a[46] ^ d6, 28);
            v = e0 ^ (e1 | e2);
            b[30] = v;
            c0 ^= v;
            v = e1 ^ (e2 & ~e3);
            b[32] = v;
            c2 ^= v;
            v = e2 ^ (e3 & e4);
            b[34] = v;
            c4 ^= v;
            v = e3 ^ (e4 | e0);
            b[36] = v;
            c6 ^= v;
            v = e4 ^ (e0 & e1);
            b[38] = v;
            c8 ^= v;
            e0 = rotl(a[4] ^ d4, 31);
            e1 = rotl(a[17] ^ d7, 28);
            e2 = rotl(a[29] ^ d9, 20);
            e3 = rotl(a[31] ^ d1, 21);
            e4 = rotl(a[42] ^ d2, 1);
            v = e0 ^ (e1 & e2);
            b[40] = v;
            c0 ^= v;
            v = e1 ^ (e2 | ~e3);
            b[42] = v;
            c2 ^= v;
            v = e2 ^ (e3 | e4);
            b[44] = v;
            c4 ^= v;
            v = e3 ^ (e4 & e0);
            b[46] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[48] = v;
            c8 ^= v;
            // Odd-bit half of all 5 planes: Rho ρ, Pi π, Chi χ
            e0 = a[1] ^ d1;
            e1 = rotl(a[13] ^ d3, 22);
            e2 = rotl(a[24] ^ d4, 21);
            e3 = rotl(a[36] ^ d6, 10);
            e4 = rotl(a[49] ^ d9, 7);
            v = e0 ^ (e1 & e2) ^ SHA3_IOTA[round + 24];
            b[1] = v;
            c1 = v;
            v = e1 ^ (~e2 & e3);
            b[3] = v;
            c3 = v;
            v = ~e2 ^ (e3 | e4);
            b[5] = v;
            c5 = v;
            v = e3 ^ (e4 & e0);
            b[7] = v;
            c7 = v;
            v = e4 ^ (e0 | e1);
            b[9] = v;
            c9 = v;
            e0 = rotl(a[7] ^ d7, 14);
            e1 = rotl(a[19] ^ d9, 10);
            e2 = rotl(a[20] ^ d0, 1);
            e3 = rotl(a[32] ^ d2, 22);
            e4 = rotl(a[44] ^ d4, 30);
            v = e0 ^ (e1 & e2);
            b[11] = v;
            c1 ^= v;
            v = e1 ^ (e2 | e3);
            b[13] = v;
            c3 ^= v;
            v = e2 ^ (~e3 | e4);
            b[15] = v;
            c5 ^= v;
            v = e3 ^ (e4 & e0);
            b[17] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[19] = v;
            c9 ^= v;
            e0 = a[2] ^ d2;
            e1 = rotl(a[15] ^ d5, 3);
            e2 = rotl(a[26] ^ d6, 12);
            e3 = rotl(a[39] ^ d9, 4);
            e4 = rotl(a[41] ^ d1, 9);
            v = e0 ^ (e1 & e2);
            b[21] = v;
            c1 ^= v;
            v = e1 ^ (e2 | e3);
            b[23] = v;
            c3 ^= v;
            v = e2 ^ (e3 & e4);
            b[25] = v;
            c5 ^= v;
            v = e3 ^ (e4 | ~e0);
            b[27] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[29] = v;
            c9 ^= v;
            e0 = rotl(a[8] ^ d8, 13);
            e1 = rotl(a[11] ^ d1, 18);
            e2 = rotl(a[23] ^ d3, 5);
            e3 = rotl(a[34] ^ d4, 7);
            e4 = rotl(a[47] ^ d7, 28);
            v = e0 ^ (e1 | e2);
            b[31] = v;
            c1 ^= v;
            v = e1 ^ (e2 & ~e3);
            b[33] = v;
            c3 ^= v;
            v = e2 ^ (e3 & e4);
            b[35] = v;
            c5 ^= v;
            v = e3 ^ (e4 | e0);
            b[37] = v;
            c7 ^= v;
            v = e4 ^ (e0 & e1);
            b[39] = v;
            c9 ^= v;
            e0 = rotl(a[5] ^ d5, 31);
            e1 = rotl(a[16] ^ d6, 27);
            e2 = rotl(a[28] ^ d8, 19);
            e3 = rotl(a[30] ^ d0, 20);
            e4 = rotl(a[43] ^ d3, 1);
            v = e0 ^ (e1 & e2);
            b[41] = v;
            c1 ^= v;
            v = e1 ^ (e2 | ~e3);
            b[43] = v;
            c3 ^= v;
            v = e2 ^ (e3 | e4);
            b[45] = v;
            c5 ^= v;
            v = e3 ^ (e4 & e0);
            b[47] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[49] = v;
            c9 ^= v;
        }
        round++;
        {
            const a = t, b = s;
            // Theta θ column effects in bit-interleaved form (odd half needs no shift)
            d0 = rotl(c3, 1) ^ c8;
            d1 = c2 ^ c9;
            d2 = rotl(c5, 1) ^ c0;
            d3 = c4 ^ c1;
            d4 = rotl(c7, 1) ^ c2;
            d5 = c6 ^ c3;
            d6 = rotl(c9, 1) ^ c4;
            d7 = c8 ^ c5;
            d8 = rotl(c1, 1) ^ c6;
            d9 = c0 ^ c7;
            // Even-bit half of all 5 planes: Rho ρ, Pi π, Chi χ
            e0 = a[0] ^ d0;
            e1 = rotl(a[12] ^ d2, 22);
            e2 = rotl(a[25] ^ d5, 22);
            e3 = rotl(a[37] ^ d7, 11);
            e4 = rotl(a[48] ^ d8, 7);
            v = e0 ^ (e1 & e2) ^ SHA3_IOTA[round];
            b[0] = v;
            c0 = v;
            v = e1 ^ (~e2 & e3);
            b[2] = v;
            c2 = v;
            v = ~e2 ^ (e3 | e4);
            b[4] = v;
            c4 = v;
            v = e3 ^ (e4 & e0);
            b[6] = v;
            c6 = v;
            v = e4 ^ (e0 | e1);
            b[8] = v;
            c8 = v;
            e0 = rotl(a[6] ^ d6, 14);
            e1 = rotl(a[18] ^ d8, 10);
            e2 = rotl(a[21] ^ d1, 2);
            e3 = rotl(a[33] ^ d3, 23);
            e4 = rotl(a[45] ^ d5, 31);
            v = e0 ^ (e1 & e2);
            b[10] = v;
            c0 ^= v;
            v = e1 ^ (e2 | e3);
            b[12] = v;
            c2 ^= v;
            v = e2 ^ (~e3 | e4);
            b[14] = v;
            c4 ^= v;
            v = e3 ^ (e4 & e0);
            b[16] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[18] = v;
            c8 ^= v;
            e0 = rotl(a[3] ^ d3, 1);
            e1 = rotl(a[14] ^ d4, 3);
            e2 = rotl(a[27] ^ d7, 13);
            e3 = rotl(a[38] ^ d8, 4);
            e4 = rotl(a[40] ^ d0, 9);
            v = e0 ^ (e1 & e2);
            b[20] = v;
            c0 ^= v;
            v = e1 ^ (e2 | e3);
            b[22] = v;
            c2 ^= v;
            v = e2 ^ (e3 & e4);
            b[24] = v;
            c4 ^= v;
            v = e3 ^ (e4 | ~e0);
            b[26] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[28] = v;
            c8 ^= v;
            e0 = rotl(a[9] ^ d9, 14);
            e1 = rotl(a[10] ^ d0, 18);
            e2 = rotl(a[22] ^ d2, 5);
            e3 = rotl(a[35] ^ d5, 8);
            e4 = rotl(a[46] ^ d6, 28);
            v = e0 ^ (e1 | e2);
            b[30] = v;
            c0 ^= v;
            v = e1 ^ (e2 & ~e3);
            b[32] = v;
            c2 ^= v;
            v = e2 ^ (e3 & e4);
            b[34] = v;
            c4 ^= v;
            v = e3 ^ (e4 | e0);
            b[36] = v;
            c6 ^= v;
            v = e4 ^ (e0 & e1);
            b[38] = v;
            c8 ^= v;
            e0 = rotl(a[4] ^ d4, 31);
            e1 = rotl(a[17] ^ d7, 28);
            e2 = rotl(a[29] ^ d9, 20);
            e3 = rotl(a[31] ^ d1, 21);
            e4 = rotl(a[42] ^ d2, 1);
            v = e0 ^ (e1 & e2);
            b[40] = v;
            c0 ^= v;
            v = e1 ^ (e2 | ~e3);
            b[42] = v;
            c2 ^= v;
            v = e2 ^ (e3 | e4);
            b[44] = v;
            c4 ^= v;
            v = e3 ^ (e4 & e0);
            b[46] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[48] = v;
            c8 ^= v;
            // Odd-bit half of all 5 planes: Rho ρ, Pi π, Chi χ
            e0 = a[1] ^ d1;
            e1 = rotl(a[13] ^ d3, 22);
            e2 = rotl(a[24] ^ d4, 21);
            e3 = rotl(a[36] ^ d6, 10);
            e4 = rotl(a[49] ^ d9, 7);
            v = e0 ^ (e1 & e2) ^ SHA3_IOTA[round + 24];
            b[1] = v;
            c1 = v;
            v = e1 ^ (~e2 & e3);
            b[3] = v;
            c3 = v;
            v = ~e2 ^ (e3 | e4);
            b[5] = v;
            c5 = v;
            v = e3 ^ (e4 & e0);
            b[7] = v;
            c7 = v;
            v = e4 ^ (e0 | e1);
            b[9] = v;
            c9 = v;
            e0 = rotl(a[7] ^ d7, 14);
            e1 = rotl(a[19] ^ d9, 10);
            e2 = rotl(a[20] ^ d0, 1);
            e3 = rotl(a[32] ^ d2, 22);
            e4 = rotl(a[44] ^ d4, 30);
            v = e0 ^ (e1 & e2);
            b[11] = v;
            c1 ^= v;
            v = e1 ^ (e2 | e3);
            b[13] = v;
            c3 ^= v;
            v = e2 ^ (~e3 | e4);
            b[15] = v;
            c5 ^= v;
            v = e3 ^ (e4 & e0);
            b[17] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[19] = v;
            c9 ^= v;
            e0 = a[2] ^ d2;
            e1 = rotl(a[15] ^ d5, 3);
            e2 = rotl(a[26] ^ d6, 12);
            e3 = rotl(a[39] ^ d9, 4);
            e4 = rotl(a[41] ^ d1, 9);
            v = e0 ^ (e1 & e2);
            b[21] = v;
            c1 ^= v;
            v = e1 ^ (e2 | e3);
            b[23] = v;
            c3 ^= v;
            v = e2 ^ (e3 & e4);
            b[25] = v;
            c5 ^= v;
            v = e3 ^ (e4 | ~e0);
            b[27] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[29] = v;
            c9 ^= v;
            e0 = rotl(a[8] ^ d8, 13);
            e1 = rotl(a[11] ^ d1, 18);
            e2 = rotl(a[23] ^ d3, 5);
            e3 = rotl(a[34] ^ d4, 7);
            e4 = rotl(a[47] ^ d7, 28);
            v = e0 ^ (e1 | e2);
            b[31] = v;
            c1 ^= v;
            v = e1 ^ (e2 & ~e3);
            b[33] = v;
            c3 ^= v;
            v = e2 ^ (e3 & e4);
            b[35] = v;
            c5 ^= v;
            v = e3 ^ (e4 | e0);
            b[37] = v;
            c7 ^= v;
            v = e4 ^ (e0 & e1);
            b[39] = v;
            c9 ^= v;
            e0 = rotl(a[5] ^ d5, 31);
            e1 = rotl(a[16] ^ d6, 27);
            e2 = rotl(a[28] ^ d8, 19);
            e3 = rotl(a[30] ^ d0, 20);
            e4 = rotl(a[43] ^ d3, 1);
            v = e0 ^ (e1 & e2);
            b[41] = v;
            c1 ^= v;
            v = e1 ^ (e2 | ~e3);
            b[43] = v;
            c3 ^= v;
            v = e2 ^ (e3 | e4);
            b[45] = v;
            c5 ^= v;
            v = e3 ^ (e4 & e0);
            b[47] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[49] = v;
            c9 ^= v;
        }
    }
}
// END generated SHA3 permutation
// Constant-time SWAR conversion between standard split-32 (lo, hi) and bit-interleaved (even, odd)
// lane words. Converts `words` (even, 2 per lane) in place.
function unshuffle32(x) {
    let t = (x ^ (x >>> 1)) & 0x22222222;
    x ^= t ^ (t << 1);
    t = (x ^ (x >>> 2)) & 0x0c0c0c0c;
    x ^= t ^ (t << 2);
    t = (x ^ (x >>> 4)) & 0x00f000f0;
    x ^= t ^ (t << 4);
    t = (x ^ (x >>> 8)) & 0x0000ff00;
    return x ^ t ^ (t << 8);
}
function shuffle32(x) {
    let t = (x ^ (x >>> 8)) & 0x0000ff00;
    x ^= t ^ (t << 8);
    t = (x ^ (x >>> 4)) & 0x00f000f0;
    x ^= t ^ (t << 4);
    t = (x ^ (x >>> 2)) & 0x0c0c0c0c;
    x ^= t ^ (t << 2);
    t = (x ^ (x >>> 1)) & 0x22222222;
    return x ^ t ^ (t << 1);
}
function toBI(s, words) {
    for (let i = 0; i < words; i += 2) {
        const lo = unshuffle32(s[i]);
        const hi = unshuffle32(s[i + 1]);
        s[i] = (lo & 0xffff) | (hi << 16);
        s[i + 1] = (lo >>> 16) | (hi & 0xffff0000);
    }
}
function fromBI(s, words) {
    for (let i = 0; i < words; i += 2) {
        const ev = s[i];
        const od = s[i + 1];
        s[i] = shuffle32((ev & 0xffff) | (od << 16));
        s[i + 1] = shuffle32((ev >>> 16) | (od & 0xffff0000));
    }
}
// Toggle the 6 lane-complemented lanes (1, 7, 8, 14, 17, 22) around _keccakP1600BI.
function flipLC(s) {
    s[2] = ~s[2];
    s[3] = ~s[3];
    s[14] = ~s[14];
    s[15] = ~s[15];
    s[16] = ~s[16];
    s[17] = ~s[17];
    s[28] = ~s[28];
    s[29] = ~s[29];
    s[34] = ~s[34];
    s[35] = ~s[35];
    s[44] = ~s[44];
    s[45] = ~s[45];
}
// Rounds alternate between the caller state and this buffer. The permutation never runs
// caller code, so sharing it is reentrancy-safe; callers zero it before returning.
const SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
function wipeScratch() {
    for (let i = 0; i < 50; i++)
        SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
    toBI(s, 50);
    flipLC(s);
    _keccakP1600BI(s, SHA3_SCRATCH, rounds);
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
}
// Keep multi-block absorbs in bit-interleaved, lane-complemented form across blocks so the full
// 25-lane state converts only once per update() call and only rate lanes convert per block.
// XOR commutes with bitwise NOT, so lane complementation stays intact across XOR absorbs.
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
    toBI(s, 50);
    flipLC(s);
    for (let b = 0; b < blocks; b++, offset += rateWords) {
        for (let i = 0; i < rateWords; i += 2) {
            const lo = unshuffle32(data[offset + i]);
            const hi = unshuffle32(data[offset + i + 1]);
            s[i] ^= (lo & 0xffff) | (hi << 16);
            s[i + 1] ^= (lo >>> 16) | (hi & 0xffff0000);
        }
        _keccakP1600BI(s, SHA3_SCRATCH, rounds);
    }
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
}
// Never pass a view of the sponge state to a destination-defined set method.
const setBytes = Uint8Array.prototype.set;
const checkRounds = (rounds) => {
    anumber(rounds, 'rounds');
    if (rounds < 1 || rounds > 24)
        throw new Error('"rounds" expected integer 1..24');
};
/**
 * Keccak sponge function.
 * @param blockLen - absorb/squeeze rate in bytes
 * @param suffix - domain separation suffix byte
 * @param outputLen - default digest length in bytes. This base sponge only
 *   requires a non-negative integer; wrappers that need positive output
 *   lengths must enforce that themselves.
 * @param enableXOF - whether XOF output is allowed
 * @param rounds - number of Keccak-f rounds
 * @example
 * Build a sponge state, absorb bytes, then finalize a digest.
 * ```ts
 * const hash = new Keccak(136, 0x06, 32);
 * hash.update(new Uint8Array([1, 2, 3]));
 * hash.digest();
 * ```
 */
class Keccak {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
    stateI32;
    stateI32Src;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF;
    enableXOF = false;
    rounds;
    // NOTE: we accept arguments in bytes instead of bits here.
    constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
        anumber(blockLen, 'blockLen');
        anumber(suffix, 'suffix');
        anumber(rounds, 'rounds');
        abool(enableXOF, 'enableXOF');
        this.blockLen = blockLen;
        this.suffix = suffix;
        this.outputLen = outputLen;
        this.enableXOF = enableXOF;
        this.canXOF = enableXOF;
        this.rounds = rounds;
        // Can be passed from user as dkLen
        anumber(outputLen, 'outputLen');
        // Only keccak-f1600 is supported: 1600 bits (5x5 matrix of 64bit) === 200 bytes of state.
        if (!(0 < blockLen && blockLen < 200))
            throw new Error('"blockLen" must be 1..199');
        // One buffer with three views is cheaper than deriving views from a Uint8Array.
        const buffer = new ArrayBuffer(200);
        this.state = new Uint8Array(buffer);
        this.state32 = this.stateI32Src = new Uint32Array(buffer);
        this.stateI32 = new Int32Array(buffer);
    }
    clone() {
        return this._cloneInto();
    }
    keccak() {
        const { state32, rounds } = this;
        // Subclasses can replace `state` / `state32` (as `_KMAC` clone does); follow them.
        if (this.stateI32Src !== state32) {
            this.stateI32 = _i32(state32);
            this.stateI32Src = state32;
        }
        checkRounds(rounds);
        swap32IfBE(state32);
        keccakP1600(this.stateI32, rounds);
        swap32IfBE(state32);
        this.posOut = 0;
        this.pos = 0;
    }
    update(data) {
        aexists(this);
        abytes(data);
        const { blockLen, state, state32 } = this;
        const len = data.length;
        // Absorb full blocks with Int32Array views when both sides are 4-byte aligned.
        // XOR of same-position words equals XOR of same-position bytes, so this is endianness-safe.
        const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
        const blockLen32 = blockLen >>> 2;
        const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : undefined;
        const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === Keccak.prototype.keccak;
        for (let pos = 0; pos < len;) {
            if (dataI32 !== undefined && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
                if (this.stateI32Src !== state32) {
                    this.stateI32 = _i32(state32);
                    this.stateI32Src = state32;
                }
                const stateI32 = this.stateI32;
                const blocks = Math.floor((len - pos) / blockLen);
                if (canBatchBI && blocks >= 2) {
                    checkRounds(this.rounds);
                    absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
                    pos += blocks * blockLen;
                    this.posOut = 0;
                    continue;
                }
                for (let i = 0, o = pos / 4; i < blockLen32; i++)
                    stateI32[i] ^= dataI32[o + i];
                pos += blockLen;
                // Subclasses (_KeccakPRG) read `this.pos` inside their `keccak()` override,
                // so it must reflect the fully-absorbed block before the permutation fires.
                this.pos = blockLen;
                this.keccak();
                continue;
            }
            const take = Math.min(blockLen - this.pos, len - pos);
            for (let i = 0; i < take; i++)
                state[this.pos++] ^= data[pos++];
            if (this.pos === blockLen)
                this.keccak();
        }
        return this;
    }
    finish() {
        if (this.finished)
            return;
        this.finished = true;
        const { state, suffix, pos, blockLen } = this;
        // FIPS 202 appends the SHA3/SHAKE domain-separation suffix before pad10*1.
        // These byte values already include the first padding bit, while the
        // final `0x80` below supplies the closing `1` bit in the last rate byte.
        state[pos] ^= suffix;
        // If that combined suffix lands in the last rate byte and already sets
        // bit 7, absorb it first so the final pad10*1 bit can be xored into a
        // fresh block.
        if ((suffix & 0x80) !== 0 && pos === blockLen - 1)
            this.keccak();
        state[blockLen - 1] ^= 0x80;
        this.keccak();
    }
    writeInto(out, length) {
        aexists(this, false);
        abytes(out);
        this.finish();
        const bufferOut = this.state;
        const { blockLen } = this;
        for (let pos = 0, len = length ?? out.length; pos < len;) {
            if (this.posOut >= blockLen)
                this.keccak();
            const take = Math.min(blockLen - this.posOut, len - pos);
            setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
            this.posOut += take;
            pos += take;
        }
        return out;
    }
    xofInto(out) {
        // Plain SHA3/Keccak usage with XOF is probably a mistake, but this base
        // class is also reused by SHAKE/cSHAKE/KMAC/TupleHash/ParallelHash/
        // TurboSHAKE/KangarooTwelve wrappers that intentionally enable XOF.
        if (!this.enableXOF)
            throw new Error('XOF is not enabled');
        return this.writeInto(out);
    }
    xof(bytes) {
        return this.xofInto(new Uint8Array(_checkOutputLength(bytes, 'bytes')));
    }
    digestInto(out) {
        aoutput(out, this);
        if (this.finished)
            throw new Error('digest() was already called');
        // `aoutput(...)` allows oversized buffers; digestInto() must fill only the advertised digest.
        this.writeInto(out, this.outputLen);
        this.destroy();
    }
    digest() {
        aexists(this);
        return _digestOutput(this);
    }
    destroy() {
        this.destroyed = true;
        this.state.fill(0);
    }
    _cloneInto(to) {
        const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
        to ||= new Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
        // Reused destinations can come from a different rate/capacity variant, so clone must rewrite
        // the sponge geometry as well as the state words.
        to.blockLen = blockLen;
        to.state32.set(this.state32);
        // Sponge padding and XOF output are positional, so both offsets are part of the clone state.
        to.pos = this.pos;
        to.posOut = this.posOut;
        to.finished = this.finished;
        to.rounds = rounds;
        // Suffix can change in cSHAKE
        to.suffix = suffix;
        to.outputLen = outputLen;
        to.enableXOF = enableXOF;
        // Clones must preserve the public capability bit too; `_KMAC` reuses this path and deep clone
        // tests compare instance fields directly, so leaving `canXOF` behind makes the clone lie.
        to.canXOF = this.canXOF;
        to.destroyed = this.destroyed;
        return to;
    }
}
const genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
    opts = checkOpts({}, opts, 'opts', ['dkLen']);
    return new Keccak(blockLen, suffix, opts.dkLen === undefined ? outputLen : opts.dkLen, true);
}, info);
/**
 * SHAKE128 XOF with 128-bit security and a 16-byte default output.
 * @param msg - message bytes to hash
 * @param opts - Optional output-length override. See {@link ShakeOpts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHAKE128.
 * ```ts
 * shake128(new Uint8Array([97, 98, 99]), { dkLen: 32 });
 * ```
 */
const shake128 = 
/* @__PURE__ */
genShake(0x1f, 168, 16, /* @__PURE__ */ oidNist(0x0b));
/**
 * SHAKE256 XOF with 256-bit security and a 32-byte default output.
 * @param msg - message bytes to hash
 * @param opts - Optional output-length override. See {@link ShakeOpts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHAKE256.
 * ```ts
 * shake256(new Uint8Array([97, 98, 99]), { dkLen: 64 });
 * ```
 */
const shake256 = 
/* @__PURE__ */
genShake(0x1f, 136, 32, /* @__PURE__ */ oidNist(0x0c));

/**
 * FIPS 202 SHAKE functions using @noble/hashes
 * Provides streaming XOF (extendable output function) interface
 */


/**
 * Keccak state wrapper for @noble/hashes
 * Maintains hasher instance for streaming operations
 */
class KeccakState {
  constructor() {
    this.hasher = null;
  }
}

// SHAKE-128 functions

function shake128Init(state) {
  state.hasher = shake128.create({});
}

function shake128Absorb(state, input) {
  state.hasher.update(input);
}

/**
 * No-op retained for API parity with the C reference's absorb/finalize/squeeze
 * flow: @noble/hashes finalizes the sponge automatically on the first
 * xofInto() call, so there is no separate finalize step to perform.
 */
function shake128Finalize() {}

function shake128SqueezeBlocks(out, outputOffset, nBlocks, state) {
  const len = nBlocks * Shake128Rate;
  const output = out.subarray(outputOffset, outputOffset + len);
  state.hasher.xofInto(output);
}

// SHAKE-256 functions

function shake256Init(state) {
  state.hasher = shake256.create({});
}

function shake256Absorb(state, input) {
  state.hasher.update(input);
}

/**
 * No-op retained for API parity with the C reference's absorb/finalize/squeeze
 * flow: @noble/hashes finalizes the sponge automatically on the first
 * xofInto() call, so there is no separate finalize step to perform.
 */
function shake256Finalize() {}

function shake256SqueezeBlocks(out, outputOffset, nBlocks, state) {
  const len = nBlocks * Shake256Rate;
  const output = out.subarray(outputOffset, outputOffset + len);
  state.hasher.xofInto(output);
}

function mldsaShake128StreamInit(state, seed, nonce) {
  if (seed.length !== SeedBytes) {
    throw new Error(`invalid seed length ${seed.length} | expected ${SeedBytes}`);
  }
  const t = new Uint8Array(2);
  t[0] = nonce & 0xff;
  t[1] = nonce >> 8;

  shake128Init(state);
  shake128Absorb(state, seed);
  shake128Absorb(state, t);
}

function mldsaShake256StreamInit(state, seed, nonce) {
  if (seed.length !== CRHBytes) {
    throw new Error(`invalid seed length ${seed.length} | expected ${CRHBytes}`);
  }
  const t = new Uint8Array(2);
  t[0] = nonce & 0xff;
  t[1] = nonce >> 8;

  shake256Init(state);
  shake256Absorb(state, seed);
  shake256Absorb(state, t);
}

function montgomeryReduce(a) {
  let t = BigInt.asIntN(32, BigInt.asIntN(64, BigInt.asIntN(32, a)) * BigInt(QInv));
  t = BigInt.asIntN(32, (a - t * BigInt(Q)) >> 32n);
  return t;
}

// Partial reduction modulo Q. Input must satisfy |a| < 2^31 - 2^22.
// Output is in (-Q, Q). Mirrors the reference C implementation.
function reduce32(a) {
  let t = (a + (1 << 22)) >> 23;
  t = a - t * Q;
  return t;
}

// Conditional add Q: if a is negative, add Q. Input must satisfy -Q < a < 2^31.
// Output is in [0, Q). Mirrors the reference C implementation.
function cAddQ(a) {
  let ar = a;
  ar += (ar >> 31) & Q;
  return ar;
}

function ntt(a) {
  let k = 0;
  let j;

  for (let len = 128; len > 0; len >>= 1) {
    for (let start = 0; start < N; start = j + len) {
      const zeta = zetas[++k];
      for (j = start; j < start + len; ++j) {
        const t = Number(montgomeryReduce(BigInt.asIntN(64, BigInt(zeta) * BigInt(a[j + len]))));
        a[j + len] = a[j] - t;
        a[j] += t;
      }
    }
  }
}

function invNTTToMont(a) {
  const f = 41978n; // mont^2/256
  let j;
  let k = 256;

  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start = j + len) {
      const zeta = BigInt.asIntN(32, BigInt(-zetas[--k]));
      for (j = start; j < start + len; ++j) {
        const t = a[j];
        a[j] = t + a[j + len];
        a[j + len] = t - a[j + len];
        a[j + len] = Number(montgomeryReduce(BigInt.asIntN(64, zeta * BigInt(a[j + len]))));
      }
    }
  }
  for (let j = 0; j < N; ++j) {
    a[j] = Number(montgomeryReduce(BigInt.asIntN(64, f * BigInt(a[j]))));
  }
}

function power2round(a0p, i, a) {
  const a0 = a0p;
  const a1 = (a + (1 << (D - 1)) - 1) >> D;
  a0[i] = a - (a1 << D);
  return a1;
}

function decompose(a0p, i, a) {
  const a0 = a0p;
  let a1 = (a + 127) >> 7;
  a1 = (a1 * 1025 + (1 << 21)) >> 22;
  a1 &= 15;

  a0[i] = a - a1 * 2 * GAMMA2;
  a0[i] -= (((Q - 1) / 2 - a0[i]) >> 31) & Q;
  return a1;
}

function makeHint(a0, a1) {
  if (a0 > GAMMA2 || a0 < -GAMMA2 || (a0 === -GAMMA2 && a1 !== 0)) return 1;

  return 0;
}

function useHint(a, hint) {
  const a0 = new Int32Array(1);
  const a1 = decompose(a0, 0, a);

  if (hint === 0) return a1;

  if (a0[0] > 0) return (a1 + 1) & 15;
  return (a1 - 1) & 15;
}

class Poly {
  constructor() {
    this.coeffs = new Int32Array(N);
  }

  copy(poly) {
    for (let i = N - 1; i >= 0; i--) {
      this.coeffs[i] = poly.coeffs[i];
    }
  }
}

function polyReduce(aP) {
  const a = aP;
  for (let i = 0; i < N; ++i) a.coeffs[i] = reduce32(a.coeffs[i]);
}

function polyCAddQ(aP) {
  const a = aP;
  for (let i = 0; i < N; ++i) a.coeffs[i] = cAddQ(a.coeffs[i]);
}

function polyAdd(cP, a, b) {
  const c = cP;
  for (let i = 0; i < N; ++i) c.coeffs[i] = a.coeffs[i] + b.coeffs[i];
}

function polySub(cP, a, b) {
  const c = cP;
  for (let i = 0; i < N; ++i) c.coeffs[i] = a.coeffs[i] - b.coeffs[i];
}

function polyShiftL(aP) {
  const a = aP;
  for (let i = 0; i < N; ++i) a.coeffs[i] <<= D;
}

function polyNTT(a) {
  ntt(a.coeffs);
}

function polyInvNTTToMont(a) {
  invNTTToMont(a.coeffs);
}

function polyPointWiseMontgomery(cP, a, b) {
  const c = cP;
  for (let i = 0; i < N; ++i) c.coeffs[i] = Number(montgomeryReduce(BigInt(a.coeffs[i]) * BigInt(b.coeffs[i])));
}

function polyPower2round(a1p, a0, a) {
  const a1 = a1p;
  for (let i = 0; i < N; ++i) a1.coeffs[i] = power2round(a0.coeffs, i, a.coeffs[i]);
}

function polyDecompose(a1p, a0, a) {
  const a1 = a1p;
  for (let i = 0; i < N; ++i) a1.coeffs[i] = decompose(a0.coeffs, i, a.coeffs[i]);
}

function polyMakeHint(hp, a0, a1) {
  let s = 0;
  const h = hp;
  for (let i = 0; i < N; ++i) {
    h.coeffs[i] = makeHint(a0.coeffs[i], a1.coeffs[i]);
    s += h.coeffs[i];
  }

  return s;
}

function polyUseHint(bp, a, h) {
  const b = bp;
  for (let i = 0; i < N; ++i) {
    b.coeffs[i] = useHint(a.coeffs[i], h.coeffs[i]);
  }
}

function polyChkNorm(a, b) {
  if (b > Math.floor((Q - 1) / 8)) {
    return 1;
  }

  for (let i = 0; i < N; i++) {
    if (Math.abs(a.coeffs[i]) >= b) {
      return 1;
    }
  }

  return 0;
}

function rejUniform(ap, aOffset, len, buf, bufLen) {
  let ctr = 0;
  let pos = 0;
  const a = ap;
  while (ctr < len && pos + 3 <= bufLen) {
    let t = buf[pos++];
    t |= buf[pos++] << 8;
    t |= buf[pos++] << 16;
    t &= 0x7fffff;

    if (t < Q) {
      a[aOffset + ctr++] = t;
    }
  }

  return ctr;
}

function polyUniform(a, seed, nonce) {
  let off = 0;
  let bufLen = PolyUniformNBlocks * Stream128BlockBytes;
  const buf = new Uint8Array(PolyUniformNBlocks * Stream128BlockBytes + 2);

  const state = new KeccakState();
  mldsaShake128StreamInit(state, seed, nonce);
  shake128SqueezeBlocks(buf, off, PolyUniformNBlocks, state);

  let ctr = rejUniform(a.coeffs, 0, N, buf, bufLen);

  // Note: With current parameters, needing extra blocks is vanishingly unlikely.
  /* c8 ignore start */
  while (ctr < N) {
    off = bufLen % 3;
    for (let i = 0; i < off; ++i) buf[i] = buf[bufLen - off + i];

    shake128SqueezeBlocks(buf, off, 1, state);
    bufLen = Stream128BlockBytes + off;
    ctr += rejUniform(a.coeffs, ctr, N - ctr, buf, bufLen);
  }
  /* c8 ignore stop */
}

function rejEta(aP, aOffset, len, buf, bufLen) {
  let ctr;
  let pos;
  let t0;
  let t1;
  const a = aP;
  ctr = 0;
  pos = 0;
  while (ctr < len && pos < bufLen) {
    t0 = buf[pos] & 0x0f;
    t1 = buf[pos++] >> 4;

    if (t0 < 15) {
      t0 -= ((205 * t0) >> 10) * 5;
      a[aOffset + ctr++] = 2 - t0;
    }
    if (t1 < 15 && ctr < len) {
      t1 -= ((205 * t1) >> 10) * 5;
      a[aOffset + ctr++] = 2 - t1;
    }
  }

  return ctr;
}

function polyUniformEta(a, seed, nonce) {
  let ctr;
  const bufLen = PolyUniformETANBlocks * Stream256BlockBytes;
  const buf = new Uint8Array(bufLen);

  const state = new KeccakState();
  mldsaShake256StreamInit(state, seed, nonce);
  shake256SqueezeBlocks(buf, 0, PolyUniformETANBlocks, state);

  ctr = rejEta(a.coeffs, 0, N, buf, bufLen);
  while (ctr < N) {
    shake256SqueezeBlocks(buf, 0, 1, state);
    ctr += rejEta(a.coeffs, ctr, N - ctr, buf, Stream256BlockBytes);
  }
}

function polyZUnpack(rP, a, aOffset) {
  const r = rP;
  for (let i = 0; i < N / 2; ++i) {
    r.coeffs[2 * i] = a[aOffset + 5 * i];
    r.coeffs[2 * i] |= a[aOffset + 5 * i + 1] << 8;
    r.coeffs[2 * i] |= a[aOffset + 5 * i + 2] << 16;
    r.coeffs[2 * i] &= 0xfffff;

    r.coeffs[2 * i + 1] = a[aOffset + 5 * i + 2] >> 4;
    r.coeffs[2 * i + 1] |= a[aOffset + 5 * i + 3] << 4;
    r.coeffs[2 * i + 1] |= a[aOffset + 5 * i + 4] << 12;
    r.coeffs[2 * i + 1] &= 0xfffff;

    r.coeffs[2 * i] = GAMMA1 - r.coeffs[2 * i];
    r.coeffs[2 * i + 1] = GAMMA1 - r.coeffs[2 * i + 1];
  }
}

function polyUniformGamma1(a, seed, nonce) {
  const buf = new Uint8Array(PolyUniformGamma1NBlocks * Stream256BlockBytes);

  const state = new KeccakState();
  mldsaShake256StreamInit(state, seed, nonce);
  shake256SqueezeBlocks(buf, 0, PolyUniformGamma1NBlocks, state);
  polyZUnpack(a, buf, 0);
}

function polyChallenge(cP, seed) {
  // Invariant tripwire: internal callers always pass a CTILDEBytes-long
  // challenge hash; anything else indicates a regression in sign/verify.
  if (seed.length !== CTILDEBytes) throw new Error('invalid ctilde length');

  let b;
  let pos;
  const c = cP;
  const buf = new Uint8Array(Shake256Rate);

  const state = new KeccakState();
  shake256Init(state);
  shake256Absorb(state, seed);
  shake256SqueezeBlocks(buf, 0, 1, state);

  let signs = 0n;
  for (let i = 0; i < 8; ++i) {
    signs = BigInt.asUintN(64, signs | (BigInt(buf[i]) << BigInt(8 * i)));
  }
  pos = 8;

  for (let i = 0; i < N; ++i) {
    c.coeffs[i] = 0;
  }
  for (let i = N - TAU; i < N; ++i) {
    do {
      // Note: Re-squeezing here is extremely unlikely with TAU=60.
      /* c8 ignore start */
      if (pos >= Shake256Rate) {
        shake256SqueezeBlocks(buf, 0, 1, state);
        pos = 0;
      }
      /* c8 ignore stop */

      b = buf[pos++];
    } while (b > i);

    c.coeffs[i] = c.coeffs[b];
    c.coeffs[b] = Number(1n - 2n * (signs & 1n));
    signs >>= 1n;
  }
}

function polyEtaPack(rP, rOffset, a) {
  const t = new Uint8Array(8);
  const r = rP;
  for (let i = 0; i < N / 8; ++i) {
    t[0] = ETA - a.coeffs[8 * i];
    t[1] = ETA - a.coeffs[8 * i + 1];
    t[2] = ETA - a.coeffs[8 * i + 2];
    t[3] = ETA - a.coeffs[8 * i + 3];
    t[4] = ETA - a.coeffs[8 * i + 4];
    t[5] = ETA - a.coeffs[8 * i + 5];
    t[6] = ETA - a.coeffs[8 * i + 6];
    t[7] = ETA - a.coeffs[8 * i + 7];

    r[rOffset + 3 * i] = (t[0] >> 0) | (t[1] << 3) | (t[2] << 6);
    r[rOffset + 3 * i + 1] = (t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7);
    r[rOffset + 3 * i + 2] = (t[5] >> 1) | (t[6] << 2) | (t[7] << 5);
  }
}

function polyEtaUnpack(rP, a, aOffset) {
  const r = rP;
  for (let i = 0; i < N / 8; ++i) {
    r.coeffs[8 * i] = (a[aOffset + 3 * i] >> 0) & 7;
    r.coeffs[8 * i + 1] = (a[aOffset + 3 * i] >> 3) & 7;
    r.coeffs[8 * i + 2] = ((a[aOffset + 3 * i] >> 6) | (a[aOffset + 3 * i + 1] << 2)) & 7;
    r.coeffs[8 * i + 3] = (a[aOffset + 3 * i + 1] >> 1) & 7;
    r.coeffs[8 * i + 4] = (a[aOffset + 3 * i + 1] >> 4) & 7;
    r.coeffs[8 * i + 5] = ((a[aOffset + 3 * i + 1] >> 7) | (a[aOffset + 3 * i + 2] << 1)) & 7;
    r.coeffs[8 * i + 6] = (a[aOffset + 3 * i + 2] >> 2) & 7;
    r.coeffs[8 * i + 7] = (a[aOffset + 3 * i + 2] >> 5) & 7;

    r.coeffs[8 * i] = ETA - r.coeffs[8 * i];
    r.coeffs[8 * i + 1] = ETA - r.coeffs[8 * i + 1];
    r.coeffs[8 * i + 2] = ETA - r.coeffs[8 * i + 2];
    r.coeffs[8 * i + 3] = ETA - r.coeffs[8 * i + 3];
    r.coeffs[8 * i + 4] = ETA - r.coeffs[8 * i + 4];
    r.coeffs[8 * i + 5] = ETA - r.coeffs[8 * i + 5];
    r.coeffs[8 * i + 6] = ETA - r.coeffs[8 * i + 6];
    r.coeffs[8 * i + 7] = ETA - r.coeffs[8 * i + 7];
  }
}

function polyT1Pack(rP, rOffset, a) {
  const r = rP;
  for (let i = 0; i < N / 4; ++i) {
    r[rOffset + 5 * i] = a.coeffs[4 * i] >> 0;
    r[rOffset + 5 * i + 1] = (a.coeffs[4 * i] >> 8) | (a.coeffs[4 * i + 1] << 2);
    r[rOffset + 5 * i + 2] = (a.coeffs[4 * i + 1] >> 6) | (a.coeffs[4 * i + 2] << 4);
    r[rOffset + 5 * i + 3] = (a.coeffs[4 * i + 2] >> 4) | (a.coeffs[4 * i + 3] << 6);
    r[rOffset + 5 * i + 4] = a.coeffs[4 * i + 3] >> 2;
  }
}

function polyT1Unpack(rP, a, aOffset) {
  const r = rP;
  for (let i = 0; i < N / 4; ++i) {
    r.coeffs[4 * i] = ((a[aOffset + 5 * i] >> 0) | (a[aOffset + 5 * i + 1] << 8)) & 0x3ff;
    r.coeffs[4 * i + 1] = ((a[aOffset + 5 * i + 1] >> 2) | (a[aOffset + 5 * i + 2] << 6)) & 0x3ff;
    r.coeffs[4 * i + 2] = ((a[aOffset + 5 * i + 2] >> 4) | (a[aOffset + 5 * i + 3] << 4)) & 0x3ff;
    r.coeffs[4 * i + 3] = ((a[aOffset + 5 * i + 3] >> 6) | (a[aOffset + 5 * i + 4] << 2)) & 0x3ff;
  }
}

function polyT0Pack(rP, rOffset, a) {
  const t = new Uint32Array(8);
  const r = rP;
  for (let i = 0; i < N / 8; ++i) {
    t[0] = (1 << (D - 1)) - a.coeffs[8 * i];
    t[1] = (1 << (D - 1)) - a.coeffs[8 * i + 1];
    t[2] = (1 << (D - 1)) - a.coeffs[8 * i + 2];
    t[3] = (1 << (D - 1)) - a.coeffs[8 * i + 3];
    t[4] = (1 << (D - 1)) - a.coeffs[8 * i + 4];
    t[5] = (1 << (D - 1)) - a.coeffs[8 * i + 5];
    t[6] = (1 << (D - 1)) - a.coeffs[8 * i + 6];
    t[7] = (1 << (D - 1)) - a.coeffs[8 * i + 7];

    r[rOffset + 13 * i] = t[0];
    r[rOffset + 13 * i + 1] = t[0] >> 8;
    r[rOffset + 13 * i + 1] |= t[1] << 5;
    r[rOffset + 13 * i + 2] = t[1] >> 3;
    r[rOffset + 13 * i + 3] = t[1] >> 11;
    r[rOffset + 13 * i + 3] |= t[2] << 2;
    r[rOffset + 13 * i + 4] = t[2] >> 6;
    r[rOffset + 13 * i + 4] |= t[3] << 7;
    r[rOffset + 13 * i + 5] = t[3] >> 1;
    r[rOffset + 13 * i + 6] = t[3] >> 9;
    r[rOffset + 13 * i + 6] |= t[4] << 4;
    r[rOffset + 13 * i + 7] = t[4] >> 4;
    r[rOffset + 13 * i + 8] = t[4] >> 12;
    r[rOffset + 13 * i + 8] |= t[5] << 1;
    r[rOffset + 13 * i + 9] = t[5] >> 7;
    r[rOffset + 13 * i + 9] |= t[6] << 6;
    r[rOffset + 13 * i + 10] = t[6] >> 2;
    r[rOffset + 13 * i + 11] = t[6] >> 10;
    r[rOffset + 13 * i + 11] |= t[7] << 3;
    r[rOffset + 13 * i + 12] = t[7] >> 5;
  }
}

function polyT0Unpack(rP, a, aOffset) {
  const r = rP;
  for (let i = 0; i < N / 8; ++i) {
    r.coeffs[8 * i] = a[aOffset + 13 * i];
    r.coeffs[8 * i] |= a[aOffset + 13 * i + 1] << 8;
    r.coeffs[8 * i] &= 0x1fff;

    r.coeffs[8 * i + 1] = a[aOffset + 13 * i + 1] >> 5;
    r.coeffs[8 * i + 1] |= a[aOffset + 13 * i + 2] << 3;
    r.coeffs[8 * i + 1] |= a[aOffset + 13 * i + 3] << 11;
    r.coeffs[8 * i + 1] &= 0x1fff;

    r.coeffs[8 * i + 2] = a[aOffset + 13 * i + 3] >> 2;
    r.coeffs[8 * i + 2] |= a[aOffset + 13 * i + 4] << 6;
    r.coeffs[8 * i + 2] &= 0x1fff;

    r.coeffs[8 * i + 3] = a[aOffset + 13 * i + 4] >> 7;
    r.coeffs[8 * i + 3] |= a[aOffset + 13 * i + 5] << 1;
    r.coeffs[8 * i + 3] |= a[aOffset + 13 * i + 6] << 9;
    r.coeffs[8 * i + 3] &= 0x1fff;

    r.coeffs[8 * i + 4] = a[aOffset + 13 * i + 6] >> 4;
    r.coeffs[8 * i + 4] |= a[aOffset + 13 * i + 7] << 4;
    r.coeffs[8 * i + 4] |= a[aOffset + 13 * i + 8] << 12;
    r.coeffs[8 * i + 4] &= 0x1fff;

    r.coeffs[8 * i + 5] = a[aOffset + 13 * i + 8] >> 1;
    r.coeffs[8 * i + 5] |= a[aOffset + 13 * i + 9] << 7;
    r.coeffs[8 * i + 5] &= 0x1fff;

    r.coeffs[8 * i + 6] = a[aOffset + 13 * i + 9] >> 6;
    r.coeffs[8 * i + 6] |= a[aOffset + 13 * i + 10] << 2;
    r.coeffs[8 * i + 6] |= a[aOffset + 13 * i + 11] << 10;
    r.coeffs[8 * i + 6] &= 0x1fff;

    r.coeffs[8 * i + 7] = a[aOffset + 13 * i + 11] >> 3;
    r.coeffs[8 * i + 7] |= a[aOffset + 13 * i + 12] << 5;
    r.coeffs[8 * i + 7] &= 0x1fff;

    r.coeffs[8 * i] = (1 << (D - 1)) - r.coeffs[8 * i];
    r.coeffs[8 * i + 1] = (1 << (D - 1)) - r.coeffs[8 * i + 1];
    r.coeffs[8 * i + 2] = (1 << (D - 1)) - r.coeffs[8 * i + 2];
    r.coeffs[8 * i + 3] = (1 << (D - 1)) - r.coeffs[8 * i + 3];
    r.coeffs[8 * i + 4] = (1 << (D - 1)) - r.coeffs[8 * i + 4];
    r.coeffs[8 * i + 5] = (1 << (D - 1)) - r.coeffs[8 * i + 5];
    r.coeffs[8 * i + 6] = (1 << (D - 1)) - r.coeffs[8 * i + 6];
    r.coeffs[8 * i + 7] = (1 << (D - 1)) - r.coeffs[8 * i + 7];
  }
}

function polyZPack(rP, rOffset, a) {
  const t = new Uint32Array(4);
  const r = rP;
  for (let i = 0; i < N / 2; ++i) {
    t[0] = GAMMA1 - a.coeffs[2 * i];
    t[1] = GAMMA1 - a.coeffs[2 * i + 1];

    r[rOffset + 5 * i] = t[0];
    r[rOffset + 5 * i + 1] = t[0] >> 8;
    r[rOffset + 5 * i + 2] = t[0] >> 16;
    r[rOffset + 5 * i + 2] |= t[1] << 4;
    r[rOffset + 5 * i + 3] = t[1] >> 4;
    r[rOffset + 5 * i + 4] = t[1] >> 12;
  }
}

function polyW1Pack(rP, rOffset, a) {
  const r = rP;
  for (let i = 0; i < N / 2; ++i) {
    r[rOffset + i] = a.coeffs[2 * i] | (a.coeffs[2 * i + 1] << 4);
  }
}

class PolyVecK {
  constructor() {
    this.vec = new Array(K).fill().map(() => new Poly());
  }
}

class PolyVecL {
  constructor() {
    this.vec = new Array(L).fill().map(() => new Poly());
  }

  copy(polyVecL) {
    for (let i = L - 1; i >= 0; i--) {
      this.vec[i].copy(polyVecL.vec[i]);
    }
  }
}

function polyVecMatrixExpand(mat, rho) {
  if (rho.length !== SeedBytes) {
    throw new Error(`invalid rho length ${rho.length} | Expected length ${SeedBytes}`);
  }
  for (let i = 0; i < K; ++i) {
    for (let j = 0; j < L; ++j) {
      polyUniform(mat[i].vec[j], rho, (i << 8) + j);
    }
  }
}

function polyVecMatrixPointWiseMontgomery(t, mat, v) {
  for (let i = 0; i < K; ++i) {
    polyVecLPointWiseAccMontgomery(t.vec[i], mat[i], v);
  }
}

function polyVecLUniformEta(v, seed, nonceP) {
  let nonce = nonceP;
  if (seed.length !== CRHBytes) {
    throw new Error(`invalid seed length ${seed.length} | Expected length ${CRHBytes}`);
  }
  for (let i = 0; i < L; i++) {
    polyUniformEta(v.vec[i], seed, nonce++);
  }
}

function polyVecLUniformGamma1(v, seed, nonce) {
  if (seed.length !== CRHBytes) {
    throw new Error(`invalid seed length ${seed.length} | Expected length ${CRHBytes}`);
  }
  for (let i = 0; i < L; i++) {
    polyUniformGamma1(v.vec[i], seed, L * nonce + i);
  }
}

function polyVecLReduce(v) {
  for (let i = 0; i < L; i++) {
    polyReduce(v.vec[i]);
  }
}

function polyVecLAdd(w, u, v) {
  for (let i = 0; i < L; ++i) {
    polyAdd(w.vec[i], u.vec[i], v.vec[i]);
  }
}

function polyVecLNTT(v) {
  for (let i = 0; i < L; ++i) {
    polyNTT(v.vec[i]);
  }
}

function polyVecLInvNTTToMont(v) {
  for (let i = 0; i < L; ++i) {
    polyInvNTTToMont(v.vec[i]);
  }
}

function polyVecLPointWisePolyMontgomery(r, a, v) {
  for (let i = 0; i < L; ++i) {
    polyPointWiseMontgomery(r.vec[i], a, v.vec[i]);
  }
}

function polyVecLPointWiseAccMontgomery(w, u, v) {
  const t = new Poly();
  polyPointWiseMontgomery(w, u.vec[0], v.vec[0]);
  for (let i = 1; i < L; i++) {
    polyPointWiseMontgomery(t, u.vec[i], v.vec[i]);
    polyAdd(w, w, t);
  }
}

function polyVecLChkNorm(v, bound) {
  for (let i = 0; i < L; i++) {
    if (polyChkNorm(v.vec[i], bound) !== 0) {
      return 1;
    }
  }
  return 0;
}

function polyVecKUniformEta(v, seed, nonceP) {
  let nonce = nonceP;
  if (seed.length !== CRHBytes) {
    throw new Error(`invalid seed length ${seed.length} | Expected length ${CRHBytes}`);
  }
  for (let i = 0; i < K; ++i) {
    polyUniformEta(v.vec[i], seed, nonce++);
  }
}

function polyVecKReduce(v) {
  for (let i = 0; i < K; ++i) {
    polyReduce(v.vec[i]);
  }
}

function polyVecKCAddQ(v) {
  for (let i = 0; i < K; ++i) {
    polyCAddQ(v.vec[i]);
  }
}

function polyVecKAdd(w, u, v) {
  for (let i = 0; i < K; ++i) {
    polyAdd(w.vec[i], u.vec[i], v.vec[i]);
  }
}

function polyVecKSub(w, u, v) {
  for (let i = 0; i < K; ++i) {
    polySub(w.vec[i], u.vec[i], v.vec[i]);
  }
}

function polyVecKShiftL(v) {
  for (let i = 0; i < K; ++i) {
    polyShiftL(v.vec[i]);
  }
}

function polyVecKNTT(v) {
  for (let i = 0; i < K; i++) {
    polyNTT(v.vec[i]);
  }
}

function polyVecKInvNTTToMont(v) {
  for (let i = 0; i < K; i++) {
    polyInvNTTToMont(v.vec[i]);
  }
}

function polyVecKPointWisePolyMontgomery(r, a, v) {
  for (let i = 0; i < K; i++) {
    polyPointWiseMontgomery(r.vec[i], a, v.vec[i]);
  }
}

function polyVecKChkNorm(v, bound) {
  for (let i = 0; i < K; i++) {
    if (polyChkNorm(v.vec[i], bound) !== 0) {
      return 1;
    }
  }
  return 0;
}

function polyVecKPower2round(v1, v0, v) {
  for (let i = 0; i < K; i++) {
    polyPower2round(v1.vec[i], v0.vec[i], v.vec[i]);
  }
}

function polyVecKDecompose(v1, v0, v) {
  for (let i = 0; i < K; i++) {
    polyDecompose(v1.vec[i], v0.vec[i], v.vec[i]);
  }
}

function polyVecKMakeHint(h, v0, v1) {
  let s = 0;
  for (let i = 0; i < K; i++) {
    s += polyMakeHint(h.vec[i], v0.vec[i], v1.vec[i]);
  }
  return s;
}

function polyVecKUseHint(w, u, h) {
  for (let i = 0; i < K; ++i) {
    polyUseHint(w.vec[i], u.vec[i], h.vec[i]);
  }
}

function polyVecKPackW1(r, w1) {
  for (let i = 0; i < K; ++i) {
    polyW1Pack(r, i * PolyW1PackedBytes, w1.vec[i]);
  }
}

function packPk(pkp, rho, t1) {
  const pk = pkp;
  for (let i = 0; i < SeedBytes; ++i) {
    pk[i] = rho[i];
  }
  for (let i = 0; i < K; ++i) {
    polyT1Pack(pk, SeedBytes + i * PolyT1PackedBytes, t1.vec[i]);
  }
}

function unpackPk(rhop, t1, pk) {
  if (!(pk instanceof Uint8Array) || pk.length !== CryptoPublicKeyBytes) {
    throw new Error(`pk must be a Uint8Array of ${CryptoPublicKeyBytes} bytes`);
  }
  const rho = rhop;
  for (let i = 0; i < SeedBytes; ++i) {
    rho[i] = pk[i];
  }

  for (let i = 0; i < K; ++i) {
    polyT1Unpack(t1.vec[i], pk, SeedBytes + i * PolyT1PackedBytes);
  }
}

function packSk(skp, rho, tr, key, t0, s1, s2) {
  let skOffset = 0;
  const sk = skp;
  for (let i = 0; i < SeedBytes; ++i) {
    sk[i] = rho[i];
  }
  skOffset += SeedBytes;

  for (let i = 0; i < SeedBytes; ++i) {
    sk[skOffset + i] = key[i];
  }
  skOffset += SeedBytes;

  for (let i = 0; i < TRBytes; ++i) {
    sk[skOffset + i] = tr[i];
  }
  skOffset += TRBytes;

  for (let i = 0; i < L; ++i) {
    polyEtaPack(sk, skOffset + i * PolyETAPackedBytes, s1.vec[i]);
  }
  skOffset += L * PolyETAPackedBytes;

  for (let i = 0; i < K; ++i) {
    polyEtaPack(sk, skOffset + i * PolyETAPackedBytes, s2.vec[i]);
  }
  skOffset += K * PolyETAPackedBytes;

  for (let i = 0; i < K; ++i) {
    polyT0Pack(sk, skOffset + i * PolyT0PackedBytes, t0.vec[i]);
  }
}

function unpackSk(rhoP, trP, keyP, t0, s1, s2, sk) {
  if (!(sk instanceof Uint8Array) || sk.length !== CryptoSecretKeyBytes) {
    throw new Error(`sk must be a Uint8Array of ${CryptoSecretKeyBytes} bytes`);
  }
  let skOffset = 0;
  const rho = rhoP;
  const tr = trP;
  const key = keyP;
  for (let i = 0; i < SeedBytes; ++i) {
    rho[i] = sk[i];
  }
  skOffset += SeedBytes;

  for (let i = 0; i < SeedBytes; ++i) {
    key[i] = sk[skOffset + i];
  }
  skOffset += SeedBytes;

  for (let i = 0; i < TRBytes; ++i) {
    tr[i] = sk[skOffset + i];
  }
  skOffset += TRBytes;

  for (let i = 0; i < L; ++i) {
    polyEtaUnpack(s1.vec[i], sk, skOffset + i * PolyETAPackedBytes);
  }
  skOffset += L * PolyETAPackedBytes;

  for (let i = 0; i < K; ++i) {
    polyEtaUnpack(s2.vec[i], sk, skOffset + i * PolyETAPackedBytes);
  }
  skOffset += K * PolyETAPackedBytes;

  for (let i = 0; i < K; ++i) {
    polyT0Unpack(t0.vec[i], sk, skOffset + i * PolyT0PackedBytes);
  }
}

function packSig(sigP, ctilde, z, h) {
  let sigOffset = 0;
  const sig = sigP;
  for (let i = 0; i < CTILDEBytes; ++i) {
    sig[i] = ctilde[i];
  }
  sigOffset += CTILDEBytes;

  for (let i = 0; i < L; ++i) {
    polyZPack(sig, sigOffset + i * PolyZPackedBytes, z.vec[i]);
  }
  sigOffset += L * PolyZPackedBytes;

  for (let i = 0; i < OMEGA + K; ++i) {
    sig[sigOffset + i] = 0;
  }

  // Invariant tripwires: h produced by polyVecKMakeHint is always binary
  // with at most OMEGA set coefficients (the sign loop re-samples
  // otherwise). A violation here means an internal regression upstream —
  // fail loudly rather than emit a malformed signature.
  let k = 0;
  for (let i = 0; i < K; ++i) {
    for (let j = 0; j < N; ++j) {
      if (h.vec[i].coeffs[j] !== 0) {
        if (h.vec[i].coeffs[j] !== 1) {
          throw new Error('hint coefficients must be binary (0 or 1)');
        }
        if (k >= OMEGA) {
          throw new Error(`hint count exceeds OMEGA (${OMEGA})`);
        }
        sig[sigOffset + k++] = j;
      }
    }

    sig[sigOffset + OMEGA + i] = k;
  }
}

// Returns 0 on success, 1 on failure. On failure, output buffers (c, z, h)
// may contain partial data and must not be used.
function unpackSig(cP, z, hP, sig) {
  if (!(sig instanceof Uint8Array) || sig.length !== CryptoBytes) {
    throw new Error(`sig must be a Uint8Array of ${CryptoBytes} bytes`);
  }
  let sigOffset = 0;
  const c = cP; // ctilde
  const h = hP;
  for (let i = 0; i < CTILDEBytes; ++i) {
    c[i] = sig[i];
  }
  sigOffset += CTILDEBytes;

  for (let i = 0; i < L; ++i) {
    polyZUnpack(z.vec[i], sig, sigOffset + i * PolyZPackedBytes);
  }
  sigOffset += L * PolyZPackedBytes;

  /* Decode h */
  let k = 0;
  for (let i = 0; i < K; ++i) {
    for (let j = 0; j < N; ++j) {
      h.vec[i].coeffs[j] = 0;
    }

    if (sig[sigOffset + OMEGA + i] < k || sig[sigOffset + OMEGA + i] > OMEGA) {
      return 1;
    }

    for (let j = k; j < sig[sigOffset + OMEGA + i]; ++j) {
      /* Coefficients are ordered for strong unforgeability */
      if (j > k && sig[sigOffset + j] <= sig[sigOffset + j - 1]) {
        return 1;
      }
      h.vec[i].coeffs[sig[sigOffset + j]] = 1;
    }

    k = sig[sigOffset + OMEGA + i];
  }

  /* Extra indices are zero for strong unforgeability */
  for (let j = k; j < OMEGA; ++j) {
    if (sig[sigOffset + j]) {
      return 1;
    }
  }

  return 0;
}

const MAX_BYTES = 65536;

function getWebCrypto() {
  if (typeof globalThis === 'object' && globalThis.crypto) return globalThis.crypto;
  return null;
}

function randomBytes(size) {
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new RangeError('size must be a non-negative integer');
  }

  const cryptoObj = getWebCrypto();
  if (cryptoObj && typeof cryptoObj.getRandomValues === 'function') {
    const out = new Uint8Array(size);
    for (let i = 0; i < size; i += MAX_BYTES) {
      cryptoObj.getRandomValues(out.subarray(i, Math.min(size, i + MAX_BYTES)));
    }
    {
      // Invariant tripwire: a healthy CSPRNG never returns 16 leading zero
      // bytes (p = 2^-128). All-zero output means the platform RNG is
      // catastrophically broken — refuse to hand it to key generation.
      let acc = 0;
      for (let i = 0; i < 16; i++) acc |= out[i];
      if (acc === 0) throw new Error('getRandomValues returned all zeros');
    }
    return out;
  }

  throw new Error('Secure random number generation is not supported by this environment');
}

/**
 * Security utilities for post-quantum signature schemes
 *
 * IMPORTANT: JavaScript cannot guarantee secure memory zeroization.
 * See SECURITY.md for details on limitations.
 */

/**
 * Attempts to zero out a Uint8Array buffer.
 *
 * WARNING: This is a BEST-EFFORT operation. Due to JavaScript/JIT limitations:
 * - The write may be optimized away if the buffer is unused afterward
 * - Copies may exist in garbage collector memory
 * - Data may have been swapped to disk
 *
 * For high-security applications, consider native implementations (go-qrllib)
 * or hardware security modules.
 *
 * @param {Uint8Array} buffer - The buffer to zero
 * @returns {void}
 * @throws {TypeError} If buffer is not a Uint8Array
 * @throws {Error} If zeroization verification fails
 */
function zeroize(buffer) {
  if (!(buffer instanceof Uint8Array)) {
    throw new TypeError('zeroize requires a Uint8Array');
  }
  // Use fill(0) for zeroing - best effort
  buffer.fill(0);
  // Accumulator-OR over all bytes to discourage dead-store elimination
  // (Reading every byte makes it harder for JIT to prove fill is dead)
  let check = 0;
  for (let i = 0; i < buffer.length; i++) check |= buffer[i];
  if (check !== 0) {
    throw new Error('zeroize failed');
  }
}

/**
 * Attempts to zero the coefficient arrays of a polynomial vector
 * (PolyVecL/PolyVecK). Centralizes the secret-wiping pattern used by the
 * signing paths so every sensitive PolyVec is cleared the same way.
 *
 * Same BEST-EFFORT caveats as zeroize() — see SECURITY.md.
 *
 * @param {{vec: {coeffs: Int32Array}[]}} polyVec - The polynomial vector to zero
 * @returns {void}
 */
function zeroizePolyVec(polyVec) {
  for (let i = 0; i < polyVec.vec.length; i++) {
    polyVec.vec[i].coeffs.fill(0);
  }
}

/**
 * Checks if a buffer is all zeros.
 * Uses constant-time comparison to avoid timing leaks.
 *
 * @param {Uint8Array} buffer - The buffer to check
 * @returns {boolean} True if all bytes are zero
 * @throws {TypeError} If buffer is not a Uint8Array
 */
function isZero(buffer) {
  if (!(buffer instanceof Uint8Array)) {
    throw new TypeError('isZero requires a Uint8Array');
  }
  let acc = 0;
  for (let i = 0; i < buffer.length; i++) {
    acc |= buffer[i];
  }
  return acc === 0;
}

/**
 * Convert hex string to Uint8Array with strict validation.
 *
 * Accepts an optional 0x/0X prefix. Leading/trailing whitespace is rejected.
 * Empty strings and whitespace-only strings are rejected.
 *
 * @param {string} hex - Hex string (optional 0x prefix, even length, no whitespace).
 * @returns {Uint8Array} Decoded bytes.
 * @throws {Error} If input is not a valid hex string
 * @private
 */
function hexToBytes(hex) {
  // Unreachable via the public API: messageToBytes routes only strings here.
  // Kept as defense-in-depth for any future direct internal caller.
  /* c8 ignore start */
  if (typeof hex !== 'string') {
    throw new Error('message must be a hex string');
  }
  /* c8 ignore stop */
  if (hex !== hex.trim()) {
    throw new Error('hex string must not have leading or trailing whitespace');
  }
  let clean = hex;
  if (clean.startsWith('0x') || clean.startsWith('0X')) {
    clean = clean.slice(2);
  }
  if (clean.length === 0) {
    throw new Error('hex string must not be empty');
  }
  if (clean.length % 2 !== 0) {
    throw new Error('hex string must have an even length');
  }
  if (!/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error('hex string contains non-hex characters');
  }
  return hexToBytes$1(clean);
}

/**
 * Convert a message to Uint8Array.
 *
 * @param {string|Uint8Array} message - Message as hex string (optional 0x prefix) or Uint8Array.
 * @returns {Uint8Array} Message bytes.
 * @throws {Error} If message is not a Uint8Array or valid hex string
 * @private
 */
function messageToBytes(message) {
  if (typeof message === 'string') {
    return hexToBytes(message);
  }
  if (message instanceof Uint8Array) {
    return message;
  }
  throw new Error('message must be Uint8Array or hex string');
}

/**
 * Generate an ML-DSA-87 key pair.
 *
 * Key generation follows FIPS 204, using domain separator [K, L] during
 * seed expansion to ensure algorithm binding.
 *
 * @param {Uint8Array|null} [passedSeed=null] - Optional 32-byte seed for deterministic key generation.
 *   Pass null or undefined for random key generation.
 * @param {Uint8Array} pk - Output buffer for public key (must be CryptoPublicKeyBytes = 2592 bytes)
 * @param {Uint8Array} sk - Output buffer for secret key (must be CryptoSecretKeyBytes = 4896 bytes)
 * @returns {Uint8Array} The seed used for key generation (useful when passedSeed is null).
 *   **The returned seed is secret-key-equivalent**: anyone holding it can
 *   regenerate the full keypair. Store it with the same care as `sk` and
 *   `zeroize()` it as soon as it is no longer needed.
 * @throws {Error} If pk/sk buffers are null or wrong size, or if seed is wrong size
 *
 * @example
 * const pk = new Uint8Array(CryptoPublicKeyBytes);
 * const sk = new Uint8Array(CryptoSecretKeyBytes);
 * const seed = cryptoSignKeypair(null, pk, sk);
 * // ... persist or use seed (it can regenerate sk!) ...
 * zeroize(seed);
 */
function cryptoSignKeypair(passedSeed, pk, sk) {
  try {
    if (pk.length !== CryptoPublicKeyBytes) {
      throw new Error(`invalid pk length ${pk.length} | Expected length ${CryptoPublicKeyBytes}`);
    }
    if (sk.length !== CryptoSecretKeyBytes) {
      throw new Error(`invalid sk length ${sk.length} | Expected length ${CryptoSecretKeyBytes}`);
    }
  } catch (e) {
    if (e instanceof TypeError) {
      throw new Error(`pk/sk cannot be null`, { cause: e });
    } else {
      throw new Error(`${e.message}`, { cause: e });
    }
  }

  // Validate seed length if provided
  if (passedSeed !== null && passedSeed !== undefined) {
    if (passedSeed.length !== SeedBytes) {
      throw new Error(`invalid seed length ${passedSeed.length} | Expected length ${SeedBytes}`);
    }
  }

  const mat = new Array(K).fill().map(() => new PolyVecL());
  const s1 = new PolyVecL();
  const s2 = new PolyVecK();
  const t1 = new PolyVecK();
  const t0 = new PolyVecK();

  // Expand seed -> rho(32), rhoPrime(64), key(32) with domain sep [K, L]
  const seed = passedSeed || randomBytes(SeedBytes);

  const outputLength = 2 * SeedBytes + CRHBytes;
  const domainSep = new Uint8Array([K, L]);
  const seedBuf = shake256.create({}).update(seed).update(domainSep).xof(outputLength);
  const rho = seedBuf.slice(0, SeedBytes);
  const rhoPrime = seedBuf.slice(SeedBytes, SeedBytes + CRHBytes);
  const key = seedBuf.slice(SeedBytes + CRHBytes);

  let s1hat;
  try {
    // Expand matrix
    polyVecMatrixExpand(mat, rho);

    // Sample short vectors s1 and s2
    polyVecLUniformEta(s1, rhoPrime, 0);
    polyVecKUniformEta(s2, rhoPrime, L);

    // Matrix-vector multiplication
    s1hat = new PolyVecL();
    s1hat.copy(s1);
    polyVecLNTT(s1hat);
    polyVecMatrixPointWiseMontgomery(t1, mat, s1hat);
    polyVecKReduce(t1);
    polyVecKInvNTTToMont(t1);

    // Add error vector s2
    polyVecKAdd(t1, t1, s2);

    // Extract t1 and write public key
    polyVecKCAddQ(t1);
    polyVecKPower2round(t1, t0, t1);
    packPk(pk, rho, t1);

    // Compute tr = SHAKE256(pk) (64 bytes) and write secret key
    const tr = shake256.create({}).update(pk).xof(TRBytes);
    packSk(sk, rho, tr, key, t0, s1, s2);

    return seed;
  } finally {
    zeroize(seedBuf);
    zeroize(rhoPrime);
    zeroize(key);
    zeroizePolyVec(s1);
    zeroizePolyVec(s2);
    if (s1hat) zeroizePolyVec(s1hat);
    zeroizePolyVec(t0);
  }
}

// Bound on the FIPS 204 Algorithm 7 rejection loop. Each attempt is accepted
// with probability about 0.26 (3.85 expected attempts, FIPS 204 Table 2), and
// that probability does not depend on the key as long as s1 and s2 are in
// range, which secretKeyVecsInRange guarantees. The chance that a valid key
// needs more than 1024 attempts is below 0.74^1024 < 2^-440, so the bound
// is not expected to fire in honest use. It exists so that a secret key whose other
// fields are adversarial (a t0 chosen so that most attempts need more than
// OMEGA hints) throws instead of spinning. go-qrllib and rust-qrllib use
// the same bound.
const SIGN_MAX_ATTEMPTS = 1024;

/**
 * Create a detached signature for a message with context.
 *
 * Uses the ML-DSA-87 (FIPS 204) signing algorithm with rejection sampling.
 * The context parameter provides domain separation as required by FIPS 204.
 *
 * # Signing-mode recommendation (TOB-QRLLIB-6)
 *
 * **Hedged signing (`randomizedSigning = true`) is the recommended mode**
 * per FIPS 204 §3.4: the per-signature nonce mixes fresh `crypto.getRandomValues`
 * randomness, which frustrates the fault-injection attack class against
 * deterministic signing where an adversary who can flip a single bit during
 * the `z` computation can differentiate two same-message signatures and
 * recover `s1`/`s2` by lattice differential analysis. Verification is
 * unchanged — hedged and deterministic signatures verify under the same
 * public key.
 *
 * **Use deterministic signing (`randomizedSigning = false`) only when the
 * deterministic property is itself a security or protocol requirement** —
 * e.g. RANDAO-style verifiable beacon contributions where each validator
 * must produce the same signature for the same input, or test-vector
 * reproduction. Consider the [cryptoSignDeterministic] convenience wrapper
 * for those cases.
 *
 * @param {Uint8Array} sig - Output buffer for signature (must be at least CryptoBytes = 4627 bytes)
 * @param {string|Uint8Array} m - Message to sign (hex string, optional 0x prefix, or Uint8Array)
 * @param {Uint8Array} sk - Secret key (must be CryptoSecretKeyBytes = 4896 bytes)
 * @param {boolean} randomizedSigning - **Recommended: `true` (hedged, FIPS 204 §3.4).**
 *   If true, mix fresh `crypto.getRandomValues` randomness into the
 *   per-signature nonce. If false, use a deterministic nonce derived from
 *   message and key (FIPS 204 §3.5).
 * @param {Uint8Array} ctx - Context string for domain separation (required, max 255 bytes).
 *   Pass an empty Uint8Array for no context.
 * @returns {number} 0 on success
 * @throws {TypeError} If sig is not a Uint8Array or is smaller than CryptoBytes
 * @throws {TypeError} If sk is not a Uint8Array
 * @throws {TypeError} If ctx is not a Uint8Array
 * @throws {TypeError} If randomizedSigning is not a boolean
 * @throws {Error} If ctx exceeds 255 bytes
 * @throws {Error} If sk length does not equal CryptoSecretKeyBytes
 * @throws {Error} If an s1 or s2 coefficient of sk is outside [-ETA, ETA] (see [validateSecretKey])
 * @throws {Error} If no signature is accepted within 1024 attempts (a below-2^-440 event for a key from [cryptoSignKeypair])
 * @throws {Error} If message is not a Uint8Array or valid hex string
 *
 * @example
 * const sig = new Uint8Array(CryptoBytes);
 * const ctx = new Uint8Array([0x01, 0x02]);
 * cryptoSignSignature(sig, message, sk, false, ctx);
 */
function cryptoSignSignature(sig, m, sk, randomizedSigning, ctx) {
  if (!(sig instanceof Uint8Array) || sig.length < CryptoBytes) {
    throw new TypeError(`sig must be at least ${CryptoBytes} bytes and a Uint8Array`);
  }
  if (!(sk instanceof Uint8Array)) {
    throw new TypeError('sk must be a Uint8Array');
  }
  if (!(ctx instanceof Uint8Array)) {
    throw new TypeError('ctx is required and must be a Uint8Array');
  }
  if (ctx.length > 255) throw new Error(`invalid context length: ${ctx.length} (max 255)`);
  if (typeof randomizedSigning !== 'boolean') {
    throw new TypeError('randomizedSigning must be a boolean');
  }
  if (sk.length !== CryptoSecretKeyBytes) {
    throw new Error(`invalid sk length ${sk.length} | Expected length ${CryptoSecretKeyBytes}`);
  }

  const rho = new Uint8Array(SeedBytes);
  const tr = new Uint8Array(TRBytes);
  const key = new Uint8Array(SeedBytes);
  let rhoPrime = new Uint8Array(CRHBytes);
  let nonce = 0;
  const mat = Array(K)
    .fill()
    .map(() => new PolyVecL());
  const s1 = new PolyVecL();
  const y = new PolyVecL();
  const z = new PolyVecL();
  const t0 = new PolyVecK();
  const s2 = new PolyVecK();
  const w1 = new PolyVecK();
  const w0 = new PolyVecK();
  const h = new PolyVecK();
  const cp = new Poly();

  try {
    unpackSk(rho, tr, key, t0, s1, s2, sk);
    if (!secretKeyVecsInRange(s1, s2)) {
      throw new Error('invalid sk: an s1 or s2 coefficient is outside [-ETA, ETA] (invalid-sk-encoding)');
    }

    // pre = 0x00 || len(ctx) || ctx
    const pre = new Uint8Array(2 + ctx.length);
    pre[0] = 0;
    pre[1] = ctx.length;
    pre.set(ctx, 2);

    const mBytes = messageToBytes(m);

    // mu = SHAKE256(tr || pre || m)
    const mu = shake256.create({}).update(tr).update(pre).update(mBytes).xof(CRHBytes);

    // rhoPrime = SHAKE256(key || rnd || mu)
    const rnd = randomizedSigning ? randomBytes(RNDBytes) : new Uint8Array(RNDBytes);
    rhoPrime = shake256.create({}).update(key).update(rnd).update(mu).xof(CRHBytes);
    zeroize(rnd);

    polyVecMatrixExpand(mat, rho);
    polyVecLNTT(s1);
    polyVecKNTT(s2);
    polyVecKNTT(t0);

    for (let attempt = 0; attempt < SIGN_MAX_ATTEMPTS; ++attempt) {
      polyVecLUniformGamma1(y, rhoPrime, nonce++);
      // Matrix-vector multiplication
      z.copy(y);
      polyVecLNTT(z);
      polyVecMatrixPointWiseMontgomery(w1, mat, z);
      polyVecKReduce(w1);
      polyVecKInvNTTToMont(w1);

      // Decompose w and call the random oracle
      polyVecKCAddQ(w1);
      polyVecKDecompose(w1, w0, w1);
      polyVecKPackW1(sig, w1);

      // ctilde = SHAKE256(mu || w1_packed) (64 bytes)
      const ctilde = shake256
        .create({})
        .update(mu)
        .update(sig.subarray(0, K * PolyW1PackedBytes))
        .xof(CTILDEBytes);

      polyChallenge(cp, ctilde);
      polyNTT(cp);

      // Compute z, reject if it reveals secret
      polyVecLPointWisePolyMontgomery(z, cp, s1);
      polyVecLInvNTTToMont(z);
      polyVecLAdd(z, z, y);
      polyVecLReduce(z);
      if (polyVecLChkNorm(z, GAMMA1 - BETA) !== 0) {
        continue;
      }

      polyVecKPointWisePolyMontgomery(h, cp, s2);
      polyVecKInvNTTToMont(h);
      polyVecKSub(w0, w0, h);
      polyVecKReduce(w0);
      if (polyVecKChkNorm(w0, GAMMA2 - BETA) !== 0) {
        continue;
      }

      polyVecKPointWisePolyMontgomery(h, cp, t0);
      polyVecKInvNTTToMont(h);
      polyVecKReduce(h);
      // Unreachable for any decodable t0: each coefficient of c*t0 is a sum
      // of TAU terms of magnitude at most 2^(D-1), so its norm is at most
      // TAU*2^(D-1) = 245760 < GAMMA2 = 261888. Kept as written in FIPS 204
      // Algorithm 7.
      /* c8 ignore start */
      if (polyVecKChkNorm(h, GAMMA2) !== 0) {
        continue;
      }
      /* c8 ignore stop */

      polyVecKAdd(w0, w0, h);
      const n = polyVecKMakeHint(h, w0, w1);
      if (n > OMEGA) {
        continue;
      }

      packSig(sig, ctilde, z, h);
      return 0;
    }
    /* c8 ignore start */
    // Every attempt was rejected. Not reachable by test: for a generated key
    // this is a below-2^-440 event, and the one field a caller can shape,
    // t0, only raises the hint count to about 100 per attempt against
    // OMEGA = 75, so even then about 1 attempt in 100 is accepted and 1024
    // attempts fail with probability below 2^-10. The bound keeps signing
    // time finite for such a key instead of open-ended.
    throw new Error(`signing failed: no signature accepted within ${SIGN_MAX_ATTEMPTS} attempts`);
    /* c8 ignore stop */
  } finally {
    zeroize(key);
    zeroize(rhoPrime);
    zeroizePolyVec(s1);
    zeroizePolyVec(s2);
    zeroizePolyVec(t0);
    // The mask y and the response z of the last attempt. z starts each
    // attempt as a copy of y and is packed into sig before this runs when
    // the attempt was accepted.
    zeroizePolyVec(y);
    zeroizePolyVec(z);
  }
}

/**
 * Create a **deterministic** ML-DSA-87 detached signature
 * (FIPS 204 §3.5 — `randomizedSigning = false`).
 *
 * Convenience wrapper that hard-wires the deterministic mode so callers
 * who *need* byte-identical signatures for the same `(sk, ctx, message)`
 * — RANDAO-style verifiable beacon contributions, ACVP / KAT vector
 * reproduction, deterministic-test fixtures — get a clearly-named
 * entry point rather than passing a bare boolean.
 *
 * **Use only when the deterministic property is itself a requirement.**
 * For general-purpose signing prefer [cryptoSignSignature] with
 * `randomizedSigning = true` (FIPS 204 §3.4 hedged, the recommended
 * mode). (TOB-QRLLIB-6.)
 *
 * @param {Uint8Array} sig - Output buffer for signature (must be at least CryptoBytes bytes)
 * @param {string|Uint8Array} m - Message to sign
 * @param {Uint8Array} sk - Secret key (must be CryptoSecretKeyBytes bytes)
 * @param {Uint8Array} ctx - Context string for domain separation (required, max 255 bytes)
 * @returns {number} 0 on success
 */
function cryptoSignSignatureDeterministic(sig, m, sk, ctx) {
  return cryptoSignSignature(sig, m, sk, /* randomizedSigning */ false, ctx);
}

/**
 * Sign a message, returning signature concatenated with message.
 *
 * This is the combined sign operation that produces a "signed message" containing
 * both the signature and the original message (signature || message).
 *
 * @param {string|Uint8Array} msg - Message to sign (hex string, optional 0x prefix, or Uint8Array)
 * @param {Uint8Array} sk - Secret key (must be CryptoSecretKeyBytes = 4896 bytes)
 * @param {boolean} randomizedSigning - If true, use random nonce; if false, deterministic
 * @param {Uint8Array} ctx - Context string for domain separation (required, max 255 bytes).
 * @returns {Uint8Array} Signed message (CryptoBytes + msg.length bytes)
 * @throws {TypeError} If ctx is not a Uint8Array
 * @throws {TypeError} If sk or randomizedSigning fail type validation (see cryptoSignSignature)
 * @throws {Error} If signing fails or message/sk/ctx are invalid
 *
 * @example
 * const signedMsg = cryptoSign(message, sk, false, ctx);
 * // signedMsg contains: signature (4627 bytes) || message
 */
function cryptoSign(msg, sk, randomizedSigning, ctx) {
  if (!(ctx instanceof Uint8Array)) {
    throw new TypeError('ctx is required and must be a Uint8Array');
  }
  const msgBytes = messageToBytes(msg);

  // Place the message after the signature area. (The C reference uses a
  // backwards copy because its sm/m buffers may alias; here they never do.)
  const sm = new Uint8Array(CryptoBytes + msgBytes.length);
  sm.set(msgBytes, CryptoBytes);
  const result = cryptoSignSignature(sm, msgBytes, sk, randomizedSigning, ctx);

  // Unreachable: cryptoSignSignature returns 0 or throws — defensive
  // tripwire in case a future change introduces a non-zero failure return.
  /* c8 ignore start */
  if (result !== 0) {
    throw new Error('failed to sign');
  }
  /* c8 ignore stop */
  return sm;
}

/**
 * Attached-form **deterministic** ML-DSA-87 signing
 * (FIPS 204 §3.5 — `randomizedSigning = false`).
 *
 * Convenience wrapper that hard-wires the deterministic mode for the
 * attached `signature || message` form. Same recommendation as
 * [cryptoSignSignatureDeterministic]: use only when determinism is a
 * protocol requirement; for general-purpose signing prefer
 * [cryptoSign] with `randomizedSigning = true` (FIPS 204 §3.4 hedged).
 * (TOB-QRLLIB-6.)
 *
 * @param {string|Uint8Array} msg - Message to sign
 * @param {Uint8Array} sk - Secret key (must be CryptoSecretKeyBytes bytes)
 * @param {Uint8Array} ctx - Context string for domain separation (required, max 255 bytes)
 * @returns {Uint8Array} Signed message (signature || message)
 */
function cryptoSignDeterministic(msg, sk, ctx) {
  return cryptoSign(msg, sk, /* randomizedSigning */ false, ctx);
}

/**
 * Verify a detached signature with context.
 *
 * Performs constant-time verification to prevent timing side-channel attacks.
 * The context must match the one used during signing.
 *
 * @param {Uint8Array} sig - Signature to verify (must be CryptoBytes = 4627 bytes)
 * @param {string|Uint8Array} m - Message that was signed (hex string, optional 0x prefix, or Uint8Array)
 * @param {Uint8Array} pk - Public key (must be CryptoPublicKeyBytes = 2592 bytes)
 * @param {Uint8Array} ctx - Context string used during signing (required, max 255 bytes).
 * @returns {boolean} true if signature is valid, false otherwise
 * @throws {TypeError} If ctx is not a Uint8Array
 *
 * @example
 * const isValid = cryptoSignVerify(signature, message, pk, ctx);
 * if (!isValid) {
 *   throw new Error('Invalid signature');
 * }
 */
function cryptoSignVerify(sig, m, pk, ctx) {
  if (!(ctx instanceof Uint8Array)) {
    throw new TypeError('ctx is required and must be a Uint8Array');
  }
  if (ctx.length > 255) return false;
  let i;
  const buf = new Uint8Array(K * PolyW1PackedBytes);
  const rho = new Uint8Array(SeedBytes);
  const mu = new Uint8Array(CRHBytes);
  const c = new Uint8Array(CTILDEBytes);
  const c2 = new Uint8Array(CTILDEBytes);
  const cp = new Poly();
  const mat = new Array(K).fill().map(() => new PolyVecL());
  const z = new PolyVecL();
  const t1 = new PolyVecK();
  const w1 = new PolyVecK();
  const h = new PolyVecK();

  if (!(sig instanceof Uint8Array) || sig.length !== CryptoBytes) {
    return false;
  }
  if (!(pk instanceof Uint8Array) || pk.length !== CryptoPublicKeyBytes) {
    return false;
  }

  unpackPk(rho, t1, pk);
  if (unpackSig(c, z, h, sig)) {
    return false;
  }
  if (polyVecLChkNorm(z, GAMMA1 - BETA)) {
    return false;
  }

  /* Compute mu = SHAKE256(tr || pre || m) with tr = SHAKE256(pk) */
  const tr = shake256.create({}).update(pk).xof(TRBytes);

  const pre = new Uint8Array(2 + ctx.length);
  pre[0] = 0;
  pre[1] = ctx.length;
  pre.set(ctx, 2);

  let mBytes;
  try {
    mBytes = messageToBytes(m);
  } catch {
    return false;
  }
  const muFull = shake256.create({}).update(tr).update(pre).update(mBytes).xof(CRHBytes);
  mu.set(muFull);

  /* Matrix-vector multiplication; compute Az - c2^dt1 */
  polyChallenge(cp, c);
  polyVecMatrixExpand(mat, rho);

  polyVecLNTT(z);
  polyVecMatrixPointWiseMontgomery(w1, mat, z);

  polyNTT(cp);
  polyVecKShiftL(t1);
  polyVecKNTT(t1);
  polyVecKPointWisePolyMontgomery(t1, cp, t1);

  polyVecKSub(w1, w1, t1);
  polyVecKReduce(w1);
  polyVecKInvNTTToMont(w1);

  /* Reconstruct w1 */
  polyVecKCAddQ(w1);
  polyVecKUseHint(w1, w1, h);
  polyVecKPackW1(buf, w1);

  /* Call random oracle and verify challenge */
  const c2Hash = shake256.create({}).update(mu).update(buf).xof(CTILDEBytes);
  c2.set(c2Hash);

  // Constant-time comparison to prevent timing attacks
  let diff = 0;
  for (i = 0; i < CTILDEBytes; ++i) {
    diff |= c[i] ^ c2[i];
  }
  return diff === 0;
}

/**
 * Open a signed message (verify and extract message).
 *
 * This is the counterpart to cryptoSign(). It verifies the signature and
 * extracts the original message from a signed message.
 *
 * @param {Uint8Array} sm - Signed message (signature || message)
 * @param {Uint8Array} pk - Public key (must be CryptoPublicKeyBytes = 2592 bytes)
 * @param {Uint8Array} ctx - Context string used during signing (required, max 255 bytes).
 * @returns {Uint8Array|undefined} The original message if valid, undefined if verification fails
 * @throws {TypeError} If ctx is not a Uint8Array
 *
 * @example
 * const message = cryptoSignOpen(signedMsg, pk, ctx);
 * if (message === undefined) {
 *   throw new Error('Invalid signature');
 * }
 */
function cryptoSignOpen(sm, pk, ctx) {
  if (!(ctx instanceof Uint8Array)) {
    throw new TypeError('ctx is required and must be a Uint8Array');
  }
  // Type-guard `sm` so callers passing `null` / `undefined` / non-Uint8Array
  // get a clean `undefined` return rather than a `Cannot read properties of
  // null (reading 'length')` thrown deep in the call chain. Mirrors the
  // existing `pk` / `sig` instanceof checks in `cryptoSignVerify`.
  // (TOB-QRLLIB-11.)
  if (!(sm instanceof Uint8Array) || sm.length < CryptoBytes) {
    return undefined;
  }

  const sig = sm.slice(0, CryptoBytes);
  const msg = sm.slice(CryptoBytes);
  if (!cryptoSignVerify(sig, msg, pk, ctx)) {
    return undefined;
  }

  return msg;
}

/**
 * Open a signed message with a typed failure-mode report.
 *
 * Behavioural twin of [cryptoSignOpen], but returns a discriminated
 * union so callers can distinguish between API-shape problems (input
 * was the wrong type / length / shape) and genuine cryptographic
 * verification failures. Use this when you need to log or route on
 * specific failure modes — e.g. an attestation pipeline that wants to
 * alarm on "input shape valid but signature did not verify" but
 * silently reject "input shape was wrong".
 *
 * The legacy [cryptoSignOpen] returns `undefined` for every failure
 * mode and is kept unchanged for backward compatibility. Both helpers
 * call into the same underlying verifier — they only differ in how
 * the failure modes are reported.
 *
 * (TOB-QRLLIB-14: distinct failure modes for Open.)
 *
 * @param {Uint8Array} sm Signed message (signature || message).
 * @param {Uint8Array} pk Public key.
 * @param {Uint8Array} ctx FIPS 204 context (max 255 bytes).
 * @returns {{ok: true, message: Uint8Array} | {ok: false, reason: 'invalid-ctx-type'|'invalid-ctx-length'|'invalid-sm-type'|'invalid-sm-length'|'invalid-pk'|'verification-failed'}}
 */
function cryptoSignOpenWithReason(sm, pk, ctx) {
  if (!(ctx instanceof Uint8Array)) {
    return { ok: false, reason: 'invalid-ctx-type' };
  }
  if (ctx.length > 255) {
    return { ok: false, reason: 'invalid-ctx-length' };
  }
  if (!(sm instanceof Uint8Array)) {
    return { ok: false, reason: 'invalid-sm-type' };
  }
  if (sm.length < CryptoBytes) {
    return { ok: false, reason: 'invalid-sm-length' };
  }
  if (!(pk instanceof Uint8Array) || pk.length !== CryptoPublicKeyBytes) {
    return { ok: false, reason: 'invalid-pk' };
  }
  const sig = sm.slice(0, CryptoBytes);
  const msg = sm.slice(CryptoBytes);
  if (!cryptoSignVerify(sig, msg, pk, ctx)) {
    return { ok: false, reason: 'verification-failed' };
  }
  return { ok: true, message: msg };
}

// Public-key validation bounds, derived from the parameter set.
//
// A t1 coefficient v (10 bits, 0..1023) is "large" when each challenge tap
// moves c*2^D*t1 by more than 3*GAMMA2 under both readings available to an
// attacker: as 2^D*v centered modulo Q, which is small for v near 0 and for
// v near 1023 (2^D*1023 = Q - 1); and as (2^(D+1)*v centered modulo Q)/2,
// which is small for v near 512 because 2^(D+1)*512 = 2^D - 1 (mod Q) and
// c*(1 + x + ... + x^255) always has even coefficients (60 taps of +-1 sum
// to an even number), so the halving is real. 3*GAMMA2 is two HighBits bands
// from zero, beyond what a hint corrects, and the verifier accepts at most
// OMEGA hints, so OMEGA + 1 large coefficients is more than it can repair.
// go-qrllib, rust-qrllib and wallet.js apply the same rule and are tested
// against the same vector file (test/vectors/weak_public_key_vectors.json).
const T1_LARGE_LOW = Math.floor((3 * GAMMA2) / (1 << D)) + 1; // 96
const T1_LARGE_HIGH_BELOW_HALF = Math.floor((Q - 6 * GAMMA2) / (1 << (D + 1))); // 415
const T1_LARGE_LOW_ABOVE_HALF = Math.ceil((Q + 6 * GAMMA2) / (1 << (D + 1))); // 608
const T1_LARGE_HIGH = Math.ceil((Q - 3 * GAMMA2) / (1 << D)) - 1; // 927
const T1_MIN_LARGE = OMEGA + 1; // 76

/**
 * Check a packed ML-DSA-87 public key before verifying with it.
 *
 * A weak key is one under which the verifier accepts a signature anyone can
 * compute from the key alone. Key generation never produces one, and FIPS
 * 204 requires [cryptoSignVerify] and [cryptoSignOpen] to accept it, so the
 * check is separate; call it on keys you receive. The rule (at least 76 of
 * the 2048 t1 coefficients in [96, 415] or [608, 927]) and its derivation
 * are in the package README under "Public Key Validation".
 *
 * Never throws. Type and length problems come back as reasons, and the
 * coefficient scan reads every coefficient regardless of content.
 *
 * @param {unknown} pk - Packed public key candidate (rho || t1)
 * @returns {{ok: true} | {ok: false, reason: 'invalid-pk-type'|'invalid-pk-length'|'weak-public-key'}}
 *
 * @example
 * const check = validatePublicKey(pk);
 * if (!check.ok) {
 *   throw new Error(`rejected public key: ${check.reason}`);
 * }
 * const isValid = cryptoSignVerify(signature, message, pk, ctx);
 */
function validatePublicKey(pk) {
  if (!(pk instanceof Uint8Array)) {
    return { ok: false, reason: 'invalid-pk-type' };
  }
  if (pk.length !== CryptoPublicKeyBytes) {
    return { ok: false, reason: 'invalid-pk-length' };
  }
  // Only t1 (pk[SeedBytes..]) matters; rho is a matrix seed and any value is
  // fine. Count the large coefficients with a branch-free accumulator: every
  // coefficient is unpacked and tested against both bands, no early exit.
  const t1 = new Poly();
  let large = 0;
  for (let i = 0; i < K; ++i) {
    polyT1Unpack(t1, pk, SeedBytes + i * PolyT1PackedBytes);
    for (let j = 0; j < N; ++j) {
      const v = t1.coeffs[j];
      // (a - b) >>> 31 is 1 exactly when a < b (all operands fit in 31 bits).
      const below = ((T1_LARGE_LOW - 1 - v) >>> 31) & ((v - T1_LARGE_HIGH_BELOW_HALF - 1) >>> 31);
      const above = ((T1_LARGE_LOW_ABOVE_HALF - 1 - v) >>> 31) & ((v - T1_LARGE_HIGH - 1) >>> 31);
      large += below | above;
    }
  }
  if (large < T1_MIN_LARGE) {
    return { ok: false, reason: 'weak-public-key' };
  }
  return { ok: true };
}

// s1 and s2 travel in the packed secret key (rho || K || tr || s1 || s2 || t0)
// as 3-bit fields holding ETA - v, so 0..2*ETA are the only encodings key
// generation writes; 5, 6 and 7 decode to -3, -4 and -5. t0 has no invalid
// encoding (every 13-bit field decodes into the Power2Round range) and rho,
// K and tr are opaque bytes, so this is the whole of what can be checked
// without recomputing the public key. An out-of-range s1 or s2 breaks the
// ||z|| < GAMMA1 - BETA bound the rejection loop relies on, and with it the
// zero-knowledge property of the signature. go-qrllib and rust-qrllib apply
// the same check.
const SECRET_KEY_VECS_OFFSET = 2 * SeedBytes + TRBytes;

/**
 * Report whether every coefficient of s1 and s2 lies in [-ETA, ETA].
 * Branch-free: (v + ETA) | (ETA - v) is negative exactly when v is out of
 * range, and the sign bits are OR-ed so the scan never stops early.
 *
 * @param {PolyVecL} s1
 * @param {PolyVecK} s2
 * @returns {boolean}
 */
function secretKeyVecsInRange(s1, s2) {
  let bad = 0;
  for (let i = 0; i < L; ++i) {
    const { coeffs } = s1.vec[i];
    for (let j = 0; j < N; ++j) {
      const v = coeffs[j];
      bad |= (v + ETA) | (ETA - v);
    }
  }
  for (let i = 0; i < K; ++i) {
    const { coeffs } = s2.vec[i];
    for (let j = 0; j < N; ++j) {
      const v = coeffs[j];
      bad |= (v + ETA) | (ETA - v);
    }
  }
  return bad >= 0;
}

/**
 * Check a packed ML-DSA-87 secret key before signing with it.
 *
 * The check is the one every signing function applies: every coefficient of
 * s1 and s2 must lie in [-ETA, ETA]. Keys from [cryptoSignKeypair] always
 * pass; the 3-bit encodings 5, 6 and 7 never come from key generation and
 * make signing throw. rho, K, tr and t0 are not examined, as they have no
 * invalid encoding. See the package README under "Secret Key Validation".
 *
 * Never throws. Type and length problems come back as reasons, the scan
 * reads every coefficient regardless of content, and the unpacked
 * coefficients are zeroed before returning.
 *
 * @param {unknown} sk - Packed secret key candidate
 * @returns {{ok: true} | {ok: false, reason: 'invalid-sk-type'|'invalid-sk-length'|'invalid-sk-encoding'}}
 *
 * @example
 * const check = validateSecretKey(sk);
 * if (!check.ok) {
 *   throw new Error(`rejected secret key: ${check.reason}`);
 * }
 */
function validateSecretKey(sk) {
  if (!(sk instanceof Uint8Array)) {
    return { ok: false, reason: 'invalid-sk-type' };
  }
  if (sk.length !== CryptoSecretKeyBytes) {
    return { ok: false, reason: 'invalid-sk-length' };
  }
  const s1 = new PolyVecL();
  const s2 = new PolyVecK();
  try {
    for (let i = 0; i < L; ++i) {
      polyEtaUnpack(s1.vec[i], sk, SECRET_KEY_VECS_OFFSET + i * PolyETAPackedBytes);
    }
    for (let i = 0; i < K; ++i) {
      polyEtaUnpack(s2.vec[i], sk, SECRET_KEY_VECS_OFFSET + (L + i) * PolyETAPackedBytes);
    }
    if (!secretKeyVecsInRange(s1, s2)) {
      return { ok: false, reason: 'invalid-sk-encoding' };
    }
    return { ok: true };
  } finally {
    zeroizePolyVec(s1);
    zeroizePolyVec(s2);
  }
}

exports.BETA = BETA;
exports.CRHBytes = CRHBytes;
exports.CTILDEBytes = CTILDEBytes;
exports.CryptoBytes = CryptoBytes;
exports.CryptoPublicKeyBytes = CryptoPublicKeyBytes;
exports.CryptoSecretKeyBytes = CryptoSecretKeyBytes;
exports.D = D;
exports.ETA = ETA;
exports.GAMMA1 = GAMMA1;
exports.GAMMA2 = GAMMA2;
exports.K = K;
exports.KeccakState = KeccakState;
exports.L = L;
exports.N = N;
exports.OMEGA = OMEGA;
exports.Poly = Poly;
exports.PolyETAPackedBytes = PolyETAPackedBytes;
exports.PolyT0PackedBytes = PolyT0PackedBytes;
exports.PolyT1PackedBytes = PolyT1PackedBytes;
exports.PolyUniformETANBlocks = PolyUniformETANBlocks;
exports.PolyUniformGamma1NBlocks = PolyUniformGamma1NBlocks;
exports.PolyUniformNBlocks = PolyUniformNBlocks;
exports.PolyVecHPackedBytes = PolyVecHPackedBytes;
exports.PolyVecK = PolyVecK;
exports.PolyVecL = PolyVecL;
exports.PolyW1PackedBytes = PolyW1PackedBytes;
exports.PolyZPackedBytes = PolyZPackedBytes;
exports.Q = Q;
exports.QInv = QInv;
exports.RNDBytes = RNDBytes;
exports.SeedBytes = SeedBytes;
exports.Shake128Rate = Shake128Rate;
exports.Shake256Rate = Shake256Rate;
exports.Stream128BlockBytes = Stream128BlockBytes;
exports.Stream256BlockBytes = Stream256BlockBytes;
exports.TAU = TAU;
exports.TRBytes = TRBytes;
exports.cAddQ = cAddQ;
exports.cryptoSign = cryptoSign;
exports.cryptoSignDeterministic = cryptoSignDeterministic;
exports.cryptoSignKeypair = cryptoSignKeypair;
exports.cryptoSignOpen = cryptoSignOpen;
exports.cryptoSignOpenWithReason = cryptoSignOpenWithReason;
exports.cryptoSignSignature = cryptoSignSignature;
exports.cryptoSignSignatureDeterministic = cryptoSignSignatureDeterministic;
exports.cryptoSignVerify = cryptoSignVerify;
exports.decompose = decompose;
exports.invNTTToMont = invNTTToMont;
exports.isZero = isZero;
exports.makeHint = makeHint;
exports.mldsaShake128StreamInit = mldsaShake128StreamInit;
exports.mldsaShake256StreamInit = mldsaShake256StreamInit;
exports.montgomeryReduce = montgomeryReduce;
exports.ntt = ntt;
exports.packPk = packPk;
exports.packSig = packSig;
exports.packSk = packSk;
exports.polyAdd = polyAdd;
exports.polyCAddQ = polyCAddQ;
exports.polyChallenge = polyChallenge;
exports.polyChkNorm = polyChkNorm;
exports.polyDecompose = polyDecompose;
exports.polyEtaPack = polyEtaPack;
exports.polyEtaUnpack = polyEtaUnpack;
exports.polyInvNTTToMont = polyInvNTTToMont;
exports.polyMakeHint = polyMakeHint;
exports.polyNTT = polyNTT;
exports.polyPointWiseMontgomery = polyPointWiseMontgomery;
exports.polyPower2round = polyPower2round;
exports.polyReduce = polyReduce;
exports.polyShiftL = polyShiftL;
exports.polySub = polySub;
exports.polyT0Pack = polyT0Pack;
exports.polyT0Unpack = polyT0Unpack;
exports.polyT1Pack = polyT1Pack;
exports.polyT1Unpack = polyT1Unpack;
exports.polyUniform = polyUniform;
exports.polyUniformEta = polyUniformEta;
exports.polyUniformGamma1 = polyUniformGamma1;
exports.polyUseHint = polyUseHint;
exports.polyVecKAdd = polyVecKAdd;
exports.polyVecKCAddQ = polyVecKCAddQ;
exports.polyVecKChkNorm = polyVecKChkNorm;
exports.polyVecKDecompose = polyVecKDecompose;
exports.polyVecKInvNTTToMont = polyVecKInvNTTToMont;
exports.polyVecKMakeHint = polyVecKMakeHint;
exports.polyVecKNTT = polyVecKNTT;
exports.polyVecKPackW1 = polyVecKPackW1;
exports.polyVecKPointWisePolyMontgomery = polyVecKPointWisePolyMontgomery;
exports.polyVecKPower2round = polyVecKPower2round;
exports.polyVecKReduce = polyVecKReduce;
exports.polyVecKShiftL = polyVecKShiftL;
exports.polyVecKSub = polyVecKSub;
exports.polyVecKUniformEta = polyVecKUniformEta;
exports.polyVecKUseHint = polyVecKUseHint;
exports.polyVecLAdd = polyVecLAdd;
exports.polyVecLChkNorm = polyVecLChkNorm;
exports.polyVecLInvNTTToMont = polyVecLInvNTTToMont;
exports.polyVecLNTT = polyVecLNTT;
exports.polyVecLPointWiseAccMontgomery = polyVecLPointWiseAccMontgomery;
exports.polyVecLPointWisePolyMontgomery = polyVecLPointWisePolyMontgomery;
exports.polyVecLReduce = polyVecLReduce;
exports.polyVecLUniformEta = polyVecLUniformEta;
exports.polyVecLUniformGamma1 = polyVecLUniformGamma1;
exports.polyVecMatrixExpand = polyVecMatrixExpand;
exports.polyVecMatrixPointWiseMontgomery = polyVecMatrixPointWiseMontgomery;
exports.polyW1Pack = polyW1Pack;
exports.polyZPack = polyZPack;
exports.polyZUnpack = polyZUnpack;
exports.power2round = power2round;
exports.reduce32 = reduce32;
exports.rejEta = rejEta;
exports.rejUniform = rejUniform;
exports.shake128Absorb = shake128Absorb;
exports.shake128Finalize = shake128Finalize;
exports.shake128Init = shake128Init;
exports.shake128SqueezeBlocks = shake128SqueezeBlocks;
exports.shake256Absorb = shake256Absorb;
exports.shake256Finalize = shake256Finalize;
exports.shake256Init = shake256Init;
exports.shake256SqueezeBlocks = shake256SqueezeBlocks;
exports.unpackPk = unpackPk;
exports.unpackSig = unpackSig;
exports.unpackSk = unpackSk;
exports.useHint = useHint;
exports.validatePublicKey = validatePublicKey;
exports.validateSecretKey = validateSecretKey;
exports.zeroize = zeroize;
exports.zeroizePolyVec = zeroizePolyVec;
exports.zetas = zetas;
