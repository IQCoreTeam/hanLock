// hanLock.ts — HanLock v2: Authenticated Quantum-Resistant Encryption with Lossless Hangul Base11172 Armor
//
// Layer 1 (Cryptography — WebCrypto, zero runtime dependencies):
//   PBKDF2-HMAC-SHA256 (default 600,000 iterations; bounded 600k..10M) -> 256-bit key
//   AES-256-GCM (12-byte CSPRNG IV, 16-byte auth tag, AAD = header || salt || iv)
//
// Layer 2 (Lossless Hangul Base11172 Armor):
//   0x01 sentinel byte + big-endian radix-11172 conversion over U+AC00..U+D7A3 ('가'..'힣')
//   Produces 100% pure Korean Hangul output (`^[가-힣]+$`) with exact byte-for-byte bijectivity.

export const HANGUL_START = 0xac00;
export const HANGUL_END = 0xd7a3;
export const BASE11172 = 11172;

export const HANLOCK_V2_MAGIC = 0x48; // 'H'
export const HANLOCK_V2_VERSION = 0x02;
export const HANLOCK_V2_SUITE_PBKDF2_AES256GCM = 0x01;
export const HANLOCK_V2_KDF_UNIT_STEP = 100_000;
export const HANLOCK_V2_DEFAULT_KDF_UNITS = 6; // 600,000 PBKDF2-SHA256 iterations
export const HANLOCK_V2_MIN_KDF_UNITS = 6; // 600,000 minimum floor
export const HANLOCK_V2_MAX_KDF_UNITS = 100; // 10,000,000 CPU DoS cap
export const HANLOCK_V2_HEADER_BYTES = 4;
export const HANLOCK_V2_SALT_BYTES = 16;
export const HANLOCK_V2_IV_BYTES = 12;
export const HANLOCK_V2_TAG_BYTES = 16;
export const HANLOCK_V2_OVERHEAD_BYTES =
  HANLOCK_V2_HEADER_BYTES +
  HANLOCK_V2_SALT_BYTES +
  HANLOCK_V2_IV_BYTES +
  HANLOCK_V2_TAG_BYTES; // 48 bytes

export interface EncryptOptions {
  /** KDF work factor in units of 100,000 PBKDF2-SHA256 iterations (6..100, default 6 = 600,000). */
  kdfUnits?: number;
  /** Exact PBKDF2-SHA256 iterations (must be a multiple of 100,000 in [600_000, 10_000_000]). */
  iterations?: number;
}

export interface PasswordEntropyEstimate {
  /** Total Unicode code points in password. */
  length: number;
  /** Count of Hangul syllable characters (U+AC00..U+D7A3). */
  hangulCount: number;
  /** Count of non-Hangul characters. */
  nonHangulCount: number;
  /** Estimated character pool size based on observed character classes. */
  charsetSize: number;
  /** Estimated classical entropy in bits (assuming uniform random selection). */
  classicalBits: number;
  /** Estimated post-Grover password search bits (`classicalBits / 2`). */
  postGroverBits: number;
  /** Effective post-quantum security bound capped by AES-256-GCM's 128-bit post-Grover limit. */
  effectivePostGroverBits: number;
}

// ─── Minimal runtime-agnostic WebCrypto / TextCodec structural types (ES2020 lib, zero DOM dependency) ──

interface CryptoKeyLike {
  readonly type: string;
}

interface SubtleCryptoLike {
  importKey(
    format: 'raw',
    keyData: Uint8Array,
    algorithm: string | { name: string },
    extractable: boolean,
    keyUsages: readonly string[],
  ): Promise<CryptoKeyLike>;
  deriveBits(
    algorithm: { name: 'PBKDF2'; hash: 'SHA-256'; salt: Uint8Array; iterations: number },
    baseKey: CryptoKeyLike,
    length: number,
  ): Promise<ArrayBuffer>;
  encrypt(
    algorithm: { name: 'AES-GCM'; iv: Uint8Array; additionalData: Uint8Array; tagLength: number },
    key: CryptoKeyLike,
    data: Uint8Array,
  ): Promise<ArrayBuffer>;
  decrypt(
    algorithm: { name: 'AES-GCM'; iv: Uint8Array; additionalData: Uint8Array; tagLength: number },
    key: CryptoKeyLike,
    data: Uint8Array,
  ): Promise<ArrayBuffer>;
}

interface WebCryptoLike {
  readonly subtle: SubtleCryptoLike;
  getRandomValues<T extends ArrayBufferView>(array: T): T;
}

interface TextEncoderLike {
  encode(input?: string): Uint8Array;
}

interface TextDecoderLike {
  decode(input?: Uint8Array): string;
}

const g = globalThis as unknown as {
  crypto?: WebCryptoLike;
  TextEncoder: new () => TextEncoderLike;
  TextDecoder: new (label?: string, options?: { fatal?: boolean }) => TextDecoderLike;
};

const utf8Encoder = new g.TextEncoder();
const utf8DecoderStrict = new g.TextDecoder('utf-8', { fatal: true });
const utf8DecoderPermissive = new g.TextDecoder('utf-8');

const HEX_LUT: readonly string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, '0'),
);

const BASE11172_BIGINT = BigInt(BASE11172);
const BASE_HANGUL_TABLE: string[] = Array.from({ length: BASE11172 }, (_, i) =>
  String.fromCharCode(HANGUL_START + i),
);

function getWebCrypto(): WebCryptoLike {
  const c = g.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
    throw new Error('Web Crypto API (globalThis.crypto.subtle) is required for HanLock v2');
  }
  return c;
}

function isHangulSyllableCode(code: number): boolean {
  return code >= HANGUL_START && code <= HANGUL_END;
}

function isHangulSyllable(ch: string): boolean {
  if (ch.length !== 1) return false;
  return isHangulSyllableCode(ch.charCodeAt(0));
}

function resolveKdfUnits(opts?: EncryptOptions): number {
  let units = HANLOCK_V2_DEFAULT_KDF_UNITS;
  if (opts?.kdfUnits !== undefined && opts?.iterations !== undefined) {
    if (opts.kdfUnits * HANLOCK_V2_KDF_UNIT_STEP !== opts.iterations) {
      throw new Error('Conflicting kdfUnits and iterations options');
    }
    units = opts.kdfUnits;
  } else if (opts?.kdfUnits !== undefined) {
    units = opts.kdfUnits;
  } else if (opts?.iterations !== undefined) {
    if (
      !Number.isInteger(opts.iterations) ||
      opts.iterations % HANLOCK_V2_KDF_UNIT_STEP !== 0
    ) {
      throw new Error(
        `PBKDF2 iterations must be an integer multiple of ${HANLOCK_V2_KDF_UNIT_STEP}`,
      );
    }
    units = opts.iterations / HANLOCK_V2_KDF_UNIT_STEP;
  }

  if (
    !Number.isInteger(units) ||
    units < HANLOCK_V2_MIN_KDF_UNITS ||
    units > HANLOCK_V2_MAX_KDF_UNITS
  ) {
    throw new Error(
      `kdfUnits must be an integer in [${HANLOCK_V2_MIN_KDF_UNITS}, ${HANLOCK_V2_MAX_KDF_UNITS}] (${HANLOCK_V2_MIN_KDF_UNITS * HANLOCK_V2_KDF_UNIT_STEP}..${HANLOCK_V2_MAX_KDF_UNITS * HANLOCK_V2_KDF_UNIT_STEP} iterations)`,
    );
  }
  return units;
}

async function deriveAes256GcmKey(
  password: string,
  salt: Uint8Array,
  iterations: number,
  usage: 'encrypt' | 'decrypt',
): Promise<CryptoKeyLike> {
  const { subtle } = getWebCrypto();
  const pwBytes = utf8Encoder.encode(password);
  const baseKey = await subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
  const keyBits = await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    baseKey,
    256,
  );
  return subtle.importKey('raw', new Uint8Array(keyBits), 'AES-GCM', false, [usage]);
}

// ─── Layer 2: Lossless Bijective Base11172 Hangul Armor ──────────────────────────────────────

/**
 * Losslessly encode any arbitrary byte array (including empty arrays and leading `0x00` bytes)
 * into pure Korean Hangul syllables (`U+AC00..U+D7A3`, `^[가-힣]+$`).
 *
 * Prepends a `0x01` sentinel byte before radix-11172 conversion so every `Uint8Array` maps
 * bijectively and canonically to a unique non-empty Hangul string.
 */
export function encodeBase11172(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('encodeBase11172 expects a Uint8Array');
  }
  let hex = '01';
  for (let i = 0; i < bytes.length; i++) {
    hex += HEX_LUT[bytes[i]];
  }
  let num = BigInt('0x' + hex);
  const chars: string[] = [];
  while (num > 0n) {
    const digit = Number(num % BASE11172_BIGINT);
    chars.push(String.fromCharCode(HANGUL_START + digit));
    num /= BASE11172_BIGINT;
  }
  return chars.reverse().join('');
}

/**
 * Strictly decode a canonical Base11172 Hangul string back into its exact original `Uint8Array`.
 * Rejects empty input, any character outside `U+AC00..U+D7A3`, non-canonical leading zero syllables,
 * or payloads missing the `0x01` sentinel byte.
 */
export function decodeBase11172(hangul: string): Uint8Array {
  if (typeof hangul !== 'string' || hangul.length === 0) {
    throw new Error('Base11172 input must be a non-empty Hangul string');
  }
  if (hangul.charCodeAt(0) === HANGUL_START) {
    throw new Error('Non-canonical Base11172 input: leading zero syllable is not allowed');
  }
  let num = 0n;
  for (let i = 0; i < hangul.length; i++) {
    const code = hangul.charCodeAt(i);
    if (!isHangulSyllableCode(code)) {
      throw new Error(
        `Invalid Base11172 character at index ${i}: U+${code.toString(16).toUpperCase().padStart(4, '0')}`,
      );
    }
    num = num * BASE11172_BIGINT + BigInt(code - HANGUL_START);
  }
  if (num === 0n) {
    throw new Error('Invalid Base11172 payload: missing sentinel byte');
  }
  let hex = num.toString(16);
  if (hex.length % 2 !== 0) {
    hex = '0' + hex;
  }
  if (hex.charCodeAt(0) !== 0x30 || hex.charCodeAt(1) !== 0x31) {
    throw new Error('Invalid Base11172 payload: invalid sentinel byte');
  }
  const outLen = (hex.length - 2) / 2;
  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    out[i] = parseInt(hex.slice(2 + i * 2, 4 + i * 2), 16);
  }
  return out;
}

// ─── Layer 1 + Layer 2: HanLock v2 Authenticated Quantum-Resistant Encryption ────────────────

/**
 * Encrypt arbitrary bytes with HanLock v2 (`PBKDF2-HMAC-SHA256 >= 600k` + `AES-256-GCM`)
 * and armor the authenticated binary envelope as pure Korean Hangul (`^[가-힣]+$`).
 */
export async function encryptBytes(
  plaintext: Uint8Array,
  password: string,
  opts?: EncryptOptions,
): Promise<string> {
  if (!(plaintext instanceof Uint8Array)) {
    throw new Error('plaintext must be a Uint8Array');
  }
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Password must be a non-empty string');
  }
  const kdfUnits = resolveKdfUnits(opts);
  const iterations = kdfUnits * HANLOCK_V2_KDF_UNIT_STEP;
  const webCrypto = getWebCrypto();

  const prefixLen = HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES + HANLOCK_V2_IV_BYTES;
  const prefix = new Uint8Array(prefixLen);
  prefix[0] = HANLOCK_V2_MAGIC;
  prefix[1] = HANLOCK_V2_VERSION;
  prefix[2] = HANLOCK_V2_SUITE_PBKDF2_AES256GCM;
  prefix[3] = kdfUnits;

  const salt = prefix.subarray(
    HANLOCK_V2_HEADER_BYTES,
    HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES,
  );
  const iv = prefix.subarray(HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES, prefixLen);
  webCrypto.getRandomValues(salt);
  webCrypto.getRandomValues(iv);

  const key = await deriveAes256GcmKey(password, salt, iterations, 'encrypt');
  const ctBuf = await webCrypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: prefix, tagLength: HANLOCK_V2_TAG_BYTES * 8 },
    key,
    plaintext,
  );
  const ct = new Uint8Array(ctBuf);

  const envelope = new Uint8Array(prefixLen + ct.length);
  envelope.set(prefix, 0);
  envelope.set(ct, prefixLen);
  return encodeBase11172(envelope);
}

/**
 * Decrypt and authenticate a HanLock v2 Hangul ciphertext into raw bytes.
 * Strictly accepts ONLY authenticated v2 envelopes — never silently falls back to v1.
 */
export async function decryptBytes(hangul: string, password: string): Promise<Uint8Array> {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Password must be a non-empty string');
  }
  const envelope = decodeBase11172(hangul);
  if (envelope.length < HANLOCK_V2_OVERHEAD_BYTES) {
    throw new Error(
      `Invalid HanLock v2 payload: expected at least ${HANLOCK_V2_OVERHEAD_BYTES} bytes, got ${envelope.length}`,
    );
  }
  const magic = envelope[0];
  const version = envelope[1];
  const suite = envelope[2];
  const kdfUnits = envelope[3];

  if (magic !== HANLOCK_V2_MAGIC) {
    throw new Error(`Invalid HanLock v2 magic byte: 0x${HEX_LUT[magic]}`);
  }
  if (version !== HANLOCK_V2_VERSION) {
    throw new Error(`Unsupported HanLock version: ${version} (expected ${HANLOCK_V2_VERSION})`);
  }
  if (suite !== HANLOCK_V2_SUITE_PBKDF2_AES256GCM) {
    throw new Error(`Unsupported HanLock cipher suite: 0x${HEX_LUT[suite]}`);
  }
  if (kdfUnits < HANLOCK_V2_MIN_KDF_UNITS || kdfUnits > HANLOCK_V2_MAX_KDF_UNITS) {
    throw new Error(
      `Rejected HanLock v2 payload with out-of-range kdfUnits: ${kdfUnits} (allowed ${HANLOCK_V2_MIN_KDF_UNITS}..${HANLOCK_V2_MAX_KDF_UNITS})`,
    );
  }

  const prefixLen = HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES + HANLOCK_V2_IV_BYTES;
  const aad = envelope.subarray(0, prefixLen);
  const salt = envelope.subarray(
    HANLOCK_V2_HEADER_BYTES,
    HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES,
  );
  const iv = envelope.subarray(HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES, prefixLen);
  const ciphertextWithTag = envelope.subarray(prefixLen);

  const iterations = kdfUnits * HANLOCK_V2_KDF_UNIT_STEP;
  const key = await deriveAes256GcmKey(password, salt, iterations, 'decrypt');
  try {
    const plainBuf = await getWebCrypto().subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: HANLOCK_V2_TAG_BYTES * 8 },
      key,
      ciphertextWithTag,
    );
    return new Uint8Array(plainBuf);
  } catch {
    throw new Error('HanLock v2 decryption failed: wrong password or tampered ciphertext');
  }
}

/**
 * Encrypt a UTF-8 string with HanLock v2 (`PBKDF2-HMAC-SHA256 >= 600k` + `AES-256-GCM`)
 * and return pure Korean Hangul ciphertext (`^[가-힣]+$`).
 */
export async function encrypt(
  plaintext: string,
  password: string,
  opts?: EncryptOptions,
): Promise<string> {
  if (typeof plaintext !== 'string') {
    throw new Error('plaintext must be a string');
  }
  return encryptBytes(utf8Encoder.encode(plaintext), password, opts);
}

/**
 * Decrypt and authenticate a HanLock v2 Hangul ciphertext into its original UTF-8 string.
 * Strictly accepts ONLY authenticated v2 envelopes — never silently falls back to v1.
 */
export async function decrypt(hangul: string, password: string): Promise<string> {
  const plainBytes = await decryptBytes(hangul, password);
  return utf8DecoderStrict.decode(plainBytes);
}

/**
 * Estimate upper-bound password entropy (assuming independent random character selection)
 * honestly reporting classical bits, post-Grover password bits (`classicalBits / 2`), and
 * the effective post-quantum security bound capped by AES-256-GCM (128 post-Grover bits).
 */
export function estimatePasswordEntropy(password: string): PasswordEntropyEstimate {
  if (typeof password !== 'string' || password.length === 0) {
    return {
      length: 0,
      hangulCount: 0,
      nonHangulCount: 0,
      charsetSize: 0,
      classicalBits: 0,
      postGroverBits: 0,
      effectivePostGroverBits: 0,
    };
  }
  const chars = Array.from(password);
  let hangulCount = 0;
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasAsciiSymbol = false;
  let hasOtherUnicode = false;

  for (const ch of chars) {
    const cp = ch.codePointAt(0)!;
    if (cp >= HANGUL_START && cp <= HANGUL_END) {
      hangulCount += 1;
    } else if (cp >= 0x61 && cp <= 0x7a) {
      hasLower = true;
    } else if (cp >= 0x41 && cp <= 0x5a) {
      hasUpper = true;
    } else if (cp >= 0x30 && cp <= 0x39) {
      hasDigit = true;
    } else if (cp >= 0x20 && cp <= 0x7e) {
      hasAsciiSymbol = true;
    } else {
      hasOtherUnicode = true;
    }
  }

  let charsetSize = 0;
  if (hangulCount > 0) charsetSize += BASE11172;
  if (hasLower) charsetSize += 26;
  if (hasUpper) charsetSize += 26;
  if (hasDigit) charsetSize += 10;
  if (hasAsciiSymbol) charsetSize += 33;
  if (hasOtherUnicode) charsetSize += 100;

  const length = chars.length;
  const nonHangulCount = length - hangulCount;
  const rawClassical = charsetSize > 1 ? length * Math.log2(charsetSize) : 0;
  const classicalBits = Math.round(rawClassical * 100) / 100;
  const postGroverBits = Math.round((rawClassical / 2) * 100) / 100;
  const effectivePostGroverBits = Math.round(Math.min(rawClassical / 2, 128) * 100) / 100;

  return {
    length,
    hangulCount,
    nonHangulCount,
    charsetSize,
    classicalBits,
    postGroverBits,
    effectivePostGroverBits,
  };
}

// ─── Legacy v1 Exports (Deprecated — Unauthenticated Obfuscation Only, Kept for Migration) ──

/**
 * @deprecated Legacy HanLock v1 table permutation is unauthenticated obfuscation, NOT encryption.
 * Use async `encrypt()` / `decrypt()` (HanLock v2: PBKDF2-SHA256 + AES-256-GCM + Base11172) for secrets.
 */
export function makePushbackBase(password: string): string[] {
  const table = [...BASE_HANGUL_TABLE];
  for (const char of password) {
    if (!isHangulSyllable(char)) continue;
    const index = table.indexOf(char);
    if (index !== -1) {
      table.splice(index, 1);
      table.push(char);
    }
  }
  return table;
}

/**
 * @deprecated Legacy HanLock v1 custom-base encoder (does not preserve leading `0x00` bytes).
 * Use `encodeBase11172()` for lossless Hangul armoring or `encrypt()` for authenticated encryption.
 */
export function encodeBaseCustom(num: bigint, baseTable: string[]): string {
  const base = BigInt(baseTable.length);
  if (num === 0n) return baseTable[0];

  const result: string[] = [];
  while (num > 0n) {
    const digit = num % base;
    result.push(baseTable[Number(digit)]);
    num = num / base;
  }
  return result.reverse().join('');
}

/**
 * @deprecated Legacy HanLock v1 custom-base decoder. Use `decodeBase11172()` or `decrypt()` instead.
 */
export function decodeBaseCustom(encoded: string, baseTable: string[]): bigint {
  const base = BigInt(baseTable.length);
  const baseMap = new Map<string, bigint>(baseTable.map((char, idx) => [char, BigInt(idx)]));
  let num = 0n;
  for (const ch of encoded) {
    const digit = baseMap.get(ch);
    if (digit === undefined) throw new Error(`Invalid character: ${ch}`);
    num = num * base + digit;
  }
  return num;
}

/**
 * @deprecated Legacy HanLock v1 encoder is unauthenticated obfuscation (not cryptographically secure;
 * breaks on empty input, ignores non-Hangul passwords, and is recoverable without the password).
 * Migrate to async `encrypt()` / `encryptBytes()`.
 */
export function encodeWithPassword(data: string | Uint8Array, password: string): string {
  const bytes = typeof data === 'string' ? utf8Encoder.encode(data) : data;
  const num = BigInt('0x' + [...bytes].map((b) => HEX_LUT[b]).join(''));
  const baseTable = makePushbackBase(password);
  return encodeBaseCustom(num, baseTable);
}

/**
 * @deprecated Legacy HanLock v1 decoder for unauthenticated v1 strings.
 * Use `decodeLegacyV1()` explicitly when migrating legacy v1 strings, and `decrypt()` for v2.
 */
export function decodeWithPassword(hangulStr: string, password: string): string {
  const baseTable = makePushbackBase(password);
  const num = decodeBaseCustom(hangulStr, baseTable);
  let hex = num.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  const byteArray = new Uint8Array(hex.match(/.{1,2}/g)!.map((byte) => parseInt(byte, 16)));
  return utf8DecoderPermissive.decode(byteArray);
}

/**
 * Explicit legacy v1 migration helper for decoding historical HanLock v1 strings.
 * Warning: HanLock v1 provides NO confidentiality or tamper resistance; re-encrypt with `encrypt()`.
 */
export function decodeLegacyV1(hangulStr: string, password: string): string {
  return decodeWithPassword(hangulStr, password);
}
