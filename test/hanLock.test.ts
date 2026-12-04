import { createDecipheriv, pbkdf2Sync } from 'node:crypto';
import {
  BASE11172,
  HANLOCK_V2_DEFAULT_KDF_UNITS,
  HANLOCK_V2_HEADER_BYTES,
  HANLOCK_V2_IV_BYTES,
  HANLOCK_V2_KDF_UNIT_STEP,
  HANLOCK_V2_MAGIC,
  HANLOCK_V2_MAX_KDF_UNITS,
  HANLOCK_V2_MIN_KDF_UNITS,
  HANLOCK_V2_OVERHEAD_BYTES,
  HANLOCK_V2_SALT_BYTES,
  HANLOCK_V2_SUITE_PBKDF2_AES256GCM,
  HANLOCK_V2_TAG_BYTES,
  HANLOCK_V2_VERSION,
  HANGUL_END,
  HANGUL_START,
  decodeBase11172,
  decodeLegacyV1,
  decodeWithPassword,
  decrypt,
  decryptBytes,
  encodeBase11172,
  encodeWithPassword,
  encrypt,
  encryptBytes,
  estimatePasswordEntropy,
} from '../src/hanLock';

const PURE_HANGUL_RE = /^[가-힣]+$/;

describe('Base11172 lossless Hangul armor', () => {
  test('round-trips empty bytes, single zero, leading zeros, all byte values, and binary payloads', () => {
    const vectors: Uint8Array[] = [
      new Uint8Array([]),
      new Uint8Array([0x00]),
      new Uint8Array([0x00, 0x00, 0x00]),
      new Uint8Array([0x00, 0x01, 0x00, 0xff]),
      new Uint8Array([0xff, 0xff, 0xff, 0xff]),
      Uint8Array.from({ length: 256 }, (_, i) => i),
      new TextEncoder().encode('Hello Hangul 한글 🔐'),
    ];

    for (const input of vectors) {
      const encoded = encodeBase11172(input);
      expect(encoded.length).toBeGreaterThan(0);
      expect(PURE_HANGUL_RE.test(encoded)).toBe(true);
      expect(encoded.charCodeAt(0)).not.toBe(HANGUL_START);
      const decoded = decodeBase11172(encoded);
      expect(Buffer.from(decoded).equals(Buffer.from(input))).toBe(true);
    }
  });

  test('strictly rejects empty input, non-Hangul chars, non-canonical leading zero, and bad sentinel', () => {
    expect(() => decodeBase11172('')).toThrow(/non-empty/i);
    expect(() => decodeBase11172('abc')).toThrow(/Invalid Base11172/i);
    expect(() => decodeBase11172('각!')).toThrow(/Invalid Base11172/i);
    expect(() => decodeBase11172('각🔐')).toThrow(/Invalid Base11172/i);
    expect(() => decodeBase11172('가')).toThrow(/leading zero/i);
    expect(() => decodeBase11172('가가각')).toThrow(/leading zero/i);
    // Single syllable '갂' = value 2 -> hex "02" (invalid sentinel != 0x01)
    expect(() => decodeBase11172(String.fromCharCode(HANGUL_START + 2))).toThrow(/sentinel/i);
  });
});

describe('HanLock v2 authenticated quantum-resistant encryption', () => {
  test('encrypts and decrypts Hangul, ASCII, emoji, empty strings, and binary leading-zero payloads with pure Hangul output', async () => {
    const cases: Array<{ label: string; plaintext: string; password: string }> = [
      {
        label: 'Korean passphrase + English text',
        plaintext: "There's no meme, I love you",
        password: '우리에게 필요한 것은 단 하나, 자유.',
      },
      {
        label: 'ASCII-only password (ignored by v1, full PBKDF2-SHA256 in v2)',
        plaintext: 'Pay Alice: $100',
        password: 'ascii-only-password-2026!',
      },
      {
        label: 'Emoji + Korean + symbols plaintext & password',
        plaintext: '한글 + Emoji 🚀✨ & JSON {"ok":true}',
        password: '🔐한글Password2026!',
      },
      {
        label: 'Empty plaintext string (crashed v1)',
        plaintext: '',
        password: '가나다라마바사아자차',
      },
    ];

    for (const tc of cases) {
      const ct = await encrypt(tc.plaintext, tc.password);
      expect(PURE_HANGUL_RE.test(ct)).toBe(true);
      const plain = await decrypt(ct, tc.password);
      expect(plain).toBe(tc.plaintext);
    }

    // Binary leading-zero round-trip
    const bin = new Uint8Array([0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00]);
    const ctBin = await encryptBytes(bin, 'binary-secret-key-한글');
    expect(PURE_HANGUL_RE.test(ctBin)).toBe(true);
    const outBin = await decryptBytes(ctBin, 'binary-secret-key-한글');
    expect(Buffer.from(outBin).equals(Buffer.from(bin))).toBe(true);
  });

  test('is non-deterministic (unique random salt + IV per call) and binds exact 48B overhead', async () => {
    const pw = '우리에게 필요한 것은 단 하나, 자유.';
    const c1 = await encrypt('same message', pw);
    const c2 = await encrypt('same message', pw);
    expect(c1).not.toBe(c2);
    expect(PURE_HANGUL_RE.test(c1)).toBe(true);
    expect(PURE_HANGUL_RE.test(c2)).toBe(true);

    const b1 = decodeBase11172(c1);
    const b2 = decodeBase11172(c2);
    const msgLen = new TextEncoder().encode('same message').length;
    expect(b1.length).toBe(HANLOCK_V2_OVERHEAD_BYTES + msgLen);
    expect(b2.length).toBe(HANLOCK_V2_OVERHEAD_BYTES + msgLen);
    // Distinct 16B salt and 12B IV
    expect(Buffer.from(b1.subarray(4, 20)).equals(Buffer.from(b2.subarray(4, 20)))).toBe(false);
    expect(Buffer.from(b1.subarray(20, 32)).equals(Buffer.from(b2.subarray(20, 32)))).toBe(false);
  });

  test(
    'rejects every single-syllable tamper ($100 -> $109 impossible), header tamper, and wrong/empty password',
    async () => {
      const pw = 'strong-hangul-암호-2026';
      const ct = await encrypt('Pay Alice: $100', pw);

      // Every single-character syllable perturbation across the entire Hangul string MUST fail
      await Promise.all(
        Array.from({ length: ct.length }, (_, i) => {
          const code = ct.charCodeAt(i);
          const flipped = code < HANGUL_END ? code + 1 : HANGUL_START + 1;
          const tampered = ct.slice(0, i) + String.fromCharCode(flipped) + ct.slice(i + 1);
          return expect(decrypt(tampered, pw)).rejects.toThrow();
        }),
      );

      // Wrong password & empty password rejected
      await expect(decrypt(ct, 'wrong-password')).rejects.toThrow(/decryption failed/i);
      await expect(decrypt(ct, '')).rejects.toThrow(/non-empty/i);
      await expect(encrypt('secret', '')).rejects.toThrow(/non-empty/i);

      // Tampered header / salt / iv / tag bytes fail AAD / validation checks
      const raw = decodeBase11172(ct);
      const badMagic = new Uint8Array(raw);
      badMagic[0] = 0x00;
      await expect(decrypt(encodeBase11172(badMagic), pw)).rejects.toThrow(/magic/i);

      const badVer = new Uint8Array(raw);
      badVer[1] = 0x01;
      await expect(decrypt(encodeBase11172(badVer), pw)).rejects.toThrow(/version/i);

      const badSuite = new Uint8Array(raw);
      badSuite[2] = 0x02;
      await expect(decrypt(encodeBase11172(badSuite), pw)).rejects.toThrow(/suite/i);

      const truncated = raw.subarray(0, HANLOCK_V2_OVERHEAD_BYTES - 1);
      await expect(decrypt(encodeBase11172(truncated), pw)).rejects.toThrow(/at least/i);
    },
    30_000,
  );

  test('enforces kdfUnits min (6 = 600k) and max (100 = 10M) bounds on both encrypt and decrypt', async () => {
    const pw = 'kdf-bounds-test-한글';
    await expect(encrypt('hi', pw, { kdfUnits: HANLOCK_V2_MIN_KDF_UNITS - 1 })).rejects.toThrow(
      /kdfUnits/i,
    );
    await expect(encrypt('hi', pw, { kdfUnits: HANLOCK_V2_MAX_KDF_UNITS + 1 })).rejects.toThrow(
      /kdfUnits/i,
    );
    await expect(encrypt('hi', pw, { iterations: 100_000 })).rejects.toThrow(/kdfUnits/i);
    await expect(encrypt('hi', pw, { iterations: 650_000 })).rejects.toThrow(/multiple/i);
    await expect(encrypt('hi', pw, { kdfUnits: 6, iterations: 700_000 })).rejects.toThrow(
      /Conflicting/i,
    );

    const validCt = await encrypt('bound check', pw, { kdfUnits: 6 });
    const raw = decodeBase11172(validCt);

    // Weak kdfUnits=1 (100k) rejected before PBKDF2 runs
    const weak = new Uint8Array(raw);
    weak[3] = 1;
    await expect(decrypt(encodeBase11172(weak), pw)).rejects.toThrow(/out-of-range/i);

    // DoS kdfUnits=255 (25.5M) rejected immediately before PBKDF2 runs
    const dos = new Uint8Array(raw);
    dos[3] = 255;
    await expect(decrypt(encodeBase11172(dos), pw)).rejects.toThrow(/out-of-range/i);
  });

  test('cross-verifies wire format independently with Node native node:crypto PBKDF2 + AES-256-GCM', async () => {
    const pw = 'cross-verify-한글-password-2026';
    const message = 'Independent node:crypto cross-verification payload!';
    const ctHangul = await encrypt(message, pw);

    const env = decodeBase11172(ctHangul);
    expect(env[0]).toBe(HANLOCK_V2_MAGIC);
    expect(env[1]).toBe(HANLOCK_V2_VERSION);
    expect(env[2]).toBe(HANLOCK_V2_SUITE_PBKDF2_AES256GCM);
    expect(env[3]).toBe(HANLOCK_V2_DEFAULT_KDF_UNITS);

    const prefixLen = HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES + HANLOCK_V2_IV_BYTES;
    const aad = Buffer.from(env.subarray(0, prefixLen));
    const salt = Buffer.from(
      env.subarray(HANLOCK_V2_HEADER_BYTES, HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES),
    );
    const iv = Buffer.from(
      env.subarray(HANLOCK_V2_HEADER_BYTES + HANLOCK_V2_SALT_BYTES, prefixLen),
    );
    const ctAndTag = env.subarray(prefixLen);
    const ciphertext = Buffer.from(ctAndTag.subarray(0, ctAndTag.length - HANLOCK_V2_TAG_BYTES));
    const tag = Buffer.from(ctAndTag.subarray(ctAndTag.length - HANLOCK_V2_TAG_BYTES));

    const key = pbkdf2Sync(
      Buffer.from(pw, 'utf8'),
      salt,
      env[3] * HANLOCK_V2_KDF_UNIT_STEP,
      32,
      'sha256',
    );
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    expect(plain).toBe(message);
  });

  test('estimatePasswordEntropy reports honest classical and post-Grover bits', () => {
    const empty = estimatePasswordEntropy('');
    expect(empty).toEqual({
      length: 0,
      hangulCount: 0,
      nonHangulCount: 0,
      charsetSize: 0,
      classicalBits: 0,
      postGroverBits: 0,
      effectivePostGroverBits: 0,
    });

    const tenHangul = estimatePasswordEntropy('가나다라마바사아자차');
    expect(tenHangul.length).toBe(10);
    expect(tenHangul.hangulCount).toBe(10);
    expect(tenHangul.nonHangulCount).toBe(0);
    expect(tenHangul.charsetSize).toBe(BASE11172);
    expect(tenHangul.classicalBits).toBeCloseTo(134.48, 1);
    expect(tenHangul.postGroverBits).toBeCloseTo(67.24, 1);
    expect(tenHangul.effectivePostGroverBits).toBeCloseTo(67.24, 1);

    const twentyHangul = estimatePasswordEntropy('가나다라마바사아자차카타파하거너더러머버');
    expect(twentyHangul.length).toBe(20);
    expect(twentyHangul.hangulCount).toBe(20);
    expect(twentyHangul.classicalBits).toBeCloseTo(268.95, 1);
    expect(twentyHangul.postGroverBits).toBeCloseTo(134.48, 1);
    // Capped at AES-256-GCM's 128-bit post-Grover bound
    expect(twentyHangul.effectivePostGroverBits).toBe(128);
  });
});

describe('Legacy v1 backwards compatibility (zero silent downgrade)', () => {
  test('decodes Zo public v1 challenge via explicit decodeLegacyV1 and rejects v1 in v2 decrypt()', async () => {
    const zoChallenge = '얿쏞좟붥숶쫚맓쓔퓨뗰폳때꾷흭겒꼇';
    const zoPassword = '우리에게 필요한 것은 단 하나, 자유.';

    expect(decodeLegacyV1(zoChallenge, zoPassword)).toBe("There's no meme, I love you");
    expect(decodeWithPassword(zoChallenge, zoPassword)).toBe("There's no meme, I love you");

    // Existing v1 README example still round-trips via deprecated exports
    const readmePw =
      '안녕하세요 저는 IQ6900의 창시자, 조 입니다. 지금 온체인데이터를 위한 암호화 인코딩을 만들고 있습니다. 블록체인에는 모든 데이터가 공개되므로 암호화 인코딩은 필수입니다. 양자컴퓨터도 이것을 풀수 없을거예요.';
    const readmeMsg = 'This is a test message for hanLock!';
    const v1Enc = encodeWithPassword(readmeMsg, readmePw);
    expect(decodeLegacyV1(v1Enc, readmePw)).toBe(readmeMsg);

    // v2 decrypt() MUST NEVER silently fall back to v1
    await expect(decrypt(zoChallenge, zoPassword)).rejects.toThrow();
    await expect(decrypt(v1Enc, readmePw)).rejects.toThrow();
  });
});
