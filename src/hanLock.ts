// hanLock.ts

const BASE_HANGUL_TABLE: string[] = Array.from({ length: 11172 }, (_, i) => String.fromCharCode(0xac00 + i));

function isHangulSyllable(ch: string): boolean {
    const code = ch.charCodeAt(0);
    return code >= 0xac00 && code <= 0xd7a3;
}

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

export function encodeBaseCustom(num: bigint, baseTable: string[]): string {
    const base = BigInt(baseTable.length);
    if (num === 0n) return baseTable[0];

    const result: string[] = [];
    while (num > 0) {
        const digit = num % base;
        result.push(baseTable[Number(digit)]);
        num = num / base;
    }
    return result.reverse().join('');
}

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

export function encodeWithPassword(data: string | Uint8Array, password: string): string {
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    const num = BigInt('0x' + [...bytes].map(b => b.toString(16).padStart(2, '0')).join(''));
    const baseTable = makePushbackBase(password);
    return encodeBaseCustom(num, baseTable);
}

export function decodeWithPassword(hangulStr: string, password: string): string {
    const baseTable = makePushbackBase(password);
    const num = decodeBaseCustom(hangulStr, baseTable);
    let hex = num.toString(16);
    if (hex.length % 2 !== 0) hex = '0' + hex;
    const byteArray = new Uint8Array(hex.match(/.{1,2}/g)!.map(byte => parseInt(byte, 16)));
    return new TextDecoder().decode(byteArray);
}
// ---------------------------------------------------------------------------
// Password encryption with Hangul output.
//
// Layout (every character is a Hangul syllable):
//   [version: 1] [salt: 9] [ciphertext: 3 per 5 padded bytes] [tag: 18]
//
// The password and a fresh salt go through PBKDF2 into a master key. The
// plaintext is packed into base-11172 digits, and each digit is shifted by its
// own keystream digit (AES-256-CTR, rejection-sampled so the shift is uniform).
// HMAC-SHA256 over everything before the tag rejects a wrong password or a
// changed ciphertext. The format can never change for a given version
// syllable: ciphertexts are stored on public ledgers forever.
// ---------------------------------------------------------------------------

const HANGUL_BASE = 0xac00;
const RADIX = 11172;
const RADIX_SQ = RADIX * RADIX;
const VERSION = '한';
const SALT_BYTES = 15;
const TAG_BYTES = 30;
const PBKDF2_ITERATIONS = 600_000;
const BLOCK = 5; // 5 bytes (40 bits) fit in 3 digits: 11172^3 > 2^40
const SALT_CHARS = (SALT_BYTES / BLOCK) * 3;
const TAG_CHARS = (TAG_BYTES / BLOCK) * 3;
const CHUNK_BLOCKS = 10922; // 32766 UTF-16 code units (< 32768 for apply)
const CHUNK_CHARS = CHUNK_BLOCKS * 3;
const KEYSTREAM_AES_BLOCKS = 4096; // 64 KiB AES-CTR chunk
const KEYSTREAM_LIMIT = Math.floor(65536 / RADIX) * RADIX;
const MAX_RANDOM_U16 = 32768; // Web Crypto getRandomValues cap is 65536 bytes
const ZERO_AES_CHUNK = new Uint8Array(KEYSTREAM_AES_BLOCKS * 16);

const subtle = () => globalThis.crypto.subtle;
const utf8 = (s: string) => new TextEncoder().encode(s);

function codesToString(codes: Uint16Array, length: number): string {
    const slice = length === codes.length ? codes : codes.subarray(0, length);
    return String.fromCharCode.apply(null, slice as unknown as number[]);
}

function bytesToHangul(bytes: Uint8Array): string {
    const codes = new Uint16Array((bytes.length / BLOCK) * 3);
    for (let i = 0, out = 0; i < bytes.length; i += BLOCK, out += 3) {
        const v = (((bytes[i] * 256 + bytes[i + 1]) * 256 + bytes[i + 2]) * 256 + bytes[i + 3]) * 256 + bytes[i + 4];
        codes[out] = HANGUL_BASE + Math.floor(v / RADIX_SQ);
        codes[out + 1] = HANGUL_BASE + (Math.floor(v / RADIX) % RADIX);
        codes[out + 2] = HANGUL_BASE + (v % RADIX);
    }
    return codesToString(codes, codes.length);
}

function hangulToBytes(text: string): Uint8Array {
    const bytes = new Uint8Array((text.length / 3) * BLOCK);
    for (let i = 0, out = 0; i < text.length; i += 3, out += BLOCK) {
        const d0 = text.charCodeAt(i) - HANGUL_BASE;
        const d1 = text.charCodeAt(i + 1) - HANGUL_BASE;
        const d2 = text.charCodeAt(i + 2) - HANGUL_BASE;
        if (d0 < 0 || d0 >= RADIX || d1 < 0 || d1 >= RADIX || d2 < 0 || d2 >= RADIX) {
            throw new Error('hanLock: not a hanLock ciphertext');
        }
        let v = (d0 * RADIX + d1) * RADIX + d2;
        if (v >= 0x10000000000) throw new Error('hanLock: corrupted ciphertext');
        for (let j = BLOCK - 1; j >= 0; j--) {
            bytes[out + j] = v % 256;
            v = Math.floor(v / 256);
        }
    }
    return bytes;
}

async function deriveKeys(password: string, salt: Uint8Array) {
    if (!password) throw new Error('hanLock: password is empty');
    const material = await subtle().importKey('raw', utf8(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
    const master = await subtle().deriveBits(
        { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS }, material, 256);
    const expand = await subtle().importKey('raw', master, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return {
        enc: await subtle().importKey(
            'raw', await subtle().sign('HMAC', expand, utf8('hanlock enc')), 'AES-CTR', false, ['encrypt']),
        mac: await subtle().importKey(
            'raw', await subtle().sign('HMAC', expand, utf8('hanlock mac')), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
    };
}

// Fill `out[0..count)` with uniform digits in [0, RADIX). Two keystream bytes
// make one 16-bit candidate; values at or above the largest multiple of RADIX
// are skipped so no digit is favoured. Both sides skip the same candidates.
async function fillKeystream(
    state: { enc: CryptoKey; block: number; buf: Uint8Array; pos: number },
    out: Uint16Array,
    count: number,
): Promise<void> {
    let written = 0;
    while (written < count) {
        if (state.pos + 1 >= state.buf.length) {
            const needed = Math.ceil(((count - written) * 2.5 + 64) / 16);
            const blocks = Math.min(KEYSTREAM_AES_BLOCKS, needed);
            const counter = new Uint8Array(16);
            new DataView(counter.buffer).setUint32(12, state.block);
            state.buf = new Uint8Array(await subtle().encrypt(
                { name: 'AES-CTR', counter, length: 32 },
                state.enc,
                ZERO_AES_CHUNK.subarray(0, blocks * 16),
            ));
            state.block += blocks;
            state.pos = 0;
        }
        const { buf } = state;
        let pos = state.pos;
        while (pos + 1 < buf.length && written < count) {
            const v = buf[pos] * 256 + buf[pos + 1];
            pos += 2;
            if (v < KEYSTREAM_LIMIT) out[written++] = v % RADIX;
        }
        state.pos = pos;
    }
}

async function tagOf(mac: CryptoKey, authenticated: string): Promise<string> {
    const full = new Uint8Array(await subtle().sign('HMAC', mac, utf8(authenticated)));
    return bytesToHangul(full.subarray(0, TAG_BYTES));
}

/**
 * Characters `encrypt` returns for `byteLength` bytes of data, for quoting a
 * size before encrypting. Each output character is 3 bytes in UTF-8.
 *
 * @param byteLength UTF-8 byte length of the plaintext (for strings, pass
 * `new TextEncoder().encode(str).length`, not `str.length`).
 */
export function encryptedLength(byteLength: number): number {
    if (!Number.isInteger(byteLength) || byteLength < 0) {
        throw new RangeError('hanLock: byteLength must be a non-negative integer');
    }
    return 1 + SALT_CHARS + (Math.floor(byteLength / BLOCK) + 1) * 3 + TAG_CHARS;
}

export async function encrypt(data: string | Uint8Array, password: string): Promise<string> {
    const plain = typeof data === 'string' ? utf8(data) : data;
    const pad = BLOCK - (plain.length % BLOCK);
    const fullBlocks = Math.floor(plain.length / BLOCK);
    const totalBlocks = fullBlocks + 1;
    const lastBlock = new Uint8Array(BLOCK).fill(pad);
    lastBlock.set(plain.subarray(fullBlocks * BLOCK));

    const salt = globalThis.crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    const keys = await deriveKeys(password, salt);

    const chunkChars = Math.min(totalBlocks, CHUNK_BLOCKS) * 3;
    const keystream = new Uint16Array(chunkChars);
    const codes = new Uint16Array(chunkChars);
    const state = { enc: keys.enc, block: 0, buf: new Uint8Array(0), pos: 0 };
    const parts: string[] = [VERSION, bytesToHangul(salt)];

    for (let blockIdx = 0; blockIdx < totalBlocks; ) {
        const blocksInChunk = Math.min(CHUNK_BLOCKS, totalBlocks - blockIdx);
        const charsInChunk = blocksInChunk * 3;
        await fillKeystream(state, keystream, charsInChunk);

        for (let b = 0, out = 0; b < blocksInChunk; b++, blockIdx++, out += 3) {
            const src = blockIdx < fullBlocks ? plain : lastBlock;
            const off = blockIdx < fullBlocks ? blockIdx * BLOCK : 0;
            const v = (((src[off] * 256 + src[off + 1]) * 256 + src[off + 2]) * 256 + src[off + 3]) * 256 + src[off + 4];
            codes[out] = HANGUL_BASE + ((Math.floor(v / RADIX_SQ) + keystream[out]) % RADIX);
            codes[out + 1] = HANGUL_BASE + (((Math.floor(v / RADIX) % RADIX) + keystream[out + 1]) % RADIX);
            codes[out + 2] = HANGUL_BASE + (((v % RADIX) + keystream[out + 2]) % RADIX);
        }
        parts.push(codesToString(codes, charsInChunk));
    }

    const body = parts.join('');
    return body + await tagOf(keys.mac, body);
}

export async function decryptBytes(hangul: string, password: string): Promise<Uint8Array> {
    const text = hangul.replace(/[\s\uFEFF\u200B-\u200D]+/g, '');
    const cipherChars = text.length - 1 - SALT_CHARS - TAG_CHARS;
    if (text[0] !== VERSION || cipherChars < 3 || cipherChars % 3) throw new Error('hanLock: not a hanLock ciphertext');
    const bodyEnd = text.length - TAG_CHARS;
    for (let i = 1 + SALT_CHARS; i < bodyEnd; i++) {
        const d = text.charCodeAt(i) - HANGUL_BASE;
        if (d < 0 || d >= RADIX) throw new Error('hanLock: not a hanLock ciphertext');
    }

    const body = text.slice(0, bodyEnd);
    const keys = await deriveKeys(password, hangulToBytes(body.slice(1, 1 + SALT_CHARS)));

    const expected = await tagOf(keys.mac, body);
    const given = text.slice(bodyEnd);
    let diff = 0;
    for (let i = 0; i < TAG_CHARS; i++) diff |= expected.charCodeAt(i) ^ given.charCodeAt(i);
    if (diff) throw new Error('hanLock: wrong password or corrupted ciphertext');

    const totalBlocks = cipherChars / 3;
    const padded = new Uint8Array(totalBlocks * BLOCK);
    const keystream = new Uint16Array(Math.min(totalBlocks, CHUNK_BLOCKS) * 3);
    const state = { enc: keys.enc, block: 0, buf: new Uint8Array(0), pos: 0 };

    for (let blockIdx = 0, textPos = 1 + SALT_CHARS, bytePos = 0; blockIdx < totalBlocks; ) {
        const blocksInChunk = Math.min(CHUNK_BLOCKS, totalBlocks - blockIdx);
        const charsInChunk = blocksInChunk * 3;
        await fillKeystream(state, keystream, charsInChunk);

        for (let b = 0, k = 0; b < blocksInChunk; b++, blockIdx++, textPos += 3, bytePos += BLOCK, k += 3) {
            let d0 = text.charCodeAt(textPos) - HANGUL_BASE - keystream[k];
            if (d0 < 0) d0 += RADIX;
            let d1 = text.charCodeAt(textPos + 1) - HANGUL_BASE - keystream[k + 1];
            if (d1 < 0) d1 += RADIX;
            let d2 = text.charCodeAt(textPos + 2) - HANGUL_BASE - keystream[k + 2];
            if (d2 < 0) d2 += RADIX;
            let v = (d0 * RADIX + d1) * RADIX + d2;
            if (v >= 0x10000000000) throw new Error('hanLock: corrupted ciphertext');
            for (let j = BLOCK - 1; j >= 0; j--) {
                padded[bytePos + j] = v % 256;
                v = Math.floor(v / 256);
            }
        }
    }

    const pad = padded[padded.length - 1];
    if (pad < 1 || pad > BLOCK) throw new Error('hanLock: corrupted ciphertext');
    return padded.subarray(0, padded.length - pad);
}

export async function decrypt(hangul: string, password: string): Promise<string> {
    return new TextDecoder('utf-8', { fatal: true }).decode(await decryptBytes(hangul, password));
}

// A random password of `length` Hangul syllables (about 13.4 bits each).
export function generatePassword(length: number): string {
    if (!Number.isInteger(length) || length < 0) {
        throw new RangeError('hanLock: password length must be a non-negative integer');
    }
    if (length === 0) return '';
    const rand = new Uint16Array(Math.min(length, MAX_RANDOM_U16));
    const codes = new Uint16Array(Math.min(length, CHUNK_CHARS));
    const parts: string[] = [];
    let remaining = length;
    let outLen = 0;
    while (remaining > 0) {
        const slice = remaining < rand.length ? rand.subarray(0, remaining) : rand;
        globalThis.crypto.getRandomValues(slice);
        for (let i = 0; i < slice.length && remaining > 0; i++) {
            const v = slice[i];
            if (v < KEYSTREAM_LIMIT) {
                codes[outLen++] = HANGUL_BASE + (v % RADIX);
                remaining--;
                if (outLen === codes.length) {
                    parts.push(codesToString(codes, outLen));
                    outLen = 0;
                }
            }
        }
    }
    if (outLen > 0) parts.push(codesToString(codes, outLen));
    return parts.length === 1 ? parts[0] : parts.join('');
}
