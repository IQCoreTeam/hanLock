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
const VERSION = '한';
const SALT_BYTES = 15;
const TAG_BYTES = 30;
const PBKDF2_ITERATIONS = 600_000;
const BLOCK = 5; // 5 bytes (40 bits) fit in 3 digits: 11172^3 > 2^40
const SALT_CHARS = (SALT_BYTES / BLOCK) * 3;
const TAG_CHARS = (TAG_BYTES / BLOCK) * 3;

const subtle = () => globalThis.crypto.subtle;
const utf8 = (s: string) => new TextEncoder().encode(s);

function bytesToDigits(bytes: Uint8Array): number[] {
    const digits: number[] = [];
    for (let i = 0; i < bytes.length; i += BLOCK) {
        let v = 0;
        for (let j = 0; j < BLOCK; j++) v = v * 256 + bytes[i + j];
        digits.push(Math.floor(v / (RADIX * RADIX)), Math.floor(v / RADIX) % RADIX, v % RADIX);
    }
    return digits;
}

function digitsToBytes(digits: number[]): Uint8Array {
    const bytes = new Uint8Array((digits.length / 3) * BLOCK);
    for (let i = 0; i < digits.length; i += 3) {
        let v = (digits[i] * RADIX + digits[i + 1]) * RADIX + digits[i + 2];
        if (v >= 2 ** 40) throw new Error('hanLock: corrupted ciphertext');
        for (let j = BLOCK - 1; j >= 0; j--) {
            bytes[(i / 3) * BLOCK + j] = v % 256;
            v = Math.floor(v / 256);
        }
    }
    return bytes;
}

const digitsToHangul = (digits: number[]) => digits.map(d => String.fromCharCode(HANGUL_BASE + d)).join('');

function hangulToDigits(text: string): number[] {
    return Array.from(text, ch => {
        const d = ch.charCodeAt(0) - HANGUL_BASE;
        if (ch.length !== 1 || d < 0 || d >= RADIX) throw new Error('hanLock: not a hanLock ciphertext');
        return d;
    });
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

// `count` uniform digits in [0, RADIX). Two keystream bytes make one 16-bit
// candidate; values at or above the largest multiple of RADIX are skipped so
// no digit is favoured. Both sides skip the same candidates.
async function keystreamDigits(enc: CryptoKey, count: number): Promise<number[]> {
    const limit = Math.floor(65536 / RADIX) * RADIX;
    const digits: number[] = [];
    for (let block = 0; digits.length < count; ) {
        const blocks = Math.ceil(((count - digits.length) * 2.5 + 64) / 16);
        const counter = new Uint8Array(16);
        new DataView(counter.buffer).setUint32(12, block);
        const stream = new Uint8Array(await subtle().encrypt(
            { name: 'AES-CTR', counter, length: 32 }, enc, new Uint8Array(blocks * 16)));
        for (let i = 0; i + 1 < stream.length && digits.length < count; i += 2) {
            const v = stream[i] * 256 + stream[i + 1];
            if (v < limit) digits.push(v % RADIX);
        }
        block += blocks;
    }
    return digits;
}

async function tagOf(mac: CryptoKey, authenticated: string): Promise<string> {
    const full = new Uint8Array(await subtle().sign('HMAC', mac, utf8(authenticated)));
    return digitsToHangul(bytesToDigits(full.subarray(0, TAG_BYTES)));
}

// Characters `encrypt` returns for `byteLength` bytes of data, for quoting a
// size before encrypting. Each one is 3 bytes in UTF-8.
export function encryptedLength(byteLength: number): number {
    return 1 + SALT_CHARS + (Math.floor(byteLength / BLOCK) + 1) * 3 + TAG_CHARS;
}

export async function encrypt(data: string | Uint8Array, password: string): Promise<string> {
    const plain = typeof data === 'string' ? utf8(data) : data;
    const pad = BLOCK - (plain.length % BLOCK);
    const padded = new Uint8Array(plain.length + pad).fill(pad);
    padded.set(plain);

    const salt = globalThis.crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    const keys = await deriveKeys(password, salt);
    const digits = bytesToDigits(padded);
    const stream = await keystreamDigits(keys.enc, digits.length);
    const body = VERSION + digitsToHangul(bytesToDigits(salt))
        + digitsToHangul(digits.map((d, i) => (d + stream[i]) % RADIX));
    return body + await tagOf(keys.mac, body);
}

export async function decryptBytes(hangul: string, password: string): Promise<Uint8Array> {
    const text = hangul.replace(/\s+/g, '');
    const cipherChars = text.length - 1 - SALT_CHARS - TAG_CHARS;
    if (text[0] !== VERSION || cipherChars < 3 || cipherChars % 3) throw new Error('hanLock: not a hanLock ciphertext');
    const body = text.slice(0, -TAG_CHARS);
    const cipher = hangulToDigits(body.slice(1 + SALT_CHARS));
    const keys = await deriveKeys(password, digitsToBytes(hangulToDigits(body.slice(1, 1 + SALT_CHARS))));

    const expected = await tagOf(keys.mac, body);
    const given = text.slice(-TAG_CHARS);
    let diff = 0;
    for (let i = 0; i < TAG_CHARS; i++) diff |= expected.charCodeAt(i) ^ given.charCodeAt(i);
    if (diff) throw new Error('hanLock: wrong password or corrupted ciphertext');

    const stream = await keystreamDigits(keys.enc, cipher.length);
    const padded = digitsToBytes(cipher.map((c, i) => (c - stream[i] + RADIX) % RADIX));
    return padded.subarray(0, padded.length - padded[padded.length - 1]);
}

export async function decrypt(hangul: string, password: string): Promise<string> {
    return new TextDecoder('utf-8', { fatal: true }).decode(await decryptBytes(hangul, password));
}

// A random password of `length` Hangul syllables (about 13.4 bits each).
export function generatePassword(length: number): string {
    const limit = Math.floor(65536 / RADIX) * RADIX;
    let out = '';
    while (out.length < length) {
        for (const v of globalThis.crypto.getRandomValues(new Uint16Array(length))) {
            if (v < limit && out.length < length) out += String.fromCharCode(HANGUL_BASE + (v % RADIX));
        }
    }
    return out;
}
