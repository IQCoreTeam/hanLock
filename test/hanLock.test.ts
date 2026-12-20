import {
    encodeWithPassword, decodeWithPassword,
    encrypt, decrypt, decryptBytes, generatePassword, encryptedLength,
} from '../src/hanLock';

const password = '달빛고양이춤추는바다별';
const message = 'my seed phrase is: apple banana cherry. do not share.';
const isHangul = (s: string) => /^[가-힣]+$/.test(s);

jest.setTimeout(60_000);

test('legacy encoding still round-trips', () => {
    expect(decodeWithPassword(encodeWithPassword(message, password), password)).toBe(message);
});

describe('encrypt / decrypt', () => {
    test('round-trips text and outputs only Hangul', async () => {
        const locked = await encrypt(message, password);
        expect(isHangul(locked)).toBe(true);
        expect(await decrypt(locked, password)).toBe(message);
    });

    test('round-trips every length, Korean, emoji and raw bytes', async () => {
        for (const text of ['', 'a', 'ab', 'abc', 'abcd', 'abcde', 'abcdef', '한글 메시지 🚀', 'x'.repeat(1234)]) {
            expect(await decrypt(await encrypt(text, password), password)).toBe(text);
        }
        const bytes = new Uint8Array([0, 0, 255, 1, 0, 128, 0]);
        expect(Array.from(await decryptBytes(await encrypt(bytes, password), password))).toEqual(Array.from(bytes));
    });

    test('the same message locks differently every time', async () => {
        expect(await encrypt(message, password)).not.toBe(await encrypt(message, password));
    });

    test('a password one syllable off is rejected and reveals nothing', async () => {
        const locked = await encrypt(message, password);
        await expect(decrypt(locked, '달빛고양이춤추는바다꿈')).rejects.toThrow('wrong password');
    });

    test('non-Hangul passwords count', async () => {
        const locked = await encrypt(message, 'SuperSecret!123');
        expect(await decrypt(locked, 'SuperSecret!123')).toBe(message);
        await expect(decrypt(locked, 'SuperSecret!124')).rejects.toThrow('wrong password');
        await expect(encrypt(message, '')).rejects.toThrow('empty');
    });

    test('repeated syllables count', async () => {
        const locked = await encrypt(message, '가가가가가가가가가가');
        await expect(decrypt(locked, '가')).rejects.toThrow('wrong password');
    });

    test('a changed ciphertext is rejected', async () => {
        const locked = await encrypt(message, password);
        for (const at of [0, 1, 12, locked.length - 1]) {
            const swapped = locked[at] === '가' ? '나' : '가';
            const tampered = locked.slice(0, at) + swapped + locked.slice(at + 1);
            await expect(decrypt(tampered, password)).rejects.toThrow();
        }
        await expect(decrypt(locked.slice(0, -3), password)).rejects.toThrow();
        await expect(decrypt('hello', password)).rejects.toThrow('not a hanLock ciphertext');
    });

    test('whitespace added by copy and paste is ignored', async () => {
        const locked = await encrypt(message, password);
        expect(await decrypt(locked.slice(0, 20) + '\n ' + locked.slice(20) + '\n', password)).toBe(message);
    });

    test('a decomposed (NFD) password equals its composed form', async () => {
        const locked = await encrypt(message, password);
        expect(await decrypt(locked, password.normalize('NFD'))).toBe(message);
    });

    test('ciphertext syllables are spread evenly', async () => {
        const locked = await encrypt('a'.repeat(50_000), password);
        const counts = new Map<string, number>();
        for (const ch of locked) counts.set(ch, (counts.get(ch) ?? 0) + 1);
        const expected = locked.length / 11172;
        let chi2 = 0;
        for (let i = 0; i < 11172; i++) {
            const seen = counts.get(String.fromCharCode(0xac00 + i)) ?? 0;
            chi2 += (seen - expected) ** 2 / expected;
        }
        // chi-square with 11171 degrees of freedom: mean 11171, sd about 149
        expect(chi2).toBeGreaterThan(11171 - 6 * 149);
        expect(chi2).toBeLessThan(11171 + 6 * 149);
    });

    test('known vector keeps decrypting (the format must never change)', async () => {
        expect(await decrypt(VECTOR, password)).toBe('hanLock vector 1');
    });

    test('1 MB locks and unlocks', async () => {
        const big = 'data:video/mp4;base64,' + 'QUJD'.repeat(262_144);
        expect(await decrypt(await encrypt(big, password), password)).toBe(big);
    });

    test('wire format is bit-exact against known vector', async () => {
        // Decode the 9-char salt (bytes 1..9) from VECTOR so encrypt uses the exact same salt.
        const saltChars = VECTOR.slice(1, 10);
        const salt = new Uint8Array(15);
        for (let i = 0, out = 0; i < 9; i += 3, out += 5) {
            let v = ((saltChars.charCodeAt(i) - 0xac00) * 11172 + (saltChars.charCodeAt(i + 1) - 0xac00)) * 11172
                + (saltChars.charCodeAt(i + 2) - 0xac00);
            for (let j = 4; j >= 0; j--) {
                salt[out + j] = v % 256;
                v = Math.floor(v / 256);
            }
        }
        const spy = jest.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(<T extends ArrayBufferView | null>(arr: T): T => {
            if (arr instanceof Uint8Array && arr.length === 15) arr.set(salt);
            return arr;
        });
        try {
            expect(await encrypt('hanLock vector 1', password)).toBe(VECTOR);
        } finally {
            spy.mockRestore();
        }
    });

    test('BOM and zero-width characters from copy and paste are stripped', async () => {
        const locked = await encrypt(message, password);
        const dirty = '\uFEFF' + locked.slice(0, 15) + '\u200B\u200C' + locked.slice(15, 30) + '\u200D' + locked.slice(30);
        expect(await decrypt(dirty, password)).toBe(message);
    });

    test('invalid padding is rejected even with a valid HMAC tag', async () => {
        const utf8 = (s: string) => new TextEncoder().encode(s);
        const pack = (bytes: Uint8Array) => {
            let out = '';
            for (let i = 0; i < bytes.length; i += 5) {
                const v = (((bytes[i] * 256 + bytes[i + 1]) * 256 + bytes[i + 2]) * 256 + bytes[i + 3]) * 256 + bytes[i + 4];
                out += String.fromCharCode(
                    0xac00 + Math.floor(v / (11172 * 11172)),
                    0xac00 + (Math.floor(v / 11172) % 11172),
                    0xac00 + (v % 11172),
                );
            }
            return out;
        };
        const salt = new Uint8Array(15).fill(7);
        const mat = await crypto.subtle.importKey('raw', utf8(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
        const master = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600_000 }, mat, 256);
        const expand = await crypto.subtle.importKey('raw', master, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
        const enc = await crypto.subtle.importKey('raw', await crypto.subtle.sign('HMAC', expand, utf8('hanlock enc')), 'AES-CTR', false, ['encrypt']);
        const mac = await crypto.subtle.importKey('raw', await crypto.subtle.sign('HMAC', expand, utf8('hanlock mac')), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);

        const limit = Math.floor(65536 / 11172) * 11172;
        const rawStream = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CTR', counter: new Uint8Array(16), length: 32 }, enc, new Uint8Array(64)));
        const ks: number[] = [];
        for (let i = 0; i + 1 < rawStream.length && ks.length < 3; i += 2) {
            const v = rawStream[i] * 256 + rawStream[i + 1];
            if (v < limit) ks.push(v % 11172);
        }

        for (const badPad of [0, 6]) {
            const block = new Uint8Array([1, 2, 3, 4, badPad]);
            const v = (((block[0] * 256 + block[1]) * 256 + block[2]) * 256 + block[3]) * 256 + block[4];
            const digits = [Math.floor(v / (11172 * 11172)), Math.floor(v / 11172) % 11172, v % 11172];
            const cipher = digits.map((d, i) => String.fromCharCode(0xac00 + ((d + ks[i]) % 11172))).join('');
            const body = '한' + pack(salt) + cipher;
            const tag = pack(new Uint8Array(await crypto.subtle.sign('HMAC', mac, utf8(body))).subarray(0, 30));
            await expect(decryptBytes(body + tag, password)).rejects.toThrow('corrupted ciphertext');
        }
    });

    test('5 MB binary payload round-trips', async () => {
        const payload = new Uint8Array(5 * 1024 * 1024);
        for (let i = 0; i < payload.length; i++) payload[i] = (i * 31) & 0xff;
        const locked = await encrypt(payload, password);
        expect(locked.length).toBe(encryptedLength(payload.length));
        const unlocked = await decryptBytes(locked, password);
        expect(unlocked.length).toBe(payload.length);
        expect(Buffer.compare(unlocked, payload)).toBe(0);
    });
});

test('encryptedLength matches what encrypt returns', async () => {
    for (const n of [0, 1, 4, 5, 6, 99, 100, 1234]) {
        expect((await encrypt('a'.repeat(n), password)).length).toBe(encryptedLength(n));
    }
});

test('encryptedLength handles UTF-8 multi-byte length and rejects invalid inputs', async () => {
    const sample = '한글 메시지 🚀';
    const utf8Bytes = new TextEncoder().encode(sample).length;
    expect((await encrypt(sample, password)).length).toBe(encryptedLength(utf8Bytes));
    for (const bad of [-1, 1.5, NaN, Infinity, -Infinity]) {
        expect(() => encryptedLength(bad)).toThrow(RangeError);
    }
});

test('generatePassword returns the requested number of Hangul syllables', () => {
    const made = generatePassword(20);
    expect(made.length).toBe(20);
    expect(isHangul(made)).toBe(true);
    expect(generatePassword(20)).not.toBe(made);
});

test('generatePassword handles lengths above 32768 without QuotaExceededError', () => {
    const made = generatePassword(40_000);
    expect(made.length).toBe(40_000);
    expect(isHangul(made)).toBe(true);
});

const VECTOR = '한쒠퓔볔곅홙쁜쇉펬홺씃쒱돂쭘홪쯠왝낸퐖휤빸붰름줗뽾묀웄귎뻅쁼퍨뀀돐옗뎈휡웹쏔뇎깤';
