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
});

test('encryptedLength matches what encrypt returns', async () => {
    for (const n of [0, 1, 4, 5, 6, 99, 100, 1234]) {
        expect((await encrypt('a'.repeat(n), password)).length).toBe(encryptedLength(n));
    }
});

test('generatePassword returns the requested number of Hangul syllables', () => {
    const made = generatePassword(20);
    expect(made.length).toBe(20);
    expect(isHangul(made)).toBe(true);
    expect(generatePassword(20)).not.toBe(made);
});

const VECTOR = '한쒠퓔볔곅홙쁜쇉펬홺씃쒱돂쭘홪쯠왝낸퐖휤빸붰름줗뽾묀웄귎뻅쁼퍨뀀돐옗뎈휡웹쏔뇎깤';
