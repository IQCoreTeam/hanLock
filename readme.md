# hanLock

**Password encryption that speaks Hangul.**
Lock any text or bytes with a password. The result is made only of Korean syllables, so it can be pasted, posted, or written to a public blockchain.

## Features

- Real password encryption: PBKDF2 key stretching, an AES-256 keystream, and an HMAC-SHA256 check
- Output is 100% Hangul syllables (base 11172, about 13.3 bits per character)
- A fresh random salt per message: the same text and password lock differently every time
- A wrong password or a changed ciphertext fails with a clear error and reveals nothing
- No dependencies: uses the Web Crypto built into browsers and Node.js 20+

## Installation

```bash
npm install hanlock
```

## Usage

```js
import { encrypt, decrypt, generatePassword } from 'hanlock';

const password = generatePassword(20);   // 20 random syllables, e.g. '뱗쿋젍...'
const locked = await encrypt('gm. on-chain forever.', password);
// '한쒠퓔볔곅홙쁜쇉펬홺씃쒱돂쭘...'

const text = await decrypt(locked, password);   // 'gm. on-chain forever.'
```

| Function | What it does |
| --- | --- |
| `encrypt(data, password)` | Locks a string or `Uint8Array`. Returns a Hangul string. |
| `decrypt(hangul, password)` | Unlocks to a string. Throws on a wrong password. |
| `decryptBytes(hangul, password)` | Unlocks to a `Uint8Array`. |
| `generatePassword(length)` | Random Hangul password of `length` syllables. |

Any password works, in any language. Every character counts.

## Why Korean passwords

One Hangul syllable has 11,172 possibilities, about 13.4 bits. A random lowercase English letter has 4.7 bits.

| Random password | Strength |
| --- | --- |
| 10 English lowercase letters | 47 bits |
| 10 Hangul syllables | 134 bits |
| 20 Hangul syllables | 268 bits |

## How it works

Every character of the output is a Hangul syllable:

```
[version: 1] [salt: 9] [ciphertext: 3 per 5 bytes] [check: 18]
```

1. A random 15-byte salt and the password (NFC-normalized) go through PBKDF2-HMAC-SHA256 with 600,000 iterations. The result is expanded into an encryption key and a check key.
2. The data is padded to a multiple of 5 bytes and packed into base-11172 digits, 3 digits per 5 bytes.
3. Each digit is shifted by its own keystream digit, modulo 11172. The keystream is AES-256-CTR output, rejection-sampled so every shift is equally likely.
4. HMAC-SHA256 over everything before it (truncated to 30 bytes) is appended as the check.

The version syllable `한` pins this layout. It will not change: ciphertexts written to a blockchain must stay readable forever.

## Security notes

- Strength is limited by the password. Use `generatePassword`, or a long phrase nobody could guess.
- Only symmetric primitives are used. The known quantum attack on these (Grover's algorithm) halves the effective strength, so a 20-syllable random password keeps about 134 bits. No cipher is proven unbreakable.
- This library has not had an independent security audit.
- There is no recovery. A lost password means lost data.

## Legacy encoding

`encodeWithPassword` and `decodeWithPassword` from 1.0 are still exported so existing data keeps decoding. They are an **encoding, not encryption**: the password only reorders a few entries of the syllable table, a near-miss password reveals part of the text, and non-Hangul passwords have no effect. Do not use them to protect secrets.

## License

MIT
