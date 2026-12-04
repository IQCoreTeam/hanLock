# hanLock

**Authenticated quantum-resistant encryption armored in pure Korean Hangul (`Base11172`).**

HanLock preserves the iconic pure-Hangul syllable aesthetic (`가`–`힣`, all 11,172 Korean syllables) while upgrading the cryptographic engine to standard, zero-dependency WebCrypto **PBKDF2-HMAC-SHA256 + AES-256-GCM** layered beneath a **lossless bijective Base11172 Hangul armor**.

## Features

- **Pure Korean Hangul output (`^[가-힣]+$`):** Every ciphertext is encoded across all 11,172 Hangul syllables (`U+AC00..U+D7A3`, ~13.45 bits per visual character).
- **Authenticated encryption (v2):** `PBKDF2-HMAC-SHA256` (default `600,000` iterations, bounded `600k..10M`) + `AES-256-GCM` with random 16-byte salt, random 12-byte IV, and authenticated header/salt/IV AAD.
- **Quantum-resistant symmetric security:** Zero RSA or ECC — uses symmetric 256-bit keys (`AES-256-GCM`, 128-bit post-Grover security bound) paired with SHA-256 KDF.
- **Lossless Base11172 armor:** `encodeBase11172` / `decodeBase11172` handle arbitrary binary data, empty inputs, and leading `0x00` bytes bijectively via a `0x01` sentinel byte.
- **Zero runtime dependencies:** Uses native `globalThis.crypto.subtle` (Node 18+, Bun, Deno, and modern browsers).
- **Works with any password:** Full UTF-8 support for Korean Hangul, ASCII, symbols, and emoji.

## Installation

```bash
npm install hanlock
```

## Usage (v2 — Recommended)

```ts
import { encrypt, decrypt, estimatePasswordEntropy } from 'hanlock';

const password = '우리에게 필요한 것은 단 하나, 자유.';
const message = 'This is a test message for hanLock!';

const hangulCiphertext = await encrypt(message, password);
// -> Pure Hangul syllables (unique every call due to random salt + IV)

const recovered = await decrypt(hangulCiphertext, password);
console.log(recovered === message); // true

// Inspect honest classical vs. post-Grover entropy bounds
console.log(estimatePasswordEntropy('가나다라마바사아자차카타파하거너더러머버'));
// -> { length: 20, hangulCount: 20, charsetSize: 11172, classicalBits: 268.95, postGroverBits: 134.48, effectivePostGroverBits: 128 }
```

### Binary & Raw Base11172 Helpers

```ts
import { encryptBytes, decryptBytes, encodeBase11172, decodeBase11172 } from 'hanlock';

const secretBytes = new Uint8Array([0x00, 0x01, 0x02, 0xff]);
const ciphertext = await encryptBytes(secretBytes, 'strong-passphrase-한글');
const plainBytes = await decryptBytes(ciphertext, 'strong-passphrase-한글');

// Lossless Hangul encoding (armor only — NOT encryption by itself)
const armored = encodeBase11172(secretBytes);
const unarmored = decodeBase11172(armored);
```

## Wire Format (v2)

Before Base11172 Hangul armoring, every v2 ciphertext is a 48-byte-overhead authenticated binary envelope:

| Field | Size | Description |
|---|---|---|
| `header` | `4 B` | `[0x48 ('H'), 0x02 (v2), 0x01 (PBKDF2-SHA256 + AES-256-GCM), kdfUnits (6..100 × 100k)]` |
| `salt` | `16 B` | CSPRNG salt for PBKDF2-HMAC-SHA256 |
| `iv` | `12 B` | CSPRNG nonce for AES-256-GCM |
| `ciphertext \|\| tag` | `N + 16 B` | AES-256-GCM encrypted payload + 128-bit authentication tag (`AAD = header \|\| salt \|\| iv`) |

## Honest Quantum Security Summary

- **Cipher & KDF:** AES-256-GCM + SHA-256 have no Shor's algorithm break; Grover's algorithm at most halves effective symmetric/preimage security to **128 bits** (still cryptographically infeasible).
- **Password strength:** Each uniformly random Hangul syllable contributes `log2(11172) ≈ 13.45` classical bits (~6.72 post-Grover bits).
  - **10 random Hangul syllables:** ~134.5 classical bits (~67.2 post-Grover bits).
  - **20 random Hangul syllables:** ~269 classical bits (~134.5 post-Grover bits, saturating AES-256-GCM's 128-bit post-Grover ceiling).
  - Natural-language Korean sentences have lower entropy per character than uniform random syllables — use a high-entropy passphrase for high-value secrets.

## Migrating Legacy v1 Strings

HanLock v1 (`encodeWithPassword` / `decodeWithPassword`) used a deterministic Hangul table pushback without a KDF, salt, IV, or authentication tag. It should be treated as **unauthenticated obfuscation, not encryption**.

- `decrypt()` / `decryptBytes()` **strictly accept only authenticated v2 ciphertexts** and will never silently fall back to v1.
- Existing v1 exports remain available (`@deprecated`), along with an explicit `decodeLegacyV1(hangulStr, password)` helper for one-way migration:

```ts
import { decodeLegacyV1, encrypt } from 'hanlock';

const legacyPlaintext = decodeLegacyV1(oldV1HangulString, oldPassword);
const upgradedV2 = await encrypt(legacyPlaintext, newStrongPassword);
```
