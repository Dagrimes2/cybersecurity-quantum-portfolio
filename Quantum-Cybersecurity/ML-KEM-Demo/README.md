# ML-KEM Demo: Post-Quantum Key Exchange, Hands On

**Date:** 2026-12-10 · **Machine:** Parrot Security 7.5 · **OpenSSL:** 3.5.10 · **Result:** 6/6 checks passed
**Files:** [`mlkem_demo.sh`](mlkem_demo.sh) (read-only, throwaway keys) · [full report](mlkem-demo-2026-12-10-public.md)

> Follows on from the [post-quantum crypto inventory](../Crypto-Inventory/), which found this machine already negotiates hybrid ML-KEM in TLS and SSH. This demo opens the box and runs ML-KEM by hand.

---

## TL;DR

ML-KEM (FIPS 203) is the NIST-standard post-quantum replacement for Diffie-Hellman-style key exchange. With nothing but OpenSSL 3.5 I:

1. generated an ML-KEM-768 key pair,
2. **encapsulated** a 32-byte secret using only the public key,
3. **decapsulated** it with the private key and got the identical secret,
4. used that secret (through HKDF) to encrypt and decrypt a message,
5. flipped one bit of the ciphertext and watched ML-KEM's **implicit rejection** return a different, useless secret instead of an error,
6. measured sizes and speed: **1184-byte public key, 1088-byte ciphertext, under 0.1 ms per operation**.

---

## The idea: a lockbox, not a handshake

**Classical Diffie-Hellman (X25519)** is two people mixing paint: each mixes their secret colour into a shared one, and only they can produce the final shade. Shor's algorithm un-mixes the paint.

**ML-KEM** is a **lockbox you hand out open**:

| Step | Who | Does | Gets |
| --- | --- | --- | --- |
| **KeyGen** | Alice | Builds a lockbox (public key) and keeps the only key (private key) | `ek` (encapsulation key) to share, `dk` (decapsulation key) to keep |
| **Encaps** | Bob | Puts a random secret in Alice's open box and snaps it shut | **ciphertext** `c` to send + **shared secret** `K` to keep |
| **Decaps** | Alice | Opens the box with her key | the **same** `K` |

Only 32 bytes of key material ever get agreed. The real data is then encrypted with a fast symmetric cipher (AES or ChaCha20), which quantum computers only weaken a little.

**Memory hook: `GEN → ENCAP → DECAP → DERIVE`.** Make the box, lock a secret in, open it, turn the secret into a working key.

---

## How it works under the hood (RE-style)

### Layer 1: the hard problem (Module-LWE)

Lattice crypto hides a secret in **noisy linear equations**:

```
t = A·s + e        (mod q)
```

| Symbol | What it is |
| --- | --- |
| `A` | Public random matrix of polynomials (rebuilt from a 32-byte seed, so it's cheap to send) |
| `s` | **Secret**: small random polynomials |
| `e` | **Error**: small random noise |
| `t` | Public result |

Without `e` it's school algebra: solve for `s`. With a little noise, recovering `s` from `(A, t)` is **Learning With Errors**, and no known classical *or quantum* algorithm solves it efficiently. That's the whole security bet.

The parameters that stay fixed across all versions: polynomials have **n = 256** coefficients, arithmetic is **mod q = 3329**, and the matrix is **k × k**:

| Variant | k | NIST category (≈ as hard as breaking) | Public key | Ciphertext |
| --- | --- | --- | --- | --- |
| ML-KEM-512 | 2 | 1 (AES-128) | 800 B | 768 B |
| **ML-KEM-768** | 3 | 3 (AES-192) | **1184 B** | **1088 B** |
| ML-KEM-1024 | 4 | 5 (AES-256) | 1568 B | 1568 B |

**Memory hook:** "k grows the matrix." 2 → 3 → 4 maps to 512 → 768 → 1024 (that's k × 256).

### Layer 2: the inner encryption (K-PKE)

- **Encrypt** a 32-byte message `m`: pick fresh small noise, compute `u = Aᵀ·r + e₁` and `v = tᵀ·r + e₂ + encode(m)`. Ciphertext = `(u, v)`, compressed.
- **Decrypt:** compute `v − sᵀ·u`. The big terms cancel and what's left is `encode(m)` plus small noise, so rounding recovers `m`.

**Why rounding works:** each bit of `m` is encoded as 0 or ⌈q/2⌉ ≈ 1665. The leftover noise is small, so a value near 0 reads as 0 and near 1665 reads as 1.

### Layer 3: the KEM wrapper (Fujisaki–Okamoto transform)

This is what makes it safe against an attacker who sends crafted ciphertexts (**IND-CCA2** security):

```
Encaps(ek):
  m        ← 32 random bytes
  (K, r)   ← G(m ‖ H(ek))          # hash decides BOTH the secret and the encryption randomness
  c        ← K-PKE.Encrypt(ek, m, r)
  return (K, c)

Decaps(dk, c):
  m'       ← K-PKE.Decrypt(dk, c)
  (K', r') ← G(m' ‖ H(ek))
  c'       ← K-PKE.Encrypt(ek, m', r')     # re-encrypt and compare
  if c' == c:  return K'
  else:        return J(z ‖ c)             # implicit rejection: pseudo-random secret from hidden z
```

**That last line is exactly what the tamper test showed.** One flipped bit → re-encryption doesn't match → Alice gets `J(z ‖ c)`, a secret that looks random. No error message means no oracle: the attacker can't learn anything by probing which ciphertexts "fail".

**Memory hook:** *"Decrypt, re-encrypt, compare. If it doesn't match, lie convincingly."*

---

## What the demo showed

| Check | Result |
| --- | --- |
| ML-KEM-768 available in OpenSSL 3.5.10 | ✅ |
| KeyGen → `alice.key` / `alice.pub` | ✅ |
| Encaps with the public key only | ✅ 1088-byte ciphertext, 32-byte secret |
| Decaps → same secret | ✅ sha256 `08dbb38f…` on both sides |
| HKDF → AES-256 key → message round trip | ✅ |
| Tamper one bit → implicit rejection | ✅ "success", but secret `62b9aa62…` ≠ `08dbb38f…` |

### Size: the real cost of going post-quantum

| | X25519 | ML-KEM-768 | Hybrid `X25519MLKEM768` (what TLS uses) |
| --- | --- | --- | --- |
| Client sends | 32 B | 1184 B | 32 + 1184 = **1216 B** |
| Server replies | 32 B | 1088 B | 32 + 1088 = **1120 B** |

About 35–38× bigger on the wire, but still around one network packet each way. That's why browsers could switch it on by default.

### Speed (this machine, one core)

| Operation | Time | Per second |
| --- | --- | --- |
| KeyGen | 0.061 ms | ~16,400 |
| Encaps | 0.038 ms | ~26,600 |
| Decaps | 0.059 ms | ~17,100 |

Post-quantum does **not** mean slow. Lattice maths is cheap; the cost is in bytes, not CPU.

---

## Why hybrid?

Production TLS and SSH combine ML-KEM **with** X25519 (`X25519MLKEM768`, `mlkem768x25519-sha256`) and hash both secrets together. An attacker has to break **both**: X25519 protects against an unexpected flaw in the newer lattice maths, and ML-KEM protects against a future quantum computer. The crypto inventory showed this machine already does that by default.

---

## Limits of this demo

- The message step uses AES-CBC for simplicity. Real protocols use an AEAD cipher (AES-GCM, ChaCha20-Poly1305) so tampering with the *message* is also caught.
- One run, one machine. The speed numbers are indicative, not a benchmark.
- ML-KEM fixes **key exchange** only. Signatures (SSH keys, GPG, certificates) need ML-DSA or SLH-DSA, which is the next step of the migration.

## Run it yourself

```bash
openssl version                 # needs 3.5 or newer
bash mlkem_demo.sh              # writes mlkem-demo-YYYY-MM-DD.md, deletes its demo keys
bash mlkem_demo.sh --keep       # keep the demo files to poke at
```

## ⚡ 60-second card

```
ML-KEM       = FIPS 203, post-quantum KEM (was CRYSTALS-Kyber). Replaces DH/ECDH key exchange.
FLOW         GEN → ENCAP → DECAP → DERIVE   (lockbox handed out open)
HARD PROBLEM t = A·s + e mod q   (Module-LWE: noisy equations, hard even for quantum)
NUMBERS      n=256, q=3329, k=2/3/4 → ML-KEM-512/768/1024 → NIST cat 1/3/5
768 SIZES    ek 1184 B · ct 1088 B · secret 32 B · ~0.04–0.06 ms per op
SAFETY       Fujisaki–Okamoto: decrypt, re-encrypt, compare → mismatch = implicit rejection J(z‖c)
HYBRID       X25519MLKEM768: must break BOTH. Already default in OpenSSL 3.5 TLS + OpenSSH 10
NOT COVERED  signatures → ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)
```
