# ML-KEM Demo — post-quantum key exchange on Parrot Security 7.5 (echo)

Generated: 2026-12-10 · Script: mlkem_demo.sh · OpenSSL: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)

> Demo keys are throwaway and deleted when the script ends. Shared secrets are shown only as a short prefix and a hash.

## 0. Does this OpenSSL have ML-KEM?

✅ ML-KEM-768 is available

## 1. Alice generates an ML-KEM-768 key pair

`$ openssl genpkey -algorithm ML-KEM-768 -out alice.key`
```text
(exit 0)
```

`$ openssl pkey -in alice.key -pubout -out alice.pub`
```text
(exit 0)
```

What OpenSSL says about the key (first lines only):
```text
ML-KEM-768 Public-Key:
ek:
    59:02:2a:ae:b3:24:1d:40:cb:0e:9c:85:6c:a9:54:
    f2:84:80:5f:83:03:fc:04:1c:6c:04:6d:91:93:73:
```

✅ Key pair created. Alice keeps `alice.key` secret and publishes `alice.pub`

## 2. Bob encapsulates with Alice's PUBLIC key

Bob gets two things: a **shared secret** (keeps it) and a **ciphertext** (sends it to Alice).

`$ openssl pkeyutl -encap -pubin -inkey alice.pub -out ct.bin -secret bob_secret.bin`
```text
(exit 0)
```

✅ Encapsulated: ciphertext 1088 bytes, Bob's secret 32 bytes (starts dd419e5de55adbba…)

## 3. Alice decapsulates with her PRIVATE key

`$ openssl pkeyutl -decap -inkey alice.key -in ct.bin -secret alice_secret.bin`
```text
(exit 0)
```

✅ MATCH: Alice's secret = Bob's secret (sha256 08dbb38f71a3f388…). They now share 32 bytes nobody else saw

## 4. Turn the secret into an AES-256 key and send a message

Real protocols never use the raw secret directly. They run it through a key derivation function (HKDF) first.

`$ openssl enc -aes-256-cbc -K 462C7053…(redacted) -iv 1ba81f181597f8c3bf568a4a6844b3ec -in message.txt -out message.enc`
```text
(exit 0)
```

`$ openssl enc -d -aes-256-cbc -K 462C7053…(redacted) -iv 1ba81f181597f8c3bf568a4a6844b3ec -in message.enc -out message.dec`
```text
(exit 0)
```

Alice reads:
```text
Meet at the usual place. This message is protected by a post-quantum key exchange.
```

✅ Bob encrypted with his key, Alice decrypted with hers, and they're the same key

> Demo shortcut: AES-CBC has no tamper protection. Real systems (TLS 1.3, SSH) use an AEAD cipher like AES-GCM or ChaCha20-Poly1305.

## 5. Tamper test: flip one bit of the ciphertext

`$ openssl pkeyutl -decap -inkey alice.key -in ct_bad.bin -secret bad_secret.bin`
```text
(exit 0)
```

✅ Decapsulation still 'succeeded', but the secret is DIFFERENT (sha256 62b9aa6279ecb5ba… vs 08dbb38f71a3f388…). This is **implicit rejection**: ML-KEM never says 'invalid ciphertext', it quietly returns a random-looking secret, so the attacker learns nothing and the conversation just fails later

## 6. Size check: ML-KEM vs X25519 (today's classical key exchange)

| Algorithm | Public key (DER file) | Ciphertext / key share | Shared secret | Quantum-safe |
| --- | --- | --- | --- | --- |
| X25519 | 44 B | 32 B (the public key itself) | 32 B | ❌ (Shor) |
| ML-KEM-512 | 822 B | 768 B | 32 B | ✅ |
| ML-KEM-768 | 1206 B | 1088 B | 32 B | ✅ |
| ML-KEM-1024 | 1590 B | 1568 B | 32 B | ✅ |

DER files add about 20 bytes of wrapping. The raw ML-KEM public keys are 800 / 1184 / 1568 bytes.

## 7. Speed (1-second runs)

```text
                               keygen    encaps    decaps keygens/s  encaps/s  decaps/s
                 ML-KEM-768 0.000061s 0.000038s 0.000059s   16368.7   26566.0   17082.0
```

## Result

**6 checks passed, 0 failed.**

| Step | Who | Uses | Produces |
| --- | --- | --- | --- |
| KeyGen | Alice | randomness | public key (share) + private key (keep) |
| Encaps | Bob | Alice's public key | ciphertext (send) + 32-byte shared secret (keep) |
| Decaps | Alice | her private key + the ciphertext | the same 32-byte shared secret |
