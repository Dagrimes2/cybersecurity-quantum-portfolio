# Cryptographic Inventory — Parrot Security 7.5 (echo)

Generated: 2026-12-10 · Script: crypto_inventory.sh (read-only)

## 1. System

```text
OS:      Parrot Security 7.5 (echo)
Kernel:  7.1.13+parrot7-amd64
Arch:    x86_64
OpenSSL: OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
OpenSSH: OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026
GnuPG:   gpg (GnuPG) 2.4.7
```

## 2. Crypto libraries and tools installed

```text
cryptsetup 2:2.7.5-2
cryptsetup-bin 2:2.7.5-2
cryptsetup-initramfs 2:2.7.5-2
cryptsetup-nuke-password 8
gnupg 2.4.7-21+deb13u1
gnutls-bin 3.8.9-3+deb13u4
gpg 2.4.7-21+deb13u1+b6
libbotan-2-19 2.19.5+dfsg-4
libbotan-3-12 3.12.0+dfsg-2~deb13u1
libcrypt1 1:4.4.38-1
libgcrypt20 1.11.0-7+deb13u1
libgnutls30t64 3.8.9-3+deb13u4
libgnutls-dane0t64 3.8.9-3+deb13u4
libmbedcrypto16 3.6.6-0.1~deb13u1
libnss3 2:3.110-1+deb13u5
libsodium23 1.0.18-1+deb13u1
libssl3t64 3.5.10-1~deb13u1
openssh-client 1:10.0p1-7+deb13u4
openssh-server 1:10.0p1-7+deb13u4
openssl 3.5.10-1~deb13u1
openssl-provider-legacy 3.5.10-1~deb13u1
python3-cryptography 43.0.0-3+deb13u1
python3-nacl 1.5.0-7
python3-pycryptodome 3.20.0+dfsg-3
wireguard-tools 1.0.20210914-3
```

Python crypto modules:
```text
cryptography    43.0.0
pycryptodome    not installed
PyNaCl          1.5.0
liboqs-python   not installed
qiskit          not installed
```

## 3. OpenSSL

### Providers
```text
Providers:
  default
    name: OpenSSL Default Provider
    version: 3.5.10
    status: active
  legacy
    name: OpenSSL Legacy Provider
    version: 3.5.10
    status: active
```

### Key encapsulation (KEM) algorithms
```text
  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  { 1.2.840.10045.2.1, EC, id-ecPublicKey } @ default
  { 1.3.101.110, X25519 } @ default
  { 1.3.101.111, X448 } @ default
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  X448MLKEM1024 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
```

### Post-quantum algorithms available
```text
ml-dsa-44
ML-DSA-44
ml-dsa-65
ML-DSA-65
ml-dsa-87
ML-DSA-87
ml-kem-1024
ML-KEM-1024
MLKEM1024
ml-kem-512
ML-KEM-512
MLKEM512
ml-kem-768
ML-KEM-768
MLKEM768
SecP256r1MLKEM768
slh-dsa-sha2-128f
SLH-DSA-SHA2-128f
slh-dsa-sha2-128s
SLH-DSA-SHA2-128s
slh-dsa-sha2-192f
SLH-DSA-SHA2-192f
slh-dsa-sha2-192s
SLH-DSA-SHA2-192s
slh-dsa-sha2-256f
SLH-DSA-SHA2-256f
slh-dsa-sha2-256s
SLH-DSA-SHA2-256s
slh-dsa-shake-128f
SLH-DSA-SHAKE-128f
slh-dsa-shake-128s
SLH-DSA-SHAKE-128s
slh-dsa-shake-192f
SLH-DSA-SHAKE-192f
slh-dsa-shake-192s
SLH-DSA-SHAKE-192s
slh-dsa-shake-256f
SLH-DSA-SHAKE-256f
slh-dsa-shake-256s
SLH-DSA-SHAKE-256s
X25519MLKEM768
```

### TLS groups (key exchange)
```text
secp256r1
secp384r1
secp521r1
x25519
x448
brainpoolP256r1tls13
brainpoolP384r1tls13
brainpoolP512r1tls13
ffdhe2048
ffdhe3072
ffdhe4096
ffdhe6144
ffdhe8192
MLKEM512
MLKEM768
MLKEM1024
SecP256r1MLKEM768
X25519MLKEM768
SecP384r1MLKEM1024
```

## 4. OpenSSH

### Client: supported key exchange algorithms
```text
diffie-hellman-group1-sha1
diffie-hellman-group14-sha1
diffie-hellman-group14-sha256
diffie-hellman-group16-sha512
diffie-hellman-group18-sha512
diffie-hellman-group-exchange-sha1
diffie-hellman-group-exchange-sha256
ecdh-sha2-nistp256
ecdh-sha2-nistp384
ecdh-sha2-nistp521
curve25519-sha256
curve25519-sha256@libssh.org
sntrup761x25519-sha512
sntrup761x25519-sha512@openssh.com
mlkem768x25519-sha256
```

### Client: effective defaults (what it will actually offer)
```text
  ciphers chacha20-poly1305@openssh.com
  aes128-gcm@openssh.com
  aes256-gcm@openssh.com
  aes128-ctr
  aes192-ctr
  aes256-ctr
  hostkeyalgorithms ssh-ed25519-cert-v01@openssh.com
  ecdsa-sha2-nistp256-cert-v01@openssh.com
  ecdsa-sha2-nistp384-cert-v01@openssh.com
  ecdsa-sha2-nistp521-cert-v01@openssh.com
  sk-ssh-ed25519-cert-v01@openssh.com
  sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
  rsa-sha2-512-cert-v01@openssh.com
  rsa-sha2-256-cert-v01@openssh.com
  ssh-ed25519
  ecdsa-sha2-nistp256
  ecdsa-sha2-nistp384
  ecdsa-sha2-nistp521
  sk-ssh-ed25519@openssh.com
  sk-ecdsa-sha2-nistp256@openssh.com
  rsa-sha2-512
  rsa-sha2-256
  kexalgorithms mlkem768x25519-sha256
  sntrup761x25519-sha512
  sntrup761x25519-sha512@openssh.com
  curve25519-sha256
  curve25519-sha256@libssh.org
  ecdh-sha2-nistp256
  ecdh-sha2-nistp384
  ecdh-sha2-nistp521
  diffie-hellman-group-exchange-sha256
  diffie-hellman-group16-sha512
  diffie-hellman-group18-sha512
  diffie-hellman-group14-sha256
  macs umac-64-etm@openssh.com
  umac-128-etm@openssh.com
  hmac-sha2-256-etm@openssh.com
  hmac-sha2-512-etm@openssh.com
  hmac-sha1-etm@openssh.com
  umac-64@openssh.com
  umac-128@openssh.com
  hmac-sha2-256
  hmac-sha2-512
  hmac-sha1
  pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com
  ecdsa-sha2-nistp256-cert-v01@openssh.com
  ecdsa-sha2-nistp384-cert-v01@openssh.com
  ecdsa-sha2-nistp521-cert-v01@openssh.com
  sk-ssh-ed25519-cert-v01@openssh.com
  sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
  rsa-sha2-512-cert-v01@openssh.com
  rsa-sha2-256-cert-v01@openssh.com
  ssh-ed25519
  ecdsa-sha2-nistp256
  ecdsa-sha2-nistp384
  ecdsa-sha2-nistp521
  sk-ssh-ed25519@openssh.com
  sk-ecdsa-sha2-nistp256@openssh.com
  rsa-sha2-512
  rsa-sha2-256
```

### Server host keys
```text
ssh_host_ecdsa_key.pub: 256 bits (ECDSA)
ssh_host_ed25519_key.pub: 256 bits (ED25519)
ssh_host_rsa_key.pub: 3072 bits (RSA)
```

### User SSH keys (~/.ssh/*.pub)
```text
user-key-1.pub: 256 bits (ED25519)
user-key-2.pub: 256 bits (ED25519)
user-key-3.pub: 256 bits (ED25519)
user-key-4.pub: 256 bits (ED25519)
```

### Key types in known_hosts and authorized_keys (counts only)
```text
known_hosts:
      8   ecdsa-sha2-nistp256
     13   ssh-ed25519
      8   ssh-rsa
authorized_keys:
      1   ssh-ed25519
```

### Server: effective sshd config (sudo)
```text
  ciphers chacha20-poly1305@openssh.com
  aes128-gcm@openssh.com
  aes256-gcm@openssh.com
  aes128-ctr
  aes192-ctr
  aes256-ctr
  macs umac-64-etm@openssh.com
  umac-128-etm@openssh.com
  hmac-sha2-256-etm@openssh.com
  hmac-sha2-512-etm@openssh.com
  hmac-sha1-etm@openssh.com
  umac-64@openssh.com
  umac-128@openssh.com
  hmac-sha2-256
  hmac-sha2-512
  hmac-sha1
  kexalgorithms mlkem768x25519-sha256
  sntrup761x25519-sha512
  sntrup761x25519-sha512@openssh.com
  curve25519-sha256
  curve25519-sha256@libssh.org
  ecdh-sha2-nistp256
  ecdh-sha2-nistp384
  ecdh-sha2-nistp521
  hostkeyalgorithms ssh-ed25519-cert-v01@openssh.com
  ecdsa-sha2-nistp256-cert-v01@openssh.com
  ecdsa-sha2-nistp384-cert-v01@openssh.com
  ecdsa-sha2-nistp521-cert-v01@openssh.com
  sk-ssh-ed25519-cert-v01@openssh.com
  sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
  rsa-sha2-512-cert-v01@openssh.com
  rsa-sha2-256-cert-v01@openssh.com
  ssh-ed25519
  ecdsa-sha2-nistp256
  ecdsa-sha2-nistp384
  ecdsa-sha2-nistp521
  sk-ssh-ed25519@openssh.com
  sk-ecdsa-sha2-nistp256@openssh.com
  rsa-sha2-512
  rsa-sha2-256
  pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com
  ecdsa-sha2-nistp256-cert-v01@openssh.com
  ecdsa-sha2-nistp384-cert-v01@openssh.com
  ecdsa-sha2-nistp521-cert-v01@openssh.com
  sk-ssh-ed25519-cert-v01@openssh.com
  sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
  rsa-sha2-512-cert-v01@openssh.com
  rsa-sha2-256-cert-v01@openssh.com
  ssh-ed25519
  ecdsa-sha2-nistp256
  ecdsa-sha2-nistp384
  ecdsa-sha2-nistp521
  sk-ssh-ed25519@openssh.com
  sk-ecdsa-sha2-nistp256@openssh.com
  rsa-sha2-512
  rsa-sha2-256
```

## 5. GnuPG keys (algorithms only — no user IDs or fingerprints)

```text
      3 primary  RSA  4096 bits
      2 subkey   RSA  3072 bits
      2 subkey   RSA  4096 bits
```

## 6. System CA trust store (who your TLS trusts)

```text
     65 rsaEncryption 4096 bit
     41 rsaEncryption 2048 bit
     38 id-ecPublicKey 384 bit
      4 id-ecPublicKey 256 bit
```

## 7. Disk and network encryption

### Encrypted block devices
```text
swap_crypt crypt swap
```

### LUKS header parameters (sudo)
```text
(no LUKS volumes — nothing to dump)
```

### VPN / IPsec tooling
```text
WireGuard: installed (Curve25519 key exchange + ChaCha20-Poly1305)
OpenVPN: installed
```

## 8. Kernel crypto API

Registered algorithm names: 34

```text
aes cbc(aes) cbcmac(aes) ccm(aes) dh ecb(aes) ecdh-nist-p192 ecdh-nist-p256 ecdh-nist-p384 ecdsa-nis
t-p192 ecdsa-nist-p256 ecdsa-nist-p384 ecdsa-nist-p521 gcm(aes) md5 rsa sha1 sha256 xts(aes)
```

## 9. Live TLS handshake test (hybrid post-quantum key exchange)

### cloudflare.com
```text
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
```

### google.com
```text
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
```

## Quantum-readiness summary

| Check | Result | Quantum risk |
| --- | --- | --- |
| OpenSSL has PQ algorithms (ML-KEM / ML-DSA / SLH-DSA) | yes (ml-dsa-44,ML-DSA-44,ml-dsa-65,ML-DSA-65,ml-dsa-87,ML-DSA-87, ML-KEM-512/768/1024, SLH-DSA) | No PQ = all TLS key exchange relies on ECDH (Shor-breakable) |
| SSH client offers hybrid PQ key exchange (mlkem768x25519 / sntrup761x25519) | yes (mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com) | Without it, recorded SSH sessions are exposed to harvest-now-decrypt-later |
| SSH server offers hybrid PQ key exchange | yes | Same as above, for inbound sessions |
| SSH RSA host key present | yes | RSA and Ed25519 signatures are both Shor-breakable; no PQ SSH signatures are standard yet |
| User SSH keys: RSA / ECC | 0 / 4 | All classical; authentication risk only once a large quantum computer exists |
| GPG keys: RSA-family / ECC | 7 / 0 | Encrypted data and signatures made today are harvest-now-decrypt-later targets |
| liboqs installed | no | Needed for experiments beyond what OpenSSL ships |
| LUKS disk encryption | none found (only swap is encrypted, via dm-crypt) | Symmetric (AES-XTS): Grover only halves strength, AES-256 stays safe. Corrected by hand: the script originally reported "present" because it counted the encrypted swap mapping as LUKS |
| Live TLS hybrid PQ handshake | yes (default handshake negotiated hybrid ML-KEM with google.com) | |

### How to read this

| Category | Algorithms | Status |
| --- | --- | --- |
| Broken by Shor (large quantum computer) | RSA, DSA, DH, ECDH, X25519, ECDSA, Ed25519, Elgamal | Plan migration |
| Weakened by Grover (security halved) | AES-128, SHA-1 (already broken classically), 128-bit keys | Prefer 256-bit |
| Considered quantum-safe | AES-256, ChaCha20, SHA-384/512, SHA3 | Keep |
| Post-quantum standards | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205); hybrids X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519-sha512 | Target state |
