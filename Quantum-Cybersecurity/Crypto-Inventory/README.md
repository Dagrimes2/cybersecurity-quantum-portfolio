# Case Study: Post-Quantum Cryptographic Inventory of a Linux Workstation

**Environment:** Parrot Security 7.5 (Debian 13 base) · OpenSSL 3.5.10 · OpenSSH 10.0p2 · GnuPG 2.4.7
**Role:** Defender: cryptographic discovery and quantum-readiness assessment
**Tooling:** [`crypto_inventory.sh`](crypto_inventory.sh), a read-only Bash script I built and ran for this assessment
**Date:** 2026-12-10

> The host name, user name, home path and key file names are redacted. No key fingerprints, GPG user IDs or private material were collected.

---

## Summary

Before you can migrate to post-quantum cryptography, you need to know what cryptography you have. I inventoried my daily-driver Linux workstation and checked every algorithm in use against the quantum threat model.

**The short answer:** key exchange is already quantum-resistant, but authentication isn't, and neither are long-lived encrypted data and the disk.

- **TLS:** live handshakes with Cloudflare and Google negotiated `X25519MLKEM768`, a hybrid of classical X25519 and post-quantum ML-KEM-768, with no configuration changes.
- **SSH:** the client and the server both offer `mlkem768x25519-sha256` first by default.
- **Still classical:** every SSH key, every GPG key and every trusted CA certificate is RSA or elliptic-curve. All of them can be broken by Shor's algorithm on a large quantum computer.
- **Disk:** no full-disk encryption. Only swap is encrypted.

---

## Skills demonstrated

- Cryptographic discovery: building an algorithm inventory across libraries, protocols, keys and trust stores
- Quantum threat modelling: Shor vs Grover, and harvest-now-decrypt-later
- Verifying with evidence: live TLS handshakes to prove negotiated algorithms, not just supported ones
- Mapping findings to the NIST post-quantum standards (FIPS 203/204/205) and the NIST IR 8547 transition timeline
- Validating tool output: catching and correcting a false positive in my own script
- Privacy-aware reporting: redacting identifiers before publishing

---

## Approach

1. **Collect read-only.** The script changes nothing and installs nothing. It queries what's already on the system:

   ```bash
   bash crypto_inventory.sh --sudo --network
   ```
   `--sudo` reads the SSH server's effective config and any LUKS headers. `--network` makes two real TLS connections to see what actually gets negotiated.

2. **Separate "supported" from "used."** An algorithm list only says what the library *could* do. Effective SSH configs (`ssh -G`, `sshd -T`) show what will be offered, and a live handshake shows what was agreed:

   ```bash
   openssl s_client -connect cloudflare.com:443 -brief </dev/null
   # Negotiated TLS1.3 group: X25519MLKEM768
   ```

3. **Classify every finding by quantum risk.**

   | Category | Algorithms | Why |
   | --- | --- | --- |
   | Broken by Shor | RSA, DH, ECDH, X25519, ECDSA, Ed25519 | Factoring and discrete log become easy |
   | Weakened by Grover | AES-128, 128-bit keys | Effective strength is halved |
   | Quantum-safe | AES-256, ChaCha20, SHA-384/512, SHA-3 | Margin survives Grover |
   | Post-quantum standards | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | Target state |

4. **Check the tool's output against the raw evidence** before writing a conclusion (see "Validating the tool").

---

## Findings

| Area | What's in use | Quantum status | Priority |
| --- | --- | --- | --- |
| TLS key exchange | `X25519MLKEM768` negotiated live; ML-KEM-512/768/1024 and hybrid groups available | ✅ Hybrid post-quantum | — |
| SSH key exchange | `mlkem768x25519-sha256` offered first by client and server, `sntrup761x25519` as fallback | ✅ Hybrid post-quantum | — |
| Symmetric ciphers | ChaCha20-Poly1305, AES-256-GCM, AES-128 | ✅ Safe (prefer 256-bit) | Low |
| Full-disk encryption | None. Only swap is encrypted (dm-crypt) | ⚠️ Data at rest unprotected (a classical gap, not a quantum one) | **High** |
| GPG keys | 7 RSA keys (3 × RSA-4096 primary, 4 RSA subkeys) | ❌ Shor-breakable; harvest-now-decrypt-later target | **High** |
| SSH user keys | 4 × Ed25519 | ❌ Shor-breakable (authentication only) | Medium |
| SSH host keys | RSA-3072, ECDSA P-256, Ed25519 | ❌ Shor-breakable | Medium |
| CA trust store | 106 RSA (2048/4096), 42 ECDSA (P-256/P-384) | ❌ Classical; fixed by the CA ecosystem, not locally | Track |
| OpenSSL legacy provider | Active | Not quantum-related; enables old algorithms | Low |
| PQ libraries | ML-KEM, ML-DSA, SLH-DSA in OpenSSL 3.5; liboqs not installed | ✅ Ready for experiments | — |
| VPN | WireGuard (Curve25519 + ChaCha20-Poly1305), OpenVPN | ❌ Classical key exchange | Low |

### Why key exchange and signatures are different risks

- **Key exchange is the urgent one.** An attacker can record encrypted traffic today and decrypt it once a large quantum computer exists ("harvest now, decrypt later"). Hybrid ML-KEM closes that for TLS and SSH on this machine, and it's already the default.
- **Signatures can wait a little longer.** Forging an SSH login or a signature needs a quantum computer *at the moment of the attack*, so a recorded session doesn't help. There's also no standardised post-quantum SSH signature in OpenSSH yet.
- **GPG is the exception.** Anything encrypted to these RSA keys and stored or sent anywhere is a harvest-now-decrypt-later target, however old it gets.

### The deadline

NIST published the final **NIST IR 8547** on 27 October 2026. It deprecates all quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035. That now includes RSA-3072, P-256 and Ed25519, which the 2024 draft had left alone until 2035. Every ❌ row above sits inside that window.

---

## Validating the tool

The first run reported **"LUKS disk encryption: present."** The raw section disagreed: the only encrypted block device was `swap_crypt`, and no LUKS headers were found to dump.

The cause was the detection rule. It counted any device of type `crypt` (a dm-crypt mapping) as LUKS, so the encrypted swap partition passed as full-disk encryption.

```bash
# Before: any dm-crypt mapping counted as "LUKS present"
lsblk -rno NAME,TYPE,FSTYPE | awk '$2=="crypt" || $3=="crypto_LUKS"'
# Fix: only a crypto_LUKS filesystem proves a LUKS volume
lsblk -rno NAME,TYPE,FSTYPE | awk '$3=="crypto_LUKS"'
```

That false positive would have hidden the highest-priority finding. Summary rows get read more than raw sections do, so the summary has to be checked against the evidence underneath it.

---

## Migration plan

1. **Encrypt data at rest.** Plan a LUKS2 reinstall or migration (AES-256-XTS, Argon2id), backing up first. AES-256 is already quantum-safe.
2. **Re-key GPG for encryption.** Re-encrypt anything long-lived that's encrypted to the RSA keys. Watch the GnuPG 2.5 branch for ML-KEM (Kyber) composite encryption keys.
3. **Prune legacy algorithms.** Unload the OpenSSL legacy provider if nothing needs it. Drop `hmac-sha1` from the SSH MAC list (it's still in the defaults).
4. **Pin hybrid key exchange.** Set `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512` in `ssh_config` and `sshd_config`, so a misconfigured peer can't quietly downgrade to classical-only.
5. **Track post-quantum signatures.** Replace Ed25519/RSA SSH keys and host keys once OpenSSH ships a standardised post-quantum signature type. Until then, Ed25519 is the right classical choice.
6. **Re-run the inventory** after each change and diff the reports.

---

## What I'd do on an enterprise estate

- Run the same collection across the fleet and aggregate it into one dataset, rather than reading host by host.
- Add network-side discovery (TLS and SSH scanning of internal services). Endpoints only show their own side of each connection.
- Rank systems by how long their data must stay secret. That number, not the algorithm, sets the migration deadline.

## Sources

- [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards (final, Oct 2026)](https://doi.org/10.6028/NIST.IR.8547)
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)

The full redacted inventory is in [crypto-inventory-2026-12-10-public.md](crypto-inventory-2026-12-10-public.md).
