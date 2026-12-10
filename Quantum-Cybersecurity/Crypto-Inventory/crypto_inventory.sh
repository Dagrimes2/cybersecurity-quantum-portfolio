#!/usr/bin/env bash
# crypto_inventory.sh — read-only cryptographic inventory for Debian-based Linux (Parrot OS, Kali, Debian, Ubuntu)
#
# Collects which crypto libraries, algorithms, keys and protocols this machine uses,
# and flags what is quantum-vulnerable vs. post-quantum ready.
#
# Usage:
#   bash crypto_inventory.sh              # no root, no network
#   bash crypto_inventory.sh --sudo       # also read sshd effective config and LUKS headers (asks for sudo)
#   bash crypto_inventory.sh --network    # also test TLS handshakes for hybrid post-quantum key exchange
#
# Output: ./crypto-inventory-YYYY-MM-DD.md
# Nothing is changed on the system. Hostname, username and home path are redacted in the report,
# and key fingerprints / GPG user IDs are never printed.

set -u
USE_SUDO=0
USE_NET=0
for a in "$@"; do
  case "$a" in
    --sudo) USE_SUDO=1 ;;
    --network) USE_NET=1 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "Unknown option: $a" >&2; exit 1 ;;
  esac
done

DATE=$(date +%F)
OUT="crypto-inventory-${DATE}.md"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
have() { command -v "$1" >/dev/null 2>&1; }
# Write a fenced block from stdin
block() { echo '```text'; cat; echo '```'; echo; }

# Summary flags (filled in as we go)
declare -A F
F[openssl_pq]="no"
F[ssh_client_pq_kex]="no"
F[ssh_server_pq_kex]="not checked"
F[ssh_rsa_hostkey]="no"
F[user_rsa_keys]=0
F[user_ecc_keys]=0
F[gpg_rsa]=0
F[gpg_ecc]=0
F[liboqs]="no"
F[luks]="none found"
F[tls_pq]="not tested"

{
echo "# Cryptographic Inventory — $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}")"
echo
echo "Generated: ${DATE} · Script: crypto_inventory.sh (read-only)"
echo

# ---------------------------------------------------------------------------
echo "## 1. System"
echo
{
  . /etc/os-release 2>/dev/null && echo "OS:      ${PRETTY_NAME:-unknown}"
  echo "Kernel:  $(uname -r)"
  echo "Arch:    $(uname -m)"
  have openssl && echo "OpenSSL: $(openssl version 2>/dev/null)"
  have ssh     && echo "OpenSSH: $(ssh -V 2>&1)"
  have gpg     && echo "GnuPG:   $(gpg --version 2>/dev/null | head -n1)"
} | block

# ---------------------------------------------------------------------------
echo "## 2. Crypto libraries and tools installed"
echo
if have dpkg-query; then
  dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null \
    | grep -E '^(openssl|libssl[0-9]|gnutls-bin|libgnutls|libgcrypt|libnss3 |libsodium|liboqs|libwolfssl|wolfssl|openssh-(client|server)|gnupg |gpg |cryptsetup|wireguard|strongswan|libcrypt1|python3-cryptography|python3-nacl|python3-pycryptodome|libmbedcrypto|libbotan)' \
    | sort | block
  dpkg-query -W -f='${Package}\n' 2>/dev/null | grep -qi '^liboqs' && F[liboqs]="yes (system package)"
fi
if have python3; then
  echo "Python crypto modules:"
  python3 - <<'PY' 2>/dev/null | block
import importlib
for name, mod in [("cryptography","cryptography"),("pycryptodome","Crypto"),("PyNaCl","nacl"),("liboqs-python","oqs"),("qiskit","qiskit")]:
    try:
        m = importlib.import_module(mod)
        print(f"{name:15} {getattr(m,'__version__','installed')}")
    except Exception:
        print(f"{name:15} not installed")
PY
fi
if ls /usr/local/lib/liboqs* /usr/lib/*/liboqs* >/dev/null 2>&1; then F[liboqs]="yes"; fi

# ---------------------------------------------------------------------------
echo "## 3. OpenSSL"
echo
if have openssl; then
  echo "### Providers"
  openssl list -providers 2>/dev/null | block
  echo "### Key encapsulation (KEM) algorithms"
  openssl list -kem-algorithms 2>/dev/null > "$TMP/kem" || true
  if [ -s "$TMP/kem" ]; then block < "$TMP/kem"; else echo "_Not listed by this OpenSSL version._"; echo; fi
  echo "### Post-quantum algorithms available"
  openssl list -kem-algorithms -signature-algorithms -key-managers 2>/dev/null \
    | grep -ioE 'ML-KEM-?[0-9]*|MLKEM[0-9]*|X25519MLKEM768|SecP256r1MLKEM768|ML-DSA-?[0-9]*|SLH-DSA[-A-Za-z0-9]*|kyber[0-9]*|dilithium[0-9]*|falcon[0-9]*|sphincs[A-Za-z0-9]*' \
    | sort -u > "$TMP/pq" || true
  if [ -s "$TMP/pq" ]; then block < "$TMP/pq"; F[openssl_pq]="yes ($(paste -sd, "$TMP/pq" | cut -c1-80))"
  else echo "_None. OpenSSL 3.5+ adds ML-KEM / ML-DSA / SLH-DSA natively; older versions need the oqs-provider._"; echo; fi
  echo "### TLS groups (key exchange)"
  if openssl list -tls-groups >/dev/null 2>&1; then openssl list -tls-groups 2>/dev/null | tr ':' '\n' | block
  else echo "_\`openssl list -tls-groups\` not supported by this version._"; echo; fi
else
  echo "_OpenSSL not installed._"; echo
fi

# ---------------------------------------------------------------------------
echo "## 4. OpenSSH"
echo
if have ssh; then
  echo "### Client: supported key exchange algorithms"
  ssh -Q kex 2>/dev/null | block
  echo "### Client: effective defaults (what it will actually offer)"
  ssh -G inventory.invalid 2>/dev/null | grep -E '^(kexalgorithms|hostkeyalgorithms|ciphers|macs|pubkeyacceptedalgorithms) ' | tr ',' '\n' | sed 's/^/  /' | block
  if ssh -G inventory.invalid 2>/dev/null | grep -E '^kexalgorithms ' | grep -qiE 'mlkem|sntrup'; then
    F[ssh_client_pq_kex]="yes ($(ssh -G inventory.invalid 2>/dev/null | grep -E '^kexalgorithms ' | tr ',' '\n' | grep -iE 'mlkem|sntrup' | sed 's/^kexalgorithms //' | paste -sd, -))"
  fi

  echo "### Server host keys"
  if ls /etc/ssh/ssh_host_*_key.pub >/dev/null 2>&1; then
    for f in /etc/ssh/ssh_host_*_key.pub; do
      ssh-keygen -lf "$f" 2>/dev/null | awk -v f="$(basename "$f")" '{print f": "$1" bits "$NF}'
    done > "$TMP/hostkeys"
    block < "$TMP/hostkeys"
    grep -q '(RSA)' "$TMP/hostkeys" && F[ssh_rsa_hostkey]="yes"
  else
    echo "_No SSH host keys (sshd not installed or never started)._"; echo
  fi

  echo "### User SSH keys (~/.ssh/*.pub)"
  if ls "$HOME"/.ssh/*.pub >/dev/null 2>&1; then
    for f in "$HOME"/.ssh/*.pub; do
      ssh-keygen -lf "$f" 2>/dev/null | awk -v f="$(basename "$f")" '{print f": "$1" bits "$NF}'
    done > "$TMP/userkeys"
    block < "$TMP/userkeys"
    F[user_rsa_keys]=$(grep -c '(RSA)' "$TMP/userkeys" || true)
    F[user_ecc_keys]=$(grep -cE '\((ED25519|ECDSA|ED25519-SK|ECDSA-SK)\)' "$TMP/userkeys" || true)
  else
    echo "_No user public keys found._"; echo
  fi

  echo "### Key types in known_hosts and authorized_keys (counts only)"
  for f in "$HOME/.ssh/known_hosts" "$HOME/.ssh/authorized_keys"; do
    [ -f "$f" ] || continue
    echo "$(basename "$f"):"
    awk '{for(i=1;i<=NF;i++) if($i ~ /^(ssh-|ecdsa-|sk-)/){print "  "$i; break}}' "$f" | sort | uniq -c
  done | block

  if [ "$USE_SUDO" -eq 1 ] && have sshd; then
    echo "### Server: effective sshd config (sudo)"
    sudo sshd -T 2>/dev/null | grep -E '^(kexalgorithms|hostkeyalgorithms|ciphers|macs|pubkeyacceptedalgorithms) ' | tr ',' '\n' | sed 's/^/  /' > "$TMP/sshd"
    if [ -s "$TMP/sshd" ]; then block < "$TMP/sshd"
      if grep -qiE 'mlkem|sntrup' "$TMP/sshd"; then F[ssh_server_pq_kex]="yes"; else F[ssh_server_pq_kex]="no"; fi
    else echo "_Could not read sshd config._"; echo; F[ssh_server_pq_kex]="unknown"; fi
  fi
else
  echo "_OpenSSH not installed._"; echo
fi

# ---------------------------------------------------------------------------
echo "## 5. GnuPG keys (algorithms only — no user IDs or fingerprints)"
echo
if have gpg; then
  gpg --list-keys --with-colons 2>/dev/null | awk -F: '
    function algo(n){ return n==1?"RSA":n==16?"Elgamal":n==17?"DSA":n==18?"ECDH":n==19?"ECDSA":n==22?"EdDSA":"algo"n }
    $1=="pub"||$1=="sub"{ c=($17!=""?" "$17:""); print ($1=="pub"?"primary":"subkey ")"  "algo($4)"  "$3" bits"c }' > "$TMP/gpg"
  if [ -s "$TMP/gpg" ]; then
    sort "$TMP/gpg" | uniq -c | block
    F[gpg_rsa]=$(grep -cE '  (RSA|DSA|Elgamal)  ' "$TMP/gpg" || true)
    F[gpg_ecc]=$(grep -cE '  (ECDH|ECDSA|EdDSA)  ' "$TMP/gpg" || true)
  else
    echo "_No keys in your public keyring._"; echo
  fi
else
  echo "_GnuPG not installed._"; echo
fi

# ---------------------------------------------------------------------------
echo "## 6. System CA trust store (who your TLS trusts)"
echo
BUNDLE=/etc/ssl/certs/ca-certificates.crt
if [ -f "$BUNDLE" ] && have openssl; then
  awk -v d="$TMP" '/BEGIN CERT/{n++} {print > (d"/ca"n".pem")}' "$BUNDLE"
  for c in "$TMP"/ca*.pem; do
    openssl x509 -in "$c" -noout -text 2>/dev/null \
      | awk '/Public Key Algorithm/{a=$NF} /Public-Key:/{gsub(/[()]/,"",$2); b=$2} END{print a" "b" bit"}'
  done | sort | uniq -c | sort -rn | block
else
  echo "_CA bundle not found._"; echo
fi

# ---------------------------------------------------------------------------
echo "## 7. Disk and network encryption"
echo
if have lsblk; then
  echo "### Encrypted block devices"
  # A LUKS volume shows up as a partition with FSTYPE crypto_LUKS. An open dm-crypt mapping (TYPE crypt)
  # can also be plain dm-crypt, e.g. swap with a random key per boot, so it does not prove LUKS.
  lsblk -rno NAME,TYPE,FSTYPE 2>/dev/null | awk '$2=="crypt" || $3=="crypto_LUKS"' > "$TMP/crypt"
  awk '$3=="crypto_LUKS"' "$TMP/crypt" > "$TMP/luks"
  if [ -s "$TMP/crypt" ]; then block < "$TMP/crypt"; else echo "_No encrypted block devices detected._"; echo; fi
  if [ -s "$TMP/luks" ]; then
    F[luks]="present ($(wc -l < "$TMP/luks") volume(s))"
  elif [ -s "$TMP/crypt" ]; then
    F[luks]="none found (dm-crypt only: $(awk '$2=="crypt"{printf "%s%s", sep, $1; sep=", "}' "$TMP/crypt"))"
  fi
  if [ "$USE_SUDO" -eq 1 ] && have cryptsetup && [ -s "$TMP/luks" ]; then
    echo "### LUKS header parameters (sudo)"
    awk '{print $1}' "$TMP/luks" | while read -r dev; do
      echo "/dev/$dev:"
      sudo cryptsetup luksDump "/dev/$dev" 2>/dev/null | grep -E '^\s*(Version|cipher|Cipher|Cipher key|PBKDF|Hash):' | sed 's/^/  /'
    done | block
  fi
fi
echo "### VPN / IPsec tooling"
{
  have wg && echo "WireGuard: installed (Curve25519 key exchange + ChaCha20-Poly1305)"
  ls /etc/wireguard/*.conf >/dev/null 2>&1 && echo "WireGuard configs: $(ls /etc/wireguard/*.conf 2>/dev/null | wc -l)"
  have ipsec && echo "strongSwan/IPsec: installed"
  have openvpn && echo "OpenVPN: installed"
  true
} > "$TMP/vpn"
if [ -s "$TMP/vpn" ]; then block < "$TMP/vpn"; else echo "_None found._"; echo; fi

# ---------------------------------------------------------------------------
echo "## 8. Kernel crypto API"
echo
if [ -r /proc/crypto ]; then
  echo "Registered algorithm names: $(grep '^name' /proc/crypto | sort -u | wc -l)"
  echo
  grep '^name' /proc/crypto | awk '{print $3}' | sort -u \
    | grep -E '^(aes|gcm|ccm|chacha20|poly1305|sha1|sha256|sha512|sha3|blake2|rsa|ecdh|ecdsa|curve25519|dh|xts|cbc|ecb|md5|des|des3_ede)' \
    | paste -sd' ' | fold -w 100 | block
fi

# ---------------------------------------------------------------------------
if [ "$USE_NET" -eq 1 ] && have openssl && have timeout; then
  echo "## 9. Live TLS handshake test (hybrid post-quantum key exchange)"
  echo
  for h in cloudflare.com google.com; do
    echo "### $h"
    timeout 10 openssl s_client -connect "$h:443" -servername "$h" </dev/null 2>/dev/null \
      | grep -E 'Protocol|Negotiated TLS1.3 group|Server Temp Key|Peer signature type|Cipher is' | sed 's/^ *//' > "$TMP/tls"
    if [ -s "$TMP/tls" ]; then block < "$TMP/tls"; else echo "_No response._"; echo; fi
    grep -qi 'MLKEM' "$TMP/tls" && F[tls_pq]="yes (default handshake negotiated hybrid ML-KEM with $h)"
  done
  [ "${F[tls_pq]}" = "not tested" ] && F[tls_pq]="no (default handshakes used classical ECDH)"
fi

# ---------------------------------------------------------------------------
echo "## Quantum-readiness summary"
echo
echo "| Check | Result | Quantum risk |"
echo "| --- | --- | --- |"
echo "| OpenSSL has PQ algorithms (ML-KEM / ML-DSA / SLH-DSA) | ${F[openssl_pq]} | No PQ = all TLS key exchange relies on ECDH (Shor-breakable) |"
echo "| SSH client offers hybrid PQ key exchange (mlkem768x25519 / sntrup761x25519) | ${F[ssh_client_pq_kex]} | Without it, recorded SSH sessions are exposed to harvest-now-decrypt-later |"
echo "| SSH server offers hybrid PQ key exchange | ${F[ssh_server_pq_kex]} | Same as above, for inbound sessions |"
echo "| SSH RSA host key present | ${F[ssh_rsa_hostkey]} | RSA and Ed25519 signatures are both Shor-breakable; no PQ SSH signatures are standard yet |"
echo "| User SSH keys: RSA / ECC | ${F[user_rsa_keys]} / ${F[user_ecc_keys]} | All classical; authentication risk only once a large quantum computer exists |"
echo "| GPG keys: RSA-family / ECC | ${F[gpg_rsa]} / ${F[gpg_ecc]} | Encrypted data and signatures made today are harvest-now-decrypt-later targets |"
echo "| liboqs installed | ${F[liboqs]} | Needed for experiments beyond what OpenSSL ships |"
echo "| LUKS disk encryption | ${F[luks]} | Symmetric (AES-XTS): Grover only halves strength, AES-256 stays safe |"
echo "| Live TLS hybrid PQ handshake | ${F[tls_pq]} | |"
echo
echo "### How to read this"
echo
echo "| Category | Algorithms | Status |"
echo "| --- | --- | --- |"
echo "| Broken by Shor (large quantum computer) | RSA, DSA, DH, ECDH, X25519, ECDSA, Ed25519, Elgamal | Plan migration |"
echo "| Weakened by Grover (security halved) | AES-128, SHA-1 (already broken classically), 128-bit keys | Prefer 256-bit |"
echo "| Considered quantum-safe | AES-256, ChaCha20, SHA-384/512, SHA3 | Keep |"
echo "| Post-quantum standards | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205); hybrids X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519-sha512 | Target state |"
} > "$OUT"

# Redact identifying details
H=$(hostname 2>/dev/null || true)
U=$(id -un 2>/dev/null || true)
[ -n "${HOME:-}" ] && sed -i "s#${HOME}#~#g" "$OUT"
[ ${#H} -ge 3 ] && sed -i "s#\b${H}\b#<host>#g" "$OUT"
[ ${#U} -ge 3 ] && [ "$U" != "root" ] && sed -i "s#\b${U}\b#<user>#g" "$OUT"

echo "Report written to: $(pwd)/$OUT"
echo "Review it before sharing publicly."
