#!/usr/bin/env bash
# mlkem_demo.sh — hands-on ML-KEM (FIPS 203) demo with OpenSSL 3.5+
#
# Alice makes an ML-KEM-768 key pair. Bob uses only her PUBLIC key to "encapsulate":
# he gets a 32-byte shared secret plus a ciphertext to send her. Alice "decapsulates"
# the ciphertext with her PRIVATE key and gets the same 32-byte secret. Both then turn
# that secret into an AES-256 key and Bob sends her an encrypted message.
#
# Also shows: key and ciphertext sizes vs X25519, what happens when the ciphertext
# is tampered with (implicit rejection), and a speed test.
#
# Safe: runs in a temporary folder, creates throwaway demo keys only, deletes them
# at the end, needs no root and no network. Writes ./mlkem-demo-YYYY-MM-DD.md
#
# Usage:  bash mlkem_demo.sh            (or: bash mlkem_demo.sh --keep  to keep the demo files)

set -u
KEEP=0; [ "${1:-}" = "--keep" ] && KEEP=1
OSSL="${OPENSSL:-openssl}"
DATE=$(date +%F)
OUT="$PWD/mlkem-demo-${DATE}.md"
WORK=$(mktemp -d -t mlkem-demo.XXXXXX)
cd "$WORK" || exit 1
cleanup() { [ "$KEEP" -eq 1 ] && echo "Demo files kept in: $WORK" || rm -rf "$WORK"; }
trap cleanup EXIT

PASS=0; FAIL=0
exec 3>"$OUT"
w()  { printf '%s\n' "$*" >&3; }
code_start() { w '```text'; }
code_end()   { w '```'; w ''; }
ok()   { PASS=$((PASS+1)); w "✅ $*"; w ''; }
bad()  { FAIL=$((FAIL+1)); w "❌ $*"; w ''; }
# run a command, show it and its output in the report; return its exit code
run() {
  w "\`\$ $(printf '%s ' "$@" | sed -E 's/(-K )([0-9A-Fa-f]{8})[0-9A-Fa-f]+/\1\2…(redacted)/; s/ $//')\`"; code_start
  local out rc; out=$("$@" 2>&1); rc=$?
  [ -n "$out" ] && printf '%s\n' "$out" | head -40 >&3
  w "(exit $rc)"; code_end
  return $rc
}
hex()   { od -An -tx1 -v "$1" | tr -d ' \n'; }
bytes() { wc -c < "$1" | tr -d ' '; }
sha()   { sha256sum "$1" | cut -c1-16; }

w "# ML-KEM Demo — post-quantum key exchange on $( . /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}")"
w ""
w "Generated: ${DATE} · Script: mlkem_demo.sh · OpenSSL: $($OSSL version 2>&1)"
w ""
w "> Demo keys are throwaway and deleted when the script ends. Shared secrets are shown only as a short prefix and a hash."
w ""

# ---------------------------------------------------------------------------
w "## 0. Does this OpenSSL have ML-KEM?"
w ""
if $OSSL list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM-768'; then
  ok "ML-KEM-768 is available"
else
  bad "ML-KEM-768 not found. ML-KEM needs OpenSSL 3.5 or newer"
  echo "ML-KEM not available in this OpenSSL. Report: $OUT"; exit 1
fi

# ---------------------------------------------------------------------------
w "## 1. Alice generates an ML-KEM-768 key pair"
w ""
run $OSSL genpkey -algorithm ML-KEM-768 -out alice.key || bad "key generation failed"
run $OSSL pkey -in alice.key -pubout -out alice.pub || bad "public key export failed"
$OSSL pkey -in alice.key -outform DER -out alice.key.der 2>/dev/null
$OSSL pkey -pubin -in alice.pub -outform DER -out alice.pub.der 2>/dev/null
w "What OpenSSL says about the key (first lines only):"
code_start; $OSSL pkey -in alice.pub -pubin -text -noout 2>&1 | head -4 >&3; code_end
[ -s alice.pub ] && ok "Key pair created. Alice keeps \`alice.key\` secret and publishes \`alice.pub\`"

# ---------------------------------------------------------------------------
w "## 2. Bob encapsulates with Alice's PUBLIC key"
w ""
w "Bob gets two things: a **shared secret** (keeps it) and a **ciphertext** (sends it to Alice)."
w ""
if ! run $OSSL pkeyutl -encap -pubin -inkey alice.pub -out ct.bin -secret bob_secret.bin; then
  # some builds want the public key without -pubin
  run $OSSL pkeyutl -encap -inkey alice.pub -out ct.bin -secret bob_secret.bin
fi
if [ -s ct.bin ] && [ -s bob_secret.bin ]; then
  ok "Encapsulated: ciphertext $(bytes ct.bin) bytes, Bob's secret $(bytes bob_secret.bin) bytes (starts $(hex bob_secret.bin | cut -c1-16)…)"
else
  bad "Encapsulation produced no output"
fi

# ---------------------------------------------------------------------------
w "## 3. Alice decapsulates with her PRIVATE key"
w ""
if ! run $OSSL pkeyutl -decap -inkey alice.key -in ct.bin -secret alice_secret.bin || [ ! -s alice_secret.bin ]; then
  # some builds write the decapsulated secret to -out instead of -secret
  run $OSSL pkeyutl -decap -inkey alice.key -in ct.bin -out alice_secret.bin
fi
if [ -s alice_secret.bin ] && cmp -s alice_secret.bin bob_secret.bin; then
  ok "MATCH: Alice's secret = Bob's secret (sha256 $(sha alice_secret.bin)…). They now share 32 bytes nobody else saw"
else
  bad "Secrets do NOT match"
fi

# ---------------------------------------------------------------------------
w "## 4. Turn the secret into an AES-256 key and send a message"
w ""
w "Real protocols never use the raw secret directly. They run it through a key derivation function (HKDF) first."
w ""
derive() {  # $1 = secret file → 64-hex-char key
  local k
  k=$($OSSL kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexkey:$(hex "$1")" -kdfopt info:mlkem-demo HKDF 2>/dev/null | tr -d ':\n ')
  [ ${#k} -eq 64 ] && echo "$k" || hex "$1"   # fall back to the raw secret if kdf is unavailable
}
BOB_KEY=$(derive bob_secret.bin); ALICE_KEY=$(derive alice_secret.bin)
IV=$($OSSL rand -hex 16)
printf 'Meet at the usual place. This message is protected by a post-quantum key exchange.\n' > message.txt
run $OSSL enc -aes-256-cbc -K "$BOB_KEY" -iv "$IV" -in message.txt -out message.enc
run $OSSL enc -d -aes-256-cbc -K "$ALICE_KEY" -iv "$IV" -in message.enc -out message.dec
w "Alice reads:"; code_start; cat message.dec >&3 2>/dev/null; code_end
cmp -s message.txt message.dec && ok "Bob encrypted with his key, Alice decrypted with hers, and they're the same key" || bad "Decryption failed"
w "> Demo shortcut: AES-CBC has no tamper protection. Real systems (TLS 1.3, SSH) use an AEAD cipher like AES-GCM or ChaCha20-Poly1305."
w ""

# ---------------------------------------------------------------------------
w "## 5. Tamper test: flip one bit of the ciphertext"
w ""
cp ct.bin ct_bad.bin
python3 - <<'PY' 2>/dev/null || printf '\x00' | dd of=ct_bad.bin bs=1 seek=100 conv=notrunc status=none
d = bytearray(open("ct_bad.bin", "rb").read()); d[100] ^= 0x01; open("ct_bad.bin", "wb").write(d)
PY
rm -f bad_secret.bin
if ! run $OSSL pkeyutl -decap -inkey alice.key -in ct_bad.bin -secret bad_secret.bin || [ ! -s bad_secret.bin ]; then
  run $OSSL pkeyutl -decap -inkey alice.key -in ct_bad.bin -out bad_secret.bin
fi
if [ -s bad_secret.bin ] && ! cmp -s bad_secret.bin bob_secret.bin; then
  ok "Decapsulation still 'succeeded', but the secret is DIFFERENT (sha256 $(sha bad_secret.bin)… vs $(sha bob_secret.bin)…). This is **implicit rejection**: ML-KEM never says 'invalid ciphertext', it quietly returns a random-looking secret, so the attacker learns nothing and the conversation just fails later"
elif [ ! -s bad_secret.bin ]; then
  ok "Decapsulation refused the tampered ciphertext (this OpenSSL build reports an error instead of implicit rejection)"
else
  bad "Tampered ciphertext gave the SAME secret, which should never happen"
fi

# ---------------------------------------------------------------------------
w "## 6. Size check: ML-KEM vs X25519 (today's classical key exchange)"
w ""
$OSSL genpkey -algorithm X25519 -out x.key 2>/dev/null
$OSSL pkey -in x.key -pubout -outform DER -out x.pub.der 2>/dev/null
w "| Algorithm | Public key (DER file) | Ciphertext / key share | Shared secret | Quantum-safe |"
w "| --- | --- | --- | --- | --- |"
w "| X25519 | $(bytes x.pub.der) B | 32 B (the public key itself) | 32 B | ❌ (Shor) |"
for p in 512 768 1024; do
  $OSSL genpkey -algorithm "ML-KEM-$p" -out "k$p.key" 2>/dev/null || continue
  $OSSL pkey -in "k$p.key" -pubout -out "k$p.pub" 2>/dev/null
  $OSSL pkey -pubin -in "k$p.pub" -outform DER -out "k$p.pub.der" 2>/dev/null
  $OSSL pkeyutl -encap -pubin -inkey "k$p.pub" -out "c$p.bin" -secret "s$p.bin" >/dev/null 2>&1 \
    || $OSSL pkeyutl -encap -inkey "k$p.pub" -out "c$p.bin" -secret "s$p.bin" >/dev/null 2>&1
  w "| ML-KEM-$p | $(bytes "k$p.pub.der") B | $( [ -s "c$p.bin" ] && bytes "c$p.bin" || echo '?') B | $( [ -s "s$p.bin" ] && bytes "s$p.bin" || echo '?') B | ✅ |"
done
w ""
w "DER files add about 20 bytes of wrapping. The raw ML-KEM public keys are 800 / 1184 / 1568 bytes."
w ""

# ---------------------------------------------------------------------------
w "## 7. Speed (1-second runs)"
w ""
code_start
( timeout 30 $OSSL speed -seconds 1 -kem-algorithms ML-KEM-768 2>/dev/null \
  || timeout 30 $OSSL speed -seconds 1 ML-KEM-768 2>/dev/null \
  || echo "speed test for ML-KEM not supported by this openssl build" ) | grep -E 'keygen|ML-KEM|not supported' >&3
code_end

# ---------------------------------------------------------------------------
w "## Result"
w ""
w "**${PASS} checks passed, ${FAIL} failed.**"
w ""
w "| Step | Who | Uses | Produces |"
w "| --- | --- | --- | --- |"
w "| KeyGen | Alice | randomness | public key (share) + private key (keep) |"
w "| Encaps | Bob | Alice's public key | ciphertext (send) + 32-byte shared secret (keep) |"
w "| Decaps | Alice | her private key + the ciphertext | the same 32-byte shared secret |"
exec 3>&-

echo "Report written to: $OUT"
echo "Checks: ${PASS} passed, ${FAIL} failed"
