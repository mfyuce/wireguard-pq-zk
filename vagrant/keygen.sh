#!/bin/bash
# Pre-generate all keys before vagrant up.
# Runs on the HOST via Vagrant trigger.
set -euo pipefail

KEYS_DIR="$(dirname "$0")/keys"
GENPK="$(dirname "$0")/artifacts/gen-pk"
GENMLKEM="$(dirname "$0")/artifacts/gen-mlkem"
GENMLKEM1024="$(dirname "$0")/artifacts/gen-mlkem-1024"

mkdir -p "$KEYS_DIR"

# Only regenerate if keys don't exist yet
if [ -f "$KEYS_DIR/public_right" ] && [ -f "$KEYS_DIR/public_left" ] && \
   [ -f "$KEYS_DIR/zk.env" ] && [ -f "$KEYS_DIR/mlkem.env" ]; then
    echo "==> Keys already exist, skipping keygen."
    if [ -x "$GENMLKEM1024" ] && [ ! -f "$KEYS_DIR/mlkem1024.env" ]; then
        (umask 077; "$GENMLKEM1024" > "$KEYS_DIR/mlkem1024.env")
        echo "==> ML-KEM-1024 keypair + TLS cert added (mlkem1024.env)"
    fi
    exit 0
fi

echo "==> Generating WireGuard keys..."
umask 077
wg genkey > "$KEYS_DIR/private_right"
wg pubkey < "$KEYS_DIR/private_right" > "$KEYS_DIR/public_right"
wg genkey > "$KEYS_DIR/private_left"
wg pubkey < "$KEYS_DIR/private_left" > "$KEYS_DIR/public_left"
echo "    gateway pubkey: $(cat $KEYS_DIR/public_right)"
echo "    client  pubkey: $(cat $KEYS_DIR/public_left)"

echo "==> Generating ZK keys (Ristretto255 Schnorr++)..."
if [ ! -f "$GENPK" ]; then
    echo "ERROR: $GENPK not found. Build: bash vagrant/build-artifacts.sh"
    exit 1
fi
"$GENPK" | grep -E "WGZK_(SK|PK)_HEX" > "$KEYS_DIR/zk.env"
source "$KEYS_DIR/zk.env"
echo "    ZK PK: $WGZK_PK_HEX"

echo "==> Generating ML-KEM-768 keypair + TLS cert..."
if [ ! -f "$GENMLKEM" ]; then
    echo "ERROR: $GENMLKEM not found. Build: bash vagrant/build-artifacts.sh"
    exit 1
fi
"$GENMLKEM" > "$KEYS_DIR/mlkem.env"
MLKEM_EK_PREVIEW=$(grep "^MLKEM_EK=" "$KEYS_DIR/mlkem.env" | cut -d= -f2 | head -c 32)
MLKEM_FP=$(grep "^MLKEM_CERT_FP=" "$KEYS_DIR/mlkem.env" | cut -d= -f2)
echo "    ML-KEM EK (first 16 bytes): ${MLKEM_EK_PREVIEW}..."
echo "    TLS cert fingerprint: $MLKEM_FP"
if [ -x "$GENMLKEM1024" ]; then
    echo "==> Generating ML-KEM-1024 keypair + TLS cert (variant zk-pq1024)..."
    "$GENMLKEM1024" > "$KEYS_DIR/mlkem1024.env"
fi
echo "==> Keys ready in $KEYS_DIR"
