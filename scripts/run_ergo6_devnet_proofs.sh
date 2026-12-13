#!/usr/bin/env bash
# Reproducible runner: launches an isolated Ergo 6.0.8 devnet node, executes all 16 full-chain
# Valun transactions + 6 adversarial consensus checks, writes ERGO6_CHAIN_PROOFS.json, and tears down cleanly.
set -euo pipefail

ERGO_HOME="${ERGO_HOME:-$HOME/.local/opt/ergo-6.0.8}"
SEED_DIR="${SEED_DIR:-$HOME/vlergo}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${REPO_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
OUT_FILE="${OUT_FILE:-$REPO_DIR/contracts/ERGO6_CHAIN_PROOFS.json}"
PORT="${PORT:-19962}"
P2P_PORT="${P2P_PORT:-19931}"

WORK="$(mktemp -d /tmp/valun-ergo6-proof.XXXXXX)"
cleanup() {
  if [ -n "${ERGO_PID:-}" ]; then
    kill "$ERGO_PID" 2>/dev/null || true
    wait "$ERGO_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

cp -a "$SEED_DIR/node-data" "$WORK/node-data"
HASH="$(python3 -c 'import hashlib, sys; print(hashlib.blake2b(open(sys.argv[1]).read().strip().encode(), digest_size=32).hexdigest())' "$SEED_DIR/api-key")"

cat > "$WORK/devnet.conf" <<EOF
ergo {
  directory = "$WORK/node-data"
  node {
    mining = true
    offlineGeneration = true
    useExternalMiner = false
    internalMinersCount = 1
    internalMinerPollingInterval = 1s
    extraIndex = true
  }
  wallet.secretStorage.secretDir = "$WORK/node-data/wallet/keystore"
}
scorex {
  network {
    bindAddress = "127.0.0.1:$P2P_PORT"
    knownPeers = []
    nodeName = "valun-ergo6-chain-proofs"
  }
  restApi {
    bindAddress = "127.0.0.1:$PORT"
    apiKeyHash = "$HASH"
  }
}
EOF

cd "$ERGO_HOME"
./jre/bin/java -Xmx2G -jar ergo-6.0.8.jar --devnet -c "$WORK/devnet.conf" > "$WORK/node.log" 2>&1 &
ERGO_PID=$!

for _ in $(seq 1 90); do
  if curl -s -m 2 "http://127.0.0.1:$PORT/info" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if isinstance(d.get("fullHeight"), int) and d["fullHeight"] > 0 else 1)' 2>/dev/null; then
    break
  fi
  sleep 1
done

python3 "$REPO_DIR/scripts/run_ergo6_chain_proofs.py" \
  --node "http://127.0.0.1:$PORT" \
  --network devnet \
  --api-key-file "$SEED_DIR/api-key" \
  --wallet-pass-file "$SEED_DIR/wallet-pass" \
  --out "$OUT_FILE"
