#!/usr/bin/env bash
# End-to-end verification harness for local Linux/WSL2 + Docker or CI.
# Requires: python3 (>=3.10), go (>=1.22), docker.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
IMAGE="matryoshka-layer0-probe:verify"
CTR="matryoshka-verify-$$"
PROFILE="$(mktemp)"

trap 'docker rm -f "$CTR" >/dev/null 2>&1 || true; rm -f "$PROFILE"' EXIT

echo "=== Gate A: Python Control Plane & Security Unit/Integration Suite ==="
PYTHONPATH="$ROOT/src" python3 -m matryoshka.security.gen_vectors
PYTHONPATH="$ROOT/src" python3 -m unittest discover -s tests -p "test_*.py" -v

echo "=== Gate B: Go Layer 0 Security Core (vet + -race + Ed25519 cross-language vector) ==="
cd "$ROOT/bridge"
go vet ./internal/...
go test -race -v ./internal/...
cd "$ROOT"

echo "=== Gate C: Build Hardened Layer 0 Probe Image ==="
docker build -f harness/Dockerfile.probe -t "$IMAGE" harness

echo "=== Gate D: Negative Combat Probes inside Hardened Container ==="
docker run --name "$CTR" \
  --network=none \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --user 65534:65534 \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --pids-limit 64 \
  --memory 256m --memory-swap 256m \
  --cpus 0.5 \
  --mount type=tmpfs,destination=/workspace,tmpfs-size=32m \
  "$IMAGE" python3 /opt/probe.py

echo "=== Gate E: Assert Hardened Docker Profile Applied ==="
docker inspect "$CTR" --format \
  'net={{.HostConfig.NetworkMode}} ro={{.HostConfig.ReadonlyRootfs}} caps={{.HostConfig.CapDrop}} sec={{.HostConfig.SecurityOpt}} user={{.Config.User}} pids={{.HostConfig.PidsLimit}} mem={{.HostConfig.Memory}}' \
  > "$PROFILE"
cat "$PROFILE"
grep -q 'net=none'          "$PROFILE"
grep -q 'ro=true'           "$PROFILE"
grep -q 'caps=\[ALL\]'      "$PROFILE"
grep -q 'no-new-privileges' "$PROFILE"
grep -q 'user=65534:65534'  "$PROFILE"
grep -q 'pids=64'           "$PROFILE"
grep -q 'mem=268435456'     "$PROFILE"

echo "=== ALL VERIFICATION GATES GREEN ==="
