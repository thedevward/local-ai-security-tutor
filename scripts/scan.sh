#!/usr/bin/env bash
set -euo pipefail

export SYFT_CHECK_FOR_APP_UPDATE="${SYFT_CHECK_FOR_APP_UPDATE:-false}"
export GRYPE_CHECK_FOR_APP_UPDATE="${GRYPE_CHECK_FOR_APP_UPDATE:-false}"

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <image-ref> <output-dir>"
  exit 1
fi

IMAGE_REF="$1"
OUT_DIR="$2"
mkdir -p "$OUT_DIR"

echo "[*] Generating Syft SBOM for $IMAGE_REF..."
syft "$IMAGE_REF" -o json > "$OUT_DIR/syft.json"
syft "$IMAGE_REF" -o cyclonedx-json > "$OUT_DIR/sbom.cdx.json"

echo "[*] Running Grype vulnerability scan for $IMAGE_REF..."
grype "$IMAGE_REF" -o json > "$OUT_DIR/grype.json"
grype "$IMAGE_REF" -o table > "$OUT_DIR/grype.table.txt"

MATCH_COUNT=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d.get("matches",[])))' "$OUT_DIR/grype.json")
echo "[+] Scan complete. Grype matches: $MATCH_COUNT"
head -n 25 "$OUT_DIR/grype.table.txt" || true