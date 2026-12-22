#!/usr/bin/env bash
set -euo pipefail

IMAGE_REF="${1:-cgr.dev/chainguard/node:latest}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"
CERT_IDENTITY="https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"

echo "[*] Verifying Cosign signature for $IMAGE_REF..."
echo ""
cosign verify \
  --certificate-oidc-issuer="$OIDC_ISSUER" \
  --certificate-identity="$CERT_IDENTITY" \
  "$IMAGE_REF" >/dev/null

echo "[*] Verifying SLSA provenance attestation..."
echo ""
cosign verify-attestation \
  --type https://slsa.dev/provenance/v1 \
  --certificate-oidc-issuer="$OIDC_ISSUER" \
  --certificate-identity="$CERT_IDENTITY" \
  "$IMAGE_REF" >/dev/null

echo ""
echo "[+] Signature and SLSA provenance verified for $IMAGE_REF"