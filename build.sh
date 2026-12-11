#!/usr/bin/env bash
# Builds an Elektrine Measured Boot UKI (.efi) via Docker BuildKit.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

PROFILE="mx"
OUT_DIR="${SCRIPT_DIR}/out"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="${2:?missing value for --profile}"
      shift 2
      ;;
    --out)
      OUT_DIR="${2:?missing value for --out}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: deploy/uki/build.sh [--profile mx|maid-node|edge|node] [--out <dir>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

case "$PROFILE" in
  mx|maid-node|edge|node) ;;
  *)
    echo "Unsupported profile: $PROFILE (expected mx, maid-node, edge, or node)" >&2
    exit 1
    ;;
esac

mkdir -p "$OUT_DIR"

UKI_MTA_TREE_SHA="$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD:elektrine-mta 2>/dev/null || echo baked)"
UKI_RSPAMD_SHA="$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD:elektrine-mta/config/rspamd 2>/dev/null || echo static)"

IMAGE_TAG="elektrine-uki-builder:${PROFILE}"
CID=""
cleanup() {
  if [[ -n "${CID:-}" ]]; then
    docker rm -f "$CID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

DOCKER_BUILDKIT=1 docker build \
  --target "uki-builder-${PROFILE}" \
  -t "$IMAGE_TAG" \
  -f "${SCRIPT_DIR}/Dockerfile" \
  "$REPO_ROOT"

CID="$(docker create \
  --privileged \
  -e "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}" \
  -e "UKI_DEBIAN_SNAPSHOT=${UKI_DEBIAN_SNAPSHOT:-}" \
  -e "UKI_DEBIAN_SNAPSHOT_STRICT=${UKI_DEBIAN_SNAPSHOT_STRICT:-1}" \
  -e "UKI_BOOTSTRAP_PUBKEY=${UKI_BOOTSTRAP_PUBKEY:-}" \
  -e "UKI_VCPU_COUNT=${UKI_VCPU_COUNT:-2}" \
  -e "UKI_VCPU_TYPE=${UKI_VCPU_TYPE:-EPYC-v4}" \
  -e "UKI_OVMF_SHA256=${UKI_OVMF_SHA256:-}" \
  -e "UKI_MTA_TREE_SHA=${UKI_MTA_TREE_SHA}" \
  -e "UKI_RSPAMD_SHA=${UKI_RSPAMD_SHA}" \
  "$IMAGE_TAG" \
  bash /src/deploy/uki/build-rootfs.sh --profile "$PROFILE" --out /out)"

docker start -a "$CID"
docker cp "${CID}:/out/." "$OUT_DIR/"

echo "Built UKI artifacts in ${OUT_DIR}:"
ls -lh "$OUT_DIR"
