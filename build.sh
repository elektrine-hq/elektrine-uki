#!/usr/bin/env bash
# Builds an Elektrine Measured Boot UKI (.efi) via Docker BuildKit.
# Works both inside the monorepo (deploy/uki/build.sh) and standalone inside
# the public elektrine-hq/elektrine-uki repository (delegating to ./reproduce.sh).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ -d "${SCRIPT_DIR}/vendor-context" && ! -d "${SCRIPT_DIR}/../../elektrine-mta" ]]; then
  exec "${SCRIPT_DIR}/reproduce.sh" "$@"
fi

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
      echo "Usage: deploy/uki/build.sh [--profile mx|maid|edge|node] [--out <dir>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

case "$PROFILE" in
  mx|maid|edge|node) ;;
  *)
    echo "Unsupported profile: $PROFILE (expected mx, maid, edge, or node)" >&2
    exit 1
    ;;
esac

mkdir -p "$OUT_DIR"

UKI_MTA_TREE_SHA="${UKI_MTA_TREE_SHA:-$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD:elektrine-mta 2>/dev/null || echo baked)}"
UKI_MAID_TREE_SHA="${UKI_MAID_TREE_SHA:-$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD:maid-node 2>/dev/null || echo baked)}"
UKI_SUITE_TREE_SHA="${UKI_SUITE_TREE_SHA:-$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD:elektrine-suite 2>/dev/null || echo baked)}"
UKI_DIR_TREE_SHA="${UKI_DIR_TREE_SHA:-$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD:deploy/uki 2>/dev/null || echo baked)}"
# Never default public repo commits to the private monorepo HEAD (those SHAs do
# not exist in the public GitHub mirrors and break third-party ./reproduce.sh).
# When building from the monorepo without subrepo .git directories, resolve the
# matching public mirror HEAD via git ls-remote when reachable.
UKI_GITHUB_ORG="${UKI_GITHUB_ORG:-elektrine-hq}"
_resolve_public_mirror_commit() {
  local subdir="$1"
  local repo_name="$2"
  local resolved=""
  if [[ -e "${REPO_ROOT}/${subdir}/.git" ]]; then
    resolved="$(git -C "${REPO_ROOT}/${subdir}" rev-parse HEAD 2>/dev/null || true)"
  elif [[ "${UKI_RESOLVE_MIRROR_COMMITS:-1}" == "1" ]] && command -v git >/dev/null 2>&1; then
    resolved="$(GIT_TERMINAL_PROMPT=0 git ls-remote "https://github.com/${UKI_GITHUB_ORG}/${repo_name}.git" refs/heads/main 2>/dev/null | awk '{print $1}' | head -n 1 || true)"
  fi
  if [[ "$resolved" =~ ^[0-9a-fA-F]{40}$ ]]; then
    printf '%s' "${resolved,,}"
  fi
}

if [[ -z "${UKI_MTA_COMMIT:-}" ]]; then
  UKI_MTA_COMMIT="$(_resolve_public_mirror_commit "elektrine-mta" "elektrine-mta")"
fi
if [[ -z "${UKI_MAID_COMMIT:-}" ]]; then
  UKI_MAID_COMMIT="$(_resolve_public_mirror_commit "maid-node" "maid-node")"
fi
if [[ -z "${UKI_SUITE_COMMIT:-}" ]]; then
  UKI_SUITE_COMMIT="$(_resolve_public_mirror_commit "elektrine-suite" "elektrine-suite")"
fi
UKI_MTA_COMMIT="${UKI_MTA_COMMIT:-}"
UKI_MAID_COMMIT="${UKI_MAID_COMMIT:-}"
UKI_SUITE_COMMIT="${UKI_SUITE_COMMIT:-}"
UKI_DEBIAN_SNAPSHOT="${UKI_DEBIAN_SNAPSHOT:-20261201T000000Z}"
UKI_BUILDER_DEBIAN_SNAPSHOT="${UKI_BUILDER_DEBIAN_SNAPSHOT:-${UKI_DEBIAN_SNAPSHOT}}"
UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT="${UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT:-${UKI_DEBIAN_SNAPSHOT_STRICT:-1}}"

if [[ -n "${UKI_DEBIAN_SNAPSHOT:-}" && ! "${UKI_DEBIAN_SNAPSHOT}" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo "ERROR: invalid UKI_DEBIAN_SNAPSHOT (expected YYYYMMDDTHHMMSSZ): ${UKI_DEBIAN_SNAPSHOT}" >&2
  exit 1
fi
if [[ -n "${UKI_BUILDER_DEBIAN_SNAPSHOT:-}" && ! "${UKI_BUILDER_DEBIAN_SNAPSHOT}" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo "ERROR: invalid UKI_BUILDER_DEBIAN_SNAPSHOT (expected YYYYMMDDTHHMMSSZ): ${UKI_BUILDER_DEBIAN_SNAPSHOT}" >&2
  exit 1
fi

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
  --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}" \
  --build-arg "UKI_BUILDER_DEBIAN_SNAPSHOT=${UKI_BUILDER_DEBIAN_SNAPSHOT}" \
  --build-arg "UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT=${UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT}" \
  -t "$IMAGE_TAG" \
  -f "${SCRIPT_DIR}/Dockerfile" \
  "$REPO_ROOT"

CID="$(docker create \
  --privileged \
  -e "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}" \
  -e "UKI_DEBIAN_SNAPSHOT=${UKI_DEBIAN_SNAPSHOT:-}" \
  -e "UKI_DEBIAN_SNAPSHOT_STRICT=${UKI_DEBIAN_SNAPSHOT_STRICT:-1}" \
  -e "UKI_BUILDER_DEBIAN_SNAPSHOT=${UKI_BUILDER_DEBIAN_SNAPSHOT}" \
  -e "UKI_BOOTSTRAP_PUBKEY=${UKI_BOOTSTRAP_PUBKEY:-}" \
  -e "UKI_REQUIRE_SMT_DISABLED=${UKI_REQUIRE_SMT_DISABLED:-1}" \
  -e "UKI_BOOT_GATE_REQUIRED=${UKI_BOOT_GATE_REQUIRED:-0}" \
  -e "UKI_REQUIRE_MIN_SEQ=${UKI_REQUIRE_MIN_SEQ:-0}" \
  -e "UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX=${UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX:-}" \
  -e "UKI_VCPU_COUNT=${UKI_VCPU_COUNT:-1}" \
  -e "UKI_VCPU_TYPE=${UKI_VCPU_TYPE:-EPYC-Milan}" \
  -e "UKI_OVMF_SHA256=${UKI_OVMF_SHA256:-}" \
  -e "UKI_MTA_TREE_SHA=${UKI_MTA_TREE_SHA}" \
  -e "UKI_MAID_TREE_SHA=${UKI_MAID_TREE_SHA}" \
  -e "UKI_SUITE_TREE_SHA=${UKI_SUITE_TREE_SHA}" \
  -e "UKI_DIR_TREE_SHA=${UKI_DIR_TREE_SHA}" \
  -e "UKI_MTA_COMMIT=${UKI_MTA_COMMIT}" \
  -e "UKI_MAID_COMMIT=${UKI_MAID_COMMIT}" \
  -e "UKI_SUITE_COMMIT=${UKI_SUITE_COMMIT}" \
  "$IMAGE_TAG" \
  bash /src/deploy/uki/build-rootfs.sh --profile "$PROFILE" --out /out)"

docker start -a "$CID"
docker cp "${CID}:/out/." "$OUT_DIR/"

echo "Built UKI artifacts in ${OUT_DIR}:"
ls -lh "$OUT_DIR"
